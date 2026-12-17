// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
// All sizes and positions come from a verified checkpoint.
const SEGMENT_LEAVES: usize = 256;
const SEGMENT_MAGIC: &[u8; 4] = b"SLG1";

// A cache entry contains only public nodes and the digest of the exact
// encrypted manifest. Keep at most eight partial segments and frontiers.
// No wallet key, receipt, pending action or database handle survives here.
const EDGE_SLOTS: usize = 8;
type Edges = std::sync::Mutex<std::collections::VecDeque<(Id, Paths)>>;
pub(crate) static DEPOSIT_EDGES: Edges = Edges::new(std::collections::VecDeque::new());

fn cached_edge(edges: &Edges, id: Id) -> Option<Paths> {
    let entries = edges.lock().ok()?;
    entries
        .iter()
        .find(|(k, _)| *k == id)
        .map(|(_, p)| p.clone())
}

fn segment_size(index: usize, total: usize) -> usize {
    let start = index * SEGMENT_LEAVES;
    let end = (start + SEGMENT_LEAVES).min(total);
    28 + Paths::encoded_len(end) - Paths::encoded_len(start)
}

struct PendingEdge {
    manifest: Id,
    paths: Paths,
    hashes: Vec<u8>,
    next: usize,
}

impl PendingEdge {
    fn check(&mut self, record: &[u8]) -> Option<()> {
        let expected = self.hashes.get(32 * self.next..32 * (self.next + 1))?;
        if record.len() != segment_size(self.next, self.paths.len())
            || &Sha256::digest(record)[..] != expected
        {
            return None;
        }
        self.next += 1;
        Some(())
    }
}

fn remember(edges: &Edges, id: Id, paths: &Paths) {
    let count = paths.len();
    if let Some(edge) = paths.edge(count - count % SEGMENT_LEAVES) {
        install_edge(edges, None, id, edge);
    }
}

// A single critical section removes the exact predecessor before checking
// capacity. Never keep a slot number across a wallet transaction.
fn install_edge(edges: &Edges, previous: Option<Id>, id: Id, edge: Paths) -> u8 {
    let Ok(mut slots) = edges.lock() else {
        return 0;
    };
    let before = slots.len();
    slots.retain(|(key, _)| *key != id && Some(*key) != previous);
    let result = if slots.len() < before {
        2 // Replaced a resident manifest.
    } else if slots.len() == EDGE_SLOTS {
        slots.pop_front();
        3 // Admitted a new manifest by evicting the oldest.
    } else {
        1 // Admitted into free space.
    };
    slots.push_back((id, edge));
    result
}

#[derive(Default)]
struct EdgePublication {
    // The authenticated source and whether it was already cached.
    source: Option<(Id, bool)>,
    successor: Option<(Id, Paths)>,
}

#[derive(Default)]
pub(crate) struct Extension {
    journal: Journal,
    #[cfg(test)]
    archive: Option<Archive>,
    #[cfg(test)]
    discovery: Option<Discovery>,
    #[cfg(test)]
    discovery_spent: u64,
    replay: Option<PathReplay>,
    // Only installed after all segments match the authenticated manifest.
    segments: Option<(usize, Vec<u8>)>,
    pending_edge: Option<PendingEdge>,
    publication: Option<EdgePublication>,
    cursor: Option<(u32, Id)>,
    base: Option<(u32, Id)>,
}

impl Session {
    // Enabled once on a fresh deposit scan. DROP, cancellation and a stale
    // pre-publication refresh discard this state without touching the cache.
    pub fn defer_edges(&mut self) -> Option<Vec<u8>> {
        if self.tip != EMPTY
            || self.sealed
            || self.paths.is_some()
            || self.extra.pending_edge.is_some()
            || self.extra.publication.is_some()
        {
            return None;
        }
        self.extra.publication = Some(EdgePublication::default());
        Some(Vec::new())
    }

    // Called only after Snapshot::Publish has succeeded. No database or
    // cryptographic work remains here. A cache miss is always recoverable.
    pub fn publish_edge(&mut self, cache: &Edges) -> Option<Vec<u8>> {
        if !self.sealed {
            return None;
        }
        let publication = self.extra.publication.take()?;
        let Some((id, edge)) = publication.successor else {
            return Some(vec![0]);
        };
        let previous = publication.source.map(|(key, _)| key);
        Some(vec![install_edge(cache, previous, id, edge)])
    }

    fn scoped_cipher(&self, domain: &[u8], binding: &[u8]) -> Option<Aes256Gcm> {
        let mut key = Zeroizing::new([0u8; 32]);
        Hkdf::<Sha256>::from_prk(&*self.key)
            .ok()?
            .expand_multi_info(&[domain, binding], &mut *key)
            .ok()?;
        Some(Aes256Gcm::new((&*key).into()))
    }

    fn seal_record(cipher: Aes256Gcm, plain: &[u8]) -> Option<Vec<u8>> {
        let mut nonce = [0; 12];
        OsRng.try_fill_bytes(&mut nonce).ok()?;
        let mut record = nonce.to_vec();
        record.extend(cipher.encrypt(&Nonce::from(nonce), plain).ok()?);
        Some(record)
    }

    fn open_record(cipher: Aes256Gcm, mut record: &[u8]) -> Option<Vec<u8>> {
        let nonce = Nonce::from(take::<12>(&mut record)?);
        cipher.decrypt(&nonce, record).ok()
    }

    fn manifest_cipher(&self, tree: &Tree) -> Option<Aes256Gcm> {
        let mut binding = tree.count.to_le_bytes().to_vec();
        binding.extend(tree.root().to_repr());
        self.scoped_cipher(b"Neurai/Seldon/manifest/v1", &binding)
    }

    fn segment_cipher(&self, index: usize) -> Option<Aes256Gcm> {
        self.scoped_cipher(b"Neurai/Seldon/segment/v1", &(index as u32).to_le_bytes())
    }

    fn open_manifest<'a>(&self, mut data: &'a [u8], tree: &Tree) -> Option<(Vec<u8>, &'a [u8])> {
        if tree.count > MAX_PATH_LEAVES
            || take::<4>(&mut data)? != *SEGMENT_MAGIC
            || u32::from_le_bytes(take(&mut data)?) as u64 != tree.count
        {
            return None;
        }
        let total = tree.count as usize;
        let parts = total.div_ceil(SEGMENT_LEAVES);
        let (manifest, records) = data.split_at_checked(28 + 32 * parts)?;
        let hashes = Self::open_record(self.manifest_cipher(tree)?, manifest)?;
        Some((hashes, records))
    }

    // START has bound the session to a verified checkpoint. An unavailable
    // manifest cannot serve as a source of hashes for segment repair.
    pub fn segment_inventory(&self, data: &[u8]) -> Option<Vec<u8>> {
        if self.tip == EMPTY || self.sealed {
            return None;
        }
        let Some((hashes, [])) = self.open_manifest(data, &self.tree) else {
            return Some(Vec::new());
        };
        let mut inventory = vec![1];
        for (index, digest) in hashes.chunks_exact(32).enumerate() {
            let len = segment_size(index, self.tree.count as usize);
            inventory.extend((index as u32).to_le_bytes());
            inventory.extend((len as u32).to_le_bytes());
            inventory.extend(digest);
        }
        Some(inventory)
    }

    fn restore_segments(
        &self,
        data: &[u8],
        tree: &Tree,
        cache: Option<&Edges>,
    ) -> Option<(Paths, Vec<u8>, bool)> {
        let (hashes, mut records) = self.open_manifest(data, tree)?;
        let total = tree.count as usize;
        // Authenticate under this session's key and checkpoint before lookup.
        let key = cache.map(|_| Id::from(Sha256::digest(&data[..data.len() - records.len()])));
        let edge = cache
            .zip(key)
            .and_then(|(slots, id)| cached_edge(slots, id));
        let hit = edge.is_some();
        let mut paths = edge.unwrap_or_default();
        for (index, digest) in hashes.chunks_exact(32).enumerate() {
            let len = segment_size(index, total);
            let (record, rest) = records.split_at_checked(len)?;
            if &Sha256::digest(record)[..] != digest {
                return None;
            }
            // The manifest authenticates the exact ordered ciphertexts.
            // Even a hit must read and hash each one, including the prefix.
            if !hit {
                let end = ((index + 1) * SEGMENT_LEAVES).min(total);
                let plain = Self::open_record(self.segment_cipher(index)?, record)?;
                paths.append_segment(&plain, end, total)?;
            }
            records = rest;
        }
        if !records.is_empty() || !paths.matches(total, tree.root()) {
            return None;
        }
        if let (false, Some(slots), Some(id), None) = (hit, cache, key, &self.extra.publication) {
            remember(slots, id, &paths);
        }
        Some((paths, hashes, hit))
    }

    // A cold miss returns no plan. Never expose a cached tree to START or
    // SAVE until the caller has supplied all the actual ciphertexts in order.
    pub fn begin_edge(&mut self, data: &[u8], cache: &Edges) -> Option<Vec<u8>> {
        if self.tip != EMPTY
            || self.sealed
            || self.paths.is_some()
            || self.extra.pending_edge.is_some()
        {
            return None;
        }
        let (checkpoint, manifest) = data.split_at_checked(SIZE)?;
        let tree = State::from_checkpoint(checkpoint)?.tree;
        let Some((hashes, [])) = self.open_manifest(manifest, &tree) else {
            return Some(Vec::new());
        };
        let manifest = Sha256::digest(manifest).into();
        let Some(paths) = cached_edge(cache, manifest) else {
            return Some(Vec::new());
        };
        if hashes.is_empty() || !paths.matches(tree.count as usize, tree.root()) {
            return Some(Vec::new());
        }
        let count = (hashes.len() / 32) as u32;
        self.extra.pending_edge = Some(PendingEdge {
            manifest,
            paths,
            hashes,
            next: 0,
        });
        Some(count.to_le_bytes().to_vec())
    }

    // The FFI slice borrows the reusable database buffer only for this call.
    // Taking the plan makes a failed check terminal for this stream.
    pub fn check_edge_record(&mut self, record: &[u8], index: u32) -> Option<Vec<u8>> {
        self.check_edge(record, index, false)
    }

    // Batch framing is local to the wallet FFI. Lengths delimit actual
    // database rows. The authenticated plan independently defines each size.
    pub fn check_edge_batch(&mut self, data: &[u8], first: u32) -> Option<Vec<u8>> {
        self.check_edge(data, first, true)
    }

    fn check_edge(&mut self, mut data: &[u8], first: u32, batched: bool) -> Option<Vec<u8>> {
        let mut plan = self.extra.pending_edge.take()?;
        if self.tip != EMPTY
            || self.sealed
            || self.paths.is_some()
            || data.is_empty()
            || first as usize != plan.next
        {
            return None;
        }
        if batched {
            while !data.is_empty() {
                if plan.next - first as usize >= 64 {
                    return None;
                }
                let len = u32::from_le_bytes(take(&mut data)?) as usize;
                let (record, rest) = data.split_at_checked(len)?;
                plan.check(record)?;
                data = rest;
            }
        } else {
            plan.check(data)?;
        }
        // Validate the entire input, including a possible malformed tail,
        // before installing the cache entry or returning a continuation.
        if plan.next * 32 < plan.hashes.len() {
            self.extra.pending_edge = Some(plan);
            return Some(Vec::new());
        }
        if let Some(publication) = &mut self.extra.publication {
            publication.source = Some((plan.manifest, true));
        }
        self.extra.segments = Some((plan.paths.len(), plan.hashes));
        self.paths = Some(plan.paths);
        Some(vec![2])
    }

    pub fn load_segments(&mut self, data: &[u8], cache: Option<&Edges>) -> Option<Vec<u8>> {
        if self.tip != EMPTY
            || self.sealed
            || self.paths.is_some()
            || self.extra.pending_edge.is_some()
        {
            return None;
        }
        let (checkpoint, records) = data.split_at_checked(SIZE)?;
        let tree = State::from_checkpoint(checkpoint)?.tree;
        let Some((paths, hashes, hit)) = self.restore_segments(records, &tree, cache) else {
            return Some(Vec::new());
        };
        if let Some(publication) = &mut self.extra.publication {
            let manifest = records.get(..36 + hashes.len())?;
            publication.source = Some((Sha256::digest(manifest).into(), hit));
        }
        self.paths = Some(paths);
        self.extra.segments = Some((tree.count as usize, hashes));
        Some(vec![if hit { 2 } else { 1 }])
    }

    pub fn save_deposit_segments(&mut self, cache: &Edges) -> Option<Vec<u8>> {
        let batch = self.save_segments()?;
        // A confirmed extension can cross the witness budget after a cold
        // restore. The receipt update is still valid, but the old edge must
        // never be published as a successor for the larger tree.
        if self.paths.is_none() {
            return Some(batch);
        }
        let id = if batch.is_empty() {
            // An empty extension can advance just the cursor. A cold read
            // may admit its verified source once that update succeeds.
            let Some((id, false)) = self.extra.publication.as_ref().and_then(|p| p.source) else {
                return Some(batch);
            };
            id
        } else {
            let parts = (self.tree.count as usize).div_ceil(SEGMENT_LEAVES);
            let start = batch.len().checked_sub(36 + 32 * parts)?;
            Sha256::digest(&batch[start..]).into()
        };
        let paths = self.paths.as_ref()?;
        if let Some(publication) = &mut self.extra.publication {
            let base = paths.len() - paths.len() % SEGMENT_LEAVES;
            publication.successor = Some((id, paths.edge(base)?));
        } else {
            remember(cache, id, paths);
        }
        Some(batch)
    }

    // FFI batch: first changed index, total segments, length-prefixed changed
    // records, then the new manifest. No complete prefix crosses the FFI twice.
    pub fn save_segments(&self) -> Option<Vec<u8>> {
        if !self.sealed {
            return None;
        }
        let Some(paths) = &self.paths else {
            return Some(Vec::new());
        };
        if self.tree.count > MAX_PATH_LEAVES {
            return None;
        }
        let count = self.tree.count as usize;
        let parts = count.div_ceil(SEGMENT_LEAVES);
        let mut hashes = Vec::with_capacity(32 * parts);
        if let Some((prior, saved)) = &self.extra.segments {
            if *prior == count {
                return Some(Vec::new());
            }
            if *prior > count {
                return None;
            }
            hashes.extend_from_slice(saved.get(..(prior / SEGMENT_LEAVES) * 32)?);
        }
        if !paths.matches(count, self.tree.root()) {
            return None;
        }
        let first = hashes.len() / 32;
        let mut batch = Vec::with_capacity(
            44 + 32 * parts + 32 * (parts - first) + Paths::encoded_len(count)
                - Paths::encoded_len(first * SEGMENT_LEAVES),
        );
        batch.extend((first as u32).to_le_bytes());
        batch.extend((parts as u32).to_le_bytes());
        for index in first..parts {
            let start = index * SEGMENT_LEAVES;
            let plain = paths.segment(start, (start + SEGMENT_LEAVES).min(count))?;
            let record = Self::seal_record(self.segment_cipher(index)?, &plain)?;
            hashes.extend(Sha256::digest(&record));
            batch.extend((record.len() as u32).to_le_bytes());
            batch.extend(record);
        }
        batch.extend(SEGMENT_MAGIC);
        batch.extend((count as u32).to_le_bytes());
        batch.extend(Self::seal_record(
            self.manifest_cipher(&self.tree)?,
            &hashes,
        )?);
        Some(batch)
    }
}

// An optional, authenticated height hint for an unchanged V1 journal. The
// journal's random nonce and AEAD tag identify the exact underlying record.
// A missing hint simply resumes from the original authenticated journal tip.
impl Session {
    fn cursor_cipher(&self, binding: &[u8]) -> Option<Aes256Gcm> {
        if binding.len() != 28 {
            return None;
        }
        self.scoped_cipher(b"Neurai/Seldon/cursor/v1", binding)
    }

    pub fn read_cursor(&mut self, data: &[u8]) -> Option<Vec<u8>> {
        if self.tip != EMPTY || self.sealed {
            return None;
        }
        self.extra.cursor = None;
        let (binding, record) = data.split_at_checked(28)?;
        if record.len() != 64 {
            return Some(Vec::new());
        }
        let Some(plain) = Self::open_record(self.cursor_cipher(binding)?, record) else {
            return Some(Vec::new());
        };
        let mut bytes = &plain[..];
        self.extra.cursor = Some((height(&mut bytes)?, take(&mut bytes)?));
        Some(plain)
    }

    pub fn resume_journal(&mut self, use_cursor: bool) -> Option<Vec<u8>> {
        if self.tip == EMPTY || self.sealed || self.extra.base.is_some() {
            return None;
        }
        self.extra.base = Some((self.height, self.tip));
        if use_cursor {
            let (height, tip) = self.extra.cursor.take()?;
            if height <= self.height || tip == EMPTY {
                return None;
            }
            self.height = height;
            self.tip = tip;
        }
        Some(Vec::new())
    }

    pub fn write_cursor(&self, binding: &[u8]) -> Option<Vec<u8>> {
        if !self.sealed || self.height <= self.extra.base?.0 {
            return None;
        }
        let mut plain = self.height.to_le_bytes().to_vec();
        plain.extend(self.tip);
        Self::seal_record(self.cursor_cipher(binding)?, &plain)
    }

    pub fn finish_segmented(&mut self, tip: &[u8], height: u32) -> Option<Vec<u8>> {
        self.finish_against(tip.try_into().ok()?, height, self.extra.base)
    }
}
