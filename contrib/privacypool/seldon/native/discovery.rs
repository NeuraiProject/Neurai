// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
// Optional local replay of confirmed effects. A record describes a continuous
// block interval, independent of the requested account, depth or payment.
// It contains neither a balance nor an authorization to spend.
const DISCOVERY_BLOCKS: u32 = 32;
const MAX_DISCOVERY: usize = 5 * 1024 * 1024;
const _: () =
    assert!(28 + DISCOVERY_BLOCKS as usize * LIMIT * 2 * (190 + 69 + 32) <= MAX_DISCOVERY);

struct Discovery {
    start: u32,
    end: u32,
    tip: Id,
    tree: Tree,
    first: u64,
    spent: u64,
    remaining: u64,
    cipher: Aes256Gcm,
    limit: usize,
    events: Zeroizing<Vec<u8>>,
}

impl Session {
    fn discovery_range(&self) -> std::ops::Range<u64> {
        match &self.extra.archive {
            Some(a) => a.offset..a.offset + RECOVERY_WINDOW,
            None => 0..u64::MAX,
        }
    }

    // The host supplies the endpoint of this interval on the pinned,
    // verified active chain. The previous endpoint is already in the session.
    pub fn begin_discovery(&mut self, input: &[u8]) -> Option<Vec<u8>> {
        let mut bytes = input;
        let end = height(&mut bytes)?;
        let tip = take::<32>(&mut bytes)?;
        let blocks = end.checked_sub(self.height)?;
        if self.sealed
            || self.tip == EMPTY
            || tip == EMPTY
            || tip == self.tip
            || self.extra.discovery.is_some()
            || self.extra.replay.is_some()
            || self.extra.journal.reuse
            || !(1..=DISCOVERY_BLOCKS).contains(&blocks)
        {
            return None;
        }
        let tree = State::from_checkpoint(bytes)?.tree;
        let spent = u64::from_le_bytes(bytes.get(12..20)?.try_into().ok()?);
        let prior_spent = if self.height == self.initial_height()? {
            0
        } else {
            self.extra.discovery_spent
        };
        let spends = spent.checked_sub(prior_spent)?;
        let leaves = tree.count.checked_sub(self.tree.count)?;
        let max = u64::from(blocks) * 2 * LIMIT as u64;
        if leaves > max || spends > max || (leaves == 0 && tree != self.tree) {
            return None;
        }
        let range = self.discovery_range();
        // A disjoint interval may still contain spends of earlier notes.
        // Skip it only when the verified cumulative spend count is unchanged.
        if self.extra.archive.is_some()
            && spends == 0
            && (leaves == 0 || tree.count <= range.start || self.tree.count >= range.end)
        {
            self.tree = tree;
            self.height = end;
            self.tip = tip;
            self.extra.discovery_spent = spent;
            return Some(Vec::new());
        }
        let paths = self.paths.is_some();
        if paths && tree.count > MAX_PATH_LEAVES {
            return None;
        }
        let binding = Sha256::new()
            .chain_update((self.wallets.len() as u32).to_le_bytes())
            .chain_update([paths as u8])
            .chain_update(self.height.to_le_bytes())
            .chain_update(self.tip)
            .chain_update(self.tree.count.to_le_bytes())
            .chain_update(prior_spent.to_le_bytes())
            .chain_update(input)
            .finalize();
        let limit = 28 + leaves as usize * (190 + 32 * paths as usize) + spends as usize * 69;
        if limit > MAX_DISCOVERY {
            return None;
        }
        self.extra.discovery = Some(Discovery {
            start: self.height,
            end,
            tip,
            tree,
            first: self.tree.count,
            spent,
            remaining: spends,
            cipher: self.scoped_cipher(b"Neurai/Seldon/discovery/v1", &binding)?,
            limit,
            events: Zeroizing::new(Vec::new()),
        });
        Some((limit as u32).to_le_bytes().to_vec())
    }

    pub fn discover_block(&mut self, page: &[u8]) -> Option<Vec<u8>> {
        let range = self.discovery_range();
        let mut span = self.extra.discovery.take()?;
        if self.height >= span.end {
            return None;
        }
        let mut changes = self.decode_page(page, false)?;
        if self.tree.count > span.tree.count {
            return None;
        }
        if span.events.capacity() == 0 {
            span.events.reserve_exact(span.limit - 28);
        }
        for change in &changes {
            match change {
                Change::Spend(nf, h, txid) => {
                    span.remaining = span.remaining.checked_sub(1)?;
                    span.events.push(0);
                    span.events.extend(nf);
                    span.events.extend(h.to_le_bytes());
                    span.events.extend(txid);
                }
                Change::Receive(nf, entry) => {
                    span.events.push(1);
                    span.events.extend(nf);
                    entry.encode(&mut span.events);
                }
            }
        }
        // Cache all confirmed receipts, but keep only this window in memory.
        changes.retain(|c| match c {
            Change::Spend(..) => true,
            Change::Receive(_, entry) => range.contains(&entry.position),
        });
        self.apply_changes(changes)?;
        self.extra.discovery = Some(span);
        Some(Vec::new())
    }

    pub fn save_discovery(&mut self) -> Option<Vec<u8>> {
        let mut span = self.extra.discovery.take()?;
        if self.sealed
            || self.height != span.end
            || self.tip != span.tip
            || self.tree != span.tree
            || span.remaining != 0
        {
            return None;
        }
        // A cold ordinary scan still needs its complete witness layers.
        // Only the leaf layer is persisted here, and only within its budget.
        if let Some(paths) = &self.paths {
            if paths.len() as u64 != self.tree.count {
                return None;
            }
            for cm in paths.leaves_since(span.first as usize)? {
                span.events.extend(cm.to_repr());
            }
        }
        if span.events.len() + 28 > span.limit {
            return None;
        }
        self.extra.discovery_spent = span.spent;
        Self::seal_record(span.cipher, &span.events)
    }

    pub fn load_discovery(&mut self, data: &[u8]) -> Option<Vec<u8>> {
        let mut span = self.extra.discovery.take()?;
        if self.sealed
            || self.height != span.start
            || self.tree.count != span.first
            || !span.events.is_empty()
        {
            return None;
        }
        let clear = (data.len() <= span.limit)
            .then(|| Self::open_record(span.cipher.clone(), data))
            .flatten();
        let Some(clear) = clear else {
            // A missing or stale record has no effect on the live session.
            self.extra.discovery = Some(span);
            return Some(Vec::new());
        };
        let clear = Zeroizing::new(clear);
        let leaf_bytes = if self.paths.is_some() {
            (span.tree.count - span.first) as usize * 32
        } else {
            0
        };
        let (mut events, mut leaves) =
            clear.split_at_checked(clear.len().checked_sub(leaf_bytes)?)?;
        let range = self.discovery_range();
        let mut changes = Vec::new();
        let mut next = span.first;
        while !events.is_empty() {
            let [tag] = take(&mut events)?;
            let nf = take(&mut events)?;
            match tag {
                0 => {
                    span.remaining = span.remaining.checked_sub(1)?;
                    let h = height(&mut events)?;
                    if h <= self.height || h > span.end {
                        return None;
                    }
                    changes.push(Change::Spend(nf, h, take(&mut events)?));
                }
                1 => {
                    let entry = Entry::decode(&mut events)?;
                    if entry.position < next
                        || entry.position >= span.tree.count
                        || entry.account as usize >= self.wallets.len()
                        || entry.created <= self.height
                        || entry.created > span.end
                        || entry.orphan
                        || entry.spent != 0
                        || entry.spender != EMPTY
                        || !(1..=MAX_MONEY).contains(&entry.amount)
                    {
                        return None;
                    }
                    next = entry.position + 1;
                    if range.contains(&entry.position) {
                        changes.push(Change::Receive(nf, entry));
                    }
                }
                _ => return None,
            }
        }
        if span.remaining != 0 {
            return None;
        }
        if let Some(paths) = &mut self.paths {
            while !leaves.is_empty() {
                let cm = Option::<Scalar>::from(Scalar::from_repr(take(&mut leaves)?))?;
                self.tree
                    .append_recording(cm, |l, v| paths.record(l, v))
                    .ok()?;
            }
            if self.tree != span.tree {
                return None;
            }
        }
        self.apply_changes(changes)?;
        self.tree = span.tree;
        self.tip = span.tip;
        self.height = span.end;
        self.extra.discovery_spent = span.spent;
        Some(vec![1])
    }
}
