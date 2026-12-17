// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
// Store confirmed receipts in stable keyed partitions.
// A manifest is a complete, authenticated description of one wallet view.
use std::collections::BTreeSet;

const JOURNAL_MAGIC: &[u8; 4] = b"SLJ1";
const BUCKETS: u32 = 512;
const ROW_BYTES: usize = 189;
const FILTER_BYTES: usize = 256;
type Totals = [u64; 6];

struct Descriptor {
    count: usize,
    digest: Id,
    filter: Zeroizing<Vec<u8>>,
}

// A small wallet should not pay the maximum Bloom filter size per note.
// The authenticated count fixes the width, with no free-form length field.
fn filter_bytes(count: usize) -> usize {
    count.next_power_of_two().clamp(8, FILTER_BYTES)
}

#[derive(Default)]
struct Journal {
    pages: BTreeMap<u32, Descriptor>,
    loaded: BTreeSet<u32>,
    dirty: BTreeSet<u32>,
    remaining: Zeroizing<Vec<Totals>>,
    unseen: usize,
    original_height: u32,
    accounts: usize,
    reuse: bool,
    staged: Option<Vec<Change>>,
    confirmed: bool,
}

fn receipt_slot(entry: &Entry) -> Option<usize> {
    match entry.status() {
        "confirmed" => Some(0),
        "spent" => Some(4),
        "orphaned" => Some(5),
        _ => None,
    }
}

// This filter is only a read hint. Every candidate must still match the
// account, exact amount and spendability, then pass the path checks.
fn amount_bits(account: u32, amount: u64) -> [usize; 6] {
    let digest = Sha256::new()
        .chain_update(account.to_le_bytes())
        .chain_update(amount.to_le_bytes())
        .finalize();
    std::array::from_fn(|i| {
        u16::from_le_bytes([digest[2 * i], digest[2 * i + 1]]) as usize % (8 * FILTER_BYTES)
    })
}

impl Session {
    fn bucket(&self, nf: &Id) -> u32 {
        // Keep the relationship between a public nullifier and the database
        // key local to this wallet. Inputs have fixed lengths.
        let digest = Sha256::new()
            .chain_update(b"Neurai/Seldon/partition/v1")
            .chain_update(self.key.as_slice())
            .chain_update(nf)
            .finalize();
        u16::from_le_bytes([digest[0], digest[1]]) as u32 % BUCKETS
    }

    fn directory_cipher(&self) -> Option<Aes256Gcm> {
        self.scoped_cipher(b"Neurai/Seldon/receipt-directory/v1", JOURNAL_MAGIC)
    }

    fn receipt_cipher(&self, id: u32) -> Option<Aes256Gcm> {
        self.scoped_cipher(b"Neurai/Seldon/receipts/v1", &id.to_le_bytes())
    }

    pub fn read_directory(&mut self, data: &[u8], reuse: bool) -> Option<Vec<u8>> {
        if self.sealed || self.tip != EMPTY || self.extra.journal.accounts != 0 {
            return None;
        }
        let clear = Zeroizing::new(Self::open_record(
            self.directory_cipher()?,
            data.strip_prefix(JOURNAL_MAGIC)?,
        )?);
        let mut bytes = &clear[..];
        let accounts = height(&mut bytes)? as usize;
        if accounts == 0
            || accounts > self.wallets.len()
            || (reuse && accounts != self.wallets.len())
        {
            return None;
        }
        let h = height(&mut bytes)?;
        let tip = take(&mut bytes)?;
        if tip == EMPTY || h < self.height || h >= i32::MAX as u32 {
            return None;
        }
        let mut j = Journal {
            accounts,
            original_height: h,
            reuse,
            ..Default::default()
        };
        for _ in 0..accounts {
            let mut values = [0; 6];
            for index in [0, 4, 5] {
                values[index] = u64::from_le_bytes(take(&mut bytes)?);
            }
            j.remaining.push(values);
        }
        let mut need = Vec::new();
        while !bytes.is_empty() {
            let id = height(&mut bytes)?;
            let count = height(&mut bytes)? as usize;
            if id >= BUCKETS || count == 0 || count > MAX_NOTES - j.unseen {
                return None;
            }
            let digest = take(&mut bytes)?;
            let (filter, rest) = bytes.split_at_checked(filter_bytes(count))?;
            bytes = rest;
            let desc = Descriptor {
                count,
                digest,
                filter: Zeroizing::new(filter.to_vec()),
            };
            if j.pages.insert(id, desc).is_some() {
                return None;
            }
            j.unseen += count;
            if !reuse {
                need.extend(id.to_le_bytes());
            }
        }
        if reuse {
            self.height = h;
            self.tip = tip;
        }
        self.extra.journal = j;
        Some(need)
    }

    // Export only authenticated ciphertext metadata for local recovery.
    // The host never obtains amounts, nullifiers or note openings.
    pub fn receipt_inventory(&self) -> Option<Vec<u8>> {
        let j = &self.extra.journal;
        if j.accounts == 0 {
            return None;
        }
        let mut inventory = Vec::with_capacity(40 * j.pages.len());
        for (&id, page) in &j.pages {
            inventory.extend(id.to_le_bytes());
            inventory.extend(((28 + ROW_BYTES * page.count) as u32).to_le_bytes());
            inventory.extend(page.digest);
        }
        Some(inventory)
    }

    // Empty input requests history, depth-sensitive balances or general
    // sends, where the complete selection order must remain available.
    pub fn plan_receipts(&self, data: &[u8], account: u32) -> Option<Vec<u8>> {
        if let Some((_, first, second)) = self.retry_inputs {
            // A new exact-value receipt must not hide an older split or join.
            // Missing pages can still be supplied by the subsequent block scan.
            let j = &self.extra.journal;
            let mut buckets = vec![self.bucket(&first), self.bucket(&second)];
            buckets.sort_unstable();
            buckets.dedup();
            return Some(buckets.into_iter()
                .filter(|id| j.pages.contains_key(id) && !j.loaded.contains(id))
                .flat_map(u32::to_le_bytes)
                .collect());
        }
        let bits = if data.is_empty() {
            None
        } else {
            Some(amount_bits(
                account,
                u64::from_le_bytes(data.try_into().ok()?),
            ))
        };
        let mut need = Vec::new();
        let j = &self.extra.journal;
        for (&id, page) in &j.pages {
            if !j.loaded.contains(&id)
                && bits.is_none_or(|b| {
                    b.iter()
                        .all(|i| page.filter[(i / 8) % page.filter.len()] & (1 << (i % 8)) != 0)
                })
            {
                need.extend(id.to_le_bytes());
            }
        }
        Some(need)
    }

    // A transfer can use the same selective lookup as a withdrawal when
    // there is an exact confirmed note. Splits and joins need the original
    // global ordering. Decide after applying all mempool reservations.
    pub fn plan_remainder(&self, data: &[u8], account: u32) -> Option<Vec<u8>> {
        let amount = u64::from_le_bytes(data.try_into().ok()?);
        if self.select(account, amount, true).is_some() {
            return Some(Vec::new());
        }
        self.plan_receipts(&[], account)
    }

    pub fn load_receipts(&mut self, data: &[u8], id: u32) -> Option<Vec<u8>> {
        let j = &self.extra.journal;
        let page = j.pages.get(&id)?;
        if self.sealed
            || j.loaded.contains(&id)
            || data.len() != 28 + ROW_BYTES * page.count
            || Sha256::digest(data)[..] != page.digest
        {
            return None;
        }
        let clear = Zeroizing::new(Self::open_record(self.receipt_cipher(id)?, data)?);
        let mut bytes = &clear[..];
        while !bytes.is_empty() {
            let nf = take(&mut bytes)?;
            let mut entry = Entry::decode(&mut bytes)?;
            if self.bucket(&nf) != id {
                return None;
            }
            let j = &mut self.extra.journal;
            if entry.account as usize >= j.accounts
                || !(1..=MAX_MONEY).contains(&entry.amount)
                || entry.created == PENDING
                || entry.spent == PENDING
                || (!entry.orphan
                    && (entry.created > j.original_height || entry.spent > j.original_height))
            {
                return None;
            }
            let total = &mut j.remaining[entry.account as usize][receipt_slot(&entry)?];
            *total = total.checked_sub(entry.amount)?;
            j.unseen = j.unseen.checked_sub(1)?;
            if j.reuse {
                if self.notes.insert(nf, entry).is_some() {
                    return None;
                }
            } else {
                entry.orphan = true;
                entry.spent = 0;
                entry.spender = EMPTY;
                if self.old.insert(nf, entry).is_some() {
                    return None;
                }
            }
        }
        let j = &mut self.extra.journal;
        j.loaded.insert(id);
        if j.unseen == 0 && j.remaining.iter().any(|totals| *totals != [0; 6]) {
            return None;
        }
        Some(Vec::new())
    }

    // Decode the block and its ML-KEM outputs once. Hold at most one page
    // of effects while the host obtains any missing authenticated records.
    pub fn stage_changes(&mut self, input: &[u8], pending: bool) -> Option<Vec<u8>> {
        let j = &self.extra.journal;
        if !j.reuse || j.staged.is_some() || j.confirmed != pending {
            return None;
        }
        let changes = self.decode_page(input, pending)?;
        let j = &self.extra.journal;
        let mut need = BTreeSet::new();
        for change in &changes {
            let id = self.bucket(match change {
                Change::Spend(nf, ..) | Change::Receive(nf, _) => nf,
            });
            if j.pages.contains_key(&id) && !j.loaded.contains(&id) {
                need.insert(id);
            }
        }
        self.extra.journal.staged = Some(changes);
        Some(need.into_iter().flat_map(u32::to_le_bytes).collect())
    }

    pub fn commit_changes(&mut self) -> Option<Vec<u8>> {
        let changes = self.extra.journal.staged.take()?;
        for change in &changes {
            let (nf, owned) = match change {
                Change::Spend(nf, ..) => (nf, self.notes.contains_key(nf)),
                Change::Receive(nf, _) => (nf, true),
            };
            let id = self.bucket(nf);
            let j = &mut self.extra.journal;
            if j.pages.contains_key(&id) && !j.loaded.contains(&id) {
                return None;
            }
            if owned && !j.confirmed {
                j.dirty.insert(id);
            }
        }
        self.apply_changes(changes)?;
        (self.notes.len() + self.extra.journal.unseen <= MAX_NOTES).then(Vec::new)
    }

    // The FFI result contains changed (id, length, ciphertext) records only,
    // followed by the replacement encrypted directory. The caller publishes
    // it atomically with the witness update after pending and chain checks.
    pub fn save_receipts(&mut self, tip: &[u8], h: u32) -> Option<Vec<u8>> {
        let j = &self.extra.journal;
        if self.sealed
            || j.confirmed
            || j.staged.is_some()
            || self.tip != tip
            || self.height != h
            || self.notes.len() + self.old.len() + j.unseen > MAX_NOTES
            || (!j.reuse && j.unseen != 0)
        {
            return None;
        }
        self.notes.append(&mut self.old);
        self.extra.journal.confirmed = true;
        let j = &self.extra.journal;
        if j.reuse && j.dirty.is_empty() {
            return Some(Vec::new());
        }
        let mut totals = j.remaining.clone();
        totals.resize(self.wallets.len(), [0; 6]);
        let mut groups = BTreeMap::<u32, Vec<(&Id, &Entry)>>::new();
        for (nf, entry) in &self.notes {
            let sum = &mut totals[entry.account as usize][receipt_slot(entry)?];
            *sum = sum.checked_add(entry.amount)?;
            let id = self.bucket(nf);
            if !j.reuse || j.dirty.contains(&id) {
                groups.entry(id).or_default().push((nf, entry));
            }
        }
        let mut directory = Zeroizing::new(Vec::with_capacity(
            40 + totals.len() * 24 + BUCKETS as usize * (40 + FILTER_BYTES),
        ));
        directory.extend((self.wallets.len() as u32).to_le_bytes());
        directory.extend(h.to_le_bytes());
        directory.extend(tip);
        for values in totals.iter() {
            for i in [0, 4, 5] {
                directory.extend(values[i].to_le_bytes());
            }
        }
        let mut batch = Vec::new();
        for id in 0..BUCKETS {
            let mut descriptor = None;
            if let Some(rows) = groups.get(&id) {
                let mut clear = Zeroizing::new(Vec::with_capacity(rows.len() * ROW_BYTES));
                let width = filter_bytes(rows.len());
                let mut filter = Zeroizing::new(vec![0u8; width]);
                for (nf, entry) in rows {
                    clear.extend(*nf);
                    entry.encode(&mut clear);
                    if entry.status() == "confirmed" {
                        for i in amount_bits(entry.account, entry.amount) {
                            filter[(i / 8) % width] |= 1 << (i % 8);
                        }
                    }
                }
                let record = Self::seal_record(self.receipt_cipher(id)?, &clear)?;
                descriptor = Some(Descriptor {
                    count: rows.len(),
                    digest: Sha256::digest(&record).into(),
                    filter,
                });
                batch.extend(id.to_le_bytes());
                batch.extend((record.len() as u32).to_le_bytes());
                batch.extend(record);
            }
            if let Some(d) = descriptor.as_ref().or_else(|| j.pages.get(&id)) {
                directory.extend(id.to_le_bytes());
                directory.extend((d.count as u32).to_le_bytes());
                directory.extend(d.digest);
                directory.extend_from_slice(&d.filter);
            }
        }
        batch.extend(u32::MAX.to_le_bytes());
        batch.extend(JOURNAL_MAGIC);
        batch.extend(Self::seal_record(self.directory_cipher()?, &directory)?);
        Some(batch)
    }

    pub fn seal_receipts(&mut self, tip: &[u8], h: u32) -> Option<Vec<u8>> {
        let j = &self.extra.journal;
        if self.sealed
            || !j.confirmed
            || j.staged.is_some()
            || self.tip != tip
            || self.height != h
            || self.notes.len() + j.unseen > MAX_NOTES
        {
            return None;
        }
        self.sealed = true;
        Some(Vec::new())
    }

    pub fn receipt_summary(&self, input: &[u8], minconf: u32) -> Option<Vec<u8>> {
        let owner = u32::from_le_bytes(input.try_into().ok()?);
        let j = &self.extra.journal;
        if j.unseen > 0 && minconf > 1 {
            return None;
        }
        let mut totals = [0u64; 6];
        for (account, values) in j.remaining.iter().enumerate() {
            if owner == PENDING || owner as usize == account {
                for (dest, value) in totals.iter_mut().zip(values) {
                    *dest = dest.checked_add(*value)?;
                }
            }
        }
        Some(self.summary_from(minconf, owner, totals)?.into_bytes())
    }
}
