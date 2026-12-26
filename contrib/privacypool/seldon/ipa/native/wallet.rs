// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
// Local wallet experiment. Only the node supplies pages, from merkle-checked
// blocks on a verified branch or its admitted mempool. No network decoder.
use crate::{
    circuit::{Id, MAX_MONEY},
    delivery::{address::Scope, Wallet},
    native::{carrier, LIMIT},
    state::{checkpoint::SIZE, State, Tree},
};
use aes_gcm::{aead::Aead, Aes256Gcm, KeyInit, Nonce};
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use sha2::Sha256;
use std::collections::BTreeMap;
use zeroize::{Zeroize, Zeroizing};

use crate::{MAX_NOTES, MAX_PATH_LEAVES};
const MAX_ACCOUNTS: u32 = 64;
const PENDING: u32 = u32::MAX;
const EMPTY: Id = [0; 32];

fn take<const N: usize>(data: &mut &[u8]) -> Option<[u8; N]> {
    let (a, b) = data.split_at_checked(N)?;
    *data = b;
    a.try_into().ok()
}

fn height(data: &mut &[u8]) -> Option<u32> {
    Some(u32::from_le_bytes(take(data)?))
}

struct Entry {
    account: u32,
    amount: u64,
    position: u64,
    source: Id,
    rho: Id,
    txid: Id,
    created: u32,
    spent: u32,
    spender: Id,
    orphan: bool,
}

impl Drop for Entry {
    fn drop(&mut self) {
        self.source.zeroize();
        self.rho.zeroize();
        self.amount.zeroize();
    }
}

impl Entry {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend(self.account.to_le_bytes());
        out.extend(self.amount.to_le_bytes());
        out.extend(self.position.to_le_bytes());
        out.extend(self.source);
        out.extend(self.rho);
        out.extend(self.txid);
        out.extend(self.created.to_le_bytes());
        out.extend(self.spent.to_le_bytes());
        out.extend(self.spender);
        out.push(self.orphan as u8);
    }

    fn decode(data: &mut &[u8]) -> Option<Self> {
        Some(Self {
            account: height(data)?,
            amount: u64::from_le_bytes(take(data)?),
            position: u64::from_le_bytes(take(data)?),
            source: take(data)?,
            rho: take(data)?,
            txid: take(data)?,
            created: height(data)?,
            spent: height(data)?,
            spender: take(data)?,
            orphan: match take(data)? {
                [0] => false,
                [1] => true,
                _ => return None,
            },
        })
    }

    fn status(&self) -> &'static str {
        match (self.orphan, self.created, self.spent) {
            (true, _, _) => "orphaned",
            (_, PENDING, _) => "pending",
            (_, _, PENDING) => "reserved",
            (_, _, 0) => "confirmed",
            _ => "spent",
        }
    }

    fn confirmations(&self, tip: u32) -> u32 {
        if self.orphan || self.created == PENDING {
            0
        } else {
            tip + 1 - self.created
        }
    }
}

// Decode each transaction once. An indexed wallet can then fetch the
// affected receipt pages before applying these changes in chain order.
enum Change {
    Spend(Id, u32, Id),
    Receive(Id, Entry),
}

pub struct Session {
    wallets: Vec<Wallet>,
    key: Zeroizing<Id>,
    previous: Option<Id>,
    extra: crate::WalletExtension,
    network: [u8; 36],
    profile: Id,
    tree: Tree,
    paths: Option<Paths>,
    // Ephemeral paths reconstructed from archival blocks for one payment.
    recovered: Vec<(u64, Path)>,
    tip: Id,
    height: u32,
    // Bound once per scan from a wallet-authenticated outgoing transaction.
    retry_inputs: Option<(Kind, Id, Id)>,
    notes: BTreeMap<Id, Entry>,
    // Retain disconnected receipts separately. They have no spendable value.
    old: BTreeMap<Id, Entry>,
    sealed: bool,
}

impl Session {
    pub fn new(scope: &[u8; 68], seed: &[u8; 64], count: u32) -> Option<Self> {
        if !(1..=MAX_ACCOUNTS).contains(&count) {
            return None;
        }
        let network: [u8; 36] = scope[..36].try_into().ok()?;
        let profile = scope[36..].try_into().ok()?;
        let domain = Scope::for_genesis(network.first_chunk()?);
        let mut key = Zeroizing::new(EMPTY);
        Hkdf::<Sha256>::new(Some(scope), seed)
            .expand(signing::JOURNAL_DOMAIN, &mut *key)
            .ok()?;
        Some(Self {
            wallets: (0..count).map(|i| domain.bip39_account(seed, i)).collect(),
            key,
            previous: None,
            extra: Default::default(),
            network,
            profile,
            tree: Tree::new(),
            paths: None,
            recovered: Vec::new(),
            tip: EMPTY,
            height: u32::from_le_bytes(network[32..].try_into().ok()?).checked_sub(1)?,
            retry_inputs: None,
            notes: BTreeMap::new(),
            old: BTreeMap::new(),
            sealed: false,
        })
    }

    fn cipher(&self) -> Aes256Gcm {
        Aes256Gcm::new((&*self.key).into())
    }

    // Decode the previous complete view. Never trust a previous pending
    // reservation after restart. Recreate it from the current mempool.
    pub fn restore(&mut self, data: &[u8], reuse: bool) -> Option<()> {
        let (nonce, payload) = data.split_at_checked(12)?;
        let plain = Zeroizing::new(
            self.cipher()
                .decrypt(&Nonce::from(<[u8; 12]>::try_from(nonce).ok()?), payload)
                .ok()?,
        );
        let mut input = plain.as_slice();
        self.previous = Some(Sha256::digest(plain.as_slice()).into());
        if take::<4>(&mut input)? != *b"SLW1" {
            return None;
        }
        let count = height(&mut input)? as usize;
        if count == 0 || count > self.wallets.len() {
            return None;
        }
        let old_height = height(&mut input)?;
        let old_tip = take(&mut input)?;
        let reuse = reuse && count == self.wallets.len();
        if reuse {
            self.height = old_height;
            self.tip = old_tip;
        }
        while !input.is_empty() {
            let nf = take(&mut input)?;
            let mut item = Entry::decode(&mut input)?;
            if item.account as usize >= count || !(1..=MAX_MONEY).contains(&item.amount) {
                return None;
            }
            if item.created == PENDING {
                continue;
            }
            // A receipt on the disconnected branch may be newer than the
            // current tip. Preserve it for history, never for spending.
            if (!item.orphan && item.created > old_height)
                || self.old.len() + self.notes.len() >= MAX_NOTES
            {
                return None;
            }
            if item.spent == PENDING {
                item.spent = 0;
                item.spender = EMPTY;
            }
            if reuse && !item.orphan {
                if self.notes.insert(nf, item).is_some() {
                    return None;
                }
            } else {
                item.orphan = true;
                item.spent = 0;
                item.spender = EMPTY;
                if self.old.insert(nf, item).is_some() {
                    return None;
                }
            }
        }
        Some(())
    }

    pub fn start(&mut self, parent: Id, checkpoint: &[u8], paths: bool) -> Option<()> {
        if paths {
            if !checkpoint.is_empty() {
                return None;
            }
            self.paths = Some(Paths::default());
        }
        if self.tip == EMPTY {
            if !checkpoint.is_empty() {
                return None;
            }
            self.tip = parent;
        } else {
            if self.tip != parent {
                return None;
            }
            self.tree = State::from_checkpoint(checkpoint)?.tree;
        }
        if self
            .paths
            .as_ref()
            .is_some_and(|p| p.len() as u64 != self.tree.count)
        {
            return None;
        }
        Some(())
    }

    // Failed sessions are discarded by the owning RPC. No intermediate
    // balance is published, even when cancellation arrives between pages.
    pub fn page(&mut self, data: &[u8], pending: bool) -> Option<()> {
        let changes = self.decode_page(data, pending)?;
        self.apply_changes(changes)
    }

    fn apply_changes(&mut self, changes: Vec<Change>) -> Option<()> {
        for change in changes {
            match change {
                Change::Spend(nf, h, txid) => {
                    if let Some(item) = self.notes.get_mut(&nf) {
                        if item.spent != 0 || item.created >= h {
                            return None;
                        }
                        item.spent = h;
                        item.spender = txid;
                    }
                }
                Change::Receive(nf, note) => {
                    if self.notes.get(&nf).is_some_and(|old| !old.orphan) {
                        return None;
                    }
                    self.old.remove(&nf);
                    self.notes.insert(nf, note);
                    if self.notes.len() > MAX_NOTES {
                        return None;
                    }
                }
            }
        }
        Some(())
    }

    fn decode_page(&mut self, data: &[u8], pending: bool) -> Option<Vec<Change>> {
        self.decode_window(data, pending, 0..u64::MAX)
    }

    fn decode_window(
        &mut self,
        mut data: &[u8],
        pending: bool,
        positions: std::ops::Range<u64>,
    ) -> Option<Vec<Change>> {
        let mut changes = Vec::new();
        if self.sealed || self.tip == EMPTY {
            return None;
        }
        let mut checkpoint = None;
        let mut block = self.tip;
        let mut h = PENDING;
        if !pending {
            h = height(&mut data)?;
            let parent: Id = take(&mut data)?;
            block = take(&mut data)?;
            if self.height.checked_add(1)? != h
                || self.tip != parent
                || block == parent
                || block == EMPTY
            {
                return None;
            }
            let (state, rest) = data.split_at_checked(SIZE)?;
            checkpoint = Some(State::from_checkpoint(state)?.tree);
            data = rest;
        }
        let mut rows = 0;
        while !data.is_empty() {
            rows += 1;
            if rows > LIMIT {
                return None;
            }
            let txid = take(&mut data)?;
            let len = u16::from_le_bytes(take(&mut data)?) as usize;
            let (body, rest) = data.split_at_checked(len)?;
            data = rest;
            let tx = carrier(body)?;
            for nf in tx.action.nullifiers() {
                changes.push(Change::Spend(nf.to_repr(), h, txid));
            }
            for (slot, cm) in tx.action.commitments().enumerate() {
                let position = self.tree.count;
                if !pending {
                    if self.tree.count >= MAX_PATH_LEAVES {
                        // Preserve balance-only scans beyond the local path budget.
                        self.paths = None;
                    }
                    let paths = &mut self.paths;
                    self.tree
                        .append_recording(cm, |level, value| {
                            if let Some(cache) = paths {
                                cache.record(level, value);
                            }
                        })
                        .ok()?;
                }
                // Every pass accounts for all commitments and spends.
                // Unconfirmed outputs have no position yet. Count them once.
                if (pending && positions.start != 0) || (!pending && !positions.contains(&position))
                {
                    continue;
                }
                for (i, wallet) in self.wallets.iter().enumerate() {
                    if let Some(note) = wallet.receive_at(tx.action, tx.amount, &tx.record, slot) {
                        let nf = note.nf().to_repr();
                        changes.push(Change::Receive(
                            nf,
                            Entry {
                                account: i as u32,
                                amount: note.amount,
                                position,
                                source: note.source.to_repr(),
                                rho: note.rho.to_repr(),
                                txid,
                                created: h,
                                spent: 0,
                                spender: EMPTY,
                                orphan: false,
                            },
                        ));
                        break;
                    }
                }
            }
        }
        if let Some(tree) = checkpoint {
            if tree != self.tree {
                return None;
            }
            self.tip = block;
            self.height = h;
        }
        Some(changes)
    }

    pub fn finish(&mut self, expected: Id, height: u32) -> Option<Vec<u8>> {
        self.finish_against(expected, height, None)
    }

    fn finish_against(
        &mut self,
        expected: Id,
        height: u32,
        base: Option<(u32, Id)>,
    ) -> Option<Vec<u8>> {
        if self.tip != expected
            || self.height != height
            || self.sealed
            || self.notes.len() + self.old.len() > MAX_NOTES
        {
            return None;
        }
        self.notes.append(&mut self.old);
        // Preallocate to avoid copying plaintext openings during growth.
        let mut clear = Zeroizing::new(Vec::with_capacity(44 + self.notes.len() * 189));
        clear.extend(b"SLW1");
        clear.extend((self.wallets.len() as u32).to_le_bytes());
        // The segmented adapter can publish an authenticated cursor if the
        // old header plus the entire current note set matches the old journal.
        let (prior_height, prior_tip) = base.unwrap_or((self.height, self.tip));
        clear.extend(prior_height.to_le_bytes());
        clear.extend(prior_tip);
        for (nf, note) in &self.notes {
            clear.extend(nf);
            note.encode(&mut clear);
        }
        // A query of an unchanged view must not rewrite the wallet. Compare
        // authenticated plaintext in memory, never store its digest on disk.
        if self.previous == Some(Sha256::digest(clear.as_slice()).into()) {
            self.sealed = true;
            return Some(Vec::new());
        }
        clear[8..12].copy_from_slice(&self.height.to_le_bytes());
        clear[12..44].copy_from_slice(&self.tip);
        let mut nonce = [0; 12];
        OsRng.try_fill_bytes(&mut nonce).ok()?;
        let mut result = nonce.to_vec();
        result.extend(
            self.cipher()
                .encrypt(&Nonce::from(nonce), clear.as_slice())
                .ok()?,
        );
        self.sealed = true;
        Some(result)
    }

    pub fn summary(&self, minconf: u32, owner: u32) -> Option<String> {
        self.summary_from(minconf, owner, [0; 6])
    }

    fn add_totals(&self, minconf: u32, owner: u32, values: &mut [u64; 6]) -> Option<()> {
        if owner != PENDING && owner as usize >= self.wallets.len() {
            return None;
        }
        for note in self
            .notes
            .values()
            .filter(|n| owner == PENDING || n.account == owner)
        {
            let bucket = match note.status() {
                "confirmed" if note.confirmations(self.height) >= minconf => 0,
                "confirmed" => 1,
                "pending" => 2,
                "reserved" => 3,
                "spent" => 4,
                _ => 5,
            };
            values[bucket] = values[bucket].checked_add(note.amount)?;
        }
        Some(())
    }

    fn summary_from(&self, minconf: u32, owner: u32, mut values: [u64; 6]) -> Option<String> {
        if !self.sealed {
            return None;
        }
        self.add_totals(minconf, owner, &mut values)?;
        let [confirmed, immature, pending, reserved, spent, orphaned] = values;
        let height = self.height;
        Some(format!(
            r#"{{"height":{height},"confirmed":"{confirmed}","immature":"{immature}","pending":"{pending}","reserved":"{reserved}","spent":"{spent}","orphaned":"{orphaned}"}}"#
        ))
    }

    pub fn list(&self, skip: u32, limit: u32) -> Option<String> {
        if !self.sealed || !(1..=100).contains(&limit) {
            return None;
        }
        let mut entries: Vec<_> = self.notes.values().collect();
        entries.sort_by_key(|n| (std::cmp::Reverse(n.created), n.txid, n.position));
        let hash = |mut id: Id| {
            id.reverse();
            hex::encode(id)
        };
        let rows: Vec<_> = entries.into_iter().skip(skip as usize).take(limit as usize).map(|n| {
            let spender = if n.spender == EMPTY { String::new() } else { hash(n.spender) };
            format!(r#"{{"txid":"{}","account":{},"amount":"{}","status":"{}","confirmations":{},"spent_by":"{}"}}"#,
               hash(n.txid), n.account, n.amount, n.status(), n.confirmations(self.height), spender)
        }).collect();
        Some(format!("[{}]", rows.join(",")))
    }
}

use crate::{
    circuit::{Note, NoteField as Scalar, Path},
    native_flow::context,
    owner_scale::Paths,
    signing,
    spend::Kind,
    spend_lab::{authorized_recipient, Request},
};
use ff::PrimeField;
use sha2::Digest;

impl Session {
    fn open(&self, nf: &Id) -> Option<(Note, Path)> {
        let n = self.notes.get(nf)?;
        let wallet = self.wallets.get(n.account as usize)?;
        let source = Option::<Scalar>::from(Scalar::from_repr(n.source))?;
        let rho = Option::<Scalar>::from(Scalar::from_repr(n.rho))?;
        let note = wallet.restore(n.amount, source, rho);
        if &note.nf().to_repr() != nf || n.position >= self.tree.count {
            return None;
        }
        let path = if let Some(paths) = &self.paths {
            if !paths.complete() || paths.len() as u64 != self.tree.count {
                return None;
            }
            paths.path(n.position as usize)
        } else {
            self.recovered.iter().find(|(pos, _)| *pos == n.position)?.1
        };
        // Check the actual selected opening against the verified frontier
        // before any proving work, even for an authenticated local cache.
        let mut root = note.cm();
        for (sibling, right) in path {
            root = if right {
                crate::circuit::node(sibling, root)
            } else {
                crate::circuit::node(root, sibling)
            };
        }
        (root == self.tree.root()).then_some((note, path))
    }

    pub fn pin_payment(&mut self, mut bytes: &[u8]) -> Option<Vec<u8>> {
        if self.sealed || self.retry_inputs.is_some() {
            return None;
        }
        let kind = match take::<1>(&mut bytes)?[0] {
            2 => Kind::Transfer,
            3 => Kind::Withdrawal,
            4 => Kind::Split,
            5 => Kind::Join,
            _ => return None,
        };
        let first = take::<32>(&mut bytes)?;
        let second = if kind == Kind::Join {
            let other = take::<32>(&mut bytes)?;
            if other == first {
                return None;
            }
            other
        } else {
            first
        };
        if !bytes.is_empty() {
            return None;
        }
        self.retry_inputs = Some((kind, first, second));
        Some(Vec::new())
    }

    // One action only. Never publish an intermediate consolidation or a
    // partial withdrawal without another explicit RPC and funding input.
    fn select(&self, owner: u32, amount: u64, withdrawal: bool) -> Option<(Kind, Id, Id)> {
        // Both path replay and proving must use exactly the same notes. Never
        // fall back to ordinary selection when a previously approved note is
        // missing, reserved or spent. The prover checks the opened amounts.
        if let Some((kind, first, second)) = self.retry_inputs {
            if withdrawal != (kind == Kind::Withdrawal) {
                return None;
            }
            for nf in [first, second] {
                let note = self.notes.get(&nf)?;
                if note.account != owner || note.status() != "confirmed" {
                    return None;
                }
            }
            return Some((kind, first, second));
        }
        let mut larger: Option<(u64, Id)> = None;
        let mut smaller = BTreeMap::new();
        let mut pair = None;
        for (&nf, n) in &self.notes {
            if n.account != owner || n.status() != "confirmed" {
                continue;
            }
            if n.amount == amount {
                let kind = if withdrawal {
                    Kind::Withdrawal
                } else {
                    Kind::Transfer
                };
                return Some((kind, nf, nf));
            }
            if withdrawal {
                continue;
            }
            if n.amount > amount {
                if larger.is_none_or(|(best, _)| n.amount < best) {
                    larger = Some((n.amount, nf));
                }
            } else {
                if let Some(&other) = smaller.get(&(amount - n.amount)) {
                    pair = Some((Kind::Join, other, nf));
                }
                smaller.insert(n.amount, nf);
            }
        }
        larger.map(|(_, nf)| (Kind::Split, nf, nf)).or(pair)
    }

    pub fn prove(&self, mut input: &[u8], op: u32, account: u32) -> Option<Vec<u8>> {
        // The fixed header is outpoint, input value (or spend fee) and net amount.
        // The remaining bytes are the deposit script, private recipient or payout hash.
        let prevout = take::<44>(&mut input)?;
        let amount = u64::from_le_bytes(take(&mut input)?);
        if !self.sealed || !(1..=MAX_MONEY).contains(&amount) {
            return None;
        }
        let payer = self.wallets.get(account as usize)?;
        let pool = Sha256::digest(self.profile).into();
        if op == 1 {
            // C++ checks the exact script template against the confirmed coin.
            if !matches!(input.len(), 23 | 34) {
                return None;
            }
            let ctx = context(&self.network, pool, &prevout, input);
            let funding = Sha256::digest(&prevout[..36]).into();
            let (_, tx) = signing::deposit(payer, funding, amount, ctx);
            payer.receive(tx.action, tx.amount, &tx.record)?;
            return Some(tx.encode());
        }
        let fee = u64::from_le_bytes(prevout[36..44].try_into().ok()?);
        if !crate::state::valid_spend_fee(fee) || prevout[..36] != [0; 36] {
            return None;
        }
        let gross = amount.checked_add(fee).filter(|v| *v <= MAX_MONEY)?;
        let ctx = crate::native_flow::spend_context(&self.network, pool, fee);
        let (to, target) = match op {
            2 => {
                let scope = Scope::for_genesis(self.network.first_chunk()?);
                (scope.parse(std::str::from_utf8(input).ok()?)?, EMPTY)
            }
            3 => (payer.recipient(), input.try_into().ok()?),
            _ => return None,
        };
        let Some((kind, first, second)) = self.select(account, gross, op == 3) else {
            return Some(Vec::new());
        };
        let first_note = self.open(&first)?;
        let second_note = if first == second {
            first_note
        } else {
            self.open(&second)?
        };
        // Reconcile the opened values with the selected gross amount
        // before any subtraction in the prover.
        let matches = match kind {
            Kind::Transfer | Kind::Withdrawal => first_note.0.amount == gross,
            Kind::Split => first_note.0.amount > gross,
            Kind::Join => {
                first != second
                    && first_note.0.amount.checked_add(second_note.0.amount) == Some(gross)
            }
        };
        if !matches {
            return None;
        }
        let sample = authorized_recipient(
            kind,
            self.tree.root(),
            first_note,
            second_note,
            payer,
            &to,
            Request {
                context: ctx,
                payment: amount,
                target,
            },
        );
        Some(signing::spend(kind, &sample).encode())
    }
}
