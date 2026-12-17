// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
// An immutable parent is shared by all block transactions. The native adapter
// stores the frontier separately from its branch-aware uniqueness index.
#[path = "checkpoint.rs"]
pub(crate) mod checkpoint;
use crate::circuit::NoteField as F;
use crate::{
    circuit::*,
    proof::{Tx, MAX_BLOCK},
};
use ff::{Field, PrimeField};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::LazyLock;

pub const WINDOW: usize = 8;

// The consensus ladder is shared by the state transition, pending headers
// and wallet selection. The C++ mirror is FeeQuote in core/native/reserve.h.
pub(crate) fn valid_spend_fee(fee: u64) -> bool {
    matches!(
        fee,
        10_000_000 | 20_000_000 | 40_000_000 | 80_000_000 | 160_000_000
    )
}

const CAPACITY: u64 = 1u64 << DEPTH;
pub(crate) static EMPTY: LazyLock<[F; DEPTH + 1]> = LazyLock::new(|| {
    let mut empty = [F::ZERO; DEPTH + 1];
    for i in 0..DEPTH {
        empty[i + 1] = node(empty[i], empty[i]);
    }
    empty
});

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tree {
    pub count: u64,
    frontier: [F; DEPTH + 1],
}

impl Tree {
    pub fn new() -> Self {
        Self {
            count: 0,
            frontier: [F::ZERO; DEPTH + 1],
        }
    }
    pub fn append(&mut self, cm: F) -> Result<(), Reject> {
        self.append_recording(cm, |_, _| {})
    }

    // The signing wallet can retain each newly completed subtree without
    // repeating the frontier's Poseidon work. No callback on a full tree.
    pub(crate) fn append_recording(
        &mut self,
        mut cm: F,
        mut record: impl FnMut(usize, F),
    ) -> Result<(), Reject> {
        if self.count >= CAPACITY {
            return Err(Reject::Full);
        }
        let mut level = 0;
        record(level, cm);
        while (self.count >> level) & 1 == 1 {
            cm = node(self.frontier[level], cm);
            level += 1;
            record(level, cm);
        }
        self.frontier[level] = cm;
        self.count += 1;
        Ok(())
    }
    pub fn root(&self) -> F {
        self.root_at(DEPTH)
    }
    // Only set bits of count identify live left siblings of the next leaf.
    pub(crate) fn next_left_siblings(&self) -> [Option<F>; DEPTH] {
        std::array::from_fn(|i| ((self.count >> i) & 1 == 1).then_some(self.frontier[i]))
    }

    // At a lower depth this also yields the padded rightmost incomplete
    // subtree when the leaf count is not a multiple of that width.
    pub(crate) fn root_at(&self, depth: usize) -> F {
        if self.count == 1u64 << depth {
            return self.frontier[depth];
        }
        let mut acc = F::ZERO;
        for i in 0..depth {
            acc = if (self.count >> i) & 1 == 1 {
                node(self.frontier[i], acc)
            } else {
                node(acc, EMPTY[i])
            };
        }
        acc
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reject {
    Amount,
    Proof,
    Funding,
    Anchor,
    Nullifier,
    Commitment,
    Full,
    Money,
    Limit,
}

type Check = Result<(), Reject>;

#[derive(Clone, Default, Debug, PartialEq, Eq)]
struct Reservations {
    funds: HashSet<Id>,
    nfs: HashSet<Id>,
    cms: HashSet<Id>,
}
impl Reservations {
    fn check(&self, action: Action) -> Check {
        match action {
            Action::Deposit { funding, .. } if self.funds.contains(&funding) => {
                return Err(Reject::Funding)
            }
            Action::Join { nf, other, .. } if nf == other => return Err(Reject::Nullifier),
            Action::Split { cm, change, .. } if cm == change => return Err(Reject::Commitment),
            _ => {}
        }
        if action
            .nullifiers()
            .any(|nf| self.nfs.contains(&nf.to_repr()))
        {
            return Err(Reject::Nullifier);
        }
        if action
            .commitments()
            .any(|cm| cm == F::ZERO || self.cms.contains(&cm.to_repr()))
        {
            return Err(Reject::Commitment);
        }
        Ok(())
    }
    fn insert(&mut self, action: Action) {
        if let Action::Deposit { funding, .. } = action {
            self.funds.insert(funding);
        }
        self.nfs.extend(action.nullifiers().map(|n| n.to_repr()));
        self.cms.extend(action.commitments().map(|c| c.to_repr()));
    }
}

// All inputs must exist at the parent, independent of transaction order.
// A deposit in this frame cannot supply a missing input or cover a shortfall.
// These public lower bounds complement the proofs of the actual hidden sums.
#[derive(Clone, Copy, Default)]
struct ParentSpends {
    consumed: u64,
    splits: u64,
    exits: u64,
    joins: u64,
    released: u128,
}

impl ParentSpends {
    fn include(&mut self, action: Action, amount: u64) {
        // At most MAX_BLOCK rows with two inputs and one u64 payout each.
        self.consumed += action.nullifiers().count() as u64;
        match action {
            Action::Split { .. } => self.splits += 1,
            Action::Join { .. } => self.joins += 1,
            Action::Withdrawal { .. } => {
                self.exits += 1;
                self.released += u128::from(amount);
            }
            _ => {}
        }
    }

    fn check(&self, parent: &State) -> Check {
        let live = parent
            .tree
            .count
            .checked_sub(parent.indexed_spends)
            .and_then(|n| n.checked_sub(parent.used.nfs.len() as u64))
            .ok_or(Reject::Money)?;
        if self.consumed > live {
            return Err(Reject::Money);
        }
        // Every remaining output after fees and joins is
        // positive. A split needs one additional unit for positive change.
        let remaining = live - self.exits - self.joins;
        let minimum = u128::from(remaining + self.splits);
        let value = u128::from(parent.balance)
            .checked_sub(self.released)
            .ok_or(Reject::Money)?;
        if value < minimum || (remaining == 0 && value != 0) {
            return Err(Reject::Money);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct State {
    pub tree: Tree,
    pub balance: u64,
    pub anchors: VecDeque<F>,
    // The native adapter supplies the credited value after external fees.
    eligible: HashMap<Id, u64>,
    inflow: u128,
    outflow: u128,
    used: Reservations,
    indexed_spends: u64,
}
impl State {
    pub(crate) fn new(funding: HashMap<Id, u64>) -> Self {
        Self {
            tree: Tree::new(),
            balance: 0,
            anchors: VecDeque::from([EMPTY[DEPTH]]),
            eligible: funding,
            inflow: 0,
            outflow: 0,
            used: Reservations::default(),
            indexed_spends: 0,
        }
    }
    // Admission policy only. The first transaction is the candidate. The
    // rest already passed full validation at this tip. Check aggregate
    // reservations without rebuilding a tentative tree for the whole pool.
    pub fn pending_effects(&self, txs: impl ExactSizeIterator<Item = (Action, u64, u64)>) -> Check {
        if !(1..=MAX_BLOCK).contains(&txs.len()) {
            return Err(Reject::Limit);
        }
        let mut reserved = Reservations::default();
        let mut incoming = self.balance;
        let mut spends = ParentSpends::default();
        for (action, amount, fee) in txs {
            spends.released += u128::from(fee);
            if !action.valid_amount(amount) {
                return Err(Reject::Amount);
            }
            reserved.check(action)?;
            reserved.insert(action);
            spends.include(action, amount);
            if let Action::Deposit { .. } = action {
                incoming = incoming
                    .checked_add(amount)
                    .filter(|v| *v <= MAX_MONEY)
                    .ok_or(Reject::Money)?;
            }
        }
        if self.tree.count + reserved.cms.len() as u64 > CAPACITY {
            return Err(Reject::Full);
        }
        spends.check(self)
    }

    // The native adapter checks outpoints and reserve values in C++.
    // Only this frame can claim its confirmed funding. Never publish its
    // funding, nullifiers or roots if a later row or proof fails.
    // Each action has a fixed proof size.
    // The verifier and length rule come from the compiled profile only.
    pub(crate) fn replay_sized(
        &mut self,
        txs: &[Tx],
        proof_size: fn(Action) -> usize,
        verify: impl FnOnce(&[Tx]) -> bool,
    ) -> Check {
        if txs.len() > MAX_BLOCK {
            return Err(Reject::Limit);
        }
        let mut credited = HashMap::new();
        for tx in txs {
            if let Action::Deposit { funding, .. } = tx.action {
                if credited.insert(funding, tx.amount).is_some() {
                    return Err(Reject::Funding);
                }
            }
        }
        let delta = self.stage(txs, &credited, proof_size)?;
        if !verify(txs) {
            return Err(Reject::Proof);
        }
        self.publish(delta, txs)
    }

    fn check(&self, tx: &Tx, credited: &HashMap<Id, u64>, proof_size: usize) -> Check {
        if !tx.valid_amount() {
            return Err(Reject::Amount);
        }
        if !tx.valid_record() || tx.proof.len() != proof_size {
            return Err(Reject::Proof);
        }
        self.used.check(tx.action)?;
        match tx.action {
            Action::Deposit { funding, .. } => match credited.get(&funding) {
                None => Err(Reject::Funding),
                Some(&value) if value != tx.amount => Err(Reject::Amount),
                _ => Ok(()),
            },
            Action::Transfer { root, .. }
            | Action::Withdrawal { root, .. }
            | Action::Join { root, .. }
            | Action::Split { root, .. }
                if !self.anchors.contains(&root) =>
            {
                Err(Reject::Anchor)
            }
            _ => Ok(()),
        }
    }
    // Only the new keys and the small frontier are staged. All spends
    // reference the parent view, including the parent's root window.
    fn stage(
        &self,
        txs: &[Tx],
        credited: &HashMap<Id, u64>,
        proof_size: fn(Action) -> usize,
    ) -> Result<Delta, Reject> {
        let mut spends = ParentSpends::default();
        let mut delta = Delta {
            tree: self.tree.clone(),
            balance: self.balance,
            added: Reservations::default(),
            incoming: 0,
            outgoing: 0,
        };
        for tx in txs {
            self.check(tx, credited, proof_size(tx.action))?;
            delta.added.check(tx.action)?;
            spends.include(tx.action, tx.amount);
            let fee = tx.pool_fee();
            if !matches!(tx.action, Action::Deposit { .. }) && !crate::state::valid_spend_fee(fee) {
                return Err(Reject::Amount);
            }
            spends.released += u128::from(fee);
            delta.balance = delta.balance.checked_sub(fee).ok_or(Reject::Money)?;
            match tx.action {
                Action::Deposit { .. } => {
                    delta.balance = delta
                        .balance
                        .checked_add(tx.amount)
                        .filter(|v| *v <= MAX_MONEY)
                        .ok_or(Reject::Money)?;
                    delta.incoming = delta
                        .incoming
                        .checked_add(tx.amount as u128)
                        .ok_or(Reject::Money)?;
                }
                Action::Transfer { .. } | Action::Split { .. } | Action::Join { .. } => {}
                Action::Withdrawal { .. } => {
                    delta.balance = delta.balance.checked_sub(tx.amount).ok_or(Reject::Money)?;
                }
            }
            delta.added.insert(tx.action);
            if self.tree.count + delta.added.cms.len() as u64 > CAPACITY {
                return Err(Reject::Full);
            }
        }
        spends.check(self)?;
        delta.outgoing = spends.released;
        let projected = self.tree.count + delta.added.cms.len() as u64;
        let live = projected
            .checked_sub(self.indexed_spends)
            .and_then(|n| n.checked_sub((self.used.nfs.len() + delta.added.nfs.len()) as u64))
            .ok_or(Reject::Money)?;
        let credited = self
            .inflow
            .checked_add(delta.incoming)
            .ok_or(Reject::Money)?;
        let withdrawn = self
            .outflow
            .checked_add(delta.outgoing)
            .ok_or(Reject::Money)?;
        if credited.checked_sub(withdrawn) != Some(delta.balance as u128)
            || live > delta.balance
            || (live == 0 && delta.balance != 0)
            || delta.balance > MAX_MONEY
        {
            return Err(Reject::Money);
        }
        Ok(delta)
    }

    fn publish(&mut self, mut delta: Delta, txs: &[Tx]) -> Check {
        // Uniqueness and capacity were checked in stage(). Defer the ordered
        // Poseidon work until every proof passed. Only mutate the local tree.
        for tx in txs {
            for cm in tx.action.commitments() {
                delta.tree.append(cm)?;
            }
        }
        let root = if delta.tree.count == self.tree.count {
            *self.anchors.back().expect("nonempty anchor window")
        } else {
            delta.tree.root()
        };
        self.anchors.push_back(root);
        if self.anchors.len() > WINDOW {
            self.anchors.pop_front();
        }
        self.used.funds.extend(delta.added.funds.iter().copied());
        self.used.cms.extend(delta.added.cms.iter().copied());
        self.used.nfs.extend(delta.added.nfs.iter().copied());
        self.inflow += delta.incoming;
        self.outflow += delta.outgoing;
        self.tree = delta.tree;
        self.balance = delta.balance;
        Ok(())
    }
}

struct Delta {
    tree: Tree,
    balance: u64,
    incoming: u128,
    outgoing: u128,
    added: Reservations,
}
