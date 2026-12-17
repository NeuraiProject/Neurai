// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
// Fixed-size public state. The node batches the three uniqueness indexes
// with this checkpoint. A checkpoint alone cannot validate a spend.
use super::*;

pub const SIZE: usize = 4 + 3 * 8 + 2 * 16 + (DEPTH + 1) * 32 + 1 + WINDOW * 32;

fn take<const N: usize>(data: &mut &[u8]) -> Option<[u8; N]> {
    let (a, b) = data.split_at_checked(N)?;
    *data = b;
    a.try_into().ok()
}

impl State {
    pub fn checkpoint(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(SIZE);
        bytes.extend(crate::proof::STATE_MAGIC);
        bytes.extend(self.tree.count.to_le_bytes());
        bytes.extend((self.indexed_spends + self.used.nfs.len() as u64).to_le_bytes());
        bytes.extend(self.balance.to_le_bytes());
        bytes.extend(self.inflow.to_le_bytes());
        bytes.extend(self.outflow.to_le_bytes());
        for v in self.tree.frontier {
            bytes.extend(v.to_repr());
        }
        bytes.push(self.anchors.len() as u8);
        for v in &self.anchors {
            bytes.extend(v.to_repr());
        }
        bytes.resize(SIZE, 0);
        bytes
    }

    pub fn from_checkpoint(mut bytes: &[u8]) -> Option<Self> {
        if bytes.len() != SIZE || take::<4>(&mut bytes)? != *crate::proof::STATE_MAGIC {
            return None;
        }
        let mut state = State::new(Default::default());
        let count = u64::from_le_bytes(take(&mut bytes)?);
        if count > CAPACITY {
            return None;
        }
        state.tree.count = count;
        state.indexed_spends = u64::from_le_bytes(take(&mut bytes)?);
        state.balance = u64::from_le_bytes(take(&mut bytes)?);
        state.inflow = u128::from_le_bytes(take(&mut bytes)?);
        state.outflow = u128::from_le_bytes(take(&mut bytes)?);
        let live = count.checked_sub(state.indexed_spends)?;
        // Each deposit adds a leaf and each exit consumes a nullifier.
        // Equal inflation of both flow counters must still fit those counts.
        if state.inflow > u128::from(count) * u128::from(MAX_MONEY)
            || state.outflow > u128::from(state.indexed_spends) * u128::from(MAX_MONEY)
            || (count != 0 && state.inflow == 0)
            || state.inflow.checked_sub(state.outflow)? != state.balance as u128
            || state.balance > MAX_MONEY
            || live > state.balance
            || (live == 0 && state.balance != 0)
        {
            return None;
        }
        for v in &mut state.tree.frontier {
            *v = Option::<F>::from(F::from_repr(take(&mut bytes)?))?;
        }
        let [n] = take(&mut bytes)?;
        if !(1..=WINDOW).contains(&(n as usize)) {
            return None;
        }
        state.anchors.clear();
        for _ in 0..n {
            state
                .anchors
                .push_back(Option::<F>::from(F::from_repr(take(&mut bytes)?))?);
        }
        if bytes.iter().any(|b| *b != 0) || state.anchors.back() != Some(&state.tree.root()) {
            return None;
        }
        Some(state)
    }
}
