// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
// A private cache for one verifier profile and one preceding mempool batch.
// Admission, block validation, index reconstruction and payout never use it.
use super::{proof_size, transition, Action, Mode, Profile, Tx, WINDOW};
use rayon::prelude::*;
use std::collections::HashSet;

#[derive(Default)]
pub(crate) struct Deposits {
    profile: String,
    verified: HashSet<Vec<u8>>,
}

impl Deposits {
    pub(crate) fn check(
        &mut self,
        pool: &Profile,
        parent: &[u8],
        frame: &[u8],
        capacity: usize,
    ) -> Result<(Vec<u8>, usize), i32> {
        let mut next = HashSet::new();
        let mut hits = 0;
        // The block layout requires every full row, including its reconstructed
        // prevout binding. The computed state is scratch space for policy only.
        let result = transition(parent, frame, Mode::Block, capacity, |state, rows| {
            state
                .replay_sized(rows, proof_size, |batch| {
                    let mut verify: Vec<&Tx> = Vec::with_capacity(batch.len());
                    for tx in batch {
                        if let Action::Deposit { .. } = tx.action {
                            let Some(context) = tx.context else {
                                return false;
                            };
                            // HashSet compares all bytes after hashing. Include the
                            // proof and encrypted record, then the local binding.
                            let mut key = tx.encode();
                            key.extend(context);
                            let known = self.profile == pool.id && self.verified.contains(&key);
                            next.insert(key);
                            if known {
                                hits += 1;
                                continue;
                            }
                        }
                        verify.push(tx);
                    }
                    verify
                        .chunks(WINDOW)
                        .all(|group| group.par_iter().all(|tx| pool.verify(tx)))
                })
                .is_ok()
        })?;
        // Never learn from a failed batch. Every retained entry either
        // passed the individual verifier or matched a prior entry exactly.
        self.profile.clone_from(&pool.id);
        self.verified = next;
        Ok((result, hits))
    }
}
