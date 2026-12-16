// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
// One shared worker pool. A block can start immediately. Local proofs wait
// in FIFO order outside Rayon, with at most two deferrals per waiting head.
use std::{
    sync::{Condvar, Mutex},
    time::{Duration, Instant},
};

#[derive(Default)]
struct State {
    issued: u64,
    next: u64,
    sending: bool,
    receiving: bool,
    deferred: u8,
    hold_until: Option<Instant>,
}

#[derive(Default)]
pub(crate) struct Scheduler {
    state: Mutex<State>,
    wake: Condvar,
}

pub(crate) struct Lease<'a> {
    scheduler: &'a Scheduler,
    block_start: Option<Instant>,
}

impl Scheduler {
    pub fn sender(&self) -> Lease<'_> {
        let mut state = self.state.lock().unwrap();
        let ticket = state.issued;
        state.issued += 1;
        loop {
            if state.next == ticket && !state.sending {
                let wait = state.hold_until.map_or(Duration::ZERO, |end| {
                    end.saturating_duration_since(Instant::now())
                });
                if state.deferred >= 2 || (!state.receiving && wait.is_zero()) {
                    state.deferred = 0;
                    state.sending = true;
                    state.next += 1;
                    return Lease {
                        scheduler: self,
                        block_start: None,
                    };
                }
                if !state.receiving {
                    state = self.wake.wait_timeout(state, wait).unwrap().0;
                    continue;
                }
            }
            state = self.wake.wait(state).unwrap();
        }
    }

    pub fn receiver(&self) -> Lease<'_> {
        let mut state = self.state.lock().unwrap();
        assert!(!state.receiving);
        state.receiving = true;
        Lease {
            scheduler: self,
            block_start: Some(Instant::now()),
        }
    }
}

impl Drop for Lease<'_> {
    fn drop(&mut self) {
        let mut state = self.scheduler.state.lock().unwrap();
        if let Some(start) = self.block_start {
            state.receiving = false;
            if !state.sending && state.issued > state.next {
                state.deferred = (state.deferred + 1).min(2);
            }
            let now = Instant::now();
            let hold = ((now - start) / 4).min(Duration::from_millis(250));
            state.hold_until = Some(now + hold);
        } else {
            state.sending = false;
        }
        self.scheduler.wake.notify_all();
    }
}
