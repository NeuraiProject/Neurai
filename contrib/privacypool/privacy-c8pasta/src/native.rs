// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
use crate::{
    circuit::Action,
    delivery::RECORD_SIZE,
    engine::{sizes, Engine},
    proof::Tx,
    scenario::OPS,
    state::{checkpoint::SIZE, State},
};

const MAX_ROW: usize = 5043;
fn row_layout(tag: u8) -> (usize, usize, usize) {
    sizes(OPS[usize::from(tag - 1)])
}
include!("../ipa/src/native_frame.rs");

#[path = "../native/recheck.rs"]
pub(crate) mod recheck;

pub struct Profile {
    pub id: String,
    pub engine: Engine,
}

impl Profile {
    pub fn new() -> Self {
        let engine = Engine::new();
        let id = engine.profile();
        Self { id, engine }
    }

    pub fn verify(&self, tx: &Tx) -> bool {
        self.engine.verify(tx)
    }
}
