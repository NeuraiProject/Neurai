// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
#[derive(Clone, Debug)]
pub struct Tx {
    pub action: Action,
    // Derived locally from the transaction and its confirmed prevout.
    // The carrier never supplies this digest.
    pub context: Option<Id>,
    pub amount: u64,
    pub record: Vec<u8>,
    pub proof: Vec<u8>,
}
impl Tx {
    pub fn inputs(&self) -> Vec<F> {
        match self.effects() {
            None => self.action.inputs(self.amount, &self.record),
            effects => self.action.inputs_for(self.amount, &self.record, effects),
        }
    }
    pub fn valid_amount(&self) -> bool {
        self.action.valid_amount(self.amount)
    }
    pub fn valid_record(&self) -> bool {
        delivery::valid_records(self.action, &self.record)
    }
}
