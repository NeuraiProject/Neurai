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
        let mut fields = match self.effects() {
            None => self.action.inputs(self.amount, &self.record),
            effects => self.action.inputs_for(self.amount, &self.record, effects),
        };
        if !matches!(self.action, Action::Deposit { .. }) {
            fields.push(F::from(self.pool_fee()));
        }
        fields
    }
    pub fn pool_fee(&self) -> u64 {
        if matches!(self.action, Action::Deposit { .. }) {
            return 0;
        }
        self.context
            .map_or(0, |ctx| u64::from_le_bytes(ctx[..8].try_into().unwrap()))
    }
    pub fn valid_amount(&self) -> bool {
        self.action.valid_amount(self.amount)
    }
    pub fn valid_record(&self) -> bool {
        delivery::valid_records(self.action, &self.record)
    }
}
