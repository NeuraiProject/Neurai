// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
pub(crate) use crate::spend_lab::Sample;
use crate::{
    circuit::{delivery_hash, origin, Action, NoteField, Relation},
    delivery::Wallet,
    proof::Tx,
    spend::Kind,
};

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum Operation {
    Deposit,
    Transfer,
    Withdrawal,
    Split,
    Join,
}

pub const OPS: [Operation; 5] = [
    Operation::Deposit,
    Operation::Transfer,
    Operation::Withdrawal,
    Operation::Split,
    Operation::Join,
];

impl Operation {
    pub fn kind(self) -> Option<Kind> {
        match self {
            Self::Deposit => None,
            Self::Transfer => Some(Kind::Transfer),
            Self::Withdrawal => Some(Kind::Withdrawal),
            Self::Split => Some(Kind::Split),
            Self::Join => Some(Kind::Join),
        }
    }

    pub fn index(self) -> usize {
        self as usize
    }
    pub fn of(action: Action) -> Self {
        OPS[usize::from(action.tag() - 1)]
    }
}

pub fn bound_deposit(payer: &Wallet, funding: [u8; 32], amount: u64, context: [u8; 32]) -> Sample {
    let note = payer.issue(origin(&funding), amount);
    let tx = Tx {
        action: Action::Deposit {
            funding,
            cm: note.cm(),
        },
        context: Some(context),
        amount,
        record: payer.recipient().seal(note.source, amount, note.rho),
        proof: Vec::new(),
    };
    let record_hash = delivery_hash(&tx.record, tx.effects(), 0);
    Sample {
        tx,
        relation: Relation {
            fee: 0,
            note,
            record_hash,
            spend: None,
        },
    }
}

pub fn anchor(action: Action) -> NoteField {
    match action {
        Action::Deposit { cm, .. } => cm,
        Action::Transfer { root, .. }
        | Action::Withdrawal { root, .. }
        | Action::Split { root, .. }
        | Action::Join { root, .. } => root,
    }
}
