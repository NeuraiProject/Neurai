// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
use ff::PrimeField;
use generic_array::typenum::{U2, U4};
use neptune::{
    hash_type::{CType, HashType},
    poseidon::PoseidonConstants,
    Poseidon, Strength,
};
use sha2::{Digest, Sha256};
use std::sync::LazyLock;

pub const DEPTH: usize = 32;
pub const MAX_MONEY: u64 = 21_000_000_000 * 100_000_000;
pub type Id = [u8; 32];
pub type Path = [(F, bool); DEPTH]; // sibling and whether the current node is on the right
type Pair = PoseidonConstants<F, U2>;

// A quarter more partial rounds than the reference parameters, as a margin
// against improved algebraic attacks. The circuits use the same constant.
pub const STRENGTH: Strength = Strength::Strengthened;

fn pair(tag: u64) -> Pair {
    Pair::new_with_strength_and_type(STRENGTH, HashType::Custom(CType::Arbitrary(tag)))
}

static AUDIT: LazyLock<Pair> = LazyLock::new(|| pair(6));
static OWNER: LazyLock<Pair> = LazyLock::new(|| pair(1));
static NULLIFIER: LazyLock<Pair> = LazyLock::new(|| pair(2));
static PAYOUT: LazyLock<Pair> = LazyLock::new(|| pair(3));
static DELIVERY: LazyLock<Pair> = LazyLock::new(|| pair(5));
static NODE: LazyLock<Pair> = LazyLock::new(|| Pair::new_with_strength(STRENGTH));
static NOTE: LazyLock<PoseidonConstants<F, U4>> = LazyLock::new(|| {
    PoseidonConstants::new_with_strength_and_type(STRENGTH, HashType::Custom(CType::Arbitrary(4)))
});

// Fixed-length inputs. Bind all bytes before taking the low 248 bits.
fn digest(tag: &[u8], id: &Id) -> F {
    let mut bytes: Id = Sha256::new()
        .chain_update(tag)
        .chain_update(id)
        .finalize()
        .into();
    bytes[31] = 0;
    F::from_repr(bytes).unwrap()
}
pub fn domain() -> F {
    digest(NOTE_DOMAIN, &[0; 32])
}
pub fn origin(funding: &Id) -> F {
    digest(b"Neurai/Seldon/funding/v1", funding)
}
fn payout(target: &Id) -> F {
    digest(b"Neurai/Seldon/payout/v1", target)
}
fn h(constants: &Pair, left: F, right: F) -> F {
    Poseidon::new_with_preimage(&[left, right], constants).hash()
}
pub fn node(left: F, right: F) -> F {
    h(&NODE, left, right)
}
// Both proving relations require the spend preimage. Only the derived
// tracking key is portable to an auditor, never the wallet secret.
pub fn tracking_key(secret: F) -> F {
    h(&AUDIT, domain(), secret)
}
pub fn tracked_owner(tracking: F) -> F {
    h(&OWNER, domain(), tracking)
}
pub fn tracked_nullifier(tracking: F, cm: F) -> F {
    h(&NULLIFIER, tracking, cm)
}
pub fn owner(secret: F) -> F {
    tracked_owner(tracking_key(secret))
}
pub fn record_digest(record: &[u8]) -> F {
    digest(b"Neurai/Seldon/record/v1", &Sha256::digest(record).into())
}
// Bind the record and slot to the transaction effects when provided.
pub fn delivery_hash(record: &[u8], effects: Option<Id>, slot: u8) -> F {
    match effects {
        None => record_digest(record),
        Some(id) => digest(
            b"Neurai/Seldon/delivery/v1",
            &Sha256::new()
                .chain_update(id)
                .chain_update([slot])
                .chain_update(record)
                .finalize()
                .into(),
        ),
    }
}
pub fn commitment(owner: F, rho: F, source: F, amount: u64) -> F {
    Poseidon::new_with_preimage(&[F::from(amount), owner, rho, source], &NOTE).hash()
}

#[derive(Clone, Copy)]
pub struct Note {
    pub secret: F,
    pub amount: u64,
    pub rho: F,
    pub source: F,
}
impl Note {
    pub fn owner(&self) -> F {
        owner(self.secret)
    }
    pub fn cm(&self) -> F {
        commitment(self.owner(), self.rho, self.source, self.amount)
    }
    pub fn nf(&self) -> F {
        tracked_nullifier(tracking_key(self.secret), self.cm())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Deposit { funding: Id, cm: F },
    Transfer { root: F, nf: F, cm: F },
    Withdrawal { root: F, nf: F, target: Id },
    Split { root: F, nf: F, cm: F, change: F },
    Join { root: F, nf: F, other: F, cm: F },
}
impl Action {
    pub fn private(self) -> bool {
        matches!(
            self,
            Self::Transfer { .. } | Self::Split { .. } | Self::Join { .. }
        )
    }
    pub fn valid_amount(self, amount: u64) -> bool {
        if self.private() {
            amount == 0
        } else {
            (1..=MAX_MONEY).contains(&amount)
        }
    }
    pub fn nullifiers(self) -> impl Iterator<Item = F> {
        match self {
            Self::Deposit { .. } => [None, None],
            Self::Join { nf, other, .. } => [Some(nf), Some(other)],
            Self::Transfer { nf, .. } | Self::Withdrawal { nf, .. } | Self::Split { nf, .. } => {
                [Some(nf), None]
            }
        }
        .into_iter()
        .flatten()
    }
    pub fn commitments(self) -> impl Iterator<Item = F> {
        match self {
            Self::Withdrawal { .. } => [None, None],
            Self::Split { cm, change, .. } => [Some(cm), Some(change)],
            Self::Deposit { cm, .. } | Self::Transfer { cm, .. } | Self::Join { cm, .. } => {
                [Some(cm), None]
            }
        }
        .into_iter()
        .flatten()
    }
    pub fn inputs(self, amount: u64, record: &[u8]) -> Vec<F> {
        self.inputs_for(amount, record, None)
    }
    pub fn inputs_for(self, amount: u64, record: &[u8], effects: Option<Id>) -> Vec<F> {
        let d = domain();
        let a = F::from(amount);
        match self {
            Self::Deposit { funding, cm } => vec![
                d,
                a,
                origin(&funding),
                h(&DELIVERY, cm, delivery_hash(record, effects, 0)),
            ],
            Self::Transfer { root, nf, cm } => {
                vec![
                    d,
                    root,
                    nf,
                    h(&DELIVERY, cm, delivery_hash(record, effects, 0)),
                ]
            }
            Self::Split {
                root,
                nf,
                cm,
                change,
            } => {
                let (first, second) =
                    record.split_at(record.len().min(crate::delivery::RECORD_SIZE));
                vec![
                    d,
                    root,
                    nf,
                    h(&DELIVERY, cm, delivery_hash(first, effects, 0)),
                    h(&DELIVERY, change, delivery_hash(second, effects, 1)),
                ]
            }
            Self::Join {
                root,
                nf,
                other,
                cm,
            } => vec![
                d,
                root,
                nf,
                other,
                h(&DELIVERY, cm, delivery_hash(record, effects, 0)),
            ],
            Self::Withdrawal { root, nf, target } => {
                vec![
                    d,
                    a,
                    root,
                    nf,
                    h(&PAYOUT, nf, payout(&effects.unwrap_or(target))),
                ]
            }
        }
    }
    pub fn publication_at(self, index: usize) -> Option<(F, F)> {
        if index != 0 {
            return match self {
                Self::Split { change, nf, .. } if index == 1 => Some((change, nf)),
                _ => None,
            };
        }
        match self {
            Self::Deposit { funding, cm } => Some((cm, origin(&funding))),
            Self::Transfer { nf, cm, .. }
            | Self::Split { nf, cm, .. }
            | Self::Join { nf, cm, .. } => Some((cm, nf)),
            Self::Withdrawal { .. } => None,
        }
    }
}

#[derive(Clone)]
pub enum Output {
    Transfer {
        owner: F,
        rho: F,
    },
    Withdrawal {
        target: Id,
    },
    Split {
        owner: F,
        rho: F,
        value: u64,
        change: u64,
        change_rho: F,
        change_hash: F,
    },
    Join {
        second: Box<(Note, Path)>,
        owner: F,
        rho: F,
        total: u64,
    },
}

#[derive(Clone)]
pub struct Relation {
    pub fee: u64,
    pub note: Note,
    pub record_hash: F,
    pub spend: Option<(Path, Output)>,
}
