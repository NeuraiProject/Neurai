// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
// Experimental Seldon v1 spending relations. The witness and the verifier's
// reconstruction of public effects are shared with the native adapter.
use crate::circuit::NoteField as Scalar;
use crate::layout::{self, halo, Field, F};
use crate::{
    circuit::{domain, payout_digest, Note, Output, Path, Relation, DEPTH},
    deposit::{permutation, scalar, Config, Permutation, AUDIT, DELIVERY, NODE, NOTE, OWNER},
};
use generic_array::typenum::U2;
use halo::{
    circuit::{Cell, Layouter, Region, SimpleFloorPlanner},
    plonk::{Circuit, ConstraintSystem, Error, Expression, Selector},
    poly::Rotation,
};
use std::sync::LazyLock;

static NULLIFIER: LazyLock<Permutation> = LazyLock::new(|| permutation::<U2>(2));
static PAYOUT: LazyLock<Permutation> = LazyLock::new(|| permutation::<U2>(3));

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Kind {
    Transfer,
    Withdrawal,
    Split,
    Join,
}

impl Kind {
    pub fn k(self, paired: bool) -> u32 {
        13 - u32::from(paired)
    }
}

#[derive(Clone)]
pub struct Spend<const PAIRED: bool>(pub Relation);

impl<const PAIRED: bool> Spend<PAIRED> {
    pub fn blank(kind: Kind) -> Self {
        let z = Scalar::from(0u64);
        let note = Note {
            secret: z,
            rho: z,
            amount: 0,
            source: z,
        };
        let path = [(z, false); DEPTH];
        let output = match kind {
            Kind::Transfer => Output::Transfer { owner: z, rho: z },
            Kind::Withdrawal => Output::Withdrawal { target: [0; 32] },
            Kind::Split => Output::Split {
                owner: z,
                rho: z,
                value: 0,
                change: 0,
                change_rho: z,
                change_hash: z,
            },
            Kind::Join => Output::Join {
                second: Box::new((note, path)),
                owner: z,
                rho: z,
                total: 0,
            },
        };
        Self(Relation {
            fee: 0,
            note,
            record_hash: z,
            spend: Some((path, output)),
        })
    }
}

#[derive(Clone)]
pub struct Gates {
    core: Config,
    order: Selector,
    sum: Selector,
    distinct: Selector,
}

#[derive(Clone, Copy)]
struct Wire(Cell, F);

struct Input {
    domain: Wire,
    amount: Wire,
    owner: Wire,
    root: Wire,
    nf: Wire,
}

struct Builder<'a, 'r> {
    cfg: &'a Gates,
    region: &'a mut Region<'r, F>,
    at: usize,
}

impl Builder<'_, '_> {
    fn row<const N: usize>(&mut self, q: Selector, values: [F; N]) -> Result<[Cell; N], Error> {
        q.enable(self.region, self.at)?;
        let mut cells = Vec::with_capacity(N);
        for (i, v) in values.into_iter().enumerate() {
            cells.push(layout::advice(
                self.region,
                self.cfg.core.state[i],
                self.at,
                v,
            )?);
        }
        let cells = cells.try_into().map_err(|_| Error::Synthesis)?;
        self.at += 1;
        Ok(cells)
    }

    fn amount(&mut self, n: u64) -> Result<Wire, Error> {
        let cell = self.cfg.core.amount::<2>(self.region, self.at, n)?;
        self.at += 61usize.div_ceil(2) + 1;
        Ok(Wire(cell, F::from(n)))
    }

    fn nonzero(&mut self, a: Scalar, b: Scalar) -> Result<[Wire; 2], Error> {
        let (a, b) = (scalar(a), scalar(b));
        let [x, y] = self.cfg.core.nonzero_pair(self.region, self.at, a, b)?;
        self.at += 1;
        Ok([Wire(x, a), Wire(y, b)])
    }

    fn hash(&mut self, p: &Permutation, args: &[Wire]) -> Result<Wire, Error> {
        let values: Vec<_> = args.iter().map(|w| w.1).collect();
        let (inputs, cell, value) = self.cfg.core.hash(self.region, &mut self.at, p, &values)?;
        for (input, wire) in inputs.into_iter().zip(args) {
            layout::equal(self.region, input, wire.0)?;
        }
        Ok(Wire(cell, value))
    }

    fn effect(&mut self, p: &Permutation, first: Wire, digest: Scalar) -> Result<Cell, Error> {
        let (inputs, cell, _) =
            self.cfg
                .core
                .hash(self.region, &mut self.at, p, &[first.1, scalar(digest)])?;
        layout::equal(self.region, inputs[0], first.0)?;
        Ok(cell)
    }

    fn open(&mut self, note: Note, path: &Path) -> Result<Input, Error> {
        let amount = self.amount(note.amount)?;
        let [secret, rho] = self.nonzero(note.secret, note.rho)?;
        let d = scalar(domain());
        let (args, cell, value) =
            self.cfg
                .core
                .hash(self.region, &mut self.at, &AUDIT, &[d, secret.1])?;
        layout::equal(self.region, args[1], secret.0)?;
        let tracking = Wire(cell, value);
        let domain = Wire(args[0], d);
        let owner = self.hash(&OWNER, &[domain, tracking])?;
        let (args, cell, value) = self.cfg.core.hash(
            self.region,
            &mut self.at,
            &NOTE,
            &[amount.1, owner.1, rho.1, scalar(note.source)],
        )?;
        for (cell, wire) in args.into_iter().zip([amount, owner, rho]) {
            layout::equal(self.region, cell, wire.0)?;
        }
        let cm = Wire(cell, value);
        let nf = self.hash(&NULLIFIER, &[tracking, cm])?;
        let mut root = cm;
        for &(sibling, right) in path {
            let other = scalar(sibling);
            let (left, r) = if right {
                (other, root.1)
            } else {
                (root.1, other)
            };
            let [current, _, _, lcell, rcell] = self.row(
                self.cfg.order,
                [root.1, other, F::from(u64::from(right)), left, r],
            )?;
            layout::equal(self.region, current, root.0)?;
            root = self.hash(&NODE, &[Wire(lcell, left), Wire(rcell, r)])?;
        }
        Ok(Input {
            domain,
            amount,
            owner,
            root,
            nf,
        })
    }

    fn conserve(&mut self, a: Wire, b: Wire, total: Wire) -> Result<(), Error> {
        let cells = self.row(self.cfg.sum, [a.1, b.1, total.1])?;
        for (cell, wire) in cells.into_iter().zip([a, b, total]) {
            layout::equal(self.region, cell, wire.0)?;
        }
        Ok(())
    }

    fn deliver(
        &mut self,
        n: Wire,
        who: Scalar,
        salt: Scalar,
        nf: Wire,
        digest: Scalar,
    ) -> Result<Cell, Error> {
        let [owner, rho] = self.nonzero(who, salt)?;
        let cm = self.hash(&NOTE, &[n, owner, rho, nf])?;
        self.effect(&DELIVERY, cm, digest)
    }

    fn assign(&mut self, relation: &Relation) -> Result<Vec<Cell>, Error> {
        let (path, output) = relation.spend.as_ref().ok_or(Error::Synthesis)?;
        let input = self.open(relation.note, path)?;
        let Input {
            domain,
            amount,
            owner: payer,
            root,
            nf,
        } = input;
        let mut public = vec![domain.0];
        let fee = self.amount(relation.fee)?;
        let net = if matches!(output, Output::Join { .. }) {
            None
        } else {
            let net = self.amount(
                relation
                    .note
                    .amount
                    .checked_sub(relation.fee)
                    .ok_or(Error::Synthesis)?,
            )?;
            self.conserve(net, fee, amount)?;
            if matches!(output, Output::Withdrawal { .. }) {
                public.push(net.0);
            }
            Some(net)
        };
        public.extend([root.0, nf.0]);
        let digest = relation.record_hash;
        let effect = match *output {
            Output::Transfer { owner, rho } => {
                self.deliver(net.ok_or(Error::Synthesis)?, owner, rho, nf, digest)?
            }
            Output::Withdrawal { target } => self.effect(&PAYOUT, nf, payout_digest(&target))?,
            Output::Split {
                owner,
                rho,
                value,
                change,
                change_rho,
                change_hash,
            } => {
                let payment = self.amount(value)?;
                let rest = self.amount(change)?;
                self.conserve(payment, rest, net.ok_or(Error::Synthesis)?)?;
                public.push(self.deliver(payment, owner, rho, nf, digest)?);
                // Only change randomness is new. Copy the original payer
                // directly into the change commitment.
                let [salt, _] = self.nonzero(change_rho, change_rho)?;
                let cm = self.hash(&NOTE, &[rest, payer, salt, nf])?;
                self.effect(&DELIVERY, cm, change_hash)?
            }
            Output::Join {
                ref second,
                owner,
                rho,
                total,
            } => {
                let other = self.open(second.0, &second.1)?;
                layout::equal(self.region, other.domain.0, domain.0)?;
                layout::equal(self.region, other.root.0, root.0)?;
                let inv = (nf.1 - other.nf.1).invert().unwrap_or(F::ZERO);
                let [a, b, _] = self.row(self.cfg.distinct, [nf.1, other.nf.1, inv])?;
                layout::equal(self.region, a, nf.0)?;
                layout::equal(self.region, b, other.nf.0)?;
                public.push(other.nf.0);
                let sum = self.amount(total)?;
                let gross =
                    self.amount(total.checked_add(relation.fee).ok_or(Error::Synthesis)?)?;
                self.conserve(amount, other.amount, gross)?;
                self.conserve(sum, fee, gross)?;
                self.deliver(sum, owner, rho, nf, digest)?
            }
        };
        public.push(effect);
        public.push(fee.0);
        Ok(public)
    }
}

impl<const PAIRED: bool> Circuit<F> for Spend<PAIRED> {
    type Config = Gates;
    type FloorPlanner = SimpleFloorPlanner;
    fn without_witnesses(&self) -> Self {
        Self::blank(match &self.0.spend.as_ref().unwrap().1 {
            Output::Transfer { .. } => Kind::Transfer,
            Output::Withdrawal { .. } => Kind::Withdrawal,
            Output::Split { .. } => Kind::Split,
            Output::Join { .. } => Kind::Join,
        })
    }

    fn configure(meta: &mut ConstraintSystem<F>) -> Gates {
        let mut core = Config::new::<2>(meta);
        if PAIRED {
            core.enable_pairs(meta);
        }
        let order = meta.selector();
        meta.create_gate("boolean Merkle direction and ordered children", |m| {
            let q = m.query_selector(order);
            let [cur, sibling, bit, left, right] =
                core.state.map(|c| m.query_advice(c, Rotation::cur()));
            [
                q.clone() * bit.clone() * (bit.clone() - Expression::Constant(F::ONE)),
                q.clone() * (left.clone() - cur.clone() - bit * (sibling.clone() - cur.clone())),
                q * (left + right - cur - sibling),
            ]
        });
        let sum = meta.selector();
        meta.create_gate("conserve bounded amounts", |m| {
            let [a, b, c] = [0, 1, 2].map(|i| m.query_advice(core.state[i], Rotation::cur()));
            [m.query_selector(sum) * (a + b - c)]
        });
        let distinct = meta.selector();
        meta.create_gate("distinct join nullifiers", |m| {
            let [a, b, inv] = [0, 1, 2].map(|i| m.query_advice(core.state[i], Rotation::cur()));
            [m.query_selector(distinct) * ((a - b) * inv - Expression::Constant(F::ONE))]
        });
        Gates {
            core,
            order,
            sum,
            distinct,
        }
    }

    fn synthesize(&self, cfg: Gates, mut layouter: impl Layouter<F>) -> Result<(), Error> {
        let public = layouter.assign_region(
            || "Seldon v1 spend",
            |mut region| {
                Builder {
                    cfg: &cfg,
                    region: &mut region,
                    at: 0,
                }
                .assign(&self.0)
            },
        )?;
        for (i, c) in public.into_iter().enumerate() {
            layout::expose(&mut layouter, c, cfg.core.public, i)?;
        }
        Ok(())
    }
}
