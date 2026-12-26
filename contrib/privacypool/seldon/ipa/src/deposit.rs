// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
// Seldon v1 deposit over the same scalar field. A Poseidon round takes one row,
// except that two width-three partial rounds can share a row.
// The compact range gate consumes two bits of each bounded integer per row.
use crate::circuit::{domain, Note, MAX_MONEY, STRENGTH};
use crate::layout::{self, halo, Field, F};
use generic_array::typenum::{U2, U4};
use halo::{
    circuit::{Cell, Layouter, Region, SimpleFloorPlanner},
    plonk::{
        Advice, Circuit, Column, ConstraintSystem, Error, Expression, Fixed, Instance, Selector,
    },
    poly::Rotation,
};
use neptune::{
    hash_type::{CType, HashType},
    poseidon::{Arity, PoseidonConstants},
};
use std::sync::LazyLock;

use crate::circuit::NoteField;
pub use crate::layout::scalar;

pub(crate) struct Permutation {
    tag: F,
    matrix: Vec<Vec<F>>,
    keys: Vec<F>,
    half: usize,
    partial: usize,
}

pub(crate) fn permutation<A: Arity<NoteField>>(tag: u64) -> Permutation {
    let c = PoseidonConstants::<NoteField, A>::new_with_strength_and_type(
        STRENGTH,
        HashType::Custom(CType::Arbitrary(tag)),
    );
    from_constants(c)
}

fn from_constants<A: Arity<NoteField>>(c: PoseidonConstants<NoteField, A>) -> Permutation {
    Permutation {
        tag: scalar(c.domain_tag),
        matrix: c
            .mds_matrices
            .m
            .into_iter()
            .map(|row| row.into_iter().map(scalar).collect())
            .collect(),
        keys: c.round_constants.unwrap().into_iter().map(scalar).collect(),
        half: c.half_full_rounds,
        partial: c.partial_rounds,
    }
}

pub(crate) static NODE: LazyLock<Permutation> = LazyLock::new(|| {
    from_constants(PoseidonConstants::<NoteField, U2>::new_with_strength(
        STRENGTH,
    ))
});
pub(crate) static AUDIT: LazyLock<Permutation> = LazyLock::new(|| permutation::<U2>(6));
pub(crate) static OWNER: LazyLock<Permutation> = LazyLock::new(|| permutation::<U2>(1));
pub(crate) static NOTE: LazyLock<Permutation> = LazyLock::new(|| permutation::<U4>(4));
pub(crate) static DELIVERY: LazyLock<Permutation> = LazyLock::new(|| permutation::<U2>(5));

#[derive(Clone, Copy, Default)]
pub struct Deposit<const BITS: usize> {
    amount: u64,
    secret: F,
    rho: F,
    source: F,
    digest: F,
}

impl<const BITS: usize> Deposit<BITS> {
    pub fn new(note: Note, digest: NoteField) -> Self {
        Self {
            amount: note.amount,
            secret: scalar(note.secret),
            rho: scalar(note.rho),
            source: scalar(note.source),
            digest: scalar(digest),
        }
    }
}

#[derive(Clone)]
pub struct Config {
    pub(crate) state: [Column<Advice>; 5],
    keys: [Column<Fixed>; 5],
    pub(crate) public: Column<Instance>,
    pair: Option<(Selector, Column<Fixed>)>,
    rounds: [[Selector; 2]; 2],
    nonzero: Selector,
    start: Selector,
    digit: Selector,
    end: Selector,
}

impl Config {
    // Gates shared by the deposit and the spends. The caller chooses
    // whether width-three partial rounds are paired.
    pub(crate) fn new<const BITS: usize>(meta: &mut ConstraintSystem<F>) -> Config {
        assert!(matches!(BITS, 1 | 2));
        // A selected quintic has degree six, above the library's default cap.
        meta.set_minimum_degree(6);
        let state = [(); 5].map(|_| meta.advice_column());
        let keys = [(); 5].map(|_| meta.fixed_column());
        let public = meta.instance_column();
        let constant = meta.fixed_column();
        meta.enable_constant(constant);
        meta.enable_equality(public);
        for col in state {
            meta.enable_equality(col);
        }
        let rounds = [(); 2].map(|_| [(); 2].map(|_| meta.selector()));
        for (i, p) in [&*OWNER, &*NOTE].into_iter().enumerate() {
            let width = p.matrix.len();
            for full in [false, true] {
                meta.create_gate("Neptune round", |m| {
                    let enabled = m.query_selector(rounds[i][usize::from(full)]);
                    let x: Vec<_> = (0..width)
                        .map(|j| {
                            let a = m.query_advice(state[j], Rotation::cur())
                                + layout::query(m, keys[j]);
                            if full || j == 0 {
                                let sq = a.clone() * a.clone();
                                sq.clone() * sq * a
                            } else {
                                a
                            }
                        })
                        .collect();
                    (0..width)
                        .map(|j| {
                            let output = (0..width)
                                .map(|l| x[l].clone() * p.matrix[l][j])
                                .reduce(|a, b| a + b)
                                .unwrap();
                            enabled.clone() * (output - m.query_advice(state[j], Rotation::next()))
                        })
                        .collect::<Vec<_>>()
                });
            }
        }
        let nonzero = meta.selector();
        meta.create_gate("nonzero secret and rho", |m| {
            let q = m.query_selector(nonzero);
            [0, 2].map(|i| {
                q.clone()
                    * (m.query_advice(state[i], Rotation::cur())
                        * m.query_advice(state[i + 1], Rotation::cur())
                        - Expression::Constant(F::ONE))
            })
        });
        let start = meta.selector();
        meta.create_gate("bound both sides of the public amount", |m| {
            let q = m.query_selector(start);
            let [value, slack, amount] =
                [0, 1, 2].map(|i| m.query_advice(state[i], Rotation::cur()));
            [
                q.clone() * (amount.clone() - value - Expression::Constant(F::ONE)),
                q * (amount + slack - Expression::Constant(F::from(MAX_MONEY))),
            ]
        });
        let digit = meta.selector();
        meta.create_gate("range digit", |m| {
            let q = m.query_selector(digit);
            [0, 1].map(|i| {
                let radix = 1u64 << BITS;
                let d = m.query_advice(state[i], Rotation::cur())
                    - m.query_advice(state[i], Rotation::next()) * F::from(radix);
                q.clone()
                    * (1..radix).fold(d.clone(), |acc, j| {
                        acc * (d.clone() - Expression::Constant(F::from(j)))
                    })
            })
        });
        let end = meta.selector();
        meta.create_gate("no remaining high digits", |m| {
            let q = m.query_selector(end);
            [0, 1].map(|i| q.clone() * m.query_advice(state[i], Rotation::cur()))
        });
        Config {
            state,
            keys,
            public,
            rounds,
            pair: None,
            nonzero,
            start,
            digit,
            end,
        }
    }

    pub(crate) fn nonzero_pair(
        &self,
        region: &mut Region<'_, F>,
        base: usize,
        first: F,
        second: F,
    ) -> Result<[Cell; 2], Error> {
        self.nonzero.enable(region, base)?;
        let mut assign = |col: usize, v: F| -> Result<Cell, Error> {
            let cell = layout::advice(region, self.state[col], base, v)?;
            layout::advice(
                region,
                self.state[col + 1],
                base,
                v.invert().unwrap_or(F::ZERO),
            )?;
            Ok(cell)
        };
        Ok([assign(0, first)?, assign(2, second)?])
    }

    pub(crate) fn amount<const BITS: usize>(
        &self,
        region: &mut Region<'_, F>,
        base: usize,
        value_u64: u64,
    ) -> Result<Cell, Error> {
        // The two nonnegative complements sum to MAX_MONEY-1. Even the
        // wider 62-bit decomposition cannot wrap either scalar field.
        self.start.enable(region, base)?;
        let mut digits = [
            value_u64.saturating_sub(1),
            MAX_MONEY.saturating_sub(value_u64),
        ];
        let count = 61usize.div_ceil(BITS);
        for row in base..=base + count {
            if row < base + count {
                self.digit.enable(region, row)?;
            } else {
                self.end.enable(region, row)?;
            }
            for (i, n) in digits.iter_mut().enumerate() {
                layout::advice(region, self.state[i], row, F::from(*n))?;
                *n >>= BITS;
            }
        }
        let value = F::from(value_u64);
        layout::advice(region, self.state[2], base, value)
    }

    // Compact layout. A partial round has one quintic. Constrain its
    // output in a spare column before applying the next quintic, keeping
    // the selected gate at degree six. Each round keeps its own three keys.
    pub(crate) fn enable_pairs(&mut self, meta: &mut ConstraintSystem<F>) {
        let q = meta.selector();
        let extra = meta.fixed_column();
        self.pair = Some((q, extra));
        meta.create_gate("two width-three partial rounds", |m| {
            let enabled = m.query_selector(q);
            let pow5 = |a: Expression<F>| {
                let sq = a.clone() * a.clone();
                sq.clone() * sq * a
            };
            let mix = |x: &[Expression<F>; 3]| -> [Expression<F>; 3] {
                std::array::from_fn(|j| {
                    (0..3)
                        .map(|i| x[i].clone() * NODE.matrix[i][j])
                        .reduce(|a, b| a + b)
                        .unwrap()
                })
            };
            let mut first = [0, 1, 2].map(|i| {
                m.query_advice(self.state[i], Rotation::cur()) + layout::query(m, self.keys[i])
            });
            let tmp = m.query_advice(self.state[3], Rotation::cur());
            let mut constraints = vec![enabled.clone() * (pow5(first[0].clone()) - tmp.clone())];
            first[0] = tmp;
            let mut next = mix(&first);
            for (x, k) in next.iter_mut().zip([self.keys[3], self.keys[4], extra]) {
                *x = x.clone() + layout::query(m, k);
            }
            next[0] = pow5(next[0].clone());
            for (i, x) in mix(&next).into_iter().enumerate() {
                constraints
                    .push(enabled.clone() * (x - m.query_advice(self.state[i], Rotation::next())));
            }
            constraints
        });
    }

    pub(crate) fn hash(
        &self,
        region: &mut Region<'_, F>,
        offset: &mut usize,
        p: &Permutation,
        inputs: &[F],
    ) -> Result<(Vec<Cell>, Cell, F), Error> {
        let w = inputs.len() + 1;
        let mut state = vec![p.tag];
        state.extend_from_slice(inputs);
        let mut first = Vec::new();
        let rounds = p.half * 2 + p.partial;
        let mut r = 0;
        loop {
            let at = *offset;
            *offset += 1;
            let cells = state
                .iter()
                .enumerate()
                .map(|(i, v)| layout::advice(region, self.state[i], at, *v))
                .collect::<Result<Vec<_>, _>>()?;
            if r == 0 {
                region.constrain_constant(cells[0], p.tag)?;
                first = cells[1..].to_vec();
            }
            if r == rounds {
                return Ok((first, cells[1], state[1]));
            }
            let full = r < p.half || r >= p.half + p.partial;
            let pair = self
                .pair
                .filter(|_| w == 3 && !full && r + 1 < p.half + p.partial);
            if let Some((q, _)) = pair {
                q.enable(region, at)?;
            } else {
                self.rounds[usize::from(w == 5)][usize::from(full)].enable(region, at)?;
            }
            for step in 0..=usize::from(pair.is_some()) {
                for (i, v) in state.iter_mut().enumerate() {
                    let key = p.keys[r * w + i];
                    let col = self
                        .keys
                        .get(step * w + i)
                        .copied()
                        .unwrap_or_else(|| pair.unwrap().1);
                    layout::fixed(region, col, at, key)?;
                    *v += key;
                    if full || i == 0 {
                        *v *= v.square().square();
                    }
                }
                if pair.is_some() && step == 0 {
                    layout::advice(region, self.state[3], at, state[0])?;
                }
                state = (0..w)
                    .map(|j| (0..w).map(|i| p.matrix[i][j] * state[i]).sum())
                    .collect();
                r += 1;
            }
        }
    }
}

// A single prover who knows all openings may reuse the same columns across
// deposits. Each action has distinct rows and a distinct group of four inputs.
#[derive(Clone)]
pub struct Bundle<const BITS: usize>(pub Vec<Deposit<BITS>>);

impl<const BITS: usize> Circuit<F> for Bundle<BITS> {
    type Config = Config;
    type FloorPlanner = SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        Self(vec![Deposit::default(); self.0.len()])
    }

    fn configure(meta: &mut ConstraintSystem<F>) -> Config {
        // With one row per round the strengthened hashes exceed 2^8 rows.
        let mut cfg = Config::new::<BITS>(meta);
        cfg.enable_pairs(meta);
        cfg
    }

    fn synthesize(&self, cfg: Config, mut layouter: impl Layouter<F>) -> Result<(), Error> {
        let public = layouter.assign_region(
            || "Seldon v1 deposit",
            |mut region| {
                let mut public = Vec::new();
                let mut base = 0;
                for deposit in &self.0 {
                    let [secret, rho] =
                        cfg.nonzero_pair(&mut region, base, deposit.secret, deposit.rho)?;
                    let amount = cfg.amount::<BITS>(&mut region, base + 1, deposit.amount)?;
                    let value = F::from(deposit.amount);
                    let mut at = base + 61usize.div_ceil(BITS) + 2;
                    let (audit_in, audit, tracking) = cfg.hash(
                        &mut region,
                        &mut at,
                        &AUDIT,
                        &[scalar(domain()), deposit.secret],
                    )?;
                    layout::equal(&mut region, audit_in[1], secret)?;
                    let (owner_in, owner, owner_value) =
                        cfg.hash(&mut region, &mut at, &OWNER, &[scalar(domain()), tracking])?;
                    layout::equal(&mut region, owner_in[0], audit_in[0])?;
                    layout::equal(&mut region, owner_in[1], audit)?;
                    let (note_in, cm, cm_value) = cfg.hash(
                        &mut region,
                        &mut at,
                        &NOTE,
                        &[value, owner_value, deposit.rho, deposit.source],
                    )?;
                    layout::equal(&mut region, note_in[0], amount)?;
                    layout::equal(&mut region, note_in[1], owner)?;
                    layout::equal(&mut region, note_in[2], rho)?;
                    let (effect_in, effect, _) =
                        cfg.hash(&mut region, &mut at, &DELIVERY, &[cm_value, deposit.digest])?;
                    layout::equal(&mut region, effect_in[0], cm)?;
                    public.extend([owner_in[0], amount, note_in[3], effect]);
                    base = at;
                }
                Ok(public)
            },
        )?;
        for (i, cell) in public.into_iter().enumerate() {
            layout::expose(&mut layouter, cell, cfg.public, i)?;
        }
        Ok(())
    }
}
