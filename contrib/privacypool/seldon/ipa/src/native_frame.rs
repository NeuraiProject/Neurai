// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
// Seldon v1 bounded state transition and canonical identifier order.
use ff::PrimeField;
use rayon::prelude::*;
pub const LIMIT: usize = 256;
pub const MAX_FRAME: usize = 2 + LIMIT * (2 + MAX_ROW + 32);
pub const MAX_RESULT: usize = SIZE + LIMIT * 3 * 33;
const WINDOW: usize = 4;

pub fn worker_count(available: usize) -> usize {
    available.clamp(1, WINDOW)
}

#[derive(Clone, Copy)]
struct Shape {
    fields: usize,
    proof: usize,
    record_bytes: usize,
    ids: usize,
    units: usize,
}
impl Shape {
    fn new(tag: u8) -> Option<Self> {
        let (ids, units) = match tag {
            1 => (2, 1),
            2 => (2, 5),
            3 => (1, 5),
            4 => (3, 5),
            5 => (3, 9),
            _ => return None,
        };
        let (fields, proof, outputs) = row_layout(tag);
        Some(Self {
            fields,
            proof,
            record_bytes: outputs * RECORD_SIZE
                + if matches!(tag, 2 | 4 | 5) {
                    crate::delivery::SENT_SIZE
                } else {
                    0
                },
            ids,
            units,
        })
    }
    fn header(self) -> usize {
        9 + 32 * self.fields
    }
    fn full(self) -> usize {
        self.header() + self.proof + self.record_bytes + 32
    }
}
pub fn withdrawal_size() -> usize {
    Shape::new(3).unwrap().full() - 32
}
fn proof_size(action: Action) -> usize {
    Shape::new(action.tag()).unwrap().proof
}

fn header(bytes: &[u8]) -> Option<(Action, u64)> {
    let (a, v, tail) = Tx::header(bytes)?;
    (tail.is_empty() && a.valid_amount(v)).then_some((a, v))
}

pub fn parse(row: &[u8]) -> Option<Tx> {
    let (body, ctx) = row.split_at_checked(row.len().checked_sub(32)?)?;
    let mut tx = carrier(body)?;
    tx.context = Some(ctx.try_into().ok()?);
    Some(tx)
}

// Wallet scanning reads the original carrier from a verified block. The
// input descriptor is supplied only by the verifier's coins view.
pub(crate) fn carrier(row: &[u8]) -> Option<Tx> {
    let s = Shape::new(*row.first()?)?;
    if row.len() != s.full() - 32 {
        return None;
    }
    let (action, amount) = header(&row[..s.header()])?;
    let (proof, record) = row[s.header()..].split_at(s.proof);
    let tx = Tx {
        action,
        amount,
        context: None,
        proof: proof.to_vec(),
        record: record.to_vec(),
    };
    tx.valid_record().then_some(tx)
}

impl Profile {
    pub fn apply(&self, state: &mut State, rows: &[Tx]) -> bool {
        state
            .replay_sized(rows, proof_size, |frame| {
                // No randomized aggregation. Once a window fails, no new work
                // is scheduled and replay_sized publishes nothing.
                frame
                    .chunks(WINDOW)
                    .all(|group| group.par_iter().all(|tx| self.verify(tx)))
            })
            .is_ok()
    }
}

fn word(data: &mut &[u8]) -> Option<usize> {
    let (a, b) = data.split_at_checked(2)?;
    *data = b;
    Some(u16::from_le_bytes(a.try_into().ok()?) as usize)
}
fn take<'a>(data: &mut &'a [u8]) -> Option<&'a [u8]> {
    let len = word(data)?;
    let (a, b) = data.split_at_checked(len)?;
    *data = b;
    Some(a)
}
#[derive(Clone, Copy, PartialEq)]
pub enum Mode {
    Block,
    Full,
    Headers,
}

// No allocation or curve work until the entire frame passes. Pending headers
// consume exactly the same budget as full proofs, including cache hits.
fn measure(mut data: &[u8], mode: Mode) -> Option<usize> {
    let n = word(&mut data)?;
    if n > LIMIT || (n == 0 && mode != Mode::Block) {
        return None;
    }
    let mut result = SIZE;
    let mut work = 0;
    for i in 0..n {
        let row = take(&mut data)?;
        let s = Shape::new(*row.first()?)?;
        work += s.units;
        let expected = if i != 0 && mode == Mode::Headers {
            s.header() + 8
        } else {
            s.full()
        };
        if work > LIMIT || row.len() != expected {
            return None;
        }
        if i == 0 || mode == Mode::Block {
            result += 33 * s.ids;
        }
    }
    data.is_empty().then_some(result)
}

// -1 is a local failure, 0 an invalid candidate. The fixed checkpoint does
// not include spent history. C++ must match and publish the returned IDs.
pub fn advance(
    pool: &Profile,
    parent: &[u8],
    data: &[u8],
    mode: Mode,
    capacity: usize,
) -> Result<Vec<u8>, i32> {
    transition(parent, data, mode, capacity, |state, rows| {
        pool.apply(state, rows)
    })
}

// Keep parsing, work limits, checkpoint construction and identifier order
// identical for the full verifier and the Seldon v1 mempool-only recheck.
fn transition(
    parent: &[u8],
    mut data: &[u8],
    mode: Mode,
    capacity: usize,
    apply: impl FnOnce(&mut State, &[Tx]) -> bool,
) -> Result<Vec<u8>, i32> {
    let size = measure(data, mode).ok_or(0)?;
    if size > capacity {
        return Err(-1);
    }
    let mut state = if parent.is_empty() {
        State::new(Default::default())
    } else {
        State::from_checkpoint(parent).ok_or(-1)?
    };
    let n = word(&mut data).ok_or(0)?;
    let mut rows = Vec::with_capacity(n);
    let mut effects = Vec::with_capacity(n);
    for i in 0..n {
        let bytes = take(&mut data).ok_or(0)?;
        if mode == Mode::Headers && i != 0 {
            let (body, tail) = bytes
                .split_at_checked(bytes.len().checked_sub(8).ok_or(0)?)
                .ok_or(0)?;
            let (action, amount) = header(body).ok_or(0)?;
            let fee = u64::from_le_bytes(tail.try_into().map_err(|_| 0)?);
            if matches!(action, Action::Deposit { .. }) {
                if fee != 0 {
                    return Err(0);
                }
            } else if !crate::state::valid_spend_fee(fee) {
                return Err(0);
            }
            effects.push((action, amount, fee));
        } else {
            let tx = parse(bytes).ok_or(0)?;
            effects.push((tx.action, tx.amount, tx.pool_fee()));
            if mode == Mode::Block || i == 0 {
                rows.push(tx);
            }
        }
    }
    if mode != Mode::Block {
        state.pending_effects(effects.into_iter()).map_err(|_| 0)?;
    }
    if !apply(&mut state, &rows) {
        return Err(0);
    }
    let mut result = state.checkpoint();
    for row in rows {
        if let Action::Deposit { funding, .. } = row.action {
            result.push(1);
            result.extend(funding);
        }
        for nf in row.action.nullifiers() {
            result.push(2);
            result.extend(nf.to_repr());
        }
        for cm in row.action.commitments() {
            result.push(3);
            result.extend(cm.to_repr());
        }
    }
    if result.len() != size {
        return Err(-1);
    }
    Ok(result)
}
