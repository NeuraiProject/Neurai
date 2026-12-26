// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
// Public and isolated adapters have distinct link symbols and verifier domains.
include!("../src/protocol.rs");

mod disclosure;
#[path = "../src/priority.rs"]
mod scheduler;

use circuit::Action;
use scheduler::{Lease, Scheduler};
use std::sync::{Mutex, MutexGuard};

// Local storage budgets only. Large trees require segmented witnesses.
const MAX_NOTES: usize = 150_000;
const MAX_PATH_LEAVES: u64 = 1_000_000;
const LEGACY_PATH_LEAVES: u64 = 200_000;

#[cfg(feature = "public-network")]
#[no_mangle]
pub extern "C" fn neurai_seldon_public_network() -> i32 {
    3
}

#[cfg(not(feature = "public-network"))]
#[no_mangle]
pub extern "C" fn neurai_seldon_isolated_testnet() -> i32 {
    5
}

fn wallet_input_limit(op: u32) -> usize {
    match op {
        2 => 72 + 189 * MAX_NOTES,  // whole journal
        20 => 28 + 189 * MAX_NOTES, // one receipt page
        45 => 1 + 2 * 32,           // original kind and one or two nullifiers
        12 => {
            // Checkpoint, manifest and ordered encrypted segments. No
            // individual wallet database record holds the complete tree.
            let leaves = MAX_PATH_LEAVES as usize;
            state::checkpoint::SIZE
                + 36
                + 60 * leaves.div_ceil(256)
                + owner_scale::Paths::encoded_len(leaves)
        }
        _ => 20_000_000,
    }
}

mod owner_scale {
    use crate::{
        circuit::{node, NoteField as Scalar, Path, DEPTH},
        state::EMPTY,
    };
    include!("../ipa/src/paths.rs");
    include!("subtrees.rs");
}

mod wallet {
    include!("../ipa/native/wallet.rs");
    include!("witness.rs");
    include!("segments.rs");
    include!("journal.rs");
    include!("archive.rs");
    #[cfg(test)]
    include!("discovery.rs");
}

type WalletExtension = wallet::Extension;

fn wallet_extension(
    state: &mut wallet::Session,
    op: u32,
    input: &[u8],
    first: u32,
) -> Option<Vec<u8>> {
    match op {
        10 => state.load_paths(input),
        11 => state.save_paths(input, first == 1),
        12 => state.load_segments(input, (first == 1).then_some(&wallet::DEPOSIT_EDGES)),
        13 if first == 1 => state.save_deposit_segments(&wallet::DEPOSIT_EDGES),
        13 => state.save_segments(),
        14 => state.read_cursor(input),
        15 => state.resume_journal(first == 1),
        16 => state.write_cursor(input),
        17 => state.finish_segmented(input, first),
        18 => state.read_directory(input, first == 1),
        19 => state.plan_receipts(input, first),
        20 => state.load_receipts(input, first),
        21 => state.stage_changes(input, first == 1),
        22 => state.commit_changes(),
        23 => state.save_receipts(input, first),
        24 => state.seal_receipts(input, first),
        25 => state.receipt_summary(input, first),
        26 => state.plan_remainder(input, first),
        27 => state.receipt_inventory(),
        28 => state.segment_inventory(input),
        29 => state.begin_edge(input, &wallet::DEPOSIT_EDGES),
        30 => state.check_edge_record(input, first),
        31 => state.check_edge_batch(input, first),
        32 if input.is_empty() => state.defer_edges(),
        33 if input.is_empty() => state.publish_edge(&wallet::DEPOSIT_EDGES),
        37 => state.begin_paths(input, first, false),
        38 => state.path_block(input),
        39 if input.is_empty() => state.finish_paths(),
        40 => state.begin_paths(input, first, true),
        45 => state.pin_payment(input),
        _ => None,
    }
}

mod signing {
    use crate::{
        circuit::{Id, Note},
        delivery::Wallet,
        proof::Tx,
        scenario::{bound_deposit, Sample},
        spend::Kind,
        RUNTIME,
    };

    pub const JOURNAL_DOMAIN: &[u8] = b"Neurai/Seldon/journal/v1";

    fn prove(sample: &Sample) -> Tx {
        // The FFI initializes the shared runtime before opening a session.
        RUNTIME.as_ref().unwrap().pool.engine.prove(sample)
    }

    pub fn deposit(payer: &Wallet, funding: Id, amount: u64, ctx: Id) -> (Note, Tx) {
        let sample = bound_deposit(payer, funding, amount, ctx);
        (sample.relation.note, prove(&sample))
    }

    pub fn spend(_: Kind, sample: &Sample) -> Tx {
        prove(sample)
    }
}

// One FIFO sender and a whole-block lease. The daemon calls block
// validation serially under cs_main. Also serialize direct FFI callers,
// without taking this lock for admission, fee checks or local proofs.
static PRIORITY: LazyLock<Scheduler> = LazyLock::new(Scheduler::default);
static BLOCK: Mutex<()> = Mutex::new(());

struct Block {
    // Drop the receive lease before the next block may enter.
    _lease: Lease<'static>,
    _serial: MutexGuard<'static, ()>,
}

fn block_lease() -> Block {
    let serial = BLOCK.lock().unwrap_or_else(|e| e.into_inner());
    Block {
        _lease: PRIORITY.receiver(),
        _serial: serial,
    }
}

fn sender_lease() -> Lease<'static> {
    PRIORITY.sender()
}

include!("../ipa/native/ffi.rs");

/// Recheck the global mempool after a tip change. The normal advance ABI
/// cannot request proof reuse, even with an unknown mode value.
///
/// # Safety
/// All inputs are immutable for the call. Output and hit count must be
/// writable and disjoint from each other and all input buffers.
#[no_mangle]
pub unsafe extern "C" fn neurai_seldon_recheck(
    key: *const u8,
    key_len: usize,
    parent: *const u8,
    parent_len: usize,
    frame: *const u8,
    len: usize,
    out: *mut u8,
    capacity: usize,
    reused: *mut u32,
) -> i32 {
    if key.is_null()
        || key_len != 64
        || (parent_len != 0 && (parent.is_null() || parent_len != state::checkpoint::SIZE))
        || frame.is_null()
        || !(2..=MAX_FRAME).contains(&len)
        || out.is_null()
        || capacity > MAX_RESULT
        || reused.is_null()
    {
        return -1;
    }
    std::panic::catch_unwind(|| {
        let keys = unsafe { std::slice::from_raw_parts(key, key_len) };
        let base = if parent_len == 0 {
            &[][..]
        } else {
            unsafe { std::slice::from_raw_parts(parent, parent_len) }
        };
        let data = unsafe { std::slice::from_raw_parts(frame, len) };
        if data[..2] == [0, 0] {
            return 0;
        }
        // Take both locks outside Rayon, in the same order on every call.
        static PREVIOUS: LazyLock<Mutex<native::recheck::Deposits>> =
            LazyLock::new(Default::default);
        let _block = block_lease();
        let mut guard = PREVIOUS.lock().unwrap_or_else(|e| e.into_inner());
        let previous = &mut *guard;
        let mut result = None;
        let status = with_profile(keys, |pool| {
            match previous.check(pool, base, data, capacity) {
                Ok((bytes, hits)) => {
                    let n = bytes.len() as i32;
                    result = Some((bytes, hits));
                    n
                }
                Err(code) => code,
            }
        });
        if let Some((bytes, hits)) = result {
            unsafe {
                std::ptr::copy_nonoverlapping(bytes.as_ptr(), out, bytes.len());
                *reused = hits as u32;
            }
        }
        status
    })
    .unwrap_or(-1)
}
