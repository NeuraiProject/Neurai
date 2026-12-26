// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
// The profile adapter supplies the proof engine and scheduling hooks.
use native::{Mode, Profile, MAX_FRAME, MAX_RESULT};
use std::sync::LazyLock;

struct Runtime {
    pool: Profile,
    threads: rayon::ThreadPool,
}

static RUNTIME: LazyLock<Option<Runtime>> = LazyLock::new(|| {
    let n = native::worker_count(std::thread::available_parallelism().map_or(1, |n| n.get()));
    let threads = rayon::ThreadPoolBuilder::new()
        .num_threads(n)
        .build()
        .ok()?;
    let pool = threads.install(Profile::new);
    Some(Runtime { pool, threads })
});

fn with_profile(key: &[u8], task: impl FnOnce(&Profile) -> i32 + Send) -> i32 {
    let Some(rt) = RUNTIME.as_ref() else {
        return -1;
    };
    if key != rt.pool.id.as_bytes() {
        return -1;
    }
    rt.threads.install(|| task(&rt.pool))
}

/// # Safety
/// Caller owns a readable, immutable key buffer throughout this call.
#[no_mangle]
pub unsafe extern "C" fn neurai_seldon_profile(key: *const u8, key_len: usize) -> i32 {
    if key.is_null() || key_len != 64 {
        return -1;
    }
    std::panic::catch_unwind(|| {
        with_profile(unsafe { std::slice::from_raw_parts(key, key_len) }, |_| 1)
    })
    .unwrap_or(-1)
}

/// # Safety
/// Both input buffers must remain readable and immutable. This is only
/// a fee-accounting prerequisite. It never advances the pool by itself.
#[no_mangle]
pub unsafe extern "C" fn neurai_seldon_payout(
    key: *const u8,
    key_len: usize,
    body: *const u8,
    len: usize,
    bound: u8,
) -> i32 {
    if key.is_null() || key_len != 64 || body.is_null() || len != native::withdrawal_size() + 32 || bound != 1 {
        return 0;
    }
    std::panic::catch_unwind(|| {
        let keys = unsafe { std::slice::from_raw_parts(key, key_len) };
        let bytes = unsafe { std::slice::from_raw_parts(body, len) };
        with_profile(keys, |pool| {
            i32::from(native::parse(bytes).is_some_and(|tx| {
                matches!(tx.action, Action::Withdrawal { .. }) && pool.verify(&tx)
            }))
        })
    })
    .unwrap_or(-1)
}

/// # Safety
/// Inputs must be readable and immutable. The output must be writable and
/// disjoint for capacity bytes. Positive lengths are the only success case.
#[no_mangle]
pub unsafe extern "C" fn neurai_seldon_advance(
    key: *const u8,
    key_len: usize,
    parent: *const u8,
    parent_len: usize,
    frame: *const u8,
    len: usize,
    out: *mut u8,
    capacity: usize,
    mode: u8,
    bound: u8,
) -> i32 {
    if key.is_null()
        || key_len != 64
        || bound != 1
        || (parent_len != 0 && (parent.is_null() || parent_len != state::checkpoint::SIZE))
        || frame.is_null()
        || !(2..=MAX_FRAME).contains(&len)
        || out.is_null()
        || capacity > MAX_RESULT
    {
        return -1;
    }
    let mode = match mode {
        0 => Mode::Block,
        1 => Mode::Full,
        2 => Mode::Headers,
        _ => return -1,
    };
    std::panic::catch_unwind(|| {
        let keys = unsafe { std::slice::from_raw_parts(key, key_len) };
        let base = if parent_len == 0 {
            &[][..]
        } else {
            unsafe { std::slice::from_raw_parts(parent, parent_len) }
        };
        let data = unsafe { std::slice::from_raw_parts(frame, len) };
        let _block = (mode == Mode::Block && data[..2] != [0, 0]).then(block_lease);
        let mut result = None;
        let status = with_profile(keys, |pool| {
            match native::advance(pool, base, data, mode, capacity) {
                Ok(bytes) => {
                    let n = bytes.len() as i32;
                    result = Some(bytes);
                    n
                }
                Err(code) => code,
            }
        });
        if let Some(bytes) = result {
            unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), out, bytes.len()) };
        }
        status
    })
    .unwrap_or(-1)
}

/// Derive a public recipient in the experimental wallet build. The caller
/// keeps the seed in a secure buffer. Never return private material.
///
/// # Safety
/// All input pointers identify immutable byte slices of the stated lengths.
/// The output is writable for exactly capacity bytes and disjoint from them.
#[no_mangle]
pub unsafe extern "C" fn neurai_seldon_address(
    profile: *const u8,
    profile_len: usize,
    network: *const u8,
    network_len: usize,
    seed: *const u8,
    seed_len: usize,
    index: u32,
    out: *mut u8,
    capacity: usize,
) -> i32 {
    if profile.is_null()
        || profile_len != 64
        || network.is_null()
        || network_len != 36
        || seed.is_null()
        || seed_len != 64
        || out.is_null()
        || capacity != delivery::address::ADDRESS_LEN
    {
        return -1;
    }
    std::panic::catch_unwind(|| {
        let Some(runtime) = RUNTIME.as_ref() else {
            return -1;
        };
        let key = unsafe { std::slice::from_raw_parts(profile, profile_len) };
        if key != runtime.pool.id.as_bytes() {
            return -1;
        }
        let genesis = unsafe { &*network.cast::<[u8; 32]>() };
        let seed = unsafe { &*seed.cast::<[u8; 64]>() };
        let scope = delivery::address::Scope::for_genesis(genesis);
        let text = scope.encode(&scope.bip39_account(seed, index).recipient());
        if text.len() != capacity {
            return -1;
        }
        unsafe {
            std::ptr::copy_nonoverlapping(text.as_ptr(), out, capacity);
        }
        1
    })
    .unwrap_or(-1)
}

/// Validate a private recipient without opening or scanning a wallet.
///
/// # Safety
/// The caller provides a readable 32-byte genesis hash and len address bytes.
#[no_mangle]
pub unsafe extern "C" fn neurai_seldon_valid_address(
    genesis: *const u8,
    address: *const u8,
    len: usize,
) -> i32 {
    if genesis.is_null() || address.is_null() || len != delivery::address::ADDRESS_LEN {
        return 0;
    }
    std::panic::catch_unwind(|| {
        let genesis = unsafe { &*genesis.cast::<[u8; 32]>() };
        let bytes = unsafe { std::slice::from_raw_parts(address, len) };
        let scope = delivery::address::Scope::for_genesis(genesis);
        let recipient = std::str::from_utf8(bytes).ok().and_then(|s| scope.parse(s));
        i32::from(recipient.is_some())
    })
    .unwrap_or(0)
}

pub struct WalletScan {
    state: wallet::Session,
    result: zeroize::Zeroizing<Vec<u8>>,
}

// One owner per RPC. The C++ RAII wrapper passes the opaque handle back
// unchanged and releases it on every exit path.
#[repr(C)]
pub struct WalletCall {
    scan: *mut WalletScan,
    input: *const u8,
    size: usize,
    output: *const u8,
    length: usize,
    first: u32,
    second: u32,
}

/// # Safety
/// call is exclusive, input remains readable for size bytes and is
/// disjoint from the handle. Output is borrowed until the next call.
#[no_mangle]
pub unsafe extern "C" fn neurai_seldon_wallet(call: *mut WalletCall, op: u32) -> i32 {
    if call.is_null() {
        return -1;
    }
    let call = unsafe { &mut *call };
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let input = if call.size == 0 {
            &[][..]
        } else if call.input.is_null() || call.size > wallet_input_limit(op) {
            return None;
        } else {
            unsafe { std::slice::from_raw_parts(call.input, call.size) }
        };
        call.output = std::ptr::null();
        call.length = 0;
        if op == 0 {
            let (scope, seed) = input.split_at_checked(68)?;
            if !call.scan.is_null() || hex::encode(&scope[36..]) != RUNTIME.as_ref()?.pool.id {
                return None;
            }
            call.scan = Box::into_raw(Box::new(WalletScan {
                state: wallet::Session::new(
                    scope.try_into().ok()?,
                    seed.try_into().ok()?,
                    call.first,
                )?,
                result: Default::default(),
            }));
            return Some(());
        }
        if op == 1 {
            if !call.scan.is_null() {
                unsafe {
                    drop(Box::from_raw(call.scan));
                }
                call.scan = std::ptr::null_mut();
            }
            return Some(());
        }
        let scan = unsafe { call.scan.as_mut()? };
        let state = &mut scan.state;
        let result = match op {
            2 => {
                state.restore(input, call.first == 1)?;
                return Some(());
            }
            3 => {
                let (parent, checkpoint) = input.split_at_checked(32)?;
                return state.start(parent.try_into().ok()?, checkpoint, call.first == 1);
            }
            4 | 5 => return state.page(input, op == 5),
            6 => state.finish(input.try_into().ok()?, call.first)?,
            7 => state.summary(call.first, call.second)?.into_bytes(),
            8 => state.list(call.first, call.second)?.into_bytes(),
            9 => {
                let (op, account) = (call.first, call.second);
                let _send = sender_lease();
                RUNTIME
                    .as_ref()?
                    .threads
                    .install(|| state.prove(input, op, account))?
            }
            _ => wallet_extension(state, op, input, call.first)?,
        };
        scan.result = zeroize::Zeroizing::new(result);
        call.output = scan.result.as_ptr();
        call.length = scan.result.len();
        Some(())
    }))
    .map_or(-1, |out| i32::from(out.is_some()))
}
