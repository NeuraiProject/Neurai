// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
// Read-only operations on already validated, confirmed Seldon actions.
use crate::{
    circuit::{tracked_nullifier, Id},
    delivery::{
        address::{Scope, ADDRESS_LEN},
        sent_payment, verify_payment, ViewKey,
    },
    native::carrier,
};
use ff::PrimeField;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const INCOMING: usize = 1 + 68 + 96 + 8;
const FULL: usize = INCOMING + 32;

fn read_key<'a>(
    scope: &[u8; 68],
    input: &'a [u8],
) -> Option<(ViewKey, Option<crate::circuit::NoteField>, &'a [u8])> {
    let len = match input.first()? {
        1 => INCOMING,
        2 => FULL,
        _ => return None,
    };
    let (key, tail) = input.split_at_checked(len)?;
    if &key[1..69] != scope || Sha256::digest(&key[..len - 8])[..8] != key[len - 8..] {
        return None;
    }
    let (view, tracking) = ViewKey::from_read_key(&key[69..len - 8])?;
    Some((view, tracking, tail))
}

fn execute(op: u32, scope: &[u8; 68], input: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let addresses = Scope::for_genesis(scope.first_chunk()?);
    let mut out = Zeroizing::new(Vec::with_capacity(4096));
    match op {
        0 | 1 => {
            let (seed, index) = input.split_at_checked(64)?;
            let account = u32::from_le_bytes(index.try_into().ok()?);
            if account >= 64 {
                return None;
            }
            let wallet = addresses.bip39_account(seed.try_into().ok()?, account);
            out.push((op + 1) as u8);
            out.extend_from_slice(scope);
            out.extend_from_slice(&wallet.export_read_key(op == 1)?);
            let sum = Sha256::digest(&out[..]);
            out.extend_from_slice(&sum[..8]);
        }
        2 => {
            let (view, _, tail) = read_key(scope, input)?;
            if !tail.is_empty() {
                return None;
            }
            out.extend_from_slice(addresses.encode(&view.recipient()).as_bytes());
        }
        3 | 4 => {
            let (view, tracking, row) = read_key(scope, input)?;
            let tx = carrier(row)?;
            if op == 4 {
                let (to, amount, coins) = sent_payment(tracking?, &tx)?;
                out.extend_from_slice(&amount.to_le_bytes());
                out.extend_from_slice(addresses.encode(&to).as_bytes());
                out.extend_from_slice(&*coins);
                return Some(out);
            }
            // Only confirmed receipts and spend identifiers cross the boundary.
            // Neither the note randomness nor the payment opening is reported.
            out.push(0);
            for (slot, cm) in tx.action.commitments().enumerate() {
                if let Some((amount, _)) = view.open_at(tx.action, tx.amount, &tx.record, slot) {
                    out[0] += 1;
                    out.push(slot as u8);
                    out.extend_from_slice(&amount.to_le_bytes());
                    let nf = tracking
                        .map(|k| tracked_nullifier(k, cm).to_repr())
                        .unwrap_or_default();
                    out.extend_from_slice(&nf);
                }
            }
            if let Some((to, amount, _)) = tracking.and_then(|k| sent_payment(k, &tx)) {
                out.extend_from_slice(&amount.to_le_bytes());
                out.extend_from_slice(addresses.encode(&to).as_bytes());
            }
        }
        5 => {
            let (address, tail) = input.split_at_checked(ADDRESS_LEN)?;
            let (coins, row) = tail.split_at_checked(32)?;
            let to = addresses.parse(std::str::from_utf8(address).ok()?)?;
            let revealed = verify_payment(&to, <&Id>::try_from(coins).ok()?, &carrier(row)?)?;
            out.extend_from_slice(&revealed.to_le_bytes());
        }
        _ => return None,
    }
    Some(out)
}

/// # Safety
/// Caller provides a 68-byte network/height/profile scope, readable input
/// and a disjoint writable output buffer. No pointers survive the call.
#[no_mangle]
pub unsafe extern "C" fn neurai_seldon_disclose(
    op: u32,
    scope: *const u8,
    input: *const u8,
    len: usize,
    output: *mut u8,
    capacity: usize,
) -> i32 {
    if scope.is_null() || input.is_null() || output.is_null() || len > 16384 || capacity > 4096 {
        return -1;
    }
    std::panic::catch_unwind(|| {
        let scope = unsafe { &*scope.cast::<[u8; 68]>() };
        let input = unsafe { std::slice::from_raw_parts(input, len) };
        let Some(result) = execute(op, scope, input) else {
            return 0;
        };
        if result.len() > capacity {
            return -1;
        }
        unsafe {
            std::ptr::copy_nonoverlapping(result.as_ptr(), output, result.len());
        }
        result.len() as i32
    })
    .unwrap_or(-1)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn read_key_scope_and_authority() {
        let scope = [7u8; 68];
        let mut seed = [0u8; 68];
        seed[..64].fill(42);
        let incoming = execute(0, &scope, &seed).unwrap();
        let full = execute(1, &scope, &seed).unwrap();
        assert_eq!(incoming.len(), INCOMING);
        assert_eq!(full.len(), FULL);
        let address = execute(2, &scope, &incoming).unwrap();
        assert_eq!(address.len(), ADDRESS_LEN);
        assert!(address.starts_with(b"xsel534c4131"));
        assert_eq!(address, execute(2, &scope, &full).unwrap());
        assert!(read_key(&scope, &incoming).unwrap().1.is_none());
        assert!(read_key(&scope, &full).unwrap().1.is_some());
        for pos in [0, 32, 36] {
            let mut other = scope;
            other[pos] ^= 1;
            assert!(execute(2, &other, &full).is_none());
        }
        let mut wrong = full.clone();
        wrong[165] ^= 1;
        let sum = Sha256::digest(&wrong[..FULL - 8]);
        wrong[FULL - 8..].copy_from_slice(&sum[..8]);
        assert!(execute(2, &scope, &wrong).is_none());
    }

    #[test]
    fn disclosure_uses_only_one_payment() {
        use crate::{
            circuit::{commitment, tracking_key, Action, NoteField as F},
            proof::Tx,
        };
        let scope = Scope::for_genesis(&[1; 32]);
        let payer = scope.bip39_account(&[3; 64], 0);
        let receiver = scope.bip39_account(&[4; 64], 0);
        let to = receiver.recipient();
        let nf = F::from(38);
        let rho = F::from(92);
        let cm = commitment(to.owner, rho, nf, 100);
        let (mut record, sent) = payer.seal_payment(&to, nf, 100, rho);
        record.extend_from_slice(&sent);
        let mut tx = Tx {
            action: Action::Transfer {
                root: F::from(1),
                nf,
                cm,
            },
            amount: 0,
            record,
            context: None,
            proof: vec![],
        };
        let tracking = ViewKey::from_read_key(&payer.export_read_key(true).unwrap())
            .unwrap()
            .1
            .unwrap();
        let (_, amount, coins) = sent_payment(tracking, &tx).unwrap();
        assert_eq!(amount, 100);
        assert!(verify_payment(&payer.recipient(), &coins, &tx).is_none());
        assert_eq!(verify_payment(&to, &coins, &tx), Some(amount));
        let note = receiver.receive(tx.action, 0, &tx.record).unwrap();
        assert_eq!(note.nf(), tracked_nullifier(tracking_key(note.secret), cm));
        assert!(sent_payment(tracking_key(note.secret), &tx).is_none());
        *tx.record.last_mut().unwrap() ^= 1;
        assert!(sent_payment(tracking, &tx).is_none());
        assert!(receiver.receive(tx.action, 0, &tx.record).is_some());
        tx.record[55] ^= 1;
        assert!(verify_payment(&to, &coins, &tx).is_none());
        assert!(receiver.receive(tx.action, 0, &tx.record).is_none());
    }

    #[test]
    fn audit_profile_matches_release() {
        let id = crate::native::Profile::new().id;
        #[cfg(feature = "public-network")]
        let manifest = include_str!("../core/native/ipa_profile.h");
        #[cfg(not(feature = "public-network"))]
        let manifest = include_str!("../README.md");
        assert!(manifest.contains(&id), "{}", id);
    }
}
