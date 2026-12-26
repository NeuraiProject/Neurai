// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
// Seldon v1 protocol for the isolated Positronic network.
// Domain tags are protocol bytes. A new protocol version requires explicit
// compatibility checks for addresses, proofs and persisted wallet state.
mod circuit {
    pub(crate) use pasta_curves::vesta::Scalar as NoteField;
    use NoteField as F;
    #[cfg(feature = "public-network")]
    const NOTE_DOMAIN: &[u8] = b"Neurai/Seldon/XNA/v1";
    #[cfg(not(feature = "public-network"))]
    const NOTE_DOMAIN: &[u8] = b"Neurai/Seldon/lab/testnet/XNA/v1";
    include!("../core/src/notes.rs");

    pub(crate) fn payout_digest(id: &Id) -> F {
        payout(id)
    }
}
mod delivery {
    include!("../core/src/delivery.rs");
    pub(crate) mod address {
        use super::*;
        const PREFIX: &str = "xsel";
        const MAGIC: &[u8; 4] = b"SLA2";
        const WIDTH: usize = 4 + 32 + 1252 + 8;
        pub(crate) const ADDRESS_LEN: usize = PREFIX.len() + 2 * WIDTH;
        // A new address family separates Seldon from earlier lab recipients.
        // Keep this domain stable across compatible verifier updates.
        #[cfg(feature = "public-network")]
        const ADDRESS_DOMAIN: &[u8] = b"Neurai/Seldon/public/address/v1";
        #[cfg(not(feature = "public-network"))]
        const ADDRESS_DOMAIN: &[u8] = b"Neurai/Seldon/address/v1";
        const WALLET_DOMAIN: &[u8] = b"Neurai/Seldon/wallet/v1";
        include!("../ipa/src/address_codec.rs");
    }
}
mod proof {
    use crate::{circuit::*, delivery};
    use NoteField as F;
    include!("../core/src/transaction.rs");
    pub const MAX_BLOCK: usize = 1000;
    pub(crate) const STATE_MAGIC: &[u8; 4] = b"SLS1";
}
mod wire {
    use crate::{circuit::*, proof::Tx};
    use ff::PrimeField;
    use sha2::{Digest, Sha256};
    use NoteField as F;
    const MAX_ROW: usize = 9 + 4 * 32;
    include!("../core/src/header.rs");
}
#[path = "../ipa/src/deposit.rs"]
mod deposit;
mod layout;
#[path = "../ipa/src/spend.rs"]
mod spend;
#[path = "../core/src/state.rs"]
mod state;
mod spend_lab {
    use crate::{
        circuit::{delivery_hash, Action, Note, NoteField as Scalar, Output, Path, Relation},
        delivery::{Wallet, RECORD_SIZE},
        deposit::scalar,
        layout::F as Fr,
        proof::Tx,
        spend::Kind,
    };
    use ff::Field;
    use rand_core::OsRng;

    #[derive(Clone)]
    pub(crate) struct Sample {
        pub(crate) relation: Relation,
        pub(crate) tx: Tx,
    }
    include!("../ipa/src/requests.rs");

    pub fn inputs(kind: Kind, anchor: Scalar, tx: &Tx) -> Option<Vec<Fr>> {
        public(kind, anchor, tx)
    }
}
mod native;
mod native_flow {
    use crate::circuit::Id;
    use sha2::{Digest, Sha256};
    const INPUT_DOMAIN: &[u8] = b"Neurai/Seldon/XNA/input/v1";
    include!("../ipa/src/input_context.rs");
}
mod engine;
mod scenario;
