// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
// C8P1 protocol for the isolated Positronic network.
mod circuit {
    pub(crate) use pasta_curves::vesta::Scalar as NoteField;
    use NoteField as F;
    const NOTE_DOMAIN: &[u8] = b"Neurai/C8P2/lab/testnet/XNA/v1";
    include!("../core/src/notes.rs");

    pub(crate) fn payout_digest(id: &Id) -> F {
        payout(id)
    }
}
mod delivery {
    include!("../core/src/delivery.rs");
    pub(crate) mod address {
        use super::*;
        const PREFIX: &str = "xc8p2";
        const MAGIC: &[u8; 4] = b"P2A1";
        const WIDTH: usize = 4 + 32 + 1252 + 8;
        // v2 follows the strengthened note hash. An address issued under v1
        // carries an owner that no key can spend here, so it must not parse.
        const ADDRESS_DOMAIN: &[u8] = b"Neurai/C8P2/address/v2";
        const WALLET_DOMAIN: &[u8] = b"Neurai/C8P2/wallet/v1";
        include!("../ipa/src/address_codec.rs");
    }
}
mod proof {
    use crate::{circuit::*, delivery};
    use NoteField as F;
    include!("../core/src/transaction.rs");
    pub const MAX_BLOCK: usize = 1000;
    pub(crate) const STATE_MAGIC: &[u8; 4] = b"P2ST";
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
    const INPUT_DOMAIN: &[u8] = b"Neurai/C8P2/XNA/input";
    include!("../ipa/src/input_context.rs");
}
mod engine;
mod scenario;
