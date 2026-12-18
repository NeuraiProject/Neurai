// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
// Each action has its own key. The three k=11 actions share immutable
// parameters. Prepare on demand so deposit-only users never pay for joins.
use crate::{
    circuit::{Action, NoteField},
    deposit::{scalar, Bundle, Deposit},
    layout::{halo, F},
    proof::Tx,
    scenario::{Operation, Sample},
    spend::Spend,
    spend_lab,
};
use ff::Field;
use halo::{
    pasta::vesta::Affine,
    plonk::{
        create_proof, keygen_pk, keygen_vk, verify_proof, Circuit, ProvingKey, SingleVerifier,
        VerifyingKey,
    },
    poly::commitment::Params,
    transcript::{Blake2bRead, Blake2bWrite, Challenge255},
};
use std::sync::OnceLock;

type Basis = Params<Affine>;
type Key = ProvingKey<Affine>;
type Challenge = Challenge255<Affine>;

// A domain owns the public basis and its matching keys. The three k=11
// actions share tables, but each has a different statement and key.
struct Domain {
    k: u32,
    basis: OnceLock<Basis>,
    commitments: OnceLock<()>,
    verifier: [OnceLock<VerifyingKey<Affine>>; 5],
}

impl Domain {
    fn new(k: u32) -> Self {
        Self {
            k,
            basis: OnceLock::new(),
            commitments: OnceLock::new(),
            verifier: Default::default(),
        }
    }

    fn params(&self) -> &Basis {
        self.basis.get_or_init(|| {
            let params = Basis::new(self.k);
            assert!(params.prepare_zero_checks());
            params
        })
    }

    fn verifier(&self, op: Operation) -> &VerifyingKey<Affine> {
        self.verifier[op.index()].get_or_init(|| {
            let params = self.params();
            match op.kind() {
                None => keygen_vk(params, &Bundle(vec![Deposit::<2>::default()])),
                Some(kind) => keygen_vk(params, &Spend::<true>::blank(kind)),
            }
            .unwrap()
        })
    }

    fn generate(&self, op: Operation) -> Key {
        let params = self.params();
        // The verification path never allocates the second table or the
        // extended polynomials used by the wallet. Promotion is one-way.
        self.commitments.get_or_init(|| {
            assert!(params.prepare_commitments());
        });
        let vk = self.verifier(op).clone();
        match op.kind() {
            None => keygen_pk(params, vk, &Bundle(vec![Deposit::<2>::default()])),
            Some(kind) => keygen_pk(params, vk, &Spend::<true>::blank(kind)),
        }
        .unwrap()
    }
}

#[derive(Default)]
struct Cache {
    domains: [OnceLock<Domain>; 3],
    keys: [OnceLock<Key>; 5],
}

pub struct Engine {
    cache: Cache,
}

impl Engine {
    pub fn new() -> Self {
        Self {
            cache: Cache::default(),
        }
    }

    fn domain(&self, op: Operation) -> &Domain {
        let k = op.kind().map_or(8, |kind| kind.k(true));
        let slot = match k {
            8 => 0,
            11 => 1,
            12 => 2,
            _ => unreachable!(),
        };
        self.cache.domains[slot].get_or_init(|| Domain::new(k))
    }

    // Commit to each locally generated verifier in action order using
    // Halo2's own transcript representation. No external key input.
    pub fn profile(&self) -> String {
        use field14::PrimeField;
        use halo::transcript::Transcript;
        use sha2::{Digest, Sha256};
        #[cfg(feature = "public-network")]
        let network = b"Neurai/Seldon/IPA/v1";
        #[cfg(not(feature = "public-network"))]
        let network = b"Neurai/Seldon/testnet-lab/IPA/v1";
        let mut hash = Sha256::new().chain_update(network);
        for op in crate::scenario::OPS {
            let mut writer = Blake2bWrite::<_, _, Challenge>::init(Vec::new());
            self.domain(op).verifier(op).hash_into(&mut writer).unwrap();
            hash.update(writer.squeeze_challenge_scalar::<()>().to_repr());
        }
        hex::encode(hash.finalize())
    }

    pub fn prove(&self, sample: &Sample) -> Tx {
        let mut tx = sample.tx.clone();
        let op = Operation::of(tx.action);
        let domain = self.domain(op);
        let params = domain.params();
        let key = self.cache.keys[op.index()].get_or_init(|| domain.generate(op));
        let inputs: Vec<_> = tx.inputs().into_iter().map(scalar).collect();
        tx.proof = if op == Operation::Deposit {
            let d = Deposit::<2>::new(sample.relation.note, sample.relation.record_hash);
            prove(params, key, Bundle(vec![d]), &inputs)
        } else {
            prove(params, key, Spend::<true>(sample.relation.clone()), &inputs)
        };
        tx
    }

    pub fn verify(&self, tx: &Tx) -> bool {
        self.check(crate::scenario::anchor(tx.action), tx)
    }

    pub fn check(&self, anchor: NoteField, tx: &Tx) -> bool {
        let op = Operation::of(tx.action);
        if tx.proof.len() != sizes(op).1 {
            return false;
        }
        let inputs = if let Some(kind) = op.kind() {
            let Some(values) = spend_lab::inputs(kind, anchor, tx) else {
                return false;
            };
            values
        } else {
            if tx.context.is_none()
                || !tx.valid_amount()
                || !tx.valid_record()
                || matches!(tx.action, Action::Deposit{cm,..} if cm == NoteField::ZERO)
            {
                return false;
            }
            tx.inputs().into_iter().map(scalar).collect()
        };
        let domain = self.domain(op);
        let params = domain.params();
        let mut rest = tx.proof.as_slice();
        let mut reader = Blake2bRead::<_, _, Challenge>::init(&mut rest);
        verify_proof(
            params,
            domain.verifier(op),
            SingleVerifier::new(params),
            &[&[&inputs]],
            &mut reader,
        )
        .is_ok()
            && rest.is_empty()
    }
}

fn prove<C: Circuit<F> + Sync>(params: &Basis, key: &Key, circuit: C, inputs: &[F]) -> Vec<u8>
where
    C::Config: Send,
{
    let mut writer = Blake2bWrite::<_, _, Challenge>::init(Vec::new());
    create_proof(
        params,
        key,
        &[circuit],
        &[&[inputs]],
        rand::rng(),
        &mut writer,
    )
    .unwrap();
    writer.finalize()
}

// Seldon v1 codec. The node derives the context from the confirmed input.
// The action fixes both the number of records and the exact proof length.
pub fn sizes(op: Operation) -> (usize, usize, usize) {
    match op {
        Operation::Deposit => (2, 2368, 1),
        Operation::Transfer => (3, 2592, 1),
        Operation::Withdrawal => (3, 2592, 0),
        Operation::Split => (4, 2592, 2),
        Operation::Join => (4, 2656, 1),
    }
}
