// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
#[derive(Clone, Copy)]
pub struct Scope(Id);

impl Scope {
    // The address marker also binds account derivation to the format.
    // Activation height and verifier profile are outside this scope.
    pub fn for_genesis(genesis: &Id) -> Self {
        Self(
            Sha256::new()
                .chain_update(ADDRESS_DOMAIN)
                .chain_update(genesis)
                .chain_update(MAGIC)
                .finalize()
                .into(),
        )
    }

    pub fn bip39_account(&self, seed: &[u8; 64], index: u32) -> Wallet {
        let mut root = Zeroizing::new([0u8; 32]);
        Hkdf::<Sha256>::new(Some(WALLET_DOMAIN), seed)
            .expand(b"account-root", &mut *root)
            .unwrap();
        self.account(&root, index)
    }

    pub fn account(&self, seed: &Id, index: u32) -> Wallet {
        let kdf = Hkdf::<Sha256>::new(Some(&self.0), seed);
        let index = index.to_le_bytes();
        let secret = (0u32..)
            .find_map(|counter| {
                let mut word = Zeroizing::new([0; 32]);
                kdf.expand_multi_info(&[b"spend", &index, &counter.to_le_bytes()], &mut *word)
                    .unwrap();
                Option::<F>::from(F::from_repr(*word)).filter(|x| *x != F::ZERO)
            })
            .unwrap();
        let mut viewing = Zeroizing::new([0; 32]);
        kdf.expand_multi_info(&[b"view", &index], &mut *viewing)
            .unwrap();
        let mut material = Zeroizing::new([0; 64]);
        Hkdf::<Sha256>::new(Some(&self.0), viewing.as_ref())
            .expand(b"ML-KEM-768/receive", &mut *material)
            .unwrap();
        Wallet {
            secret,
            view: ViewKey {
                owner: owner(secret),
                dk: DecapsulationKey::from_seed((*material).into()),
            },
        }
    }

    pub fn encode(&self, recipient: &Recipient) -> String {
        let mut bytes = [MAGIC.as_slice(), &self.0, &recipient.encode()].concat();
        bytes.extend_from_slice(&Sha256::digest(&bytes)[..8]);
        format!("{PREFIX}{}", hex::encode(bytes))
    }

    pub fn parse(&self, address: &str) -> Option<Recipient> {
        let encoded = address.strip_prefix(PREFIX)?;
        if encoded.len() != 2 * WIDTH || encoded.bytes().any(|b| b.is_ascii_uppercase()) {
            return None;
        }
        let mut bytes = [0; WIDTH];
        hex::decode_to_slice(encoded, &mut bytes).ok()?;
        if &bytes[..4] != MAGIC
            || bytes[4..36] != self.0
            || Sha256::digest(&bytes[..WIDTH - 8])[..8] != bytes[WIDTH - 8..]
        {
            return None;
        }
        Recipient::decode(&bytes[36..WIDTH - 8])
    }
}
