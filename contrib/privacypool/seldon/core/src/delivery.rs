// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
// Experimental private delivery. A viewing key can recover the amount and
// randomness, but never receives the spending scalar.
use crate::circuit::NoteField as F;
use crate::circuit::*;
use aes_gcm::{
    aead::{Aead, Payload},
    Aes256Gcm, KeyInit, Nonce,
};
use ff::Field;
use ff::PrimeField;
use hkdf::Hkdf;
use ml_kem::{
    ml_kem_768::{Ciphertext, DecapsulationKey, EncapsulationKey},
    Decapsulate, Encapsulate, KeyExport,
};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

const VERSION: u8 = 2;
const KEM_END: usize = 1 + 1088;
const HEADER: usize = KEM_END + 12;
pub const RECORD_SIZE: usize = HEADER + 8 + 32 + 16;

pub struct Recipient {
    pub owner: F,
    ek: EncapsulationKey,
}

pub struct ViewKey {
    owner: F,
    dk: DecapsulationKey,
}

pub struct Wallet {
    secret: F,
    pub view: ViewKey,
}

impl Wallet {
    pub fn recipient(&self) -> Recipient {
        Recipient {
            owner: self.view.owner,
            ek: self.view.dk.encapsulation_key().clone(),
        }
    }
    pub fn restore(&self, amount: u64, source: F, rho: F) -> Note {
        Note {
            secret: self.secret,
            amount,
            source,
            rho,
        }
    }
    pub fn issue(&self, source: F, amount: u64) -> Note {
        Note {
            secret: self.secret,
            source,
            amount,
            rho: F::random(OsRng),
        }
    }
    pub fn receive(&self, action: Action, amount: u64, record: &[u8]) -> Option<Note> {
        self.receive_at(action, amount, record, 0)
    }
    pub fn receive_at(
        &self,
        action: Action,
        amount: u64,
        records: &[u8],
        index: usize,
    ) -> Option<Note> {
        let (_, source) = action.publication_at(index)?;
        let (amount, rho) = self.view.open_at(action, amount, records, index)?;
        Some(Note {
            secret: self.secret,
            source,
            rho,
            amount,
        })
    }
}

fn cipher(shared: &[u8], owner: F, cm: F, source: F) -> Aes256Gcm {
    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(&domain().to_repr()), shared)
        .expand_multi_info(
            &[
                b"Neurai/Seldon/ML-KEM-768/AES-256-GCM/v1",
                &owner.to_repr(),
                &cm.to_repr(),
                &source.to_repr(),
            ],
            &mut *key,
        )
        .unwrap();
    Aes256Gcm::new_from_slice(&*key).unwrap()
}

impl Recipient {
    // The checksum detects copying errors. Senders still need an
    // authenticated channel to obtain the recipient address.
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(1252);
        bytes.extend_from_slice(&domain().to_repr());
        bytes.extend_from_slice(&self.owner.to_repr());
        bytes.extend_from_slice(&self.ek.to_bytes());
        bytes.extend_from_slice(&Sha256::digest(&bytes)[..4]);
        bytes
    }
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != 1252
            || bytes[..32] != domain().to_repr()
            || Sha256::digest(&bytes[..1248])[..4] != bytes[1248..]
        {
            return None;
        }
        let owner = Option::<F>::from(F::from_repr(bytes[32..64].try_into().ok()?))?;
        if owner == F::ZERO {
            return None;
        }
        let ek = EncapsulationKey::new(&bytes[64..1248].try_into().ok()?).ok()?;
        Some(Self { owner, ek })
    }
    pub fn seal(&self, source: F, amount: u64, rho: F) -> Vec<u8> {
        let (ct, shared) = self.ek.encapsulate();
        self.encrypt(source, amount, rho, &ct, shared)
    }
    fn encrypt(
        &self,
        source: F,
        amount: u64,
        rho: F,
        ct: &Ciphertext,
        mut shared: ml_kem::SharedKey,
    ) -> Vec<u8> {
        let cm = commitment(self.owner, rho, source, amount);
        let cipher = cipher(&shared, self.owner, cm, source);
        shared.as_mut_slice().zeroize();
        let mut bytes = Vec::with_capacity(RECORD_SIZE);
        bytes.push(VERSION);
        bytes.extend_from_slice(ct);
        bytes.resize(HEADER, 0);
        OsRng.fill_bytes(&mut bytes[KEM_END..]);
        let mut plain = Zeroizing::new([0u8; 40]);
        plain[..8].copy_from_slice(&amount.to_le_bytes());
        plain[8..].copy_from_slice(&rho.to_repr());
        let encrypted = cipher
            .encrypt(
                &Nonce::from(<[u8; 12]>::try_from(&bytes[KEM_END..]).unwrap()),
                Payload {
                    msg: &*plain,
                    aad: &bytes,
                },
            )
            .unwrap();
        bytes.extend_from_slice(&encrypted);
        bytes
    }
}

pub fn well_formed(record: &[u8]) -> bool {
    record.len() == RECORD_SIZE && record[0] == VERSION
}

pub fn valid_records(action: Action, records: &[u8]) -> bool {
    let incoming = action.commitments().count() * RECORD_SIZE;
    records.len() == incoming + if action.private() { SENT_SIZE } else { 0 }
        && records[..incoming]
            .chunks_exact(RECORD_SIZE)
            .all(well_formed)
}

impl ViewKey {
    pub fn open_at(
        &self,
        action: Action,
        public_amount: u64,
        records: &[u8],
        index: usize,
    ) -> Option<(u64, F)> {
        let (cm, source) = action.publication_at(index)?;
        if !valid_records(action, records) {
            return None;
        }
        let record = records.chunks_exact(RECORD_SIZE).nth(index)?;
        let ct = Ciphertext::try_from(&record[1..KEM_END]).ok()?;
        let mut shared = self.dk.decapsulate(&ct);
        let cipher = cipher(&shared, self.owner, cm, source);
        shared.as_mut_slice().zeroize();
        open_record(
            &cipher,
            self.owner,
            cm,
            source,
            record,
            action,
            public_amount,
        )
    }
}

fn open_record(
    cipher: &Aes256Gcm,
    owner: F,
    cm: F,
    source: F,
    record: &[u8],
    action: Action,
    public_amount: u64,
) -> Option<(u64, F)> {
    let plain = Zeroizing::new(
        cipher
            .decrypt(
                &Nonce::from(<[u8; 12]>::try_from(&record[KEM_END..HEADER]).ok()?),
                Payload {
                    msg: &record[HEADER..],
                    aad: &record[..HEADER],
                },
            )
            .ok()?,
    );
    let amount = u64::from_le_bytes(plain[..8].try_into().ok()?);
    let rho = Option::<F>::from(F::from_repr(plain[8..].try_into().ok()?))?;
    let expected = if action.private() { 0 } else { amount };
    if public_amount != expected
        || !(1..=MAX_MONEY).contains(&amount)
        || rho == F::ZERO
        || commitment(owner, rho, source, amount) != cm
    {
        return None;
    }
    Some((amount, rho))
}

// One encrypted sender copy per private payment. The auditor can match
// spends independently of this optional information supplied by the sender.
// nonce || AES-GCM(recipient encoding || one-time encapsulation coins) || tag
pub const SENT_SIZE: usize = 12 + 1252 + 32 + 16;

fn sent_cipher(tracking: F, source: F, cm: F) -> Aes256Gcm {
    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(&domain().to_repr()), &tracking.to_repr())
        .expand_multi_info(
            &[b"Neurai/Seldon/sent/v1", &source.to_repr(), &cm.to_repr()],
            &mut *key,
        )
        .unwrap();
    Aes256Gcm::new_from_slice(&*key).unwrap()
}

impl Wallet {
    pub fn seal_payment(
        &self,
        to: &Recipient,
        source: F,
        amount: u64,
        rho: F,
    ) -> (Vec<u8>, Vec<u8>) {
        // Fresh, independent OS randomness for every ML-KEM encapsulation,
        // including retries. Only this payment's coins can be disclosed.
        let mut coins = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *coins);
        let (ct, shared) = to.ek.encapsulate_deterministic((&*coins).into());
        let record = to.encrypt(source, amount, rho, &ct, shared);
        let cm = commitment(to.owner, rho, source, amount);
        let cipher = sent_cipher(tracking_key(self.secret), source, cm);
        let mut sent = vec![0u8; 12];
        OsRng.fill_bytes(&mut sent);
        let mut plain = Zeroizing::new(to.encode());
        plain.extend_from_slice(&*coins);
        let enc = cipher
            .encrypt(
                &Nonce::from(<[u8; 12]>::try_from(&sent[..]).unwrap()),
                Payload {
                    msg: &plain,
                    aad: &record,
                },
            )
            .unwrap();
        sent.extend_from_slice(&enc);
        (record, sent)
    }

    pub fn export_read_key(&self, audit: bool) -> Option<Zeroizing<Vec<u8>>> {
        let mut bytes = Zeroizing::new(self.view.owner.to_repr().to_vec());
        let mut seed = self.view.dk.to_seed()?;
        bytes.extend_from_slice(&seed);
        seed.as_mut_slice().zeroize();
        if audit {
            bytes.extend_from_slice(&tracking_key(self.secret).to_repr());
        }
        Some(bytes)
    }
}

impl ViewKey {
    pub fn from_read_key(bytes: &[u8]) -> Option<(Self, Option<F>)> {
        let owner = Option::<F>::from(F::from_repr(bytes.get(..32)?.try_into().ok()?))?;
        let seed = Zeroizing::new(<[u8; 64]>::try_from(bytes.get(32..96)?).ok()?);
        let tracking = match bytes.len() {
            96 => None,
            128 => {
                let key = Option::<F>::from(F::from_repr(bytes[96..].try_into().ok()?))?;
                if tracked_owner(key) != owner {
                    return None;
                }
                Some(key)
            }
            _ => return None,
        };
        if owner == F::ZERO {
            return None;
        }
        Some((
            Self {
                owner,
                dk: DecapsulationKey::from_seed((*seed).into()),
            },
            tracking,
        ))
    }

    pub fn recipient(&self) -> Recipient {
        Recipient {
            owner: self.owner,
            ek: self.dk.encapsulation_key().clone(),
        }
    }
}

// Verify actual recipient encryption as well as the public commitment.
// Never accept a sender's plaintext or a transaction ID as proof on its own.
pub fn verify_payment(to: &Recipient, coins: &Id, tx: &crate::proof::Tx) -> Option<u64> {
    if !tx.action.private() || !tx.valid_record() {
        return None;
    }
    let (cm, source) = tx.action.publication_at(0)?;
    let record = tx.record.get(..RECORD_SIZE)?;
    let (ct, mut shared) = to.ek.encapsulate_deterministic(coins.into());
    let cipher = cipher(&shared, to.owner, cm, source);
    shared.as_mut_slice().zeroize();
    if ct.as_slice() != &record[1..KEM_END] {
        return None;
    }
    Some(open_record(&cipher, to.owner, cm, source, record, tx.action, tx.amount)?.0)
}

pub fn sent_payment(tracking: F, tx: &crate::proof::Tx) -> Option<(Recipient, u64, Zeroizing<Id>)> {
    if !tx.action.private() || !tx.valid_record() {
        return None;
    }
    let (cm, source) = tx.action.publication_at(0)?;
    let sent = &tx.record[tx.record.len() - SENT_SIZE..];
    let nonce = Nonce::from(<[u8; 12]>::try_from(&sent[..12]).ok()?);
    let plain = Zeroizing::new(
        sent_cipher(tracking, source, cm)
            .decrypt(
                &nonce,
                Payload {
                    msg: &sent[12..],
                    aad: &tx.record[..RECORD_SIZE],
                },
            )
            .ok()?,
    );
    let recipient = Recipient::decode(&plain[..1252])?;
    let coins = Zeroizing::new(plain[1252..].try_into().ok()?);
    let amount = verify_payment(&recipient, &coins, tx)?;
    Some((recipient, amount, coins))
}
