// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
pub(crate) fn context(network: &[u8; 36], pool: Id, prevout: &[u8; 44], script: &[u8]) -> Id {
    Sha256::new()
        .chain_update(INPUT_DOMAIN)
        .chain_update(network)
        .chain_update(pool)
        .chain_update(2u32.to_le_bytes())
        .chain_update(&prevout[..36])
        .chain_update(u32::MAX.to_le_bytes())
        .chain_update(&prevout[36..])
        .chain_update(script)
        .chain_update(0u32.to_le_bytes())
        .finalize()
        .into()
}

pub(crate) fn spend_context(network: &[u8; 36], pool: Id, fee: u64) -> Id {
    let digest = Sha256::new()
        .chain_update(b"Neurai/Seldon/XNA/spend/v1")
        .chain_update(network)
        .chain_update(pool)
        .chain_update(b"SLD1")
        .chain_update([0x04]) // Exclusive Seldon spend option, included in the txid.
        .chain_update(0u32.to_le_bytes())
        .chain_update(fee.to_le_bytes())
        .finalize();
    let mut out = [0u8; 32];
    out[..8].copy_from_slice(&fee.to_le_bytes());
    out[8..].copy_from_slice(&digest[..24]);
    out
}
