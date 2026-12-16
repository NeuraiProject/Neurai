// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
pub(crate) fn context(network: &[u8; 36], pool: Id, prevout: &[u8; 69]) -> Id {
    Sha256::new()
        .chain_update(INPUT_DOMAIN)
        .chain_update(network)
        .chain_update(pool)
        .chain_update(2u32.to_le_bytes())
        .chain_update(&prevout[..36])
        .chain_update(u32::MAX.to_le_bytes())
        .chain_update(&prevout[36..])
        .chain_update(0u32.to_le_bytes())
        .finalize()
        .into()
}
