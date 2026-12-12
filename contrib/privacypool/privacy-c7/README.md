# C7 privacy pool: NeuraiZK/v3 notes

**Status: testnet experiment. Not audited. The keys of any C7 deployment made with these tools are TEST keys.**

C7 is the successor of the C6 XNA privacy pool. A wallet has one viewing key per account and any number of
unlinkable receiving addresses. Every note record carries a one-byte view tag. Scanning costs one ristretto255
multiplication per record, whatever the number of addresses. The construction is adapted from Zcash Orchard
(diversified addresses, ZIP 212 style `epk` check) over ristretto255. Consensus does not change. The C6 note
commitment, nullifier and ownership relations (CP1) stay as they are.

This directory is the public reference. It contains:
- the byte-level specification below;
- an independent Python implementation (`c7_ref.py`);
- the vector generator (`gen_c7_vectors.py`, writing `src/test/data/privacy_c7_vectors.json`);
- the compact rows of the pool history, the chunks that pack them and their vectors (`gen_compact_rows.py`, writing
  `src/test/data/privacy_pool_rows.json` and `src/test/data/privacy_pool_chunks.json`);
- cross-checks against libsodium and the Zcash `fpe` crate;
- the contract framing (`c7_contract.py`) and the birth tool (`deploy_c7.py`).

The node's C++ implementation is `src/privacy/c7.{h,cpp}`, used by the Qt wallet through `src/privacy/c6_*`. It is
tested by `src/test/privacy_c7_tests.cpp` with the same vectors.

## Notation

- `‖` is concatenation.
- `u32le` and `u64le` are little-endian integers.
- `[k]·P` is scalar multiplication in ristretto255 (RFC 9496), whose group order is
  `ℓ = 2^252 + 27742317777372353535851937790883648493`.
- `ToScalar(x)` reduces 64 bytes, read little-endian, modulo `ℓ`.
- `BLAKE2b-n(p, x)` is RFC 7693 with an `n`-byte output, no key and no salt. The personalization `p` is ASCII
  zero-padded to 16 bytes.
- `PoseidonBytes` is the CP1 Poseidon sponge of `src/crypto/poseidon_bn254.cpp`.

## Instance

A pool instance is born from the emission of the UNIQUE asset `NAME#POOL` (`identity`, 1 to 64 printable ASCII
bytes):

```text
domain  = SHA256("NeuraiPoolC7/domain" ‖ 0x01 ‖ genesis ‖ emission txid ‖ u32le(emission vout)
                 ‖ u8(len(identity)) ‖ identity)                  hashes in internal byte order
assetId = SHA256("NeuraiPool/asset/XNA")
ctx     = PoseidonBytes("NeuraiPoolCtx" ‖ 0x01 ‖ domain ‖ assetId ‖ u64le(1) ‖ 0^32)     public input 0 of every proof
tag     = SHA256("NeuraiZK/v3/instance" ‖ domain ‖ assetId)[0..4)
```

Birth rules, all checked by wallets:
- the birth transaction spends the `NAME#POOL` emission and the owner token `NAME!`;
- output 0 is the state;
- output 1 sends `NAME!` to the network's global burn address, so the creator keeps no power over the name;
- the root `NAME` is issued as non-reissuable;
- the Qt release pins the identity, emission outpoint, commitment, birth outpoint and proving bundle per network. Everything else (domain, ctx,
  leaves, commitment) is recomputed from public data.

## Keys

The keys start from the NeuraiZK/v2 private root `R` and its HKDF (see `neurai-privacy/docs/nzk-v2-derivation.md`):

```text
PRK = HMAC-SHA256("NeuraiZK/v2/account", R);  expand32(info) = HMAC-SHA256(PRK, info ‖ 0x01)
Q   = family ‖ u32le(account) ‖ domain ‖ assetId
P   = family ‖ u32le(account) ‖ u32le(branch) ‖ u32le(index) ‖ domain ‖ assetId

ivk = ToScalar(BLAKE2b-512("NeuraiZKv3_ivk", expand32("NeuraiZK/v3/ivk" ‖ Q)))     ivk = 0 fails explicitly
dk  = expand32("NeuraiZK/v3/dk" ‖ Q)

spendSecret = expand32("NeuraiZK/v3/spend" ‖ P)                                   all zero fails explicitly
owner = PoseidonBytes("NIP043/owner/CP1" ‖ domain ‖ spendSecret)
nk    = PoseidonBytes("NIP043/nk/CP1" ‖ domain ‖ spendSecret)
j     = branch · 2^32 + index          branch ∈ {0, 1}, index ∈ [0, 2^31 − 1], account ∈ [0, 2^31 − 1]
d     = LEBS2OSP_88(FF1-AES256(dk, tweak "", radix 2, I2LEBSP_88(j)))          11 bytes, as Zcash
G_d   = map(expand_message_xmd_SHA-512(d ‖ domain ‖ assetId, "NeuraiZKv3-gd", 64))   RFC 9380 + RFC 9496
pk_d  = [ivk]·G_d
```

`map` is the RFC 9496 one-way map of 64 bytes, which is `crypto_core_ristretto255_from_hash` in libsodium.

## Address

The address is Bech32m with HRP `nzk`, `tnzk` or `rnzk`, without the 90-character limit. Its payload is
`0x03 ‖ owner (32) ‖ d (11) ‖ pk_d (32) ‖ tag (4)`, 80 bytes in total. A parser rejects:
- a wrong HRP, length, version or instance tag;
- an `owner` that is zero or not a canonical BN254 field element;
- a `pk_d` that is not a canonical ristretto255 encoding or is the identity.

## Note record (230 bytes)

The note is the CP1 note `0x01 ‖ domain ‖ assetId ‖ owner ‖ pk_d ‖ u64le(amount) ‖ rho`, 169 bytes. Its commitment is
`cm = PoseidonBytes("NIP043/cm/CP1" ‖ note)`.

```text
esk  = ToScalar(BLAKE2b-512("NeuraiZKv3_esk", rho ‖ domain ‖ assetId))       esk = 0: choose another rho
epk  = [esk]·G_d                    S = [esk]·pk_d
vtag = BLAKE2b-256("NeuraiZKv3_vtag", S ‖ epk)[0]
K    = BLAKE2b-256("NeuraiZKv3_KDF", S ‖ epk)
ct   = ChaCha20-Poly1305(K, nonce 0^12, aad "NIP043/note/CP2" ‖ domain ‖ cm, note ‖ d)          196 bytes
record = 0x02 ‖ vtag ‖ epk ‖ ct
```

## Scanning

Each record is read together with the `cm` published at its position.

**Receive-only scanner** (`ivk`, `dk`). It runs these steps, and each failure has the reason name used by the vectors:
1. `epk` must be a canonical encoding (`epk-invalid`) and not the identity (`epk-identity`).
2. Compute `S = [ivk]·epk`.
3. Check the tag (`vtag-mismatch`).
4. Decrypt (`aead-failed`). Check the note format (`note-malformed`) and that it belongs to this instance
   (`note-instance`).
5. Invert `j = FF1⁻¹(dk, d)`. Reject a branch above 1 or an index of 2^31 or more (`index-out-of-range`).
6. Check that `pk_d = [ivk]·G_d` (`pk_d-mismatch`).
7. Check that `epk = [esk(rho)]·G_d` (`epk-mismatch`).
8. Check `cm` (`cm-mismatch`).

The result is "received, ownership not verified". It has no nullifier and no spend state, and it must never be shown
as spendable balance.

**Full scanner** (with the wallet words). It runs the same steps, then derives `spendSecret` for `(branch, index)` and
checks `owner` (`owner-mismatch`). The note is then owned, with `nf = PoseidonBytes("NIP043/nf/CP1" ‖ domain ‖ nk ‖
rho ‖ cm)`.

## Compact record (148 bytes)

`getprivacypoolupdates` with `options = {"format": "compact"}` returns each transition of the pool as a row
(`doc/covenants.md`, "Compact rows"). A row carries each note record in 148 bytes:

```text
compact = vtag ‖ epk ‖ ct[65, 180)        that is  record[1, 34) ‖ record[99, 214)
```

It leaves out the version byte, the ciphertext of `0x01 ‖ domain ‖ assetId` (65 bytes that are the same in every note
of an instance) and the 16-byte Poly1305 tag. ChaCha20-Poly1305 encrypts with the ChaCha20 key stream from block
counter 1, so the bytes that are kept start one byte into block 2:

```text
tail     = ct[65, 180) XOR ChaCha20(K, nonce 0^12, counter 2)[1, 116)
note ‖ d = 0x01 ‖ domain ‖ assetId ‖ tail
```

A scanner reads a compact record with the steps of the previous section, except that step 4 decrypts this way and has
no tag to check: `aead-failed` and `note-instance` do not occur. Steps 5 to 8 accept only the bytes the sender wrote.
`cm` covers the note, `pk_d` covers `d`, the key derived from `rho` covers `epk`, and the view tag follows from `epk`.
A scanner that skips the view tag (brute force) accepts any value in that byte and finds the same notes.

`privacy_pool_rows.json` has the 9 notes of the C7 vectors as compact records, with the result of both scanners, and
the 20 negative records a row can carry (all but `record-length` and `record-version`). Every negative is still
refused. Four of them are refused for another reason: `ct-altered`, `cm-other-in-publication` and
`note-other-instance` give `cm-mismatch`, and `vtag-collision` gives `note-malformed`. The same file has one row per
form of the contract:

```text
row = form (1) ‖ root index (u32le; absent in D0 and D1) ‖ nullifiers (32 each) ‖ commitments (32 each)
      ‖ note root (32; only when there are commitments) ‖ compact records (148 each, one per commitment)
```

The layout is `c7-compact-v2`, and a row takes 37 to 609 bytes. The note root is the root of the note tree after the
transition: the first 32 bytes of the state opening that its transcript commits to after it, `transcript[147:179]`.
The node copies it and computes nothing.

The node's reader is `src/privacypoolrows.{h,cpp}`, tested by `src/test/privacypoolrows_tests.cpp` with these vectors
and by `src/test/privacy_c7_tests.cpp` against the wallet's parser.

The rows of 1024 consecutive transitions make a chunk, which the node seals once they are buried
(`doc/covenants.md`, "Sealed chunks"). A chunk has two parts, each named by its SHA-256. All integers are
little-endian, and the pool id and the txids are stored as serialized, the reverse of their hex form:

```text
state   = "NPS2" ‖ len(layout) (1) ‖ layout ‖ pool id (32) ‖ index (u32) ‖ SHA-256 of the state part before (32)
          ‖ opening (145) ‖ rows (u32) ‖ for each row: the row without its compact records
records = "NPR2" ‖ pool id (32) ‖ index (u32) ‖ SHA-256 of the state part of the same chunk (32) ‖ rows (u32)
          ‖ for each row: height (u32) ‖ txid (32) ‖ count (1) ‖ its compact records (148 each)
```

`layout` is the name of the row layout, and the state part of the first chunk has 32 zero bytes in place of a hash.
The form fixes the length of each row and the number of its records, so neither part has a length per row; a reader
refuses a records part whose count is not the one of the form. `opening` is the state of the pool before the first
transition of the chunk, `transcript[2:147]` of that transition: the roots of the note, nullifier and commitment
trees, their sizes (u32 each), the reserve mode (1) and the root and size of the tree of historical roots. The state
part does not depend on where the transitions were confirmed: the same transitions at other heights give the same
state part and another records part.

`privacy_pool_chunks.json` holds three chunks that follow each other, four rows each and the nine forms between them,
with the values they are made of (pool id, index, opening, rows, heights, txids) and both parts with their names. A
real chunk has 1024 rows. Each opening is the state that the rows before it leave (note root, sizes and mode); the
other roots are arbitrary. `read_state_part`, `read_records_part` and `read_chunk` in `gen_compact_rows.py` read the
parts back.

## Consensus invariants

The profile 3 predicate (`src/crypto/portable_tree_transition.cpp`) does not read note records. C7 circuits must keep:
- the public input and transcript layout of every form (D, T1–T4, W, J2);
- the withdrawal-without-publication constant `PoseidonBytes("NeuraiPoolC6/no-publication" ‖ 01)`.

## Contract, keys and deployment

C7 reuses the C6 circuits, verifying keys and proving files unchanged. The circuits only see the note bytes, and a
canonical ristretto255 `pk_d` satisfies the C6 view-field constraint. The withdrawal dummy note is never published.
The contract changes only the publication framing (`c7_contract.py`):
- note records are 230 bytes;
- the first byte of each record is fixed to `0x02`;
- J2 carries its record at `[98, 328)`.

`c7_contract.py` builds on the C6 constructors of a checkout (`scripts/pool_c6_*.py` and
`NIP/bench/nip043_v3_scripts.py`). These are not published yet.

`deploy_c7.py` makes a verifiable birth on testnet or regtest. It needs a node with a funded wallet: on testnet, about
1013 XNA including a margin for fees. The tool asks for change from the UNIQUE issuance to a fresh wallet address.
If there is exactly one plain change output there of at least 2 XNA, that output funds the birth. Otherwise it sends
a separate 2 XNA coin. The birth pays 0.1 XNA and returns the remainder to another new address. The tool decodes
the signed transaction and checks its inputs and outputs before admission and broadcast.

```sh
python3 deploy_c7.py --rpc-config rpc.json --name C7TEST1023A --out out/
```

For the published checkout, use the bundled `c7-testnet.json` template. The tool pins the canonical JSON of
its manifest and deployment and the C6 TEST verifying-key digests and artifact metadata independently. A new
template or key set requires a reviewed pin update. Use an unused name and a different output directory for
each invocation. This first invocation checks the node, name, template and optional local artifacts without
generating addresses, issuing assets or sending transactions.

```sh
python3 deploy_c7.py --rpc-config rpc.json --name C7TEST00001 --out checks/ \
  --leaf-template c7-testnet.json --artifacts-dir /path/to/test-files --preflight-only
```

The artifact check covers all six pairs of WASM and zkey files, including J2. Omit `--artifacts-dir` on an
index-only host without those files. Preflight cannot guarantee funds, future confirmations or index readiness.
The following command **spends test coins** and creates a new instance.

```sh
python3 deploy_c7.py --rpc-config rpc.json --name C7TEST00001 --out out/ --leaf-template c7-testnet.json
```

A leaf depends on its instance only through the context, pushed once, and the pool name, pushed four times. The name
length also sets a few offsets, so the new name must have the template's length (`C7TEST` plus five characters). The
tool rebuilds the template's pinned commitment from its leaves before it spends anything. It then writes the context
and the name of the new instance into them. The C6 and C7 testnet leaves confirm the rule: once the context and the
name are swapped, the withdrawal leaves, which have no publication, are identical except for the offsets that depend
on the name length. The other leaves differ only in the C7 publication framing.

`rpc.json` takes `{"url": "http://host:port", "user": "...", "password": "..."}` or `{"port": n, ...}` for a local
node.

The report includes `identity`, `emission`, `commitment`, `birth` and `provingBundle`. The latter hashes, in
D, T1, T2, T3, W, J2 order, each raw VK digest followed by the WASM and zkey lengths (u64le) and raw SHA-256
digests, length before digest for each file. A successful deployment also writes the network configuration
and `pool-index.conf`. Merge those three index settings into the service node's matching network configuration.
Enabling transaction and spent indexes on an existing data directory may require `-reindex`. Restart, check
`getprivacypoolinfo` and `getprivacypoolchunks` against the birth, then fetch the compact tail. The first chunk
requires 1024 transitions and 150 confirmations. A new pool has an empty list. Keep the node RPC private.
See the [service benchmark](../bench/README.md#c7-service-startup).

For testnet the config file is `c7-testnet.json`. For neurai-qt, the `privacy-c7`
folder holds that config and the C6 proving files (`D`, `T1`, `T2`, `T3`, `W` `.wasm` and `.zkey`). Until the pin is
added to `C7Pins()` in `src/privacy/c6_config.cpp`, the wallet loads the instance only with `-privacypoolunpinned`,
and shows that it is not pinned.

## Testnet instance

Born on the testnet restarted on 2026-11-05 (genesis `000000c7…2dc77d`), with `--leaf-template` from the previous
instance `C7TEST1023A#POOL`, whose chain no longer exists.

| Field | Value |
|---|---|
| Identity | `C7TEST1106A#POOL` (owner token `C7TEST1106A!` burned at the birth output 1) |
| Emission | `a2b016cd54fa1675ffd06deeb7cf3a7ac9541f83272a692449e343afa55af4b6:3` |
| Birth | `a226e8ebc29d663fa25a0145d8d20743fdd5c38c348b531f516af29a6114457d:0`, height 1547 |
| Domain | `5f329743838515cc53e13570be4e2a617c1e345e5b0689fb609c4fd5031adff9` |
| Context | `1bf9f745086577625eb79655b937804908137b99b098f7c9102d17a1ce449ad7` |
| Commitment | `c5ea4bd1506d6b951348263d171d92c490421575aa3c8b3def0defc823f4b762` (pinned in `C7Pins()`) |

`c7-testnet.json` is its config. neurai-qt uses this folder as `privacy-c7` once the C6 proving files are copied into
it (`D`, `T1`, `T2`, `T3`, `W` `.wasm` and `.zkey`, the same files and digests as `../privacy-c6`). They are not stored
in git, and the wallet checks each one against the digests in the config.

## Running the checks

```sh
contrib/privacypool/privacy-c7/run-tests.sh
```

The script needs Docker. It checks that the vectors files are up to date, runs the unit tests, recomputes the vectors
with libsodium (C) and OpenSSL, and compares 216 diversifiers with the `fpe` crate used by the Zcash `orchard` crate.
To regenerate the vectors after a deliberate change, run `python3 gen_c7_vectors.py --write` and then
`python3 gen_compact_rows.py --write`.
