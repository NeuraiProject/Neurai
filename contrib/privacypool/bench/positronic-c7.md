# C7 on Positronic · Service startup, performance and privacy tests

December 12, 2026 · Branch `positronic-upgrade-v1` · Baseline `1337121`

The tests ran in Docker on Linux x86-64 with external networking disabled, using a local node and regtest wallets. The profile remains **C7-XNA-TEST-v1**. The changes preserve the circuits, published formats, consensus rules and Positronic activation height.

## Starting the service

1. If the pool already exists, keep its identity and birth outpoint. Deploying another instance would split liquidity and users between two pools. To start another read server, index the existing instance.
2. For a new test instance, run the [preflight check](../privacy-c7/README.md#contract-keys-and-deployment) with the published template, an available name and the test artifacts if installed. Review the results in `report.json`. The test checked twelve WASM and zkey files and rejected a modified template before issuance. The wallet balance, mempool and chain height remained unchanged.
3. During deployment, confirm issuance of the non-reissuable root asset and the UNIQUE asset. Use the change from issuance if it reaches 2 XNA. Otherwise, fund the birth with a separate payment. The regtest run also forced this fallback to exercise it. Verify the fee, the contract at output 0 and the owner token burn at output 1. If deployment fails after issuance, review the transaction IDs in the report before retrying.
4. Keep the read node separate from the wallet that creates the pool. The generated `pool-index.conf` contains only index settings. Check `txindex`, `spentindex` and the exact outpoint configured for `privacypoolindex` on the selected network. Rebuild the indexes if the existing data directory requires it. After restarting, query `getprivacypoolinfo`, `getprivacypoolchunks` and the compact tail from `getprivacypoolupdates`. Starting from scratch returned a valid empty list.
5. Expose only public read operations to remote clients through an interface separate from the administrative RPC. Keep decryption on the client. Request common history ranges without sending addresses or viewing keys, and keep requests independent of whether a note decrypts successfully. Limit logging of IP addresses, cursors and per-user timing data. Request size and frequency can also reveal information.

## Measurements

The benchmark alternated between three baseline rounds and three rounds of the revised build. Each round created five distinct pools. Regtest activation was set to height 400 and testing started at block 500. The tables report the median of the per-round medians. Birth times include Python processes, RPC calls and local mining. They exclude the optional artifact directory check. On a public network, saving a block of waiting time matters more than the millisecond differences measured on regtest.

| Operation | Baseline | Revised |
| --- | ---: | ---: |
| Transactions and blocks until birth with sufficient change | 4 and 4 | 3 and 3 |
| Pool birth | 310.45 ms | 272.15 ms |
| Initial index build and first seal | 25.00 ms | 23.71 ms |
| 400 sequential reads, wall time | 711 ms | 365 ms |
| 400 sequential reads, node CPU time | 680 ms | 340 ms |
| 400 reads with four clients, wall time | 187 ms | 101 ms |
| 400 reads with four clients, node CPU time | 650 ms | 290 ms |
| Peak node RSS over the full round | 149,028 KiB | 151,676 KiB |

The read benchmark used a separate synthetic state thread with 1,024 confirmed transitions. The last transition had 150 confirmations. The benchmark checked the bytes and SHA-256 digests of both parts. Reads alternated between state and records. The LRU cache holds up to 8 MiB of public hex strings, plus overhead for objects and in-flight responses. Chain and depth checks still run on cache hits. First-seal times varied too much to establish a cold-start improvement. Further tests should cover many distinct chunks, a cold database and mobile clients over a WAN.

| Read format for the same 1,024 transitions | Payload size | Data requests |
| --- | ---: | ---: |
| Full JSON | Approximately 46,349,183 bytes | 12 |
| JSON without duplicate witness data | Approximately 23,624,827 bytes | 12 |
| Compact JSON | Approximately 727,409 bytes | 2 |
| Decoded sealed parts | 95,487 + 206,388 bytes | 2 |

The RPC returns sealed parts as hex strings. The binary size excludes hex encoding and the listing request. The baseline already supported these formats. The revised build reuses verified parts so that repeated requests avoid reading and encoding all 1,024 rows again.

### Wallet and Groth16 proofs

Across seven alternating comparisons, the median time for 9,000 attempts to scan notes belonging to other accounts fell from 308 to 279 ms. The benchmark reused nine test vectors. Ristretto multiplication validates the point once. The wallet derives the encryption key only when the record needs to be checked. Negative tests retained their expected rejection reasons. Predecessor lookups for commitments and nullifiers now use an ordered map in place of a linear scan. The resulting root matched the previous implementation's root. Tree construction and state copying still contribute to the cost.

The table reports median times for each cryptographic stage over three local runs with verified test artifacts. Timings exclude initial file reads, preparation, signing, network activity and confirmation.

| Operation | WASM witness | Proof generation | Verification |
| --- | ---: | ---: | ---: |
| Deposit | 678 ms | 273 ms | 4.3 ms |
| T2 transfer | 1,773 ms | 679 ms | 5.2 ms |
| Partial withdrawal | 1,432 ms | 662 ms | 4.6 ms |

In a separate test with a temporary regtest adapter, the node accepted a 400 XNA deposit with a fee of 0.1 XNA. At that fee, relay policy rejected the T2 transfer and the withdrawal. With a fee of 0.2 XNA, the deposit, T2 transfer and withdrawal passed mempool admission checks at 6,780, 14,020 and 10,080 vbytes respectively. After T2 confirmed, the node rejected the conflicting withdrawal because its inputs were missing. Invalidating the block brought the history back to one transition. After a restart with mempool persistence disabled, the withdrawal confirmed on the alternate branch. The test checked its transaction ID in the compact history and confirmed that the node rejected T2. The required fee depends on local policy and the work each transaction form requires. Qt already checks the fee before generating the proof.

The [benchmark commands](README.md#c7-service-startup) reproduce deployment, server measurements, scanning and local proof generation with transaction reconstruction. The additional transaction submission and branch switch ran only in the container. The node never connected to a public network.

## Comparison and next steps

- The [lightwalletd architecture](https://raw.githubusercontent.com/zcash/lightwalletd/master/docs/architecture.md) provides a model for separating ingestion from reads. For C7, publish the two sealed parts by hash and refresh the recent tail from a verified cursor. The client should check continuity and compare the final state against its chain anchor. A server can withhold data even when the hashes it supplies are consistent.
- [Zcash reorganization recovery](https://docs.rs/zcash_client_backend/latest/zcash_client_backend/data_api/trait.WalletWrite.html) offers a reference for handling chain changes. The implementation checks that the captured tip is still active and discards the previous recovery state when replaying the chain. The next step is to store authenticated, encrypted checkpoints with block heights and hashes, then test rollback and recovery from seed. An account creation date lets a client skip decrypting older notes only if it can reconstruct or validate the public state independently.
- [ZIP 212](https://zips.z.cash/zip-0212), [Zcash batch decryption](https://docs.rs/zcash_note_encryption/latest/zcash_note_encryption/index.html) and [Monero view tags](https://github.com/monero-project/monero/blob/master/src/cryptonote_basic/cryptonote_format_utils.cpp) inform the scanning strategy. Keep the derived ephemeral key check and use the view tag only as a filter. The next ARM benchmark should compare batches of notes belonging to the wallet, notes belonging to other accounts and notes with matching tags. Measure battery and memory use and check for information leaks through selective requests.
- [Halo 2 in Zcash](https://electriccoin.co/blog/ecc-releases-code-for-halo-2/) removes the need for a trusted setup ceremony for that proving system. Migrating C7 would require evaluating the circuits, verifier, costs, format and compatibility. The immediate performance priority is to accelerate local WASM witness generation while preserving public signals and verification. Keep secrets local when generating proofs.
- Production readiness still requires a circuit and contract audit, verification of the provenance of Groth16 parameters and production keys, a mainnet manifest verifiable through independent channels, and tests for recovery, concurrent writers and metadata privacy. The pool's single state serializes updates. The read speeds measured here do not establish write throughput or anonymity set size.
