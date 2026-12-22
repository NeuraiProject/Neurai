# Seldon v1 activation and migration

**Release status** — Both public heights are unscheduled. This branch is a candidate for testing. A release needs independent review of the public profile and a coordinated testnet rehearsal.

## Build and identity

Use the [public build instructions](../contrib/privacypool/seldon/README.md#build-for-public-network-parameters). Build one archive for each target triple. Use the locked dependencies and the portable profile by default. For compatible x86-64 hosts, test `--features public-network,asm` against the portable build. Both must produce the same verifier fingerprint.

The configure option `--with-seldon=/absolute/path/to/libneurai_seldon.a` selects the public verifier. Automated builds may export `SELDON_ARCHIVE` with that path before running the normal configure stage. With Cargo `--target`, the target triple appears between the target directory and `release`. Rebuild from clean sources when changing profiles. Check the target architecture and archive digest before publishing.

A public activation requires a linked verifier even for mining nodes, Qt and builds without wallet support. The isolated makefile uses a different Rust symbol, chain magic and storage scope. Keep its databases, addresses and keys separate. Public binaries reject laboratory profile and activation overrides.

## Network rules

| Network | First eligible block | Peer behavior |
| --- | --- | --- |
| Mainnet | `POSITRONIC_HEIGHT` in [chainparams.cpp](../src/chainparams.cpp) | Announce 70032 once scheduled. Require 70032 from tip H. |
| Public testnet | `SELDON_TESTNET_HEIGHT` in the same file | Keep the existing 70031 minimum before the new height. Announce 70032 once scheduled and require it from the activation tip. |
| Regtest | Set `-forkheight=H` for a unified rehearsal. Use H greater than zero. | Exercises the mainnet peer transition. |
| Isolated lab | Explicit lab height and matching lab profile | Loopback only, separate data directory. |

Mainnet will activate Seldon together with the other 20 Positronic rules. No activation height or date has been selected. Rehearse on a private network with Mainnet parameters before scheduling. Allow at least one month between announcing the available compatible binaries and the expected activation. Monitor node versions during this period and confirm the exact schedule with seed operators and mining pools.

The default sentinel is `Consensus::NO_ACTIVATION_HEIGHT`. On the running testnet, preserve the original block-time transition at 10 and consensus cleanup at 100000. Changing a public Seldon height requires a new build.

The first connected Seldon block binds the index to the network, height and verifier, even if it contains no pool activity. Before that point, a revised schedule or an unscheduled verifier build can reuse the index. The node clears an obsolete pre-activation binding only after checking that neither checkpoints nor identifiers exist. Records on disconnected branches count too.

Once records exist, use the matching build or a separate data directory. Both rebuild modes refuse a conflicting binding before resetting databases. A node that crossed the activation height with older software may lack checkpoints. Use the correct schedule and preserve the existing index settings.

- On Mainnet with `-addressindex`, `-spentindex` or `-pubkeyindex`, a missing or invalid checkpoint on the connected branch at **any** height from activation through the stored tip requires a full `-reindex`. Both branches of an interrupted coins flush must be covered. A prior upgrade marker cannot prove which binary connected those blocks.
- If initial sync or a rebuild stops before the first coins flush, restart normally with the same options. Schema 2 with the same height allows an existing empty chainstate database to resume. Only its valid obfuscation key may be present. A missing database or a database with coins and no readable tip or flush pair fails the scheduled Mainnet check. Never delete the chainstate to bypass recovery.
- Without those indexes, a node with complete block history and `-prune=0` can use `-reindex-chainstate` to reconstruct missing checkpoints from the original blocks. On testnet the destination index boundary at height 10 is independent of the Seldon schedule.
- With manual or automatic pruning enabled, the node rejects `-reindex-chainstate` before rebuilding any database. Remove that option to restart normally. If recovery is required after pruning, restore a verified complete backup or use `-reindex` and allow for a full blockchain download. Turning off pruning does not restore deleted blocks.

Read `getblockchaininfo` and inspect `positronic.heights.seldon_v1`. A null height means unscheduled. An absent key means the node lacks the verifier. On testnet inspect the individual heights because its schedule is split. On a scheduled network, use `getseldonstate` to check the protocol, version, fingerprint, block hash and confirmed balance. Wait for index recovery to finish if the RPC returns the warmup error.

At tip H−1 the mempool and template builder evaluate the next block under the new rules. The wallet can prepare a deposit funded by a confirmed transparent output. The pool remains inactive and private balances stay unavailable until H is connected. Check H−1, H, H+1 and a rollback across H with the final binary. Peer eligibility follows the tip. Require the same chain, activation height and profile across participating nodes.

## Operator migration

Upgrade before the node connects block H. With compatible 1.0.7 indexes and unchanged settings, start normally and let the node cross H. Activation itself requires no rebuild.

1. Save a verified backup and record the software version, chain, tip, index flags and wallet backend. Rehearse on an offline clone with enough space for a full rebuild. Retain the previous binaries and data separately.
2. Preserve the existing index options. A Mainnet 1.0.7 node with a verifiable pre-activation chainstate can retain its address and spent indexes, including on a pruned validator. Schema 1 and unversioned DePIN beta indexes require a full `-reindex`. Keep access to complete block history for recovery.
3. Compare the best block, `gettxoutsetinfo` serialized hash, total amount, transaction and output counts, and asset metadata on the same tip. Wait for block connection after file import. Verify clean restart and wallet recovery before enabling payments.
4. Keep Berkeley DB wallets on Berkeley DB. SQLite is an optional POSIX build choice, independent of activation. See [SQLite storage](wallet-sqlite.md). Wallet key encryption leaves history readable. Use the ordinary backup procedure for the selected backend.
5. Enable private wallet operations explicitly with `-seldonwallet=1`. Use a backed-up BIP39 wallet and issue new addresses on the intended network. Earlier experimental notes and lab addresses have no automatic migration. Check receipts with `rescanprivatewallet check` and reconcile pending payments before retrying them.
6. Run mining and proving in separate processes with separate data directories. Monitor template time, peer count, mempool delay, storage and wallet scan progress. Pause payouts if the node or an external reader disagrees on the active tip or accounting.

The destination indexes classify each output at its creation height. Earlier outputs retain 1.0.7 attribution when spent or restored, even after activation. On every network the node accepts a changed strict AuthScript height only while all durable chainstate endpoints are below both the stored and proposed heights. An unscheduled height is inactive. The Seldon profile binding still applies separately. Only revert to 1.0.7 before activation with a compatible wallet and a verified backup. A build without Seldon cannot detect a downgrade from the marker alone.

The identifier index relies on durable LevelDB writes, checksum verification and the startup audit. Silent loss of an individual record after startup may remain undetected until a later audit. Keep verified backups and investigate storage errors before resuming. Never discard index data to bypass a profile mismatch.

### Late Mainnet upgrades

If 1.0.7 connected H or later, follow the [recovery rules](#network-rules) for the existing indexes and pruning mode. A node can share H with the upgraded network and diverge at H+1. Each Seldon checkpoint covers one specific block hash. A chainstate rebuild reuses the stored block index.

Obtain any missing blocks from upgraded peers. Compare `getblockhash` at H and a common height above H with an independently synchronized upgraded node. At the same tip, check that `getseldonstate` reports the expected block hash and balance. Repeat these checks after a normal restart. If the branches still disagree, keep payments paused and investigate before restoring a verified backup or running a full `-reindex`.

## Pruning and capacity

Validation and mining can use pruning with `-seldonwallet=0` and compatible index settings such as `-txindex=0`. This includes nodes with an ordinary wallet. Keep that wallet synchronized before pruning. Existing restrictions on rescans and deep reorganizations still apply.

Private wallet scans and payment reconciliation read historical block bodies. Use `-seldonwallet=1 -prune=0` on a node with that history. A node that already discarded blocks must recover the missing history before enabling the private wallet. Plan for a full download if a complete copy is unavailable.

The [Neurai-Qt Seldon tab](../contrib/privacypool/seldon/README.md#neurai-qt-wallet) uses the integrated node. It keeps wallet operations unavailable until the activation block has connected and initial synchronization has completed. Wallet operations remain opt-in. The tab requires a wallet build linked with the Seldon verifier.

Pruning retains the Seldon index. Each activated block adds a checkpoint, even when no private transactions occur. Budget for index growth and startup audit time separately from the space reserved for block files.

## Release checklist

- [ ] Obtain independent review of the final public domain separation, circuits, monetary accounting, wallet recovery, FFI and dependencies. Record the reviewed tree and archive hashes.
- [ ] Select a future public testnet height after checking the live tip and coordinating operators. Rehearse mixed peers, restart, reorganization, mining, restore and reindex on the public network.
- [ ] Test each supported platform and published artifact. Record versions and checksums for the daemon, CLI, transaction tool, Qt and verifier. Check wallet-enabled and walletless nodes.
- [ ] Exercise the deployed pool and downstream readers with the five actions. Compare raw bytes, txid, Merkle root, outputs, fees and payouts. Private spends have no transparent inputs. Their `00 04 00` bytes must remain in both txid and witness streams. An ordinary input-bearing transaction with the same numeric version remains ordinary.
- [ ] Repeat full Mainnet replay against a recent frozen tip with the release build and compare the results with an independent reference. Test both direct upgrades and required index rebuilds.
- [ ] Choose a future Mainnet H with adequate notice. The build requires a multiple of 14,400 blocks to avoid splitting a pre-fork subsidy period. Compute and approve the emission schedule for that exact H.
- [ ] Rebuild and repeat the boundary checks after assigning H. Confirm the peer version, block limits, 30-second target, subsidy, all 21 Mainnet heights including Seldon, eight-anchor window, fee accounting and rollback behavior. Coordinate publication and miner readiness before activation.
