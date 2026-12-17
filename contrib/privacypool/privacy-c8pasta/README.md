# C8P2 privacy pool

C8P2 combines Pasta curves, Halo2 IPA with Zakura, a shared Priority scheduler and ML-KEM-768 for note delivery. The node derives its verification keys locally and checks the configured fingerprint. ML-KEM protects note delivery. The proof system and transaction authorization have separate security assumptions.

This implementation is experimental and awaits independent review. Use disposable funds and a fresh data directory. The ordinary Neurai build excludes C8P2. Public testnet and mainnet activation schedules are unchanged. The isolated build provides RPC access only.

## Build the isolated node

Use a fresh Linux x86-64 source tree for each build configuration. Configure Neurai with wallet support and Berkeley DB. Use Rust 1.97 and the locked dependencies. From this directory, build the library and link it into the daemon.

```sh
cargo build --locked --release --lib --features asm
make -C ../../../src -f Makefile -f ../contrib/privacypool/privacy-c8pasta/native/c8p1.mk neuraid neurai-cli
```

Omit `--features asm` for the portable Rust build. If Cargo uses a custom target directory, pass `C8P_LIB` with the full path to `libneurai_c8p1.a` to make. Keep ordinary and isolated object files separate.

Berkeley DB is the default. Use the [ordinary SQLite build option](../../../doc/build-unix.md#optional-sqlite-wallet-storage) or append `SQLITE_SRC=/absolute/path/to/amalgamation` to the lab make command in a fresh tree. Choose one method. That directory must contain `sqlite3.c` and `sqlite3.h` from SQLite 3.51.3 or later. Run with `-walletdb=sqlite -wallet=private.sqlite` for one explicit SQLite wallet. The isolated wallet retains its own database identifier and C8P2 settings. Preserve backups and keep each wallet on its original backend. There is no automatic conversion from another database or earlier pool.

## Network and activation

The isolated network uses the testnet genesis, distinct wire magic, the `testnet-c8p2-wire2-lab` directory and ports 29204 for peers and 29205 for RPC. Use a network namespace with only loopback available. Set `HEIGHT` to the agreed positive Positronic activation height and `DATADIR` to an empty directory.

```sh
../../../src/neuraid -testnet -datadir="$DATADIR" -connect=0 -dnsseed=0 -discover=0 -listen=0 \
  -c8clabheight="$HEIGHT" -c8cprofile=6c600ab22d6a0057063e2957e49555b772c1e530c22e5690995afadcd6e3845e \
  -c8cwallet=1
```

Use the same profile and height for all peers and for reindexing. The height is part of the wallet scope and the index fingerprint. `getc8cstate` reports the confirmed state. Admission checks the next block height. The wallet supports `getnewprivateaddress`, `privatedeposit`, `privatesend`, `privatewithdraw`, `getprivatebalance`, `listprivatetransactions` and `rescanprivatewallet`. Use integer base units for amounts and fees. The wallet funds each deposit with one confirmed P2PKH output worth the credited amount plus the fee. Private spends pay their own fee from the pool. The confirmed state reports gross `outflow` including private fees and public payouts. Run `neuraid -help -help-debug` for additional options.

## Strengthened note hash

Every Poseidon hash in the pool uses the strengthened parameters of the Neptune library, which add a quarter more partial rounds to the reference set. A hash of two inputs runs 8 full and 69 partial rounds. A hash of four inputs runs 8 full and 70 partial rounds. The five circuits keep their sizes, and the split circuit leaves 24 free rows. The deposit pairs its width-three partial rounds in one row, as the spends do. A deposit proof takes 2,368 bytes and its action row 3,598 bytes. The other sizes are unchanged.

This revision changes commitments, nullifiers, tree roots, addresses and the verification key fingerprint. Use a fresh data directory and the profile shown above. The node refuses a data directory, a transaction or a block written by an earlier build. An address issued by an earlier build is rejected. Issue a new one.

## Wire revision 2

Use a fresh store for this revision. The isolated peer magic is `43 38 50 82`. The verification key fingerprint covers the circuits. Wire rules, prices and database compatibility must be checked separately. The legacy build switch, makefile and library names remain internal.

Block readers must preserve all input-bearing versions including `0x32503843`. A private spend uses the following wire layout.

| Field | Encoding |
|---|---|
| Version | `43 38 50 32`, little-endian |
| Extended prefix | `00 04`, dummy and exclusive option |
| Actual input count | `00` |
| Outputs | Standard vector with one output, or two for a withdrawal |
| Lock time | Four zero bytes |

Include the prefix and empty input count in both transaction hashes. Option 4 carries no witness or reference-input data. The first output has zero value and carries `OP_RETURN OP_PUSHDATA2`, marker `C8P2`, the fixed action row and an unsigned 64-bit little-endian fee. A withdrawal adds the exact P2PKH payout. The public spend context commits to the version, option byte, lock time and fee under the configured genesis, activation and profile. Deposits keep version 2 with a real input, the credit on the carrier and no fee suffix. Readers should recognize the encoding independently of height. Validation enforces activation with the candidate block height.

`privatedeposit txid index amount fee [account]` credits the requested amount. `privatesend amount fee recipient [account]` and `privatewithdraw amount fee destination [account]` specify net amounts. Wallet fee choices and consensus fees for private spends are 10,000,000, 20,000,000, 40,000,000, 80,000,000 and 160,000,000 base units. Transparent deposit fees follow ordinary consensus accounting. Above 256 pending work units local admission requires at least 20,000,000 per payment. The pending cap is 512 units. Price tiers disclose urgency and do not guarantee inclusion.

## Validation and recovery

Each deposit has its own confirmed funding outpoint. Block validation checks the parent state, identifiers, proofs and monetary totals. The work budget is 256 units per block. A deposit costs one unit, a transfer, split or withdrawal costs five, and a join costs nine. The scheduler shares up to four workers between block processing and one local proof at a time.

The P2A1 address family depends on genesis, wallet seed and account. A compatible change of height or verifier preserves addresses. Keep the original passphrase, issued count, chain history and profile metadata with the backup. On a fresh wallet, `restoreprivateaccounts [issued_count]` restores the exact trusted count or reserves all 64 addresses if the count is unknown. Exhaustion leaves no address available for new issuance.

The isolated node requires unpruned blocks and rejects positive values of `-prune`. The wallet supports up to 150,000 receipts including spent notes. The incremental journal and encrypted witness segments allow recovery from verified checkpoints. Use `rescanprivatewallet check` to check saved receipts and witnesses, `start` for a full scan or `resume` to reuse verified progress. Retry a scan after a tip change. Old experimental storage and queue options are rejected. The wallet now uses paged receipts, segmented witnesses, indexed paths and a five-second queue wait.

Before upgrading, keep an offline backup. Some older wallets lack witness metadata or parity. If `rescanprivatewallet check` reports an incomplete check without damaged pages, run `rescanprivatewallet start` with the full block history, then repeat `check`. Stop if it still fails, the balance differs or the wallet reports damage. Never treat a successful balance read as a completed integrity check.

## Reviewing an interrupted outgoing payment

Use `getprivatepayment [original_txid]` in the same unlocked wallet. Without an ID it reads the last saved outgoing payment. Verify the destination, account, net amount, fee, current attempt and chain tip. Both amounts are in base units. This command returns sensitive payment details.

- For `absent`, use `retryprivatepayment original_txid current_txid tip relay` to submit the exact saved transaction.
- For `expired`, use `retryprivatepayment original_txid current_txid tip reprove` to authorize one new proof. The note identifiers, action type, destination, amount and fee must be preserved. The original notes are selected directly from the saved payment, even if a new exact-value note has arrived. A change to the chain tip requires a new review. An unavailable source prevents reproof. The fee cannot be raised through this command.
- For `pending`, `reserved`, `spent` or `confirmed`, retry is disabled. A reorganization can change the settled attempt. Check the original ID again before taking action. An old backup can report `spent` when a newer attempt actually settled. Check the recipient and the active chain before taking any further action. A separate payment could pay twice if an old attempt returns after a reorganization.

The wallet commits an encrypted record before submission. This is separate from network acceptance. No automatic retry occurs. Each original payment can record up to 64 attempts. Keep a current wallet backup. A seed alone cannot recreate outgoing instructions, and an older backup may lack later attempts. The lookup scope includes genesis, activation height and verifier. Deposits are outside this workflow. The eight-root window is unchanged. Late delivery can still cause expiry.

Save the original transaction ID for each outgoing payment. There is no receipt listing, automatic expiry or deletion policy. A failed relay can also leave a record. Plan for database growth and keep current backups.
