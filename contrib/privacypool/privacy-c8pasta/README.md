# C8P1 privacy pool

C8P1 combines Pasta curves, Halo2 IPA with Zakura, a shared Priority scheduler and ML-KEM-768 for note delivery. The node derives its verification keys locally and checks the configured fingerprint. ML-KEM protects note delivery. The proof system and transaction authorization have separate security assumptions.

This implementation is experimental and awaits independent review. Use disposable funds and a fresh data directory. The ordinary Neurai build excludes C8P1. Public testnet and mainnet activation schedules are unchanged. The isolated build provides RPC access only.

## Build the isolated node

Use a fresh Linux x86-64 source tree for each build configuration. Configure Neurai with wallet support and Berkeley DB. Use Rust 1.97 and the locked dependencies. From this directory, build the library and link it into the daemon.

```sh
cargo build --locked --release --lib --features asm
make -C ../../../src -f Makefile -f ../contrib/privacypool/privacy-c8pasta/native/c8p1.mk neuraid neurai-cli
```

Omit `--features asm` for the portable Rust build. If Cargo uses a custom target directory, pass `C8P_LIB` with the full path to `libneurai_c8p1.a` to make. Keep ordinary and isolated object files separate.

Berkeley DB is the default. To include optional SQLite support, append `SQLITE_SRC=/absolute/path/to/amalgamation` to the make command in a fresh tree. That directory must contain `sqlite3.c` and `sqlite3.h` from SQLite 3.51.3 or later. Run with `-walletdb=sqlite -wallet=private.sqlite` for one explicit SQLite wallet. Preserve backups and keep each wallet on its original backend. There is no automatic conversion from another database or earlier pool.

## Network and activation

The isolated network uses the testnet genesis, distinct wire magic, the `testnet-c8p1-lab` directory and ports 29200 for peers and 29201 for RPC. Use a network namespace with only loopback available. Set `HEIGHT` to the agreed positive Positronic activation height and `DATADIR` to an empty directory.

```sh
../../../src/neuraid -testnet -datadir="$DATADIR" -connect=0 -dnsseed=0 -discover=0 -listen=0 \
  -c8clabheight="$HEIGHT" -c8cprofile=22093a0f7c08b7daaad5cd13cc5133580922a795253ff63bcf1c19d9b05f8280 \
  -c8cwallet=1
```

Use the same profile and height for all peers and for reindexing. The height is part of the wallet scope and the index fingerprint. `getc8cstate` reports the confirmed state. Admission checks the next block height. The wallet supports `getnewprivateaddress`, `privatedeposit`, `privatesend`, `privatewithdraw`, `getprivatebalance`, `listprivatetransactions` and `rescanprivatewallet`. Use integer base units for amounts and fees. Each operation requires a confirmed P2PKH input. For deposits its value must equal the amount plus the fee. Other actions require an input equal to the fee. Run `neuraid -help -help-debug` for additional options.

## Validation and recovery

Each deposit has its own confirmed funding outpoint. Block validation checks the parent state, identifiers, proofs and monetary totals. The work budget is 256 units per block. A deposit costs one unit, a transfer, split or withdrawal costs five, and a join costs nine. The scheduler shares up to four workers between block processing and one local proof at a time.

Retain unpruned blocks. The default wallet supports up to 150,000 receipts including spent notes. The incremental journal and encrypted witness segments allow recovery from verified checkpoints. `rescanprivatewallet check` checks saved receipts and witnesses. Use `start` for a full scan or `resume` to reuse verified progress. A read-only recovery can follow up to 16 tip extensions and 4,096 additional blocks. Retry after a detached tip.

With incremental mode enabled, `-c8presume=1` optionally stores encrypted discovery intervals covering up to 32 blocks each. The default `-c8presumemb=256` limits serialized discovery keys and values per wallet. The allowed range is 1 to 4,096 MiB. A smaller limit takes effect on the next enabled discovery scan. Allow extra space for other records, database overhead and backups. Record sizes may disclose wallet activity.

For larger histories, `-c8parchive=1` reconstructs balances and exact single-note withdrawals from active-chain blocks in windows of 100,000 positions. These operations exclude orphan history and leave the ordinary journal unchanged. Recovery can exceed the client's default RPC timeout.
