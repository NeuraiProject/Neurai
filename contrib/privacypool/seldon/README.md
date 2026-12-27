# Seldon v1 privacy pool

Seldon is the Neurai privacy protocol. Version 1 combines Pasta curves, Halo2 IPA with Zakura, a shared Priority scheduler and ML-KEM-768 for note delivery. The node derives its verification keys locally and checks the configured fingerprint. ML-KEM protects note delivery. The proof system and transaction authorization have separate security assumptions.

This implementation is experimental and awaits independent review. This branch sets Seldon activation at block 10 for public testnet. Mainnet has no scheduled height. Use disposable funds for rehearsals. See the [activation and upgrade guide](../../../doc/seldon-deployment.md).

## Protocol identity

Seldon has its own activation height and protocol version. Run `neurai-cli -testnet -datadir="$DATADIR" getseldonstate` against a testnet node. Check `protocol` (`Seldon`), `version` (`1`) and `profile` before using a wallet or reader. The version describes the protocol independently of the Cargo package release and the verifier fingerprint.

| Version | Carrier | Address prefix and family | State | Lab network magic |
|---|---|---|---|---|
| 1 | `SLD1` | `xsel` and `SLA1` | `SLS1` | `53 4c 44 81` |

### SLA1 private addresses

Seldon v1 uses one private address format, `SLA1`. Run `getnewprivateaddress` on the receiving wallet to reserve an account. Share the entire address with the sender. It starts with `xsel534c4131` and contains 2,596 characters. Qt checks it before confirmation. The `privatesend` RPC checks it before scanning the wallet. Both use the same Rust decoder.

The four literal characters `xsel` precede 2,592 lowercase hexadecimal characters. Decoding the hexadecimal part yields 1,296 bytes.

| Byte offsets | Size | Field |
|---|---:|---|
| 0–3 | 4 | ASCII `SLA1` (`53 4c 41 31`) |
| 4–35 | 32 | Address scope for the selected network |
| 36–1287 | 1,252 | Note domain, owner, ML-KEM-768 public key and recipient checksum |
| 1288–1295 | 8 | First eight bytes of SHA-256 over bytes 0–1287 |

The [address codec](ipa/src/address_codec.rs) computes the scope as `SHA256(ADDRESS_DOMAIN || genesis || "SLA1")`. The genesis hash uses the node's internal byte order, the reverse of the hexadecimal RPC display. The public and isolated builds use distinct [address domains](src/protocol.rs). The wallet uses this scope with the BIP39 seed and account index to derive spending and receiving keys. Changing the marker changes those keys. For a fresh pilot, issue addresses and export any read keys from the same build. Editing an address prefix cannot convert an account.

The decoder checks the marker, scope, checksum and embedded recipient. Authenticate the full address with the recipient independently. An address alone grants no access to the account history. See the [disclosure guide](../../../doc/seldon-audit.md) for proof and read-key options.

## Build for public network parameters

The [depends system](../../../depends/README.md#seldon-verifier) builds this library with a pinned toolchain, and `configure` finds it. That path needs neither Rust nor the steps below.

To build it yourself, use a fresh build tree with the [normal dependencies](../../../doc/build-unix.md) and Rust 1.97. From the repository root, build the locked Rust library for the same target as the node. The following example uses the portable profile.

```sh
pool=contrib/privacypool/seldon
cargo build --manifest-path "$pool/Cargo.toml" --locked --release --lib --features public-network
./autogen.sh
./configure --with-seldon="$PWD/$pool/target/release/libneurai_seldon.a"
make -C src neuraid neurai-cli neurai-tx
```

The public fingerprint is `e468453a7ce3124840362e08179105522e863beec1622da0ad572583154837a2`. Public and lab builds have different verifier, note and receiving address domains. Public addresses also bind to the chain genesis. Never send between the two profiles, even on chains with the same genesis. Keep separate data directories.

The verifier runs independently of the wallet. Enable wallet operations with `-seldonwallet=1` on a scheduled network. Use Berkeley DB by default or configure optional SQLite on supported POSIX targets. Public Seldon wallets retain each backend's normal storage, backup and key encryption behavior.

## Neurai-Qt wallet

Configure the build above with wallet support and `--with-gui=qt6`, then run `make -C src qt/neurai-qt`. The **Seldon** tab uses the integrated node and the current wallet. It needs no separate RPC server, credentials or external proof parameters. Builds without Seldon omit the tab.

On a scheduled network use a backed-up BIP39 wallet with full history and `-seldonwallet=1 -prune=0`. Wait for synchronization and for the activation block to connect. For local testing, use a fresh, disposable data directory with `-regtest -forkheight=4`. The public testnet activation height is set to block 10. Mainnet has no scheduled activation. Leave private wallet operations disabled there.

1. Select **Refresh** to read the wallet. If restoring from seed, [recover the accounts](#validation-and-recovery) before issuing addresses. **New private address** reserves one of 64 accounts. Back up the wallet after each issue. Selecting an existing account retrieves the same address without reserving another.
2. Use **Receive** to copy the entire private address. **Deposit** consumes one confirmed P2SH, PQ v2 or ECDSA v3 output the wallet can sign and credits its value minus the selected fee. Check the funding outpoint and net credit before approving.
3. **Private send** takes a complete Seldon address and a net XNA amount. **Withdraw** pays a P2SH, AuthScript v1, PQ v2 or ECDSA v3 address from an exact note. Select a recent note to calculate the payout or enter the net amount for an older note. The chosen account pays the fee. Check the account, destination and total debit before confirming.
4. Save the transaction ID. Refresh after a block or payment to update the selected account's balances. **Receipts** shows the latest 100 receipts across all accounts, including spending transaction IDs. If a submission is interrupted, [check the saved payment](#reviewing-an-interrupted-outgoing-payment) before sending again. Qt never resubmits automatically.

Scans and proofs run on a worker thread. If the wallet was locked, Qt requests an unlock for the operation and restores the lock when it finishes. **Hide details** clears the page. Leaving the tab also clears it, and encrypted wallets hide the displayed snapshot after two minutes. Text copied to the system clipboard can remain there.

## Public updates for local wallets

Read `getseldonstate` to pin the profile, tip, cumulative `leaves` and
`spent`. The `updates_max_blocks` field advertises the range RPC. With both
counters at zero the complete history is empty. A zero balance alone does
not establish this.

```sh
neurai-cli -testnet -datadir="$DATADIR" getseldonupdates 10 4105
```

Both heights are inclusive, from Seldon activation through the confirmed
tip. Request at most 4096 heights at a time. The node compares the two
cumulative counters and subdivides only intervals that changed. It reads
and checks the corresponding blocks and returns their Seldon transactions
in chain order. After 256 KiB of transaction hex it finishes the current
block and ends the page. A single block can exceed that target.

Check `format` (`seldon-updates-v1`), `genesis`, `profile`, `activation_height`
and the page's `previousblockhash` against the previous page's `blockhash`.
The `blocks` array omits empty heights. Each entry contains `height`, `hash`,
`previousblockhash` and `tx` with `txid` and `hex`. Replay the unchanged
heights as well to age the window of accepted roots. Check local counters
against the page's cumulative `leaves` and `spent`, then continue at the
returned `endheight + 1`. Recheck the active tip before displaying balances.
Restart on a branch change.

Use an archival node with `txindex=1` for deposit funding lookups. The
client relies on a trusted validating node for complete active-chain data.
This read requires no wallet, key, address, account or extra index.
Enable the RPC on the node and relay before using range scans on mobile.

## Build the isolated node

Use a fresh Linux x86-64 source tree for each build configuration. Run `./autogen.sh` from the repository root and add `--with-seldon=lab` to the Neurai configure command with wallet support and Berkeley DB. This mode reserves the verifier and build flags for the additional makefile below. Use Rust 1.97 and the locked dependencies. From this directory, build the library and link it into the daemon.

```sh
cargo build --locked --release --lib --features asm
make -C ../../../src -f Makefile -f ../contrib/privacypool/seldon/native/seldon.mk neuraid neurai-cli
```

Omit `--features asm` for the portable Rust build. If Cargo uses a custom target directory, pass `SELDON_LIB` with the full path to `libneurai_seldon.a` to make. Keep ordinary and isolated object files separate.

Berkeley DB is the default. Use the [ordinary SQLite build option](../../../doc/build-unix.md#optional-sqlite-wallet-storage) or append `SQLITE_SRC=/absolute/path/to/amalgamation` to the lab make command in a fresh tree. Choose one method. That directory must contain `sqlite3.c` and `sqlite3.h` from SQLite 3.51.3 or later. Run with `-walletdb=sqlite -wallet=private.sqlite` for one explicit SQLite wallet. The isolated wallet retains its own SQLite application ID (`0x534c4431`). The isolated SQLite options are `-seldonsqlitebatch`, `-seldonsqlitebackup` and `-seldonsqliteencrypt`. Each defaults to zero. Wallet key encryption leaves transaction history readable. Preserve backups and keep each wallet on its original backend. There is no automatic conversion from another database or earlier pool.

## Isolated network and activation

The isolated network uses the testnet genesis, distinct wire magic, the `testnet-seldon-v1-lab` directory and ports 29204 for peers and 29205 for RPC. Use a network namespace with only loopback available. Set `HEIGHT` to the agreed positive Positronic activation height and `DATADIR` to an empty directory.

```sh
../../../src/neuraid -testnet -datadir="$DATADIR" -connect=0 -dnsseed=0 -discover=0 -listen=0 \
  -seldonlabheight="$HEIGHT" -seldonprofile=fb423ad3867f3088c8d5da8bb3b43377ed329145978f3135feb9472b976ddd05 \
  -seldonwallet=1
```

Use the same profile and height for all peers and for reindexing. The height is part of the wallet scope and the index fingerprint. `getseldonstate` reports the confirmed state. Admission checks the next block height. The wallet supports `getnewprivateaddress`, `privatedeposit`, `prepareprivatedeposit`, `privatesend`, `privatewithdraw`, `getprivatebalance`, `listprivatetransactions` and `rescanprivatewallet`. Use integer base units for amounts and fees. The wallet funds each deposit with one confirmed eligible output worth the credited amount plus the fee. Private spends pay their own fee from the pool. The confirmed state reports gross `outflow` including private fees and public payouts. Use `-seldonindexlimit` to set a local identifier limit, `-seldonrecheck` to choose pending proof verification and `-seldonminingage` to enable local age preference. Run `neuraid -help -help-debug` for defaults and constraints.

### Experimental disclosure on test networks

See the [audit and payment verification guide](../../../doc/seldon-audit.md). Use a fresh isolated chain with matching binaries and disposable accounts. The first public activation remains subject to coordination and review.

### Eligible public scripts

Consensus applies the same rule to the confirmed output spent by a deposit and to the payout of a withdrawal. The entire locking script must be P2SH or a 32-byte AuthScript program of version 1 (contract), 2 (strict PQ) or 3 (strict ECDSA), active at the candidate block height. Legacy P2PKH, other witness versions and scripts with appended asset data are excluded in both directions. The original script must authorize the deposit under ordinary transaction rules.

The rule covers the immediate input or payout only. A later transparent payment can spend a withdrawal to pay a Legacy address. An operator using P2SH or AuthScript can still receive a direct withdrawal. The rule does not identify operators or establish the history of the funds.

For an externally managed contract, run `prepareprivatedeposit txid vout amount fee [account]` on the intended receiving wallet. The returned transaction hex credits that wallet's issued private account. The RPC does not reserve the coin, sign or broadcast. Only sign a template from a trusted receiving wallet. Complete the input script or witness with the appropriate tooling and submit with `sendrawtransaction`. Use `privatedeposit` for wallet-spendable outputs.

Rebuild the Rust library and C++ binaries together. The wallet interface now passes the complete variable-length funding script (public ABI 3, isolated lab ABI 5). Existing experimental chains with P2PKH pool operations are incompatible with this consensus rule. Use a fresh test chain for the pilot.

## Strengthened note hash

Every Poseidon hash in the pool uses the strengthened parameters of the Neptune library, which add a quarter more partial rounds to the reference set. A hash of two inputs runs 8 full and 69 partial rounds. A hash of four inputs runs 8 full and 70 partial rounds. The experimental disclosure profile introduces an intermediate tracking key in the deposit and spend relations. Deposit proofs use k=8 and 2,368 bytes. All spend proofs use k=12 and 2,656 bytes. In action order, the carrier rows are 3,598, 5,230, 2,761, 6,419 and 5,262 bytes before any fee suffix.

## Seldon v1 wire format

The verifier fingerprint covers the circuits. Readers also need the correct wire rules and network configuration. The fingerprint passed to `-seldonprofile` above applies only to the isolated lab.

The public protocol reserves the `SLD1` marker at activation. The isolated lab also rejects nine retired deposit markers. On public networks those older prefixes follow the ordinary `OP_RETURN` rules and never credit the pool. Use the private wallet RPCs to create deposits.

Block readers must preserve all input-bearing versions including `0x31444c53`. A private spend uses the following wire layout.

| Field | Encoding |
|---|---|
| Version | `53 4c 44 31`, little-endian |
| Extended prefix | `00 04`, dummy and exclusive option |
| Actual input count | `00` |
| Outputs | Standard vector with one output, or two for a withdrawal |
| Lock time | Four zero bytes |

Include the prefix and empty input count in both transaction hashes. Option 4 carries no witness or reference-input data. The first output has zero value and carries `OP_RETURN OP_PUSHDATA2`, marker `SLD1`, the fixed action row and an unsigned 64-bit little-endian fee. A withdrawal adds one public payout and commits to its exact script. The public spend context commits to the version, option byte, lock time and fee under the configured genesis, activation and profile. Deposits keep version 2 with one real input and its normal scriptSig or witness, the credit on the carrier and no fee suffix. Readers should recognize the encoding independently of height. Validation enforces activation with the candidate block height.

`privatedeposit txid index amount fee [account]` credits the requested amount. `privatesend amount fee recipient [account]` and `privatewithdraw amount fee destination [account]` specify net amounts. Wallet fee choices and consensus fees for private spends are 10,000,000, 20,000,000, 40,000,000, 80,000,000 and 160,000,000 base units. Transparent deposit fees follow ordinary consensus accounting. Above 256 pending work units local admission requires at least 20,000,000 per payment. The pending cap is 512 units. Price tiers disclose urgency and do not guarantee inclusion.

## Validation and recovery

Each deposit has its own confirmed funding outpoint. Block validation checks the parent state, identifiers, proofs and monetary totals. The work budget is 256 units per block. A deposit costs one unit, a transfer, split or withdrawal costs five, and a join costs nine. The scheduler shares up to four workers between block processing and one local proof at a time.

The [SLA1 address](#sla1-private-addresses) remains stable across compatible changes of activation height or verifier. Keep the original passphrase, issued count, chain history and profile metadata with the backup. On a fresh wallet, `restoreprivateaccounts [issued_count]` restores the exact trusted count or reserves all 64 addresses if the count is unknown. Exhaustion leaves no address available for new issuance.

The index becomes bound to the activation height and verifier with the first checkpoint. Reindexing before activation leaves the schedule changeable while no records exist. A rollback preserves the binding. See the [migration guide](../../../doc/seldon-deployment.md) for recovery.

Validators can prune blocks with `-seldonwallet=0`. Private wallet operations require `-prune=0` and complete block history. The wallet supports up to 150,000 receipts including spent notes. The incremental journal and encrypted witness segments allow recovery from verified checkpoints. Use `rescanprivatewallet check` to check saved receipts and witnesses, `start` for a full scan or `resume` to reuse verified progress. Retry a scan after a tip change. Old experimental storage and queue options are rejected. The wallet now uses paged receipts, segmented witnesses, indexed paths and a five-second queue wait.

Before upgrading, keep an offline backup. Some older wallets lack witness metadata or parity. If `rescanprivatewallet check` reports an incomplete check without damaged pages, run `rescanprivatewallet start` with the full block history, then repeat `check`. Stop if it still fails, the balance differs or the wallet reports damage. Never treat a successful balance read as a completed integrity check.

## Reviewing an interrupted outgoing payment

Use `getprivatepayment [original_txid]` in the same unlocked wallet. Without an ID it reads the last saved outgoing payment. Verify the destination, account, net amount, fee, current attempt and chain tip. Both amounts are in base units. This command returns sensitive payment details.

- For `absent`, use `retryprivatepayment original_txid current_txid tip relay` to submit the exact saved transaction.
- For `expired`, use `retryprivatepayment original_txid current_txid tip reprove` to authorize one new proof. The note identifiers, action type, destination, amount and fee must be preserved. The original notes are selected directly from the saved payment, even if a new exact-value note has arrived. A change to the chain tip requires a new review. An unavailable source prevents reproof. The fee cannot be raised through this command.
- For `pending`, `reserved`, `spent` or `confirmed`, retry is disabled. A reorganization can change the settled attempt. Check the original ID again before taking action. An old backup can report `spent` when a newer attempt actually settled. Check the recipient and the active chain before taking any further action. A separate payment could pay twice if an old attempt returns after a reorganization.

The wallet commits an encrypted record before submission. This is separate from network acceptance. No automatic retry occurs. Each original payment can record up to 64 attempts. Keep a current wallet backup. Recovery of an encrypted sender copy from a confirmed block does not restore local payment instructions or failed attempts. A seed alone cannot recreate those instructions, and an older backup may lack later attempts. The lookup scope includes genesis, activation height and verifier. Deposits are outside this workflow. The eight-root window is unchanged. Late delivery can still cause expiry.

Save the original transaction ID for each outgoing payment. There is no receipt listing, automatic expiry or deletion policy. A failed relay can also leave a record. Plan for database growth and keep current backups.

## Adding protocol versions

Keep the v1 entries above and append a row for each new protocol version. Preserve the v1 decoding and validation rules for its historical blocks. Decide activation, address compatibility, recovery and replay rules before adding a new version. A future upgrade must explicitly select the rules that apply at each height.

The [Rust protocol](src/protocol.rs) and [native profile](core/native/ipa_profile.h) define the identifiers. Domain strings such as `Neurai/Seldon/address/v1` and `Neurai/Seldon/XNA/spend/v1` are exact hash inputs. Change them only with a reviewed compatibility plan. The spend context includes the little-endian transaction version and exclusive option. Keep the [Rust](ipa/src/input_context.rs) and [C++](core/native/reserve.h) encodings identical.

Before publishing another version, check the verifier fingerprint on both Rust builds. Exercise all five actions, index reconstruction, wallet recovery, old and new addresses, ordinary transaction decoding and activation boundaries. Qualify external readers separately.
