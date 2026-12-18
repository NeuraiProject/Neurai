# Optional SQLite wallets

SQLite is an experimental, local wallet storage option in [POSIX wallet builds](build-unix.md#optional-sqlite-wallet-storage). The default remains Berkeley DB and `wallet.dat`. The selection requires no activation height or peer upgrade. It does not change consensus rules, address activation, the chain database or the block format.

## Select one wallet

Use the daemon or Qt with the same two options. A missing file creates a **new wallet**. Check the directory and filename before starting.

```sh
neuraid -walletdb=sqlite -wallet=personal.sqlite
neurai-cli getwalletinfo
```

The equivalent settings in `neurai.conf` are

```ini
walletdb=sqlite
wallet=personal.sqlite
```

Confirm that `getwalletinfo` reports the expected `walletname` and `walletdb`. Select one explicit filename ending in `.sqlite` inside the network data directory. Each network uses a distinct wallet identifier. A build without SQLite rejects this selection. Enabling public Seldon v1 wallet operations preserves the network identifier and the ordinary SQLite backup and encryption rules. The [Seldon v1 lab wallet](../contrib/privacypool/seldon/README.md) has a separate SQLite application ID and its own experimental switches.

## First start and interrupted creation

The wallet saves its identity and initial keys together, then fills the remaining key pool in a single transaction. If startup stops during the refill or the first scan, reopen the same wallet to finish. Once the identity is saved, the wallet reuses it.

Ordinary SQLite wallets also group later refills at startup, on unlock and during `keypoolrefill`. Each refill commits the HD counters, ordinary and strict key pools, keys and scripts together. If a refill fails after the wallet starts updating keys in memory, the wallet refuses further writes, the node shuts down in order and exits with code 88. The same applies to a failed key encryption or passphrase change, and to a wallet that cannot store the changes of a connected or disconnected block. In that last case the next start scans the chain again from the last position the wallet stored. Correct any storage problem and restart with the same wallet and its recovery files. Check the key pool size and retry the operation if needed. Startup rescans commit changes in groups of up to 128 blocks and advance the wallet locator after the scan succeeds. If a block cannot be read during the scan, startup stops and names its height. Repair the block data, for example with `-reindex`, and start again.

If creation failed before the identity was saved, correct the options and retry with the same filename. For a restore, always supply the original recovery words, passphrase and address type again. An interrupted command-line restore records whether recovery inputs were requested. The marker cannot check their contents. Verify a known receiving address before using a restored wallet.

An older interrupted wallet may already contain partial keys. If the node reports an incomplete initialization with wallet records, keep the file and all sidecars together. Restore a verified backup under a different name. Never delete or overwrite the original to force a fresh start.

## Keep existing wallets

There is no automatic conversion or synchronization. Renaming a file does not convert it. To use your previous Berkeley DB wallet, shut down cleanly, remove the SQLite settings and start with your original wallet options. Retain both wallets and their backups. Returning to the previous wallet does not transfer keys, labels or payments created in the new wallet.

## Back up and restore

- Use `backupwallet` with a fresh destination or the Qt backup action. The backup uses SQLite's backup API and produces a single verified database. Keep the `.sqlite` extension. Existing destinations are refused.
- Ordinary wallets use an exclusive connection with a rollback journal and full synchronization. On macOS, SQLite writers also request `fullfsync`. An empty `-journal` file can remain after a clean shutdown. Close database browsers before starting Neurai. Use the backup command even when the main file looks complete. Keep the wallet with any `-journal`, `-wal` and `-shm` files after an interruption. Earlier SQLite builds and the isolated Seldon v1 wallet use a write-ahead log. Neurai reads pending committed changes when reopening an earlier wallet.
- With the node stopped, place a backup under a new filename in the correct network directory. On POSIX, the wallet must belong to the current user, be a regular file with one link and grant no group or other access. Use permissions `0600`. Restart with the two selection options and verify the wallet identity and balance. A rescan may require historical blocks.
- Wallet key encryption is experimental on SQLite and requires BIP44. It protects wallet key material. Transaction history and metadata remain readable. Preserve a safe backup before encryption and make a fresh one afterwards. Backups made before encryption still contain the previous key material.
- SQLite selection is incompatible with `-salvagewallet`, `-zapwallettxes`, multiple wallet files and `-disablewallet`. Use a restore or rescan instead of Berkeley DB recovery options.

## Damaged wallet records

Neurai runs SQLite's full integrity check on open and when validating a backup. This checks database structure and indexes. It cannot detect every change to a serialized value. An unreadable block locator triggers a scan from genesis. A pruned node may need to download the historical blocks again.

If the node specifically reports a damaged transaction, stop the node, preserve the original files and run with the same wallet options plus `-rescan` on a copy. The node scans the full chain and requires every affected transaction to be recovered. The scan can update the copy even if it stops before completion. Unconfirmed payments and local comments cannot be reconstructed from blocks. Prefer a verified backup whenever possible.

### Last resort for an unreadable payment or local metadata

Only use this procedure on an ordinary SQLite wallet with a fully synchronized, unpruned chain. Stop the node and preserve a separate copy of the original wallet and all sidecars first. The following one-time command reads `damaged.sqlite` and creates a **new** file named `recovered.sqlite` in the same network data directory. An existing destination is refused.

```sh
neuraid -walletdb=sqlite -wallet=recovered.sqlite -walletrecoverfrom=damaged.sqlite -rescan -walletbroadcast=0
```

The node rebuilds confirmed transactions and can omit unreadable payments missing from the local chain. It can also omit unreadable labels, address purposes, key or watch metadata, pool reservations and accounting entries, and rebuild the next history position. Missing reservations can change the next receiving address. The procedure does not repair damaged keys, HD state, scripts, the address type, a mismatched key pool or a failed database integrity check. If recovery is interrupted, retry from the original with another fresh filename.

Recovery never applies a pending `-journal` of the source, because that would modify it. If the node reports an unfinished journal, start it once with the damaged wallet selected and its journal beside it. That start applies the journal even when it then stops at the damaged record. Run the recovery command afterwards.

A refused or interrupted recovery leaves the new file in place, marked as incomplete. It is a full copy of the wallet, including its keys. Delete it once you no longer need it.

**Reconcile the copy before spending.** Check the warnings and omitted transaction IDs in `debug.log`, verify known receiving addresses and compare your payment records and balances. A missing outgoing payment may still confirm later. An incomplete pair of accounting entries can distort account totals. Disabling wallet broadcasts does not make the wallet read-only. After verification, stop the node, make a fresh backup and reopen the recovered file without the one-time recovery options. Keep the original.
