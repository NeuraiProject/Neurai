# Experimental Seldon account disclosure

This branch is for disposable test funds and independent review. Mainnet has no Seldon height. Testnet parameters specify block 10. Use a fresh isolated chain with matching binaries, the public verifier fingerprint in [the build guide](../contrib/privacypool/seldon/README.md) and new accounts. Never test a changed consensus profile on a live network without a coordinated rollout.

The [Seldon pilot](seldon-eu-pilot.md) explains what each form of evidence shows and how to reconcile a private payment, change and a withdrawal.

## Which SLA1 address to check

For a payment from Alice to Bob, verify the payment proof against **Bob's receiving address** and the agreed amount. For a review of Alice's account, pass **Alice's address** as the second argument to `importprivateviewkey`. Obtain each address from its owner independently. Both incoming and audit keys for an account reconstruct the same [SLA1 address](../contrib/privacypool/seldon/README.md#sla1-private-addresses).

The address scope depends on the network genesis, address domain and `SLA1` marker. Portable keys additionally bind the activation height and verifier profile. Use addresses and keys issued together for this test. Never edit a stored address to match a prefix.

## Reproduce the pilot

Build the Rust library and C++ binaries together. Use an unpruned receiving node with a BIP39 wallet, issued Seldon accounts and `-seldonwallet=1`. The independent reader can run with `-disablewallet`. It needs the validated chain, Seldon checkpoints and blocks containing pool activity. No transaction index is needed. The RPCs refuse mainnet. No personal details or public identity registry are added to transactions.

From a configured build with public Seldon support, run these tests with the path to the built binaries. Each creates its own isolated regtest network.

```sh
export NEURAI_REQUIRE_SELDON=1
python3 test/functional/feature_seldon_schedule.py --srcdir="$PWD/src"
python3 test/functional/feature_seldon_audit.py --srcdir="$PWD/src"
python3 test/functional/feature_seldon_fork.py --srcdir="$PWD/src"
```

The first test separates the heights. The second runs two wallets and one reader with `-forkheight=400 -seldonheight=410`. It checks account isolation, disclosure, tampering, an interval starting after a deposit, a rollback, restart and reimport. The last test covers the same-height rehearsal, a two-note join, four transparent script families, rejection of direct Legacy access and index recovery.

## Choose the narrowest sufficient evidence

| RPC | Result and authority |
|---|---|
| `getprivatepaymentproof txid height [account]` | An unlocked sender wallet discloses the first private output of one confirmed transfer, split or join. Account defaults to 0. |
| `verifyprivatepaymentproof txid height destination amount proof` | A reader without any account key checks the original encrypted delivery and note commitment in the specified active block. The amount is an integer in base units. |
| `exportprivateviewkey [account]` | A portable incoming key, prefixed with `xsview1`, for one issued account. It reveals receipts including change. It cannot determine which notes were spent. |
| `exportprivateauditkey [account]` | A portable `xsaudit1` key, adding spend matching and decryption of outgoing copies. It grants no spending authority. |
| `importprivateviewkey key [expectedaddress]` | Accepts either type. Supply a separately authenticated account address. The result gives the checked address, access type, a random session handle and its lifetime. |
| `scanprivateaudit handle [startheight [endheight]]` | Confirmed account events, with spend and balance data only for audit sessions. |
| `exportprivateauditreport handle [startheight [endheight]]` | JSON report for an audit session. The caller chooses storage and redaction. No file is written on the node. |
| `forgetprivateviewkey handle` | Removes the local session. All sessions become unusable after 15 minutes or a restart. Expired entries are cleared on session access and at shutdown. |

The portable keys are **unencrypted secrets**. They cover past and future activity for the account. Neither a date filter nor session expiry revokes a copied key. Use separate disposable accounts. Keep secrets out of process arguments, console history, files, request tracing and issue reports. Use confidential local authenticated RPC, or `neurai-cli -stdin` for sensitive arguments. Do not copy real wallet material into the pilot. An import checks the checksum, chain genesis, activation height, verifier profile and access type. The checksum detects copying errors. Authenticate the account address separately.

### Example with in-memory RPC clients

Here `sender` and `reviewer` are already authenticated local clients on matching nodes. Obtain `txid`, `height`, `expected_destination` and `expected_amount` from the agreed payment record. Compare the block and the network independently.

```python
p = sender.getprivatepaymentproof(txid, height, 0)
result = reviewer.verifyprivatepaymentproof(
    txid, height, expected_destination, expected_amount, p["proof"])
assert result["valid"] and result["blockhash"] == p["blockhash"]
assert reviewer.getblockhash(0) == p["genesis"]
assert reviewer.getseldonstate()["profile"] == p["profile"]
```

Wrong amount, recipient or one-time opening fails verification. A missing block, wrong height, orphan, unsupported action or malformed request raises an RPC error. Treat either outcome as insufficient evidence. The proof is transferable and reusable. A verifier must track the chain, transaction and slot to prevent double accounting. It proves neither sender identity, receipt by a person, a fresh challenge nor economic origin.

Use the following separate flow only when a controlled account review is intended. In this example `expected_account` is the independently authenticated Seldon address of the sender's account.

```python
session = reviewer.importprivateviewkey(sender.exportprivateauditkey(0), expected_account)
try:
    report = reviewer.exportprivateauditreport(session["handle"], start, end)
    assert reviewer.getblockhash(end) == report["blockhash"]
    assert report["partial_events"] == 0
finally:
    reviewer.forgetprivateviewkey(session["handle"])
```

## Reading a report

The interval is inclusive. Matching starts at activation to identify spends of earlier receipts. The reader checks the active branch and checkpoints and reads blocks with new commitments or spends. An unavailable checkpoint, missing required block or inconsistent branch aborts the scan. After a reorganization, check the end hash and repeat. Reports cover at most 1,000 account events per call and the scanner tracks up to 150,000 unspent receipts. For longer periods, split the interval. Use consistent end hashes, validate continuity and reconcile balances.

Amounts are decimal strings in base units (100,000,000 per XNA). Add `received_including_change` to `opening_balance` and subtract `spent_notes_total` to reproduce `closing_balance`. Spent notes are gross. Do not subtract the fee again. A split can credit change and consume a larger note in the same event. Each `spent_notes` item references an earlier transaction and slot. The report carries no read key, session handle or payment opening. It still reveals sensitive relationships and is an unsigned snapshot. Reproduce it from the validated chain when independent verification is needed.

An incomplete sender copy, missing change or partially attributed join can produce a `partial` event. A zero count cannot prove global completeness. A custom payer may publish an unreadable delivery, and the disclosed account may be just one of many. The report does not trace prior holders across accounts or identify the sender of an incoming private receipt.

## Protocol review points

- The address magic is `SLA1`. The account derives a tracking key under a separate Poseidon domain (tag 6). The owner commits to that intermediate key. Nullifiers use the tracking key and note commitment. The deposit and spend circuits constrain the original spending preimage, tracking key and owner. Incoming keys contain only the receiving ML-KEM seed and owner. Audit keys add the tracking key.
- Each transfer, split or join adds a 1,312-byte sender record. It contains a 12-byte nonce and an AES-256-GCM ciphertext with tag covering the recipient encoding and the fresh 32-byte ML-KEM encapsulation randomness of the payment output. The derived encryption key binds the tracking key, source and commitment. The incoming record is authenticated as associated data. Both records are bound into the action proof. A split's second incoming record is change.
- A selective disclosure reveals only the first output's encapsulation randomness. The verifier reconstructs the encapsulation for the supplied recipient, checks the ciphertext, authenticates the amount and randomness, and recomputes the public commitment. The receiver's long-lived decapsulation key stays private.
- Consensus enforces the action relation and record shape. Successful decryption of the sender copy is a wallet property. Independent review must cover proof constraints, account separation, key handling, maliciously formed records, metadata exposure, the increased proof workload, block capacity and migration before any deployment.
