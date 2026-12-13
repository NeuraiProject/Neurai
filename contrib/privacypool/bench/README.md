# Privacy pool history paging benchmarks

Two scripts that measure how the node serves a pool's confirmed history through `getprivacypoolupdates`: how
many calls and bytes a full read takes for a given page limit, and how long the node takes to answer. They test
the RPC transport and its indexes only. No proofs are generated or verified.

| Script | Runs against | What it does |
|---|---|---|
| `regtest_pages.py` | A temporary regtest node it starts and removes | Builds a synthetic state thread and reads it with several page limits |
| `pages.py` | A running node of yours | Reads the history of an existing pool with several page limits |

## Requirements

- Python 3 with the standard library only.
- A node with `-txindex=1 -spentindex=1`. The RPC needs both.
- `regtest_pages.py` also needs a tree built with the wallet enabled, because it uses the functional test
  framework in `test/functional` and funds its transactions from the node wallet.

## A synthetic thread on regtest

```sh
python3 contrib/privacypool/bench/regtest_pages.py --srcdir "$PWD/src"
```

The script confirms 2,000 AuthScript transactions of 16,517 bytes each, ten per block, each spending the output
of the previous one. It then:

1. reads the whole thread and checks that every transaction comes back in order and byte for byte;
2. reads it three times with each page limit (20, 100 and 1,000) and reports the median;
3. reads it four times in series and four times at once;
4. restarts the node and asks again with the cursor it already had;
5. confirms one more transaction and asks again with that cursor.

It accepts the options of the functional test framework, such as `--tmpdir` and `--nocleanup`.

## An existing pool

```sh
python3 contrib/privacypool/bench/pages.py contrib/privacypool/privacy-c7/c7-testnet.json \
    --port <rpc port> --cookie <datadir>/.cookie
```

The first argument is a deployment file written by `privacy-c7/deploy_c7.py`; the pool is read from its
`config.deployment.anchor.outpoint`. Page limits are 1, 5, 20 and 100, three reads each. Keep the node on a
fixed tip while it runs: the script stops with `History changed between measurements` if the history differs
between two reads.

## Output

One JSON line per page limit:

| Field | Meaning |
|---|---|
| `limit` | Page limit requested |
| `pages` | Calls needed to read the whole history |
| `transitions` | Transactions of the state thread that were read |
| `bytes` | HTTP response bodies, added up |
| `raw_bytes` | The transactions themselves, in binary |
| `witness_bytes` | JSON taken by the `witness` member, which repeats data already inside `raw` |
| `digest` | SHA-256 over the hash of every transaction, in order; equal digests mean equal histories |
| `height` | Height of the snapshot block the read was pinned to |
| `median_rpc_ms` | Median over the three reads of the time spent sending requests and receiving replies |

A final `refresh` line reports one more call made with the cursor of the last read; `rpc_ms` is that single
call. `regtest_pages.py` logs the remaining steps through the test framework.

Times are taken on one persistent connection to localhost. They cover the request and the reply, so they
include TCP effects such as delayed acknowledgements, and they leave out JSON parsing in the client.

## C7 service startup

Run from the root of a Linux build with a wallet and functional tests. The benchmark uses its own temporary
regtest node, an ephemeral RPC cookie and test funds. It checks preflight and a rejected template, creates
five independent C7 pools and restarts the node with the last pool's generated index settings. If the public
test files are installed beside the template it checks them too. A separate synthetic thread measures the
first seal, hot reads, process CPU, peak RSS and page sizes. The synthetic rows exercise transport only.
Private keys and viewing keys are never sent to the history service.

```sh
python3 contrib/privacypool/bench/regtest_c7.py --srcdir "$PWD/src"
NEURAI_C7_SCAN_BENCH=1 src/test/test_neurai -t privacy_c7_tests/scan_foreign_records -l message
NEURAI_C7_TEST_DIR=/path/to/test-files src/test/test_neurai -t privacy_c7_tests/c7_test_proofs -l message
```

The last command needs the published C7 testnet JSON and the public TEST proving files for D, T2 and W.
It creates and verifies real proofs, builds the transactions and replays their state transitions locally.
The two spends are alternatives on one deposit. It does not submit them to a node. The scan benchmark
repeats the nine fixed records 1000 times under a foreign account.

The node caches up to 8 MiB of verified public chunk encodings per process. Queries still check pool membership,
seal depth, active-chain ancestry and the captured tip. A cache miss rebuilds the part and checks its digest.
The cache does not persist across restarts. It affects neither compact tail queries nor consensus.

## C7 prover comparison

The [Positronic proving report](positronic-c7-prover.md) covers the field backend, the Groth16 worker
limit and the separate verification checks. Use only the published TEST artifacts in a local directory.
The benchmark needs D, T2 and W. The extended test also needs T1 and T3. Each form needs its
`.wasm` and `.zkey` alongside `c7-testnet.json`. The test checks the release pins before proving.

```sh
export NEURAI_C7_TEST_DIR=/path/to/test-files
NEURAI_C7_EXTENDED=1 src/test/test_neurai \
  -t privacy_c7_tests/c7_test_proofs,c7_witness_module_selection -l message --report_level=short
python3 contrib/privacypool/bench/prove_c7.py "$NEURAI_C7_TEST_DIR" \
  --baseline /path/to/previous/test_neurai --rounds 7
```

The extended test compares all wires from the interpreter and the native field backend on little-endian
hosts. It checks fresh proof randomness, public inputs, encodings, dimensions and fallback for a changed
module digest. T3 replays against the original deposit. T1 and a withdrawal without change use a separate
one-leaf tree and exercise proving and verification only.

The comparison script requires Linux and Python 3.9 or newer. Omit `--baseline` for one build.
Use `--binary` to select the candidate executable. Both executables must contain the three-form
`c7_test_proofs` test. Each JSON line records a fresh process. Execution order alternates by round.
Wall time, CPU time and peak RSS include the whole test process. Per-operation times measure witness,
proof and local verification only. The final rows give per-column medians. Extended checks are disabled
during the timing runs. Neither command starts a node or submits a transaction.
