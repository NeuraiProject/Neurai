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
