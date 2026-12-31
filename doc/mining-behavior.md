# Internal mining and historical chain behavior

## Internal CPU miner

With wallet support enabled and a loaded wallet able to reserve a mining key,
`setgenerate true 1` starts one internal mining thread. `setgenerate false`
interrupts and joins all mining threads before returning. Another start command
replaces the previous workers, and a processor limit of zero stops mining.
`getgenerate` reports the requested setting, not evidence of accepted blocks:
check the block count and logs for progress or local errors.

The internal miner searches the nonce used by the active hash algorithm:
64-bit `nNonce64` for KAWPOW, and 32-bit `nNonce` for legacy X16R/X16Rv2
(and SHA256d in branches that support it). It stores the successful KAWPOW mix
hash in the submitted block. Searches yield after a bounded number of attempts,
check thread interruption between hashes, and rebuild the template when the
nonce space is exhausted. A context construction or one hash computation can
still delay cancellation; there is no fixed wall-clock stop guarantee.

The miner is useful for development and isolated network tests. This repair
does not make CPU KAWPOW mining competitive with external GPU miners. It does
not change external mining RPC protocols, block validity rules, or difficulty.
Regtest uses `generate`/`generatetoaddress` instead of the `setgenerate` RPC.
See [Mining clocks](mining-time.md) for pool clock configuration.

## Positronic activation header

The local 0.9.1 proposal changes one header at the unified fork. Mainnet
has no scheduled height. Regtest with `-forkheight=H` exercises the rule.

| Candidate height | Version rule |
| --- | --- |
| Below H | Historical rules, including permission to signal bit 30 early |
| H | `(nVersion & 0xf8000000) == 0x28000000` |
| H+1 onward | Existing asset version rule and mandatory NIP-028 bit `0x40000000` |

At H a pool must preserve the top five bits returned by `getblocktemplate`.
The required set bits are reported in `vbrequired`. Leave bits 31, 30 and 28
clear even when rolling versions. Bits 0 through 26 remain available for
deployment signalling. Standalone `-blocktimereductionheight` and the public
testnet continue to require bit 30 at their own activation height.

The split header is below the legacy asset version floor of `0x30000000`.
An old node checking it with assets already active rejects it. A node
syncing headers before its local asset deployment has activated may lack
that check. Old mining nodes can continue their own branch. The P2P
protocol version controls connections independently of block validity.

## Positronic rewards

Mining continues to use proof of work. Let H be the first block enforcing
the 30-second target. On mainnet this is `POSITRONIC_HEIGHT`, which is
currently unscheduled. On regtest use `-forkheight=H` for the whole fork or
`-blocktimereductionheight=H` for the NIP-028 rules alone. Use a fresh
regtest data directory when changing the schedule.

| Block heights, inclusive | Maximum subsidy per block |
| --- | ---: |
| Below H | Historical schedule |
| H through H + 525,599 | 1,000 XNA |
| H + 525,600 through H + 1,051,199 | 700 XNA |
| H + 1,051,200 onward | 350 XNA |

Each of the first two phases lasts 525,600 blocks, equivalent to 182.5 days
at the target spacing. Actual dates vary with block production. The first
1,051,200 blocks allow 893,520,000 new XNA in total. Every subsequent
1,051,200 blocks allow 367,920,000 XNA. The 350 XNA subsidy continues
indefinitely. Miners can also claim transaction fees.

Public testnet retains the schedule deployed at height 10. Its first
30-second block pays up to 25,000 XNA, with the existing 28,800-block
intervals. A future testnet change requires its own agreed activation.

## Measuring circulating XNA

Run `neurai-cli gettxoutsetinfo` to read confirmed amounts in XNA at the
returned `bestblock`. A full UTXO scan can take time. Clients displaying
circulation should use `circulating_amount` directly.

| Field | Meaning |
| --- | --- |
| `total_amount` | Gross value of all UTXOs, including burn destinations |
| `burned_amount` | XNA held by the network's designated burn addresses in that UTXO set |
| `seldon_amount` | Confirmed Seldon pool balance at the same block, zero before activation |
| `circulating_amount` | `total_amount - burned_amount + seldon_amount` |

A burn destination shared by several services counts once per output.
The scan counts native XNA, excluding asset quantities. Unspendable outputs
such as ordinary OP_RETURN payments are already absent from the UTXO set.
Seldon deposits also leave that set, so the node adds the pool balance back.
The calculation includes immature coinbase outputs and coins whose owners
may have lost their keys. It excludes pending transactions. A reorganization
updates the figures along with the active chain.

The subsidy has no cumulative ceiling. `MAX_MONEY` remains 21,000,000,000 XNA
for individual amounts and transaction sums. Seldon v1 also applies this
limit to the confirmed balance of the pool itself. The RPC uses 128-bit
totals in base units and returns numbers with eight decimal places. Clients
should parse them as exact decimals.

## Historical mainnet rewards

`GetBlockSubsidy` retains its original floating-point expression
`50000 * COIN * pow(0.95, halvings)` followed by conversion to `CAmount` for
mainnet heights below 518400 (the first 36 intervals of 14400 blocks). Later
pre-fork intervals use fixed integer rewards.

The old expression still matters when replaying historical blocks during
initial synchronization, import, or reindexing. Replacing it with a seemingly
equivalent integer calculation or rounded table can change the reward by
individual base units. Any such replacement needs exact comparison against
the historical results. Positronic preserves the expression and all pre-fork
rewards.

## Deep reorganizations

Mainnet's default maximum reorganization depth is 60 blocks, subject to a
minimum of six connected peers and an active tip no more than twelve hours
old. The check is conditional on the connection manager and uses local state;
`-maxreorg`, `-minreorgpeers`, and `-minreorgage` can override its parameters.
Other networks or activation rules may use different defaults.

This is a local restriction, not a guarantee of network-wide finality. Nodes
with different tips, peer counts, or settings can disagree about admitting a
deep alternative chain even when it has more accumulated work. When diagnosing
`bad-fork-prior-to-maxreorgdepth`, compare chain tips, work, peer connectivity,
and configuration before taking recovery action. There is no blanket
recommendation here to disable the protection. Its behavior is unchanged.

## DGW and block timestamps

Dark Gravity Wave derives the next target from previous targets and block
timestamps. An adversary able to influence enough of the mined blocks can
influence those inputs. Timestamp validity checks and the peer-clock hardening
reduce distinct risks; they do not establish that DGW is immune to timestamp
manipulation.

This document records the inherited design limitation without changing the
retarget algorithm. A proposed mitigation needs separate consensus review,
historical replay tests and, where necessary, an explicit activation.
Historical regression vectors preserve the existing target limits and
256-bit retarget arithmetic. Changing either requires a separate consensus
proposal; the difficulty admission checks do not change their results.

## Difficulty admission

Incoming full blocks must have a known parent and the exact difficulty required
by that parent before full proof-of-work and transaction checks run. The check
also applies to forced submissions and uses the candidate branch, not the active
tip. New headers are checked for the same difficulty before full proof-of-work.

A full block whose parent is unavailable is deferred without penalizing its
sender or recording permanent invalidity. It can be submitted again once its
parent is available. Import and reindex retain their handling of blocks stored
out of order. This admission step does not change target limits, the retarget
algorithm, or the proof-of-work and transaction checks required for acceptance.

The standalone regression can exercise each network against a built daemon:

```sh
python3 test/functional/standalone/block_work_admission.py \
  --neuraid src/neuraid --network main --tmpdir /tmp/neurai-work-test
```

Use a new output directory that does not exist yet for each run; the script
creates it and fails if it already exists. Repeat with `--network test` and
`--network regtest` when validating either maintained branch.
