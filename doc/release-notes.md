# Neurai 0.9.1-Positronic

This preview is for testing. Use a separate data directory and test funds.
Keep your production wallet and backups separate. This build uses its own
version series and does not schedule a mainnet activation.

Changes since 0.9.0-Positronic-Beta:

- Positronic keeps proof of work and sets the subsidy to 1,000 XNA, then
  700 XNA after 525,600 blocks and 350 XNA permanently after another
  525,600 blocks. Regtest can exercise this schedule. Public testnet keeps
  its existing rewards.
- `gettxoutsetinfo` adds `burned_amount`, `seldon_amount` and
  `circulating_amount`. The existing `total_amount` still reports all UTXOs.
  See [mining and circulation](mining-behavior.md#positronic-rewards).
- This build sets testnet Seldon v1 activation at block 10. Nodes running 0.9.0 can no longer
  follow testnet, and nodes that are already synced need a rebuild. See
  [Index compatibility and rebuilds](#index-compatibility-and-rebuilds).
- BIP39 passphrases with accents or other special characters now open the
  same wallet as other BIP39 software. See [Wallet](#wallet).
- On Windows, the programs use UTF-8 for command-line arguments,
  `neurai.conf` and file names. See [Compatibility](#compatibility).
- The `depends` system builds the Seldon verifier with its own Rust toolchain.
  The node's `configure` script finds the archive, checks that it links for the
  target and reports its path. Isolated builds now use `--with-seldon=lab`.

This build includes the rule set developed on the
`DePIN-Test` branch: AuthScript with post-quantum (ML-DSA-44) signatures,
covenant and introspection opcodes, zero-knowledge proof verification, DePIN
assets and messaging, silent payments and Seldon v1 privacy pool support.

**Positronic has no mainnet activation height in this release.** The single
constant `POSITRONIC_HEIGHT` in [chainparams.cpp](../src/chainparams.cpp)
controls the 20 Positronic rules. It defaults to `Consensus::NO_ACTIVATION_HEIGHT`
(`INT_MAX`). Once scheduled, block H is the first block enforcing the rules.
With the tip at H−1, mining and mempool admission already target H. See
[Consensus](#consensus).

Earlier mainnet reindex checks reproduced the chain state of the 8 October
2026 reference run. See [reindex-validation.md](reindex-validation.md).
Repeat the comparison on a recent frozen tip with the scheduled binaries
before publishing a release.

The maintenance fixes released in 1.0.6 and 1.0.7 (KAWPOW header height,
asset transfer overflow check, peer time adjustment, internal miner nonces,
faster `uint256` division, startup without genesis, difficulty check before
proof of work) are included unchanged and are not repeated below.

Please report bugs using the issue tracker at GitHub:

  <https://github.com/NeuraiProject/Neurai/issues>

For questions, use the Neurai Discord: <https://discord.gg/j2WgJjgj8t>

How to Upgrade
==============

If you are running an older version, shut it down. Wait until it has completely
shut down (which might take a few minutes for older versions), then run the
installer (on Windows) or just copy over `/Applications/Neurai-Qt` (on Mac)
or `neuraid`/`neurai-qt` (on Linux).

Preserve the existing index flags. Check the rebuild requirements below
before restarting. The Seldon wallet requires unpruned block history.
Validation supports pruning with `-seldonwallet=0`.
See the [migration guide](seldon-deployment.md) before changing builds.

All builds reject `-reindex-chainstate` with manual or automatic pruning.
Remove that option to restart normally. If an earlier build left a pruned
node with an empty chainstate, restore a verified complete backup or use
`-reindex` and plan for a full blockchain download.

Index compatibility and rebuilds
--------------------------------

- **Mainnet 1.0.7 with unchanged settings.** Upgrade before the activation
  block. Existing `-addressindex` and `-spentindex` records keep their byte
  layout. The node records schema 2 and the activation height together, with
  no conversion or replay. It checks the stored coins tip or both ends of an
  interrupted flush. A higher header alone does not trigger a rebuild.
- **Interruption before the first coins flush.** Restart normally with the
  same index settings and schedule. With schema 2 and an unchanged height,
  the node can resume from an empty coins database, including one containing
  only its obfuscation key. Adopting older indexes or changing the height
  still requires a verifiable chainstate.
- **Historical asset scripts.** `getaddressutxos` reports the asset recorded
  when the output was indexed. Wallets can reload historical transactions
  with a legacy asset prefix. An index entry does not guarantee spendability.
  In regtest, a nonstandard 25-byte prefix accepted before activation could
  be spent before activation but failed asset accounting at the fork. This
  compatibility issue needs review before scheduling Mainnet.
- **Late upgrades.** An unversioned destination index at or beyond activation,
  or without a reliable chainstate tip, requires a full `-reindex`. So does a
  missing or invalid Mainnet Seldon checkpoint anywhere from activation to
  the tip with destination indexes enabled. Keep the matching Seldon profile.
  See [recovery instructions](seldon-deployment.md) and
  [reindex measurements](reindex-validation.md).
- **Development databases.** Schema 1 uses length-prefixed destinations.
  Rebuild once with `-reindex` on any network, including testnet and regtest.
  This includes DePIN nodes using only `-pubkeyindex`, which shares the marker.
  The unversioned DePIN beta is also incompatible.
- **Changing settings.** Enabling `-pubkeyindex` for DePIN messaging or
  `getpubkey` on an existing directory requires `-reindex`. Preserve the other
  index flags too. A chainstate rebuild leaves block indexes in place.
- **`-silentpaymentindex`** (new) does not need a reindex on an unpruned node:
  it is built at startup from block and undo data. A pruned node needs
  `-reindex` to enable it.
- **`-assetindex` after a reorg.** When the disconnected blocks moved an
  asset to an address and then spent it from there, the asset address index
  kept that address with a zero balance (`listaddressesbyasset`). Reward
  snapshots counted it, so `getdistributionplan` refused the snapshot ("Holdings
  must be positive") and its `snapshot_hash` differed from `replaysnapshot`.
  Undoing now erases the entry. Snapshots skip existing zero balances.
  `listaddressesbyasset` and `listassetbalancesbyaddress` also exclude them
  from results, counts and pagination. No rebuild is needed for either fix.

Wallets
-------

- Existing wallets open unchanged, with address type `legacy`.
- `-addresstype=legacy|pq|ecdsa` only takes effect when a new wallet file is
  created; the type is stored in the wallet. Opening an existing wallet with
  a different `-addresstype` is a startup error. `pq` and `ecdsa` require
  `-bip44=1`. See [Wallet](#wallet).
- A newly created wallet now rescans the whole chain on its first start (so
  that a wallet restored from recovery words finds its history). On mainnet
  this takes a while.
- On mainnet the BIP44 coin type stays 0 (`m/44'/0'/…`), so existing wallets
  and exchange integrations keep working. Wallets created with the
  SLIP44-1900 variant builds of 1.0.5–1.0.7 use `m/44'/1900'/…` and derive
  different addresses from the same seed.

Testnet reset
-------------

Testnet was restarted from a new genesis block (2026-11-05). The new chain:

- uses SHA256d proof of work instead of KAWPOW;
- keeps the `RUEN` message start and port 19100, but refuses peers below
  protocol 70031, so earlier versions cannot connect to it. Nodes announce
  70032 and require it once their tip reaches block 10;
- stores its data in `testnet/` instead of `testnet7/`. The old `testnet7/`
  directory is not read, and its coins do not exist on the new chain;
- has new DNS seeds.

Upgrading from DePIN-Test development builds
--------------------------------------------

This only concerns testnet and regtest users of earlier builds of the
`DePIN-Test` branch (for example the `1.0.6b1_DePIN` and `2.0.0_101326_TEST`
tags):

- The remote DePIN RPCs accept **protocol 6 only**: each takes one signed
  `request` object. Positional protocol 2 calls and protocol 3/4/5 requests are
  rejected. Messages, replies and submissions use envelope format 3 only. Upgrade the node first, then clients, libraries and the RPC proxy
  (add `depinreceiveseq` to its allowlist). The signing helpers
  `depinsignchallenge`, `depinsignrequest` and `depinsignreadseq` were
  replaced by `depinsignrpc`. See [depinreceivemsg.md](depinreceivemsg.md).
- The pool state lives in `depinstate-v3/<hash>/` (LevelDB). Messages and
  moderation marks stored by earlier builds (`depinpool.dat`,
  `depinstate-v2`) use other envelope formats and are not read; the node
  leaves them as they are and they can be removed. Moderation marks are
  always stored, even with `-depinpoolpersist=0`. Back up the whole stopped
  state directory, not single files. See [depin-pool-state.md](depin-pool-state.md).
- Generic AuthScript (witness v1) addresses are encoded as `nc1p…` /
  `tnc1p…`; the former `nq1p…` / `tnq1p…` strings are rejected.
- `-pqwallet` is refused at startup; use `-addresstype=pq` for a new wallet.
- `-mempoolreplacement=1` and `-walletrbf=1` are refused at startup: remove
  them from `neurai.conf`. Transactions are no longer replaced, and on
  testnet and regtest a sequence that only signals replaceability is invalid
  (no-RBF sequence rule, block 10 of testnet). Tools that set `0xfffffffd`
  must use `0xfffffffe`, `0xffffffff` or a BIP 68 relative lock. The first
  start checks the blocks the node already has against the rule (see
  [No-RBF sequence rule](#no-rbf-sequence-rule)).
- Reference inputs changed format (NIP-014): they are announced by flag
  `0x02` of the extended serialization instead of following every version 3
  transaction. Transaction ids of version 3 transactions change, those
  without reference inputs too, and blocks written by earlier builds that
  hold version 3 transactions do not read: testnet is reset again. Wallets,
  SDKs and explorers that build or parse reference inputs must follow.
- The C6 proof profile (`OP_ZKVERIFY` profile `03`) and `OP_CHECKASSETAUTH`
  (NIP-054) activate at block 10 of the reset testnet with every other rule,
  instead of block 100.
- `OP_CHECKASSETAUTH` gains policy version 2 (NIP-054 v7): a member votes by
  sending its role token to itself with the proposal hash as transfer message,
  and the execution reads that output as a reference input instead of spending
  a vote lock. Version 2 shares the flag and the height of version 1, so on
  testnet it applies as soon as nodes run this build. Until now a version 2
  call always failed, so no block changes validity, but nodes of earlier
  builds reject the first block that spends a version 2 custody: update pools
  and seeds before creating one. See [covenants.md](covenants.md).
- `verifychain 4` and `-checklevel=4` no longer report a corrupted database
  for blocks with reference inputs whose outputs were spent later: the
  reconnection resolves them against the state before each block (NIP-014).
- A block keeps one copy of each output its reference inputs read, shared by
  all its transactions that reference it (NIP-014). Each reference used to
  copy the output, up to 10,000 bytes for 36 bytes of block space, and the
  script check queue held the copies: a 2 MB block of repeated references
  took about 0.7 s to connect and, on a node with a single check thread, up
  to 200 MB more memory. Validity does not change.
- Testnet restarted again from a new genesis block (2026-11-05,
  `000000c7…2dc77d`) and requires protocol 70031: nodes of earlier builds
  (70030) are refused at handshake. A node refuses to start on a `testnet/`
  directory of the previous chain (wrong genesis block): remove it, keeping
  `wallet.dat` if its keys are needed, and start once with
  `-zapwallettxes=1` to drop the transactions of the previous chain. Pool
  configurations of the previous chain no longer apply.
- On testnet and regtest, restart once with `-reindex-chainstate` if you
  retain complete history and have pruning disabled. Use `-reindex` when
  pruning. Blocks connected by earlier builds have no DEPIN restriction
  undo record, and the node refuses to start until it rebuilds them.
  Mainnet nodes need no action.
- Testnet Seldon v1 is configured at block 10, retroactively and without a new
  genesis block. Upgrade all testnet nodes together. A node that already
  passed block 10 needs one start with `-reindex-chainstate`, or `-reindex`
  if it has pruned blocks or address, spent or public key indexes written
  before 2026-12-19. See
  [upgrading a testnet node](seldon-deployment.md#upgrading-a-testnet-node).
- Every build now needs the Seldon verifier, including Mainnet nodes and
  builds without a wallet. The `depends` system builds it with its own pinned
  Rust toolchain, and `configure` finds it. Builds against system libraries
  pass an archive with `--with-seldon` or `SELDON_ARCHIVE`. See the
  [build instructions](../contrib/privacypool/seldon/README.md#build-for-public-network-parameters).

Downgrading warning
-------------------

- **Indexes.** After the reindex, the address, spent and public-key indexes
  use the new format. Version 1.0.7 does not check the schema version and is
  not designed to read the new entries: after downgrading, restart 1.0.7 once
  with `-reindex`.
- **Wallets.** A wallet created or opened by this release can contain records
  that 1.0.7 does not know (`addresstype`, AuthScript spend data, the strict
  key pool, silent payment records). Wallets of type `pq` or `ecdsa` hold keys
  for address families that 1.0.7 cannot spend. Back up `wallet.dat` before
  upgrading; to downgrade, restore that backup instead of opening a wallet used
  by this release with 1.0.7.
- **Testnet.** Older versions cannot follow the reset testnet.

Compatibility
==============

Neurai runs on operating systems using the Linux kernel, on Windows 10
(version 1809 or later) and Windows 11, and on macOS 12 or later. The Windows
and macOS minimums come from Qt 6.8, which the wallet GUI is built with
([Qt 6.8 supported platforms](https://doc.qt.io/qt-6.8/supported-platforms.html));
earlier Windows releases (Vista, 7, 8) and macOS releases are not supported.

On Windows 10 version 1903 or later and Windows 11, the programs now use UTF-8
for command-line arguments, `neurai.conf` and file names, as on the other
systems. If your `neurai.conf` has accents or other special characters, for
example in `datadir=`, save it as UTF-8 before you update.

The GitHub Actions beta is built on Ubuntu 24.04. The separate Linux Docker recipe targets Ubuntu 22.04.
CI binaries are for testing and may require a newer system. Windows packages
include the daemon, CLI and an optional GUI installer. The standalone
transaction editor is omitted on Windows pending a linker fix.

Choose the macOS build for your CPU (arm64 or x86_64). The app bundles lack
Developer ID signing and Apple notarization. Verify the source and checksum
before opening a download. If macOS blocks a verified app, use Open Anyway
in System Settings under Privacy & Security after attempting to open it.

Use the wallet option `-externalqueries=0` to disable both the CoinGecko price
lookup and the GitHub version check.

Neurai should also work on most other Unix-like systems but is not
frequently tested on them.

Notable changes
===============

Consensus
---------

Each rule activates at its own height. Block validation uses the height of
the block being validated; the mempool, the wallet and block templates use
the height of the next block, and a reorganization that crosses an activation
height revalidates the mempool.

- **Mainnet** uses a single compiled Positronic height. Nodes cannot
  override this height locally. The Qt wallet can prepare or restore strict
  wallets once H is scheduled. Legacy remains the mainnet default before
  candidate H. Payments to strict destinations wait for candidate H.
- **Testnet** starts 18 rule groups and Seldon v1 at block 10. Consensus
  cleanup starts at block 100,000.
- **Regtest:** everything is active from height 0 by default, except the
  NIP-040 marker and the DEPIN transfer state (height 1) and NIP-028 (only
  scheduled with `-blocktimereductionheight` or `-forkheight`). The regtest-only options in
  the last column move the heights for activation tests; they are listed by
  `-help-debug`. `-forkheight=<n>` moves all of them at once, as mainnet will
  activate them, and the single-rule options given with it still move one
  rule. `-announceversion=<n>` makes a regtest node announce an older protocol
  version, to play a node that has not upgraded.
- **Below the strict AuthScript height scripts are read as 1.0.7 reads
  them**, so that this beta and 1.0.7 accept the same blocks until mainnet
  activates the fork. An asset part after any 25 bytes belongs to the holder
  in bytes 3 to 22, an asset data push of any length names a destination in
  its bytes 2 to 21 (the burn of an issuance can be one), and neither the
  AuthScript forms of assets and asset data nor the `xna` marker are assets.
  From that height an asset needs the P2PKH script in front. Relay never
  takes an asset after another prefix, and at the activation height the
  mempool drops what changes meaning. Earlier development builds applied the
  P2PKH requirement and the AuthScript forms at every height.
- **Version 3 transactions read and sign as in 1.0.7** unless they announce
  reference inputs with flag `0x02` of the extended serialization, which
  1.0.7 cannot read and which is only valid from the reference inputs height.
  A version 3 transaction mined by 1.0.7 used to be unreadable for earlier Positronic builds. Below
  that height version 3 is valid but not relayed, as in 1.0.7, and a
  reorganization below it removes transactions with reference inputs.
  Under standard policy the node also drops version 3 transactions without
  references and data outputs exceeding the restored relay limits.
- **A block takes the units of a transferred asset only from the confirmed
  assets** (the chain and the earlier transactions of the block), as in
  1.0.7. Development builds also took them from an issuance output the
  transfer spends or from an issuance in the node's mempool, so the verdict
  on a block could depend on the mempool. The mempool still accepts a
  transfer chained on an unconfirmed issuance.
- **Asset block version:** on testnet and regtest, which activate assets by
  height, a block at or below the activation height does not need the asset
  version bit. A node past the activation used to reject a competing chain
  that starts there, because it checked the bit against its own tip.

| Change | NIP | Mainnet | Testnet | Regtest (default, override) |
|---|---|---|---|---|
| AuthScript (witness v1): tagged script commitments with script-only, ML-DSA-44 or ECDSA authentication; addresses `nc1p…` / `tnc1p…` | — | not scheduled | 10 | 0, `-optinfeaturesheight` |
| Strict AuthScript families: witness v2 post-quantum (`pq1z…` / `tpq1z…`) and witness v3 ECDSA (`nq1r…` / `tnq1r…`); family-independent signature checks in v1 `OP_CHECKMULTISIG` (mixed ECDSA/PQ multisig) | — | not scheduled | 10 | 0, `-strictauthscriptheight` |
| AuthScript destination introspection: `OP_OUTPUTAUTHDEST`, selector `0x04` | NIP-041 | not scheduled | 10 | 0, `-strictauthscriptheight` |
| Covenant and introspection opcodes: `OP_CHECKTEMPLATEVERIFY` (BIP 119), `OP_CAT` (BIP 347), `OP_SPLIT`, `OP_REVERSEBYTES`, `OP_TXFIELD`, `OP_TXLOCKTIME`, `OP_OUTPUTVALUE`, `OP_OUTPUTSCRIPT`, `OP_INPUTCOUNT`, `OP_OUTPUTCOUNT`, `OP_OUTPUTASSETFIELD`, `OP_INPUTASSETFIELD`; 64-bit script numbers with `OP_MUL`, `OP_DIV`, `OP_MOD` re-enabled | — | not scheduled | 10 | 0, `-optinfeaturesheight` |
| Reference inputs (`vrefin`) in version 3 transactions, announced by flag `0x02` of the extended serialization; `OP_REFINPUTCOUNT`, `OP_REFINPUTFIELD`, `OP_REFINPUTASSETFIELD`. A version 3 transaction without them is an ordinary one, valid at any height as in 1.0.7 | NIP-014 | not scheduled | 10 | 0, `-optinfeaturesheight` |
| `OP_OUTPUTAUTHCOMMITMENT`, `OP_INPUTVALUE`, `OP_CHAINCONTEXT` | NIP-023, NIP-024, NIP-026 | not scheduled | 10 | 0, `-optinfeaturesheight` |
| Hash and proof opcodes: `OP_KECCAK256`, `OP_BLAKE2B`, `OP_CHECKMERKLEINCLUSION`, `OP_BLAKE3`, `OP_SHA3_256`, `OP_SHA512`, `OP_POSEIDON` | NIP-030, NIP-031, NIP-034a, NIP-036 | not scheduled | 10 | 0, `-optinfeaturesheight` |
| Strict `OP_XNA_ASSET` placement rule | — | not scheduled | 10 | 0, `-optinfeaturesheight` |
| Signature opcodes `OP_CHECKSIGFROMSTACK`, `OP_CHECKSIG_ED25519`, `OP_CHECKSIGADD` and `OP_CHECKSIG_P256` (ECDSA over NIST P-256 for hardware devices; five sigops per check; `getblockchaininfo` reports them in `signature_opcodes`). CSFS and CHECKSIGADD (as do `OP_CHECKMERKLEINCLUSION` and `OP_ZKVERIFY`) raise the stack element limit to 3072 bytes, enough for ML-DSA-44 keys (1313 bytes) and signatures (2421 bytes) | NIP-035, NIP-039, NIP-060, NIP-018 | not scheduled | 10 | 0, `-signatureopcodesheight` |
| `OP_TXHASH` with a 16-bit field mask | NIP-042 | not scheduled | 10 | 0, `-txhashheight` |
| State-thread primitives: transfer-message selector `0x08`, `OP_INPUTFIELD`, Poseidon Merkle scheme `05` | NIP-043 | not scheduled | 10 | 0, `-assetmessageheight`, `-inputfieldheight`, `-merkleposeidonheight` |
| AuthScript script trees | NIP-044 | not scheduled | 10 | 0, `-authscripttreeheight` |
| AuthScript execution budgets (512 operations, hash units, initial argument limits) | NIP-046 | not scheduled | 10 | 0, `-authscriptbudgetheight` |
| `OP_ZKVERIFY` (Groth16 over BN254, AuthScript only), profile `01` | NIP-016 | not scheduled | 10 | 0, `-zkverifyheight` |
| `OP_ZKVERIFY` profile `02`: public-tree transitions (C5, experimental) | — | not scheduled | 10 | 0, `-zkpublictreeheight` |
| `OP_ZKVERIFY` profile `03`: portable-tree transitions (C6, experimental) | — | not scheduled | 10 | 0, `-zkportabletreeheight` |
| P2AH: `OP_CHECKASSETAUTH` (`0xdf`, AuthScript only), M of N owner tokens approve a spend by direct signature or by a vote bound to a proposal hash (version 1: a vote lock; version 2: a vote by reference, NIP-054 v7); work budget of 450,000 units per block and 45,000 per standard transaction. See [covenants.md](covenants.md) | NIP-054 | not scheduled | 10 | 0, `-assetauthheight` |
| Poseidon work budget: at most 200,000 permutations per block (20,000 per standard transaction) | — | not scheduled | 10 | 0, `-poseidonworkheight` |
| Asset payload marker `rvn` → `xna` for new asset outputs; existing `rvn` outputs stay spendable | NIP-040 | not scheduled | 10 | 1, `-nip040height` |
| DEPIN transfer state (open, close, seal) | — | not scheduled | 10 | 1, `-depinstateheight` |
| [Qualifier and subqualifier rules](#qualifiers-at-the-positronic-upgrade) | — | not scheduled | 10 | 0, `-qualifierremoveexactheight` |
| No-RBF sequence rule: every non-coinbase input uses sequence `0xffffffff`, `0xfffffffe` or, in a version 2 or 3 transaction, a BIP 68 relative lock; a value that only signals BIP 125 replaceability makes the transaction invalid (`bad-txns-rbf-sequence`). See [No-RBF sequence rule](#no-rbf-sequence-rule) | — | not scheduled | 10 | 0, `-rbfbanheight` |
| Consensus cleanup covering block times, legacy signature operations and 64-byte transactions | BIP-54 adaptation | not scheduled | 100,000 | 0, `-consensuscleanupheight` |
| Block time 60 s → 30 s, [network-specific subsidy schedule](mining-behavior.md#positronic-rewards), 120-block reorganization limit, [activation header](mining-behavior.md#positronic-activation-header) at unified H, version bit `0x40000000` from H+1 (from H for standalone NIP-028) | NIP-028 | not scheduled | 10 | not scheduled, `-blocktimereductionheight` |

<!-- TODO: confirm the NIP numbers. No NIP is given in doc/ for AuthScript,
the strict families, the first opcode set, the strict OP_XNA_ASSET rule, the
C5/C6 profiles, the Poseidon work budget or the DEPIN transfer state. The
docs call OP_ZKVERIFY NIP-016; src/script/interpreter.h labels
SCRIPT_VERIFY_ZKVERIFY "NIP-018". Profile 03 (C6) is not described in
covenants.md. -->

### Asset state fixes

#### Qualifiers at the Positronic upgrade

Upgrade nodes before Positronic. From activation, removing a tag requires a
direct assignment. Subqualifiers issued before activation remain transferable
but lose their tagging authority. Their existing tags stop granting membership.

Issuers should review access rules and, where needed, use direct root
assignments or new subqualifiers issued at or after activation.

#### Other asset state fixes

- **Block validity no longer depends on pending reissues.** "One pending
  reissue per asset" is mempool policy, but block validation consulted the same
  record of the local mempool, and that record was also stored on disk and read
  back at start-up. A node holding another pending reissue of an asset could
  reject a valid block that reissued it. Block validation no longer reads the
  record and it is no longer stored. This is not a rule change: the fixed node
  accepts exactly the blocks a node with an empty mempool accepts.
  `clearmempool` clears the record too; it used to keep refusing a new reissue
  of an asset whose pending reissue had just been cleared.

  A node that rejected such a block keeps it marked as invalid after
  upgrading. To recover it: find the block in `debug.log`, in the lines
  `ConnectBlock: Consensus::CheckTxAssets: <txid>, bad-tx-reissue-chaining-not-allowed`
  and `InvalidChainFound: invalid block=<hash>`, and run
  `reconsiderblock <hash>`. `getchaintips` shows the invalid branch but not
  its cause. `reconsiderblock` also clears the marks of the ancestors and
  descendants of that block, including any set on purpose with
  `invalidateblock`, which must then be set again.
- **The asset state follows the chain state across unclean shutdowns.** The
  asset databases are written after the coins database. Each one is now written
  in a single batch together with the block it is at, and at start-up a
  database left at another block is brought to the chain state from the blocks
  and undo data on disk (also across a reorganization, and resuming if
  interrupted). An interrupted flush used to leave freezes, transfer states and
  balances of an older block under a newer chain tip, or a node that reported a
  corrupted block database. If recovery fails, use `-reindex-chainstate`
  with complete block history and pruning disabled. Use `-reindex` if
  pruning is enabled or required blocks are missing. Databases written by
  earlier versions carry no block record and are taken to be at the chain
  state on the first start.
- **Pending DEPIN owner operations follow the tip.** Owner freezes and
  unfreezes are judged again when the tip changes, also after a
  reorganization, and one pending operation per (asset, address) is accepted.
  A stale one used to stay in the mempool and make the next block template
  fail, or stop a node running with `-checkmempool`. The internal miner keeps
  running when a template is rejected.
- A per-address asset data output with an empty asset name is rejected before
  the name is inspected.
- DEPIN names are limited to 120 characters, so that the owner token of the
  longest name is a valid name. No DEPIN asset exists on testnet at this point.
- Script-hash addresses cannot hold assets, and every asset RPC now says so
  instead of building the transaction: as the destination or the asset change
  of an issue, reissue or transfer (these used to be rejected by the mempool
  with an unrelated reason), in `createrawtransaction` asset outputs, and in
  `addtagtoaddress`, `removetagfromaddress`, `freezeaddress`,
  `unfreezeaddress`, `freezedepin` and `unfreezedepin`, where the tag or the
  restriction used to be recorded for another address. Coins can still be sent
  to script-hash addresses. See [depin-assets.md](depin-assets.md).
- **An asset name issued again after a reorganisation is the new asset on
  every node.** A node that disconnects the block that issued an asset keeps
  that removal in memory until its asset state is next written to disk. Until
  then it judged a transaction that used the name in the same block that issued
  it again as if the asset did not exist, while nodes that never connected the
  disconnected block accepted it: the two could disagree on a block. After a
  reissue of the disconnected asset the node could also keep its properties
  (amount, units, reissuable, IPFS) for the new asset of that name, and write
  them to disk. The lookups of assets, verifier strings, tags, restrictions and
  DEPIN transfer states now read the block being connected before the pending
  changes below it, and removing or issuing an asset drops the reissue data
  kept under its name. This is not a rule change: the fixed node accepts
  exactly the blocks a node that never saw the disconnected block accepts.
- **A transaction the mempool refuses is not left in it.** One pending change
  per tag and address, and one pending freeze and unfreeze per restricted
  asset, are accepted. The transaction that repeated one was refused
  (`bad-txns-adding-tag-already-in-mempool`,
  `bad-txns-remove-tag-already-in-mempool`,
  `bad-txns-global-freeze-already-in-mempool`,
  `bad-txns-global-unfreeze-already-in-mempool`) after it had been stored, and
  stayed in the mempool. Once the first one confirmed it could not be mined:
  the next block template failed, and a node running with `-checkmempool`
  stopped. These rules are now applied before the transaction is stored.
- `listaddressesfortag` returns an error on a node without `-assetindex`,
  which is the only place the addresses of a tag are recorded. It used to
  return an empty list.
- `listassets` (verbose) and the asset data sent to peers report the block an
  asset was issued in. After two reissues of an asset between two writes of the
  asset database, or after a reissue was disconnected, the height and block
  hash were not set; and an asset issued under the name of one that had been
  disconnected could be stored with the block of that earlier asset. Entries
  written by earlier versions keep what they have.

### DePIN messaging service

- **Requests no longer hold the node for their whole duration.** A protocol
  request kept the node lock (`cs_main`) while it went through the pool,
  encrypted its answer and signed it, so reads of a large pool delayed the
  validation of blocks and every other command. The lock is now held while the
  request is checked against the chain state. Everything that touches the pool
  (reading it, storing a submitted message and writing it to disk, purging,
  counting the messages of the sections, the pool statistics), building the
  answer, encrypting and signing it, and opening the envelope of a submitted
  message are done without it. What a request may do is decided when it
  arrives. A submission or a purge authorized before a block connects is
  completed after it; a read or a section listing ends with an error if that
  block changed the membership of the pool, and the client repeats it.
  `depinpoolstats` no longer copies the pool. Every shared secret also used to
  build a cryptographic context of its own; one is kept for the process.
  With `-debug=bench` the node logs how long each request held the node lock.
- **Pool space per sender**: `-depinpoolsendersize=<n>` (MB, default 10, 0 for
  no limit of its own). A sender that fills it is refused and the others keep
  publishing. One sender could fill the whole pool before.
- **Rolling pool**: with `-depinpoolrolling=1` a full pool, or a sender's full
  space, drops its oldest messages to admit a new one instead of refusing it.
  A sender that fills its own space loses its own oldest messages.
  `depingetmsginfo` reports `maxsendersizemb`, `rolling` and `evicted`.
- **A purge never fails for lack of marks.** When the marks kept for purged
  messages (`-depintombstonelimit`) are full, a purge is remembered by date and
  scope instead: the messages of that section, or of the whole pool, dated at
  or before the newest one it removed are refused. A section that fills the
  marks no longer leaves the others without moderation, and a purge of the
  whole pool always works. A purge only writes the marks it adds.
- **The node starts when the DePIN service cannot.** A missing `-assetindex`
  or token, an unusable pool key or wallet, a damaged pool state or an invalid
  limit used to stop the node. It now starts without the service, says which
  part failed at start-up and in the warnings of `getnetworkinfo`, and the
  `depin` commands answer with that reason. When only the MCP worker fails,
  the messaging keeps running.
- **A message only opens with the header it was published with.** The
  envelope of a message is now bound to its section, sender, time, type and
  network: published again under another header, the same envelope does not
  open. Before, a member that received a message could publish the same
  envelope under its own name and the other recipients read it as theirs. The
  envelope also commits to its content key, so all the recipients that accept
  a message read the same text; before, a sender could give two recipients
  two different texts in one message. This is envelope format 3 (prefix
  `00 03`). Formats 1 and 2 are neither written nor read, the content key is
  random and the recipient keys are derived with HKDF-SHA256.
- **Protocol 6.** Replies and submissions use format 3 too, each with a
  context of its own, so a protocol 5 client could not open them: requests
  of protocol 5 and earlier are rejected. The fields of a request are those of
  protocol 5; the version and the signature domains (`DEPIN-RPC-REQUEST-v6`,
  `DEPIN-RPC-RESPONSE-v6`) change. `depingetmsginfo` reports
  `ecies_formats: [3]` and `state_format: 3`. The JavaScript and ESP32
  libraries and NeuraiWallet are updated separately and do not work with this
  version until then.
- **Reading a message.** Every served message carries `sender_pubkey_hex`,
  the public key the pool verified it with, so that a reader can verify the
  signature itself. The new wallet command `depinopenmsg "address" message`
  opens a served message the way its recipient reads it, and refuses one that
  is addressed to it and does not open. `depindecrypt` opens replies only.
  `depingetmsg` and the MCP bot leave out messages addressed to them that do
  not open, and log them.
- **Stored messages of earlier versions are not read.** The pool state is now
  `depinstate-v3`. `depinstate-v2` and `depinpool.dat` are left as they are
  and can be removed; the node says so once in its log. DePIN messaging only
  exists on testnet and regtest.

### No-RBF sequence rule

Replace-by-fee is prohibited by consensus from the activation height. A
sequence below `0xfffffffe` must be a relative lock that BIP 68 enforces (bit
31 clear in a transaction of version 2 or higher), so `OP_CHECKSEQUENCEVERIFY`
and `OP_CHECKLOCKTIMEVERIFY` keep working; a value with no consensus meaning,
such as `0xfffffffd`, is invalid. The coinbase input is exempt. On the running
testnet the rule is retroactive from block 10: a scan of blocks 10 to 91,005
found no input that breaks it.

A node checks the rule whenever it connects a block, including blocks read
back from disk by `-reindex-chainstate`, `reconsiderblock` or
`verifychain`. At startup it also checks, once, the blocks of its active chain
that it connected without the rule (with an earlier build, or with a higher
`-rbfbanheight` on regtest). If one of them breaks the rule, the node refuses
to start until the chainstate is rebuilt with `-reindex-chainstate`, which
rejects that block. A node with pruning enabled needs `-reindex`.

A rule on blocks cannot decide which of two conflicting transactions is
mined; a miner can still choose either. What the rule removes is the
replaceability signal from the protocol, and the node no longer replaces
transactions at all (see the relay policy under [P2P and network](#p2p-and-network)).

Two asset rules follow the activation height of the strict AuthScript
families (testnet block 10, regtest genesis, mainnet the unified fork):

- **DEPIN assets** (`&NAME`, sections `&NAME/SUB`, owner tokens `&NAME!`)
  exist from that height; before it they are rejected
  (`bad-txns-depin-not-enabled`). DePIN messaging accepts a DEPIN token on
  any network that schedules DEPIN assets, whatever the height of the tip.
  See [DePIN](#depin).
- **Asset name length:** 121 characters (`MAX_NAME_LENGTH_EXTENDED`) from that
  height, 31 before it.

Rules that depend on the network rather than on a height:

- **Proof of work:** testnet and regtest use SHA256d (regtest previously ran
  the X16R path). Mainnet is unchanged.
- **Coinbase maturity:** 5 blocks on testnet (100 on mainnet and regtest), now
  a consensus parameter (`nCoinbaseMaturity`).
- **Reset testnet:** assets, RIP5 and the asset VersionBits deployments are
  active from genesis, as are the 1.0.6 KAWPOW header-height and asset
  overflow rules. The reissue exception for two assets of the previous testnet
  (`GAMINGWEB`, `UINT8`) is gone; neither exists on the reset testnet.

Opcode details, encodings and covenant patterns are in
[covenants.md](covenants.md) and
[new-opcodes-depin-branch.md](new-opcodes-depin-branch.md); see also
[bips.md](bips.md).

P2P and network
---------------

- **Protocol version.** Mainnet builds without H announce 70031. Once H
  is compiled in, nodes announce 70032. They allow peers down to 70025
  until their tip reaches H, then drop and refuse peers below 70032.
  Regtest with `-forkheight=H` rehearses this transition. Testnet nodes
  announce 70032. They require at least 70031 from the first handshake and
  70032 once their tip reaches block 10.
- **The first block of the unified fork** uses a one-block version prefix
  of `0x28000000` under mask `0xf8000000`. Legacy 1.0.7 nodes with assets
  active reject that header even at their expected difficulty. Previously,
  a coinbase-only block signalling `0x70000000` could satisfy both sets of
  rules. Standalone NIP-028 and public testnet retain their existing rules.
- **Peer retries.** Compact announcements use the block height, so the first
  fork block is withheld from obsolete peers even before the tip changes.
  At the active peer boundary, a connection below the minimum protocol is
  closed. The node waits 600 seconds before dialing that outbound IP and
  port again, including explicit RPC attempts. The in-memory wait ends on
  rollback below the boundary or restart. Incoming connections can negotiate
  an upgraded version immediately. This leaves `listbanned` unchanged.
  During initial download a header rejected for the fork version still
  disconnects its sender without an IP ban.
- **Faster initial header sync.** Mainnet ships 866 independently verified
  header anchors, one every 2,000 blocks through height 1,732,000; KAWPOW
  proof of work is not recomputed for anchored headers. Remaining KAWPOW
  headers are verified in parallel outside `cs_main`; acceptance stays
  serial. `-checkpoints=0` disables the anchors; testnet and regtest have
  none. In one measurement, header sync went from 125 to 20 minutes. This
  also fixes a data race in the KAWPOW light-context cache. See
  [header-sync-validation.md](header-sync-validation.md).
- **Header sync diagnostics:** new `getibdstatus` RPC, and the same figures in
  the debug window of the GUI.
- **Reindex and `-loadblock`** check the proof of work of a new header once
  instead of twice. One full mainnet reindex took 39% less time. See
  [reindex-validation.md](reindex-validation.md).
- **`-listenonion` is now off by default.** The automatic hidden service
  requests an onion v2 service (`NEW:RSA1024`), which Tor removed. Using Tor
  as an outgoing proxy still works. See [tor.md](tor.md).

Relay policy:

- The default mempool package limits were raised: `-limitancestorcount` and
  `-limitdescendantcount` from 200 to 500, `-limitancestorsize` and
  `-limitdescendantsize` from 250 to 750 kB.
- Transaction replacement (BIP 125) was removed on every network: a
  transaction that conflicts with one in the mempool is always rejected
  (`txn-mempool-conflict`), whatever its fee and sequences.
  `replacement-involves-assets` no longer exists. A stuck transaction is
  raised with a child that spends one of its outputs (CPFP) or abandoned in
  the wallet once it leaves the mempool (`-mempoolexpiry`, 14 days by
  default).
- Where the no-RBF sequence rule applies to the next block, the mempool
  refuses replaceability signals, and the transactions admitted before with a
  signal are evicted, with their descendants, when the rule activates.
- `-datacarriersize` defaults to 1600 bytes for plain data carrier outputs
  (`TX_NULL_DATA`) from the height of the opt-in switches for the next block
  (testnet block 10, regtest genesis, mainnet the unified fork) and to 83
  bytes before it. 1600 bytes hold the 1194-byte script that publishes a
  DePIN ML-KEM-768 reception key (`NKEM`, see [DePIN](#depin)). Restricted
  asset data keeps its own limit of 512 bytes from that height. A value given
  with `-datacarriersize` applies to plain data carriers only, and one data
  output per transaction is still the rule.
- Where the new rules are active (testnet, regtest): outputs to an AuthScript
  family that is not yet active for the next block are refused; the P2WSH
  per-item relay limit rises from 80 to 3,072 bytes when the Merkle or
  signature opcodes are active (NIP-021); a standard transaction may contain
  at most four `OP_ZKVERIFY` and 20,000 Poseidon permutations.
- Post-signing verification in the wallet, `signrawtransaction` and
  `neurai-tx` applies the consensus opt-ins active at the next block
  (NIP-020). `neurai-tx` has no chain tip and uses height 0.
- A transaction whose scripts break the consensus rules of the next block now
  bans the peer that sent it also when the failure is in a witness program
  (segwit v0, AuthScript and the strict families), reported as
  `mandatory-script-verify-flag-failed`. Before, the mandatory rules were
  P2SH only: an invalid witness spend was reported as
  `non-mandatory-script-verify-flag`, did not punish its peer and, carrying a
  witness, could be sent again and verified again. The mandatory rules are now
  those every block enforces on every network: P2SH, BIP66, BIP65, BIP112,
  segwit and NULLDUMMY. A transaction that only lacks its witness is still
  not punished.
- Within 10 blocks of an activation height of the unified fork, a transaction
  that the mempool refuses never punishes its peer: when block `H-1` is
  found, a peer that already has it relays transactions for block `H` (new
  opcodes, DEPIN assets, long asset names, the `xna` marker) to nodes that
  still validate against the old rules. Before, a P2SH spend using a new
  opcode, or the issuance of a DEPIN asset or of a name longer than 30
  characters, relayed at that moment banned an upgraded peer for 24 hours.

Mining
------

- Testnet and regtest mine with SHA256d. Mainnet mining (KAWPOW) is
  unchanged.
- From block 10, testnet targets 30-second blocks (NIP-028). Dark Gravity
  Wave keeps its 180-block window and sums the target spacing of each block
  in it, so a window that crosses the activation height does not jump; the
  minimum-difficulty rule uses the spacing in force. Every testnet block from
  that height must set version bit `0x40000000`.
- Locks counted in blocks (`nLockTime` below 500,000,000, BIP 68 relative
  locks by height, `OP_CHECKLOCKTIMEVERIFY` and `OP_CHECKSEQUENCEVERIFY` with
  heights) take half the time from the NIP-028 height: 144 blocks are 72
  minutes instead of 144. Locks counted in time are unchanged. Contracts that
  rely on a duration should use time-based locks or double their block count.
- Block templates respect the Poseidon work limit, count the signature
  operations of the new signature opcodes, and skip transactions whose
  reference inputs are spent by another transaction in the template.
- `generatetoaddress` refuses an AuthScript address whose family is not active
  for the next block.
- Known limit: KAWPOW epochs are capped at 896 (`ETHASH_MAX_EPOCH_NUMBER`), so
  mainnet headers from height 6,727,500 are rejected. The limit will be raised
  in a future release, well before the chain reaches that height.

Wallet
------

- **Encrypted wallets.** Encrypting a wallet could leave the unencrypted BIP39
  mnemonic in unused space of `wallet.dat` (about one encryption in five in
  tests): Berkeley DB filled part of a new page with whatever its buffer held
  before. Berkeley DB is now built with `--enable-umrw` (`depends` and
  `contrib/install_db4.sh`), which fills that space; a build linked against a
  Berkeley DB without it does not get this protection. A wallet encrypted by
  an earlier version is rewritten once on its first load (`Rewriting
  encrypted wallet ... once` in the log); older versions ignore the record
  that marks it. Copies and backups made earlier keep whatever they hold: if
  one may have been exposed, move the funds to a new wallet.
- **Address types.** `-addresstype` selects what a new wallet hands out by
  default, in the GUI and over RPC (`getnewaddress`, `getaccountaddress`,
  `getrawchangeaddress`, change, the asset RPCs and mining):

  | `-addresstype` | Default | Also on request |
  |---|---|---|
  | `legacy` (default) | Legacy (Base58) | strict v3 (`"ecdsa"`) |
  | `pq` | strict v2 (post-quantum) | strict v3 (`"ecdsa"`) |
  | `ecdsa` | strict v3 | none: never hands out Legacy |

  `getnewaddress` and `getrawchangeaddress` take a new `address_type`
  argument. Strict addresses are handed out at any time, but nothing pays to
  them until the network activates them (today: testnet and regtest); there
  is no Legacy fallback. The wallet never manages generic AuthScript v1
  addresses, which are a contract family. `getwalletinfo` reports the type.
  See [covenants.md](covenants.md#authscript-contract-address-encoding).
- **Post-quantum keys.** `pq` wallets derive ML-DSA-44 keys from the BIP39
  mnemonic seed. New RPCs: `listpqaddresses`, `dumpextkeypq` (master
  `xpqp…` key) and `exportxpqpub`.
- **24 recovery words.** New BIP44 wallets, created at start-up or in the
  GUI, generate 24 words (256 bits) instead of 12: keys derived from the seed
  for post-quantum use, such as DePIN reception keys, cannot be stronger than
  the seed. Wallets with 12 or 18 words keep working and can still be
  restored; `depinkeminfo` warns when a 12-word wallet publishes a reception
  key.
- **Passphrases with accents.** The BIP39 passphrase (`-mnemonicpassphrase`,
  "seed extension word" in the GUI) is now normalized to Unicode NFKD, as
  BIP39 requires. The same words and passphrase open the same wallet in the
  node, the Neurai libraries and other BIP39 software. Earlier versions used
  the bytes as typed, so a passphrase such as `contraseña` opened a different
  wallet.
  - Existing wallet files keep their keys and addresses. No action is needed
    to go on using them.
  - Passphrases made only of plain ASCII characters are not affected.
  - To restore, from its words, a wallet that an earlier version created with
    accents or other special characters in the passphrase, add
    `-mnemonicpassphraselegacy` to `-mnemonic` and `-mnemonicpassphrase`, or
    mark "An earlier version of Neurai created this wallet" in the GUI.
    `getmywords` and `dumpwallet` show a warning in those wallets. To use
    them in other software, move the funds to a new wallet.
  - A passphrase that is not valid UTF-8 is refused, unless that option is set.
  - On Windows, earlier versions received the passphrase in the system code
    page (such as Windows-1252) when it was typed on the command line. To
    restore such a wallet, write `mnemonicpassphrase=` in a `neurai.conf`
    saved in that code page (ANSI) and set the option. `dumpwallet` shows the
    stored passphrase; `getmywords` cannot, because it is not UTF-8.
- **Silent payments (NIP-047).** A wallet of type `ecdsa`, or one with an
  imported view key, has a reusable payment code (`nsp1…` / `tnsp1…`,
  Bech32m, derived under `m/352'`). Every payment to the code lands on a new
  strict ECDSA (witness v3) output, so silent payments only work where that
  family is active (testnet, regtest). The wallet scans blocks, the mempool
  and reorganizations. Received payments are not combined by automatic coin
  selection unless `-mixsilentpayments=1`. RPCs: `getsilentpaymentcode`,
  `decodesilentpaymentcode`, `sendsilentpayments`, `listsilentpayments`,
  `getsilentpaymentinfo`, `rescansilentpayments`,
  `exportsilentpaymentviewkey`, `importsilentpaymentviewkey`,
  `repairsilentpaymentidentity`. The GUI can send to codes and shows the code
  in Receive.
- `signrawtransaction` can sign strict ECDSA (witness v3) inputs with the keys
  passed in `privkeys`.
- The seed, mnemonic and passphrase are kept in secure memory and wiped when
  the wallet is locked.
- Amounts with 11 integer digits (the full 21-billion supply) are now parsed
  by the RPC interface and the GUI.

GUI:

- New look (Inter font, light and dark palettes), top header navigation and
  status badges, redesigned overview.
- Redesigned first-run dialog: create or restore, recovery words, choice of
  address type (preset to `-addresstype`) and backup confirmation. When
  restoring, the type must be the one the wallet was created with. If the
  passphrase has accents or other special characters, a checkbox restores
  wallets created by earlier versions.
- New option "Use the test network (testnet) from the next start";
  `-testnet`/`-regtest` take precedence.
- DePIN management in the restricted assets page.

DePIN
-----

DePIN assets and messaging are experimental and available on **testnet and
regtest only**.

**Assets.** A DEPIN asset (`&NAME`, sections `&NAME/SUB`, owner tokens
`&NAME!`) is soulbound: only the owner can move it, freeze or unfreeze a
holder (`freezedepin`, `unfreezedepin`), and a holder can revoke its own
holding (`selfrevokedepin`), which stays at the address but is no longer
valid. From the DEPIN transfer state height the owner
can open transfers (`opendepin`), close them again (`closedepin`) or seal the
asset irreversibly (`sealdepin`); `createrawtransaction` accepts the matching
`open_depin`, `close_depin` and `seal_depin` outputs. Queries:
`checkdepinvalidity`, `listdepinholders`, `listdepinaddresses`.

Freezes and self-revocations are consistent across nodes and
reorganizations:

- The self-revocation lookup has its own cache. It used to share the
  owner-freeze cache key, so the contents of a node's cache could change
  whether a freeze was valid.
- It also sees undo entries that are still pending a flush.
- Undoing a block restores exactly the restriction state the block changed,
  from a record written whenever the block is connected.
- A confirmed freeze, self-revocation or close evicts only the pending holder
  transfers it makes invalid; self-revocations and transfers escorted by the
  owner token stay in the mempool.
- `verifychain 4` (and `-checklevel=4`) reconnects each block against the
  asset state of its own past. It used to check freezes, self-revocations
  and the other asset rules against the state at the tip, so it reported a
  valid unfreeze as unconnectable once the holder was no longer frozen.

**Messaging.** An off-chain, encrypted and expiring message pool for the
holders of one token subtree (`-depinmsgtoken`), served over the node's
JSON-RPC port, usually behind an RPC proxy. Content is encrypted for each
recipient (ECIES with AES-256-GCM, envelope format 3), bound to the header of
the message. Access follows on-chain holdings,
inherited from ancestor sections. A service node needs `-assetindex`,
`-pubkeyindex`, a wallet-enabled build and an unencrypted BIP44 service
wallet for the pool key (legacy in the classic mode, PQ in the PQ mode;
`-depinwallet` when several wallets are loaded).

- **Protocol 6.** Each remote method takes one `request` object that binds
  the method, network, pool key and root, the instance, the membership
  revision, a fresh request ID, a millisecond timestamp, the token, address
  and challenge, and every effective argument. Private operations are signed
  by the holder's address; public queries leave the authentication fields
  empty. Every reply is signed with the pool key, and replies to an address
  are encrypted for it. `depingetmsginfo` is the bootstrap. A local wallet
  signs requests with `depinsignrpc`. See
  [depin-request-signatures.md](depin-request-signatures.md) and
  [depinreceivemsg.md](depinreceivemsg.md).
- **Membership.** Each pool has a random `membership_revision`, renewed by any
  relevant confirmed change (holdings, sections, owners, freezes,
  self-revocations, transfer state, first key revelation). A renewal
  invalidates all receive and admin challenges; a request signed for an old
  revision gets a signed `membership_stale` error. See
  [depin-membership.md](depin-membership.md).
- **Identities.** Legacy P2PKH and strict ECDSA (witness v3) addresses can
  authenticate and receive. Both families are typed destinations of the same
  envelope format. See [depin-ecdsa.md](depin-ecdsa.md).
- **Authorization** follows the connected active chain, not the mempool.
  Permission-dependent calls fail with `-10` during import, reindex or IBD,
  when the tip is older than `-depinmaxtipage` (3600 s) or when known headers
  lead by more than `-depinmaxheaderlag` (2 blocks). Every declared recipient
  must be authorized, or the whole message is rejected (`-26`). See
  [depin-authorization.md](depin-authorization.md).
- **Pool state.** Strict bounded decoders; `-depinmsgsize` limits content
  plaintext bytes (default 1024, maximum 10240); up to 20 recipients by
  default (maximum 50); expiry 168 hours by default (maximum 720). New
  admission-order reads with a durable cursor (`depinreceiveseq`). Moderation
  marks are written synchronously to `depinstate-v3/` before `depinclearmsg`
  succeeds (`-depintombstonelimit`, default 100,000). Message retention across
  restarts stays optional (`-depinpoolpersist`, default 0). See
  [depin-pool-state.md](depin-pool-state.md).
- **PQ mode (NIP-049).** A pool started with `-depinmode=pq` (default
  `classic`) protects content and private requests against an adversary that
  records traffic now and has a quantum computer later. Each recipient gets
  the content key through ML-KEM-768 (FIPS 203) instead of secp256k1 ECDH
  (envelope format 4, 1182 bytes per recipient); content stays AES-256-GCM.
  Holders publish one reception key per address on chain, derived from the
  wallet seed with HKDF-SHA512: `depinpublishkemkey "address"` sends a
  self-transfer with a 1194-byte `NKEM` data output, `depinkeminfo` shows its
  state, and the first registration of an address in the active chain is the
  one that counts (no rotation). `-pubkeyindex` builds the registration index
  (`indexes/depinkem/`), and `getpubkey` reports it in `kem_keys`. Remote
  methods use RPC protocol 7: authenticated requests travel sealed to the
  pool's ML-KEM-768 transport key, and responses are encrypted with a key of
  the same encapsulation. The pool is a strict PQ address of a PQ service
  wallet (`-depinidentityslot` picks it) and signs every response with
  ML-DSA-44. Members can be Legacy, strict ECDSA or strict PQ addresses;
  Legacy and strict ECDSA ones still sign with secp256k1, so only strict PQ
  addresses are protected end to end. A pool serves one protocol; a client of
  the other gets `unsupported_protocol`. Its state lives in
  `depinstate-v4pq/` (state format 4). See [depin-pq-mode.md](depin-pq-mode.md)
  and the [service node guide](depin-guide.md#pq-mode).
- **MCP worker.** With `-depinmcp=1` the node answers messages that start with
  a command prefix (`-depinmcpkey`, default `/ai`) by querying an HTTP
  chat-completions endpoint (`-depinmcpurl` and `-depinmcpendpoint`, default
  `http://localhost:1234` and `/v1/chat/completions`), and signs its replies
  with `-depinmcpaddress`. A message addressed to the bot that does not open
  under its header is never acted on. Status: `depinmcpstatus`.

The service node guide is [depin-guide.md](depin-guide.md); the protocol
specification is [depin-messaging-protocol.md](depin-messaging-protocol.md).

Seldon v1 privacy pool
----------------------

Seldon v1 uses Pasta, Halo2 IPA with Zakura, the Priority scheduler
and ML-KEM-768 note delivery. Independent review and public network
testing are pending. The [deployment guide](seldon-deployment.md)
covers the build, network schedules and migration checks.

Mainnet leaves Seldon unscheduled independently of Positronic. Testnet activation
is set to block 10. Its height is compiled in, so every build requires the
public verifier. The lab remains a distinct build with
separate network magic, addresses, verifier and data directory.

The first activated block binds the index to its schedule and verifier.
Before that point, a pre-activation reindex permits a schedule change.
Only the isolated lab reserves the nine retired experimental prefixes.
Public networks apply Seldon rules to the `SLD1` marker.

Check `getblockchaininfo.seldon` and, on a
scheduled network, `getseldonstate`. Enable wallet RPCs with
`-seldonwallet=1`. Issue new Seldon addresses on the intended network and update readers to
preserve the `SLD1` version and option byte in transaction IDs.

Seldon deposits and withdrawals both exclude Legacy P2PKH at consensus.
They accept P2SH, AuthScript v1, strict PQ v2 and strict ECDSA v3 when
active. Use `prepareprivatedeposit` for an externally authorized input.
Ordinary transparent payments to and from Legacy remain available.
Rebuild the Seldon library and node together before testing.

The experimental [account disclosure profile](seldon-audit.md) adds
incoming and audit keys, independent payment verification and JSON reports
on test networks. Seldon v1 uses only `SLA1` private addresses, beginning
with `xsel534c4131`. Qt and `privatesend` validate the recipient on the
selected network before sending. The marker also determines account keys.
Issue fresh test addresses and export their read keys on an isolated chain.

The previous pool clients, history index, RPCs and Qt page have been
removed. Keep their software and backups separately for access to older
wallets. The existing public-tree and portable-tree script verification
profiles retain their consensus rules and activation schedules.

See the [Seldon v1 build and wallet guide](../contrib/privacypool/seldon/README.md).

Indexes and REST
----------------

- New `-pubkeyindex`: public keys revealed by spends, used by DePIN messaging
  and by the new `getpubkey` RPC. It also builds the index of DePIN
  ML-KEM-768 reception key registrations (`indexes/depinkem/`), from block and
  undo data; a pruned node that lacks them needs `-reindex`.
- New `-silentpaymentindex` for NIP-047 light clients: for each block, the
  eligible transactions with native witness v3 outputs, their public tweak
  and those outputs, plus the v3 outputs the block spends. Served by
  `getsilentpaymentindexinfo`, `getsilentpaymenttweaks`,
  `getsilentpaymenttweaksrange` and by REST: `/rest/spindexinfo.json`,
  `/rest/sptweaks/v1/<BLOCK-HASH>` and `/rest/sptweaksrange/v1/<HEIGHT>/<COUNT>`
  (bin, hex, json). Records are checked at startup;
  `-checksilentpaymentindex` sets how many of the last blocks are rebuilt and
  compared (default 6). See [REST-interface.md](REST-interface.md).
- New `-channelmessageindex` (NIP-048): every message carried by an owner
  token or a message channel token back to its own address, whatever the
  wallet, served by `getchannelmessages` and
  `/rest/channelmessages/<FROM-HEIGHT>/<CHANNEL>.json`. Expiry is decided at
  query time, so nodes with the same chain answer alike; records of blocks
  that leave the active chain are ignored, not deleted. Enabling it on a
  synced node indexes the missing blocks at startup; it needs unpruned blocks. See
  [asset-rewards-and-messages.md](asset-rewards-and-messages.md), which also
  covers reward plans, snapshots and eligibility.
- New address, spent and public-key index format (see
  [How to Upgrade](#index-compatibility-and-rebuilds)).
- Spent index entries of disconnected blocks are now erased, so
  `getspentinfo` no longer reports spends that a reorganization removed.
- `getaddressdeltas` accepts `"assetName": "*"` for all assets.
- `getblock` verbosity 3 adds a `prevout` object, with the spent output, to
  each input.
- `/rest/chaininfo.json` and `getblockchaininfo` report `asset_marker`,
  `zk_public_tree` and `zk_portable_tree`. Transaction JSON includes `vrefin`
  for version 3 transactions with reference inputs.

Build system
------------

- C++20 is required (was C++17): GCC 12 or later, or Clang 14 or later.
- The GUI uses Qt 6.8.6 in `depends`, with Wayland support on Linux.
- liboqs 0.16.0 is required, with ML-DSA and ML-KEM-768; `configure` fails
  without it. The depends system builds it. The node checks both algorithms
  against known-answer vectors at startup.
- Boost 1.81 or later is required.
- Native builds using Ubuntu packages target 24.04 or later. The Linux
  release builder uses Ubuntu 22.04 and builds its own dependencies.
  See [build-ubuntu.md](build-ubuntu.md)
  and [build-docker.md](build-docker.md).
- The pinned NIP-018 `mcl` backend only supports x86-64 and ARM64, so 32-bit
  ARM is no longer supported. 32-bit Windows is not supported (Qt 6). See
  [build-unix.md](build-unix.md) and
  [build-raspberrypi.md](build-raspberrypi.md).
- macOS packages are cross-compiled from Linux with OSXCross (macOS 14.5
  SDK, clang/LLD 18) for Intel (`x86_64`) and Apple Silicon (`arm64`), and are
  shipped as unsigned ZIP and `.tar.gz` archives; there is no DMG. See
  [build-osx.md](build-osx.md).
- The release builds of the CI are `windows`, `linux`,
  `linux-disable-wallet`, `osx` `x86_64` and `osx` `arm64`. See
  [release-process.md](release-process.md).
- New `--with-build-tag=TAG` appends a tag to the user agent, for example
  `/Neurai:0.9.1(20261014-28d3403)/`.
- New bundled code: the `mcl` pairing library (pinned, private namespaces),
  libsodium's ref10 Ed25519 backend, the Fiat Cryptography P-256 field and
  scalar arithmetic and BLAKE3. They are listed in [dependencies.md](dependencies.md).
- `neurai-tx` now links on Windows (it relied on weak symbols that MinGW
  does not resolve from static libraries).
- libqrencode is no longer used: the GUI draws its QR codes with the bundled
  QRKude library, so they are always available in GUI builds. `configure` no
  longer looks for libqrencode, `--with-qrencode` is gone, and the depends
  system no longer downloads it.
- See [dependencies.md](dependencies.md) for the versions of the external
  dependencies.

Configuration option changes
----------------------------

New options:

- Indexes: `-pubkeyindex`, `-silentpaymentindex`,
  `-checksilentpaymentindex=<n>`, `-channelmessageindex` (NIP-048; not with
  `-prune`).
- Wallet: `-addresstype=<type>` (`legacy`, `pq` or `ecdsa`; default
  `legacy`), `-mixsilentpayments` (default 0).
- DePIN service: `-depinmsg`, `-depinmsgtoken=<token>`, `-depinwallet=<file>`,
  `-depinmode=classic|pq` (default `classic`), `-depinidentityslot=<n>` (PQ
  mode, default 0),
  `-depinratelimit=<n>` (default 20 per address and minute),
  `-depinmsgmaxusers=<n>` (default 20), `-depinmsgsize=<n>` (default 1024),
  `-depinmsgexpire=<n>` (default 168 hours), `-depinpoolsize=<n>` (default
  100 MB), `-depinpoolpersist` (default 0), `-depintombstonelimit=<n>`
  (default 100000), `-depinmaxtipage=<n>` (default 3600),
  `-depinmaxheaderlag=<n>` (default 2), `-depinmsgcleanupinterval=<n>`
  (default 300 s).
- DePIN MCP worker: `-depinmcp`, `-depinmcpurl`, `-depinmcpendpoint`,
  `-depinmcpkey`, `-depinmcpaddress`, `-depinmcpinterval`, `-depinmcpprefix`,
  `-depinmcptimeout`, `-depinmcpapikey`, `-depinmcpratelimit`,
  `-depinmcpglobalratelimit`, `-depinmcpconcurrency`, `-depinmcpcontext`,
  `-depinmcpmaxtokens`, `-depinmcptemperature`, `-depinmcpfragsize`,
  `-depinmcpmaxfragments`.
- Regtest only (shown with `-help-debug`): `-optinfeaturesheight`,
  `-strictauthscriptheight`, `-signatureopcodesheight`, `-txhashheight`,
  `-assetmessageheight`, `-inputfieldheight`, `-merkleposeidonheight`,
  `-authscripttreeheight`, `-authscriptbudgetheight`, `-zkverifyheight`,
  `-zkpublictreeheight`, `-zkportabletreeheight`, `-poseidonworkheight`,
  `-nip040height`, `-depinstateheight`, `-rbfbanheight`,
  `-blocktimereductionheight`.
- `neurai-tx`: new command `refin=TXID:VOUT` adds a reference input (and
  forces a version 3 transaction). The `replaceable` command was removed, and
  a sequence that only signals replaceability is reported on stderr as a
  warning (`neurai-tx` cannot know whether the no-RBF sequence rule applies
  yet).
- Legacy asset modules (NIP-048): `-assetmessages`, `-assetrewards`,
  `-minsnapshotnotice=<n>` (default 60 blocks), `-maxsnapshotrequests=<n>`
  (different assets whose snapshot can be requested at one height, default
  16, 0 for no limit); `-minrewardheight`, which already existed, is now
  listed in the help.

Changed defaults:

- `-limitancestorcount` and `-limitdescendantcount`: 200 → 500.
- `-limitancestorsize` and `-limitdescendantsize`: 250 → 750 kB.
- `-datacarriersize`: 83 → 1600 bytes for plain data carriers from the
  unified fork height (testnet block 10, regtest genesis); restricted asset
  data is limited to 512 bytes from that height; mainnet keeps 83 until its
  fork height.
- `-listenonion`: 1 → 0.
- `-maxreorg`: 120 from the NIP-028 height (testnet block 10, mainnet the
  unified fork); 60 before it. Both are 60 minutes, and by default a reorg
  that crosses that height counts each disconnected block at the spacing it
  was mined under (two blocks above the height weigh as one below it). A value
  given with `-maxreorg` counts blocks.

Changed behavior:

- A new data directory no longer gets the legacy `messages/` and `rewards/`
  stores unless asked: `-assetmessages=1` for messages, `-assetrewards=1` or
  `-assetindex` for rewards. A data directory that already has a store keeps
  using it, and turning a module off never deletes its store.
- `-disablemessaging` is now the same as `-assetmessages=0`, and combining it
  with `-assetmessages=1` is refused at startup. A bare `-disablemessaging`
  now disables legacy asset messaging; it used to leave it enabled. Neither
  option affects DePIN messaging (`-depinmsg`).
- Snapshot requests are stored by height and asset (existing ones are moved
  at startup). Each block used to read every request ever made, and two
  requests could overwrite each other (height 12 of `3ABC` and height 123 of
  `ABC`). A snapshot reads its holders in one pass instead of restarting the
  scan every 100 holders, which made the capture grow with the square of the
  holder count while the block connected.

Removed options: `-mempoolreplacement` and `-walletrbf`. Asking for
replacement (`-mempoolreplacement=1`, `-mempoolreplacement=fee` or
`-walletrbf=1`) is refused at startup; `0` is accepted and ignored so existing
configuration files still load. `-pqwallet`, which only existed in
development builds, is refused at startup with a pointer to
`-addresstype=pq`.

Low-level RPC changes
----------------------

New RPCs (58):

- DePIN messaging, remote protocol 6 (protocol 7 in the PQ mode), one
  `request` argument each: `depingetmsginfo`, `depinchallenge`,
  `depinreceivemsg`, `depinreceiveseq`, `depinsubmitmsg`, `depinclearmsg`,
  `depinlistsections`, `depingetancestorrecipients`, `depinpoolstats`,
  `depinmcpstatus`, and `depingetkemkeys` (protocol 7 only).
- DePIN reception keys, wallet: `depinkeminfo "address"`,
  `depinpublishkemkey "address" ( fee_rate )`.
- DePIN messaging, local: `depinsignrpc "method" request`,
  `depinsendmsg "token" "message" "fromaddress"`,
  `depingetmsg "token" ( "fromaddress" )`, `depindecrypt "address" "encrypted"`,
  `depinopenmsg "address" message`,
  `depinpoolpkey`, `listdepinaddresses "asset_name" ( count start )`.
- DePIN assets: `checkdepinvalidity`, `listdepinholders`, `freezedepin`,
  `unfreezedepin`, `selfrevokedepin`, `opendepin`, `closedepin`, `sealdepin`.
- Silent payments, wallet: `getsilentpaymentcode`, `decodesilentpaymentcode`,
  `sendsilentpayments`, `listsilentpayments`, `getsilentpaymentinfo`,
  `rescansilentpayments`, `exportsilentpaymentviewkey`,
  `importsilentpaymentviewkey`, `repairsilentpaymentidentity`.
- Silent payment index: `getsilentpaymentindexinfo`, `getsilentpaymenttweaks`,
  `getsilentpaymenttweaksrange`.
- Post-quantum wallet: `listpqaddresses`, `dumpextkeypq`,
  `exportxpqpub count ( chain offset )`.
- Other: `getpubkey "address"` (needs `-pubkeyindex`; also lists the DePIN
  reception key of the address in `kem_keys`), `getibdstatus`.
- Reward plans (NIP-048): `getdistributionplan "asset_name" snapshot_height
  "distribution_asset_name" amount ( "exception_addresses" {options} )`
  computes, without spending, how an amount is split among the holders in a
  snapshot, in whole units of the distribution asset, and returns a plan hash
  that commits to the snapshot, the parameters and every payment.
  `getdistributionproof {plan} "address"` returns a recipient's Merkle
  inclusion proof, `getdistributionbatches {plan} ( {options} )` splits the
  payments into batches, and `verifydistribution {plan} [batches] ( {options} )`
  classifies each batch from the operator's records (confirmed, confirming,
  pending, conflicting or unknown). In the wallet, `createdistributionbatch
  "plan_hash" {plan} batch_index ( {options} )` builds, funds and signs one
  batch bound to the approved plan hash, locks its inputs and returns it
  without broadcasting. `getsnapshotannouncement "asset_name" height` returns
  the message the owner token carries to announce a snapshot height in
  advance, so other nodes request the same snapshot; a plan that names the
  announcement commits to it. `replaysnapshot "asset_name" height` rebuilds a
  snapshot from the blocks and their undo data and returns its hash, for nodes
  that did not capture it.
- Reward eligibility (NIP-048): snapshots record, per holder, freezes, DEPIN
  self-revocations and qualifier tags at their height; plans exclude frozen
  and self-revoked holders and accept a `qualifier` filter and the `weights`
  of a work report anchored on the owner token (`report`). With
  `"allocation": "equal"` every eligible holder gets the same share, whatever
  it holds (for instance one share per DEPIN device), and `min_held` excludes
  holders with less than a minimum holding, in either allocation.
  `getsnapshotrecipients "asset_name" height` lists the holders with what an
  encrypted bulletin to them needs (public key revealed or not, address type
  supported or not).
- Channel message index (NIP-048): `getchannelmessages "channel" ( {options} )`
  returns every message of an owner token or message channel from
  `-channelmessageindex`, with its authority, payload, expiry and any
  `OP_RETURN` data of the same transaction, optionally with the raw
  transaction and a `gettxoutproof` proof. At most `limit` messages per call
  (default 1000), without splitting a block; `next_from_height` starts the
  next page.

Changed RPCs (arguments and request format):

- `getnewaddress ( "account" "address_type" )`: new `address_type` argument.
- `getrawchangeaddress ( "address_type" )`: new `address_type` argument.
- `createrawtransaction`: new 4th argument `refinputs` (reference inputs,
  forces a version 3 transaction); `outputs` can also be an ordered array of
  single-key objects, which allows repeated addresses; asset quantities
  accept JSON strings; reissue outputs accept `units`; new `open_depin`,
  `close_depin` and `seal_depin` outputs. `refinputs` can also be passed as a
  named argument.
- `getblock`: new verbosity 3.
- `createrawtransaction`: an explicit input `sequence` that only signals
  replaceability is refused once the no-RBF sequence rule applies to the next
  block.
- `getaddressdeltas`: `assetName` accepts `"*"`.
- `distributereward` no longer sends payments: it fails with error -32 and
  points to `getdistributionplan`. The node no longer builds or retries reward
  payments on new blocks, so a distribution never pays by itself when funds
  arrive. `getdistributestatus` still reads the records of earlier
  distributions.

Result changes:

- `getblockchaininfo`: new `asset_marker`, `zk_public_tree`,
  `zk_portable_tree`.
- `getwalletinfo`: new `addresstype`, and `keypoolsize_strict_ecdsa` /
  `keypoolsize_strict_ecdsa_internal`.
- An RPC call still running when the node shuts down, such as
  `waitfornewblock`, gets its reply; the HTTP server used to close the
  connection before sending it.
- `dumpwallet`: unused keys of the strict ECDSA keypool are marked
  `reserve=1`, like those of the legacy keypool; they used to appear as
  `change=1`. Post-quantum keys are dumped with the strict v2 address the
  wallet hands out, and keep their labels; the dump used to show a generic
  AuthScript v1 address and mark labelled keys as `change=1`.
- `getmasterkeyinfo`: new `wallet_type`, `address_type`,
  `strict_ecdsa_derivation_path` (ecdsa wallets),
  `external_derivation_path`, `internal_derivation_path` and post-quantum key
  information.
- `getnetworkinfo` reports the announced version in `protocolversion`.
- `getblockchaininfo.positronic` reports the common `activation_height`
  or null for a split or unscheduled deployment. `unified` distinguishes a
  single schedule from a split one. `heights` lists the first block for each
  rule, with null for unscheduled rules. `active_at_tip` and
  `active_for_next_block` require every rule to be active at that height.
- `getblockchaininfo`: new `asset_services` with the state of the legacy
  messages and rewards stores.
- `getsnapshot`: new `block_hash`, `snapshot_hash`, `format` and, for
  snapshots with holder state, `global_frozen` and per owner `frozen`,
  `self_revoked` and `tags`. A snapshot is now bound
  to the block it was captured on; if that block is disconnected the snapshot
  is dropped and captured again when a block at that height is connected.
- `viewallmessages`, `viewallmessagechannels`: with messaging disabled or its
  database unavailable they return the explanatory message; they used to
  return an empty string.
- Reward and snapshot RPCs: with the reward stores closed they fail with error
  -20 and a message naming `-assetrewards` (`getdistributestatus` used to
  return -32600).
- `listtransactions`, `listsinceblock`, `gettransaction`: the
  `bip125-replaceable` field was removed (it always said `"no"`).
- RPC server: the listening socket sets `TCP_NODELAY`. A client on the same
  host that keeps its connection open no longer waits about 40 ms for every
  reply longer than 16 kB. Clients on other hosts were not affected.

Removed RPCs: `bumpfee`, which already failed on every call ("bumpfee has
been deprecated").

For users of DePIN-Test development builds: `depinsignchallenge`,
`depinsignrequest` and `depinsignreadseq` were removed in favour of
`depinsignrpc`, `depingetpoolcontent` (present in `1.0.6b1_DePIN`) was
removed, and the remote DePIN RPCs listed above replaced their positional
arguments with the single protocol 6 `request` object.

Credits
=======

The Neurai developers.

Thanks to the Ravencoin developers and to the Bitcoin Core developers.
