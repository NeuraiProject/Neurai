Neurai — DePIN Messaging (Experimental)
==============

## WARNING
This is an experimental, off-chain messaging system for holders of a DePIN
asset. It is currently intended for testnet and regtest. See
[`depin-messaging-protocol.md`](depin-messaging-protocol.md) for the full
protocol specification (wire formats, cryptography, authentication, test
vectors) aimed at client and library implementers, and
[`depinreceivemsg.md`](depinreceivemsg.md) for the RPC-by-RPC client guide.


## DePIN Messaging

Is a private and temporary messaging system for Neurai that enables encrypted communication between holders of a specific token. This system:

- **Does not write to blockchain**: no fees, no permanence.
- **Encrypted messages**: readable only by public keys selected by the sender.
- **One port**: everything is served by the node's standard JSON-RPC
  interface, typically behind an RPC proxy such as `neurai-rpc-proxy`. There
  is no separate listener.
- **Temporal messages**: they expire after 7 days by default (`-depinmsgexpire`,
  up to 30 days); owners can purge earlier with `depinclearmsg`.
- **Token ownership verification**: for sending, and challenge/signature
  authentication for every read or purge bound to an address.
- **Signed, encrypted replies**: every response of the remote protocol 6
  methods is signed with the node's pool key; replies bound to an address are
  encrypted for that address's revealed public key. Local wallet RPCs
  (`depinsendmsg`, `depingetmsg`, `depindecrypt`, `depinopenmsg`,
  `depinsignrpc`, `depinpoolpkey`) are not signed.
- **Dedicated service wallet**: the pool key is derived from a BIP44 wallet
  configured on the node (legacy in the classic mode, PQ in the PQ mode);
  without it the service does not start.
- **Two modes**: the classic mode (default) encrypts with secp256k1 keys
  revealed on chain; the PQ mode (`-depinmode=pq`) encrypts with ML-KEM-768
  reception keys that holders publish once. See [PQ mode](#pq-mode) below.
  Unless a section says otherwise, this guide describes the classic mode.


## Key Features

### 1. Hybrid encryption

- Message content is encrypted once with a fresh symmetric key, bound to the
  header of the message (section, sender, time, type, network).
- The symmetric key is wrapped once for every recipient public key, and the
  envelope commits to it: recipients that accept a message read the same text.
- A recipient needs its private key and a matching wrapped key to decrypt the
  content. An address without a revealed public key cannot be included (in the
  PQ mode: an address without a confirmed reception key registration).
- The same envelope published under another header does not open for its
  recipients: a member cannot pass someone else's message off as its own by
  copying it. It can still read a text and write it again.
- Recipient keys are a snapshot at send time. A later holder cannot decrypt
  historic content that was not encrypted for that key.

The envelope format, strict bounds, the additive `depinreceiveseq` API,
durable moderation and state v3 are specified in
[depin-messaging-protocol.md](depin-messaging-protocol.md) and
[depin-pool-state.md](depin-pool-state.md). Message plaintext size and the
4 MiB receive-response budget are independent. External library updates
remain a later integration step. The PQ mode uses envelope format 4 and state
format 4 instead ([depin-pq-mode.md](depin-pq-mode.md)).

### 2. No Transaction Costs
- No network fees required
- Does not consume blockchain space
- Completely off-chain operation

### 3. Recipient resolution
- The node or client library can resolve active holders and their revealed
  public keys with `depingetancestorrecipients` (in the PQ mode, the `key_id`
  of their registered reception keys).
- A send to a section includes active holders of that section and its
  ancestors, up to the serving pool root.
- Resolution requires both the asset index (`-assetindex`) and the public-key
  index (`-pubkeyindex`).

### 4. Automatic Expiration
- Messages expire after 7 days by default (`-depinmsgexpire`, in hours, max 720)
- Automatic mempool cleanup
- Prevents data accumulation

### 5. Token-based access control

- Sending is authorized by an active holding in the target section's ancestor
  chain.
- Reads (`depinreceiveseq`, `depinreceivemsg`, `depinlistsections` with an address) require a
  single-use challenge from `depinchallenge`, signed by the address; purges
  (`depinclearmsg`) require an owner-level challenge.
- Decryption remains cryptographic: `recipientKeys` in the message is the
  final visibility boundary.

### 6. Hierarchical Sections

Sub-assets of the pool token act as chat **sections** with downward
visibility. With `-depinmsgtoken=&TEST`:

- `&TEST` is the root; `&TEST/GENERAL` and `&TEST/OTHERS` are sections
  (creating a sub-DEPIN requires the parent's owner token, so only the root
  owner can open sections).
- An **active** holder of `&TEST` reads and writes in the root and in every
  descendant section.
- A holder of only `&TEST/GENERAL` participates there and in its descendants,
  never in the root or in sibling sections.

"Active" means: positive balance, not frozen by the owner (`freezedepin`) and
not self-revoked (`selfrevokedepin`). Access is inherited per (asset, address)
pair: an address revoked in a section but still holding the active root keeps
access — the root grants the branch, a section-level revocation cannot take
that away.

**How it works**: the `token` parameter of `depinsendmsg`, `depingetmsg`,
`depinchallenge` and `depinreceivemsg` accepts a section name. Sending to a
section encrypts for the active holders of the section **and of every
ancestor up to the pool root**; reading with a section token returns only that
section's subtree (its "tab"). `depinlistsections` lists the sections for UI
tabs — names, labels and depths with a public request (empty
address/challenge/signature, root token); a personal request (per-address
access and message counters) takes a receive challenge issued for its `token`
and reports that scope's subtree. `depinclearmsg` takes a scope so a section owner can purge
their subtree (never parents or siblings); its `admin` challenge is bound to
exactly that scope. The root's subtree is the whole pool.

**Recipient scope**: a client publishing through a service node resolves
recipients with the pool's root as `stop_at` (`depingetmsginfo` publishes it).
This is deliberate: every extra `recipientKeys` entry is an extra reader, and
encrypting up to the absolute root would include holders of ancestors the
pool does not even serve.

**Recipient limit**: a send **fails** (never silently truncates) when the
union of eligible holders across the ancestor chain exceeds
the pool's `-depinmsgmaxusers` limit (default 20, maximum 50). A leaf section can hit the limit before the root
does, because it aggregates the holders of all its ancestors.

**Privacy limits** (read before relying on sections):

- Section names, the hierarchy (`&TEST/GENERAL` → `&TEST`) and token holdings
  are **public on chain**. Sections protect message *content* (ECIES), not
  membership. Opaque labels (`&TEST/K7M2Q`) hide meaning from casual
  observers, but not existence, hierarchy or holdings.
- "The root sees everything" only holds for holders with a **revealed public
  key**; holders that never spent from their address are skipped (reported as
  `skipped_no_pubkey` in `depinsendmsg`). In the PQ mode the condition is a
  **confirmed reception key registration** instead, and `skipped_no_pubkey`
  counts the holders without one.
- `recipientKeys` is a snapshot chosen by the sender. New publications reject
  any declared recipient without current branch permission; private subsets
  are allowed. Independent client verification still matters with a malicious
  service or directory. See [authorization and restoration](depin-authorization.md).
- The token filter in `depinreceivemsg` is a scope. The challenge proves
  control of the address; what an address can actually read is fixed
  cryptographically by `recipientKeys` + ECIES.
- A pool configured on a deep section (`-depinmsgtoken=&TEST/GENERAL`) serves
  only that subtree: holders of `&TEST` are outside it for that node.
  Configure the pool at the root of what it is meant to serve.

---

## Technical Architecture

### Main Components

```
┌─────────────────────────────────────────────────────────────┐
│               Neurai Node with DePIN Messaging              │
├─────────────────────────────────────────────────────────────┤
│                                                             │
│  ┌──────────────┐        ┌──────────────┐    ┌───────────┐  │
│  │ RPC Server   │────────│ DePIN MsgPool│────│ Pool key  │  │
│  │ (JSON-RPC)   │        │   Manager    │    │ (wallet)  │  │
│  └──────▲───────┘        └──────┬───────┘    └───────────┘  │
│         │                       │                           │
│         │                ┌──────▼──────┐                    │
│         │                │  Challenge  │                    │
│         │                │    store    │                    │
│         │                └──────┬──────┘                    │
│         │                       │                           │
│         │                ┌──────▼──────┐                    │
│         │                │   Message   │                    │
│         │                │   Storage   │                    │
│         │                │   (7 days)  │                    │
│         │                └──────┬──────┘                    │
│         │                       │                           │
│         │           ┌───────────▼────────────────┐          │
│         │           │   Asset Index (-assetindex)│          │
│         │           │   Pubkey Index             │          │
│         │           └────────────────────────────┘          │
└─────────┼───────────────────────────────────────────────────┘
          │
   neurai-rpc-proxy (whitelist) ◄──── holder wallets (hold their own keys)
```


### Authenticated RPC flow (protocol 6)

Remote DePIN methods take one JSON request object with protocol 6, network,
pool identity/root/instance, fresh request ID, timestamp, scope/address/nonce,
typed args and operation signature. Legacy formats and signatures are rejected.
Bootstrap is a reduced depingetmsginfo request. Verify the pinned pool signature
and locally computed request hash before trusting any response. Private
responses, including correlatable operation errors, are encrypted for the
address. The node rechecks current on-chain permission when using a challenge.

See [the RPC 6 contract](depin-request-signatures.md) for canonical bytes,
limits, errors and examples, and [the client guide](depinreceivemsg.md) for
complete flows. The local signing helper is `depinsignrpc method request`;
it signs for the explicit destination and must not be exposed by a proxy.
Purge mode/age, read cursor/filter and the submission privacy envelope are all
covered by the signature. Content, replies and submissions use envelope
format 3 with [typed destinations](depin-ecdsa.md) for both address families.

This is the classic mode, the default. A pool started with `-depinmode=pq`
serves RPC protocol 7 and envelope format 4 instead: ML-KEM-768 reception keys
published on chain, requests sealed to the pool transport key, and strict PQ
addresses as members and as the pool identity. See [PQ mode](#pq-mode) below
for its use and [the PQ mode specification](depin-pq-mode.md) for its bytes.

The pool does not decrypt user content. Its signature does not prove that a
malicious directory lists eligible recipients: clients need independent
verification and their own recipient policy. A freeze denies current access,
but cannot revoke ciphertext already held by a recipient.

## System Requirements

### Mandatory Requirements

#### 1. Active Asset Index (`-assetindex`)
**REQUIRED** for DePIN messaging functionality.

```bash
# In neurai.conf
assetindex=1
```

**⚠️ Important**:
- If this is your first time activating `-assetindex`, you need to do a **full reindex**
- Reindexing can take several hours depending on blockchain size
- Increases disk usage by ~20-30%

**Reindex command**:
```bash
neuraid -reindex
```

#### 2. Revealed public-key index (`-pubkeyindex`)

**REQUIRED** for DePIN message encryption and recipient discovery.

```bash
# In neurai.conf
pubkeyindex=1
```

Changing this index requires rebuilding chainstate:

```bash
neuraid -reindex-chainstate
```

The same option builds the index of ML-KEM-768 reception keys (`NKEM`
registrations, `indexes/depinkem/`) that the PQ mode needs. That index reads
blocks and undo data: a pruned node that lacks them is asked for `-reindex`.

#### 3. Existing DEPIN Token
You must specify a valid **DEPIN** token (soulbound asset) that exists on the Neurai blockchain:
- Must be a **DEPIN** token, i.e. a name starting with `&` (e.g., `&MYTOKEN`)
- Can also be a **sub-DEPIN** token (e.g., `&MYTOKEN/DEVICE`)

Other asset types (ROOT, QUALIFIER `#`, RESTRICTED `$`, MSGCHANNEL, UNIQUE) are
**rejected**: the node will refuse to start with `Invalid -depinmsgtoken`.

**⚠️ Network availability**: DEPIN assets are currently only available on
**testnet and regtest**. Mainnet support will be added once the feature is
thoroughly tested, so DePIN messaging cannot be used on mainnet for now.


### Message Sending Flow

```
1. Client reads depingetmsginfo: pool root, recipient limit, depinpoolpkey
                                    ↓
2. Client verifies that FROM_ADDRESS holds the selected section or an ancestor
                                    ↓
3. Resolve active holders with public keys, stopping at the pool root
   (protocol 6 request with token and args.max_results/stop_at)
                                    ↓
4. Refuse the send if the complete recipient set exceeds the pool's limit
                                    ↓
5. Fix the header (section, sender, time, type); encrypt the content once
   under its context and wrap the content key for each recipient
                                    ↓
6. Sign the message with FROM_ADDRESS
                                    ↓
7. Wrap the serialized hex for depinpoolpkey (submit context), put it in args.encrypted,
   and sign the complete depinsubmitmsg request as FROM_ADDRESS (token="")
                                    ↓
8. Pool opens the envelope, verifies scope, sender access, signature and size
                                    ↓
9. Store in its temporary pool; messages expire according to pool policy
```

On a node that holds the sender's key and runs the pool itself,
`depinsendmsg "TOKEN_OR_SECTION" "MESSAGE" "FROM_ADDRESS"` performs steps 2-9
locally. It never contacts another node.

In the PQ mode the flow is the same with protocol 7: step 3 keeps only holders
with a confirmed reception key, step 5 wraps the content key with one
ML-KEM-768 encapsulation per recipient, and step 7 seals the whole signed
request to the pool transport key instead of wrapping the message for
`depinpoolpkey`.

### Data Structure

#### CDepinMessage
```cpp
struct CDepinMessage {
    string token;                    // "&MYTOKEN"
    string senderAddress;            // "NXa1b2c3d4e5f6..."
    int64_t timestamp;               // 1699564800 (UNIX time)
    uint8_t messageType;             // 0x01 = private, 0x02 = group (default)
    vector<unsigned char> signature; // Sender's message signature (ECDSA;
                                     // ML-DSA-44 for strict PQ senders in the PQ mode)

    // Envelope format 3 (classic) or 4 (PQ): one ciphertext bound to the header
    // above, one wrapped content key per recipient and a commitment to that key
    vector<unsigned char> encryptedPayload;
};
```

#### CDepinMsgPool
```cpp
class CDepinMsgPool {
    string activeToken;                    // Configured token
    map<uint256, CDepinMessage> mapMessages; // Hash -> Message
    multimap<int64_t, uint256> mapByTime;  // Timestamp -> Hash

    unsigned int nMaxRecipients;           // Recipient limit (-depinmsgmaxusers)
    unsigned int nMaxMessageSize;          // -depinmsgsize
    unsigned int nMessageExpiryHours;      // -depinmsgexpire
    unsigned int nMaxPoolSizeMB;           // -depinpoolsize
};
```

---

## Configuration

### Basic Configuration

Edit `neurai.conf`:

```ini
# REQUIRED: Enable asset index
assetindex=1

# REQUIRED: Index revealed public keys used for recipient encryption
pubkeyindex=1

# Enable DePIN messaging
depinmsg=1

# Required DEPIN token for chat (must start with &, testnet/regtest only)
depinmsgtoken=&MYTOKEN

# Abuse control the node can apply by itself: challenges issued and messages
# accepted per address and minute (0 = unlimited). Per-IP limits belong to the
# RPC proxy in front of the node.
depinratelimit=20

# Only when more than one wallet is loaded: which one is the service wallet.
# It must be an unencrypted BIP44 wallet: legacy (non-PQ) in the classic mode,
# PQ in the PQ mode. Keep it dedicated and empty of funds -- its key is hot for
# as long as the node serves.
# depinwallet=depin.dat

# Mode of the pool, fixed while the node runs (default classic). See "PQ mode".
# depinmode=classic
# PQ mode only: which pool address of the service wallet to use (default 0)
# depinidentityslot=0

# Maximum recipients (optional, default: 20, hard maximum: 50; must be >= 1)
depinmsgmaxusers=20

# Optional limits:
# depinmsgsize=1024        # max content plaintext in bytes, excluding ECIES/key overhead (default 1024, max 10240)
# depinmsgexpire=168       # expiry in hours (default 168 = 7 days, max 720)
# depinpoolsize=100        # pool size in MB (default 100, max 1000)
# depinpoolsendersize=10   # pool space for the messages of one sender, in MB (default 10, 0: no limit of its own)
# depinpoolrolling=0       # 1: a full pool, or a sender's full space, drops its oldest messages to admit a new one
# depinpoolpersist=0       # retain messages across restarts, written synchronously (default 0)
# depintombstonelimit=100000 # retained moderation hashes, always durable; once full, deletions are remembered by date and scope instead (default 100000, max 1000000)
# depinmaxtipage=3600      # max active-tip age in seconds for DePIN authorization (default 3600)
# depinmaxheaderlag=2      # max known-header lead in blocks for DePIN authorization (default 2)
```

### First-Time Configuration (Reindex Required)

If this is your first time activating `-assetindex` or `-pubkeyindex`:

```bash
# 1. Stop the node
neurai-cli stop

# 2. Edit neurai.conf and add assetindex=1 and pubkeyindex=1

# 3. A full reindex rebuilds both indexes
neuraid -reindex

# 4. Wait for reindex to complete (may take hours)
#    You can monitor progress with:
neurai-cli getblockchaininfo
```

### Configuration for Different Use Cases

#### Small Group (< 10 members)
```ini
assetindex=1
pubkeyindex=1
depinmsg=1
depinmsgtoken=&TEAM       # DEPIN (soulbound) token — testnet/regtest only
depinmsgmaxusers=10
```

#### Medium Community (10-20 members)
```ini
assetindex=1
pubkeyindex=1
depinmsg=1
depinmsgtoken=&COMMUNITY
depinmsgmaxusers=20
```

#### Large Group (20-50 members)
```ini
assetindex=1
pubkeyindex=1
depinmsg=1
depinmsgtoken=&MEMBERS
depinmsgmaxusers=50
```

### Verify DePIN messaging status

```bash
neurai-cli depingetmsginfo '{"protocol":6,"request_id":"<fresh 32-byte hex>","timestamp_ms":<now_ms>}'
```

Verify the v6 signed wrapper before reading active root, counters and limits.
A pool in the PQ mode answers this request with the unsigned error
`unsupported_protocol` (`expected_protocol: 7`); repeat it with `"protocol":7`.

The service is optional for the node. If a part of it cannot start (no asset
index, no token, an unusable pool key, a damaged pool state, an invalid limit)
the node starts without it and says which part failed: at start-up, in the
`warnings` of `getnetworkinfo`, and in the answers of the `depin` commands
(`DePIN messaging pool is not running: <reason>`).


## Usage

### Available Commands

#### 1. Send Message (local wallet + local pool)

```bash
neurai-cli depinsendmsg "TOKEN_OR_SECTION" "MESSAGE" "FROM_ADDRESS"
```

**Parameters**:
- `TOKEN_OR_SECTION`: A pool root or section, for example `&MYTOKEN/GENERAL`.
- `MESSAGE`: Text to send (default maximum 1 KB, see `-depinmsgsize`)
- `FROM_ADDRESS`: Address in the local wallet used for signing. It is required
  and must actively hold the target token or one of its ancestors.

This RPC needs the wallet holding `FROM_ADDRESS` and the pool on the same
node. To publish through a remote service node, prepare the message
client-side and call its `depinsubmitmsg` (see [`depinreceivemsg.md`](depinreceivemsg.md)).

**Example**:
```bash
neurai-cli depinsendmsg "&MYTOKEN/GENERAL" "Hello team!" "NXspecificAddress..."
```

**Output**:
```json
{
  "result": "success",
  "hash": "a1b2c3d4e5f6...",
  "token": "&MYTOKEN/GENERAL",
  "ancestors": ["&MYTOKEN/GENERAL", "&MYTOKEN"],
  "recipients": 15,
  "skipped_no_pubkey": 1,
  "skipped_restricted": 0,
  "timestamp": 1699564800
}
```

#### 2. Read Messages

**Local wallet + local pool** (decrypts with the wallet's keys):
```bash
neurai-cli depingetmsg "TOKEN_OR_SECTION" ("FROM_ADDRESS")
```

- `TOKEN_OR_SECTION`: A root or section scope. A section includes its descendants.
- `FROM_ADDRESS`: Optional specific local wallet address to use. When omitted,
  the wallet tries all of its relevant branch addresses and de-duplicates by
  message hash.

**Any pool, any client**: follow [the protocol 6 guide](depinreceivemsg.md).
Obtain verified bootstrap, sign the complete challenge request, decrypt its
nonce, sign the complete read request with `depinsignrpc`, then verify/decrypt
the response. Prefer admission-sequence reads. Every remote method receives
one request object; previous positional calls and signing helpers are gone.
Each served message carries `sender_pubkey_hex`, the key the pool verified it
with. With a wallet key, `depinopenmsg "ADDRESS" message` opens a served
message the way its recipient reads it: the key belongs to the sender, the
signature is valid and the envelope opens under the header. A message
addressed to the wallet that does not open is not authentic and is refused.

`depingetmsg` does not show messages addressed to the wallet that do not open
under their header; the node logs each one and how many it left out.

`contrib/depin/regtest_walkthrough.sh` runs the disposable HTTP/CLI protocol 6
regressions and leaves existing node data untouched.

**`depingetmsg` output**:
```json
[
  {
    "recipient": "NXmyaddress...",
    "sender": "NXa1b2c3d4e5f6...",
    "token": "&MYTOKEN/GENERAL",
    "message": "Hello team!",
    "message_type": "group",
    "timestamp": 1699564800,
    "date": "2024-11-09 14:20:00",
    "expires": "2024-11-16 14:20:00"
  },
  {
    "recipient": "NXmyaddress...",
    "sender": "NXz9y8x7w6v5...",
    "token": "&MYTOKEN",
    "message": "Meeting at 3pm",
    "message_type": "group",
    "timestamp": 1699568400,
    "date": "2024-11-09 15:20:00",
    "expires": "2024-11-16 15:20:00"
  }
]
```

#### 3. DePIN Messaging Information

Call `depingetmsginfo request` with the reduced protocol 6 bootstrap object
from [the contract](depin-request-signatures.md). Its signed wrapper binds
the exact request hash and includes the served network/key/root/instance.
The verified body includes protocol 6, accepted_protocols, `ecies_formats: [3]`, server_time_ms,
limits, counters and persistence/sequence capabilities. A first self-signed
response does not replace an independent pin. In the PQ mode the request and
the descriptor are those of protocol 7: `mode: "pq"`, `content_formats: [4]`,
`pool_address` and the transport key, with no `depinpoolpkey`.

#### 4. Clear Expired Messages

Call `depinclearmsg request` with an admin nonce and complete operation
signature. args.mode is expired (default), all or hours; only hours accepts
and requires args.hours. Empty token normalizes to the root. Scope covers
that section and descendants; owner access is rechecked. A signed error body
is a failed operation. Automatic expiry does not need an administrative call.

#### 5. List sections for a client UI

Call `depinlistsections request`: public root-scoped objects have empty
address/challenge/signature and return names, labels and depths. Personal
objects require a receive nonce/signature and return current scoped access
and counters. Both use the protocol 6 signed response wrapper. There is no
separate unauthenticated messaging port.

#### 6. Resolve recipient public keys

```bash
# Full common v6 object: token="&MYTOKEN/GENERAL",
# args={"max_results":100,"stop_at":"&MYTOKEN"}, public authentication fields empty.
neurai-cli depingetancestorrecipients '<complete v6 request object>'
```

This informational RPC returns active recipient addresses and their revealed
public keys, plus `truncated` and skipped-holder metadata. It is useful to
external encrypting clients, but a truncated response is not a valid complete
recipient list. See [`depin-request-signatures.md`](depin-request-signatures.md)
for its full contract and [`depinreceivemsg.md`](depinreceivemsg.md) for the
security rules.

#### 7. Pool information

```bash
neurai-cli depingetmsginfo '{"protocol":6,"request_id":"<fresh 32-byte hex>","timestamp_ms":<now_ms>}'
```

A client publishing through this node reads `token` (the pool root, its
`stop_at` for recipient resolution), `maxrecipients` and `depinpoolpkey`
(the key to wrap `depinsubmitmsg` envelopes for) from here, and pins
`depinpoolpkey` as described in [`depinreceivemsg.md`](depinreceivemsg.md).
In the PQ mode it pins `pool_address` instead and seals requests to
`transport_kem_pubkey` (see [PQ mode](#pq-mode)).

<!-- Legacy holder-list example retained below only as a blockchain index example. -->

#### Blockchain holder lookup

```bash
neurai-cli listaddressesbyasset "&MYTOKEN"
```

This is a raw asset-index query. It does not apply DePIN restrictions, public
key availability, hierarchy, or messaging recipient limits. Do not use it as
a DePIN recipient list.

**Example output**:
```json
{
  "NXa1b2c3d4e5f6...": 100.00000000,
  "NXb2c3d4e5f6g7...": 50.00000000,
  "NXc3d4e5f6g7h8...": 25.00000000
  // ... more addresses
}
```

## PQ mode

A pool started with `-depinmode=pq` encrypts messages and private requests
with ML-KEM-768 (NIST FIPS 203) instead of secp256k1 keys. Its goal is that a
message recorded today stays unreadable for an adversary that gets a quantum
computer later. Like the rest of DePIN messaging, it runs on testnet and
regtest only. The byte-level specification is
[depin-pq-mode.md](depin-pq-mode.md); this section covers its use.

### What changes

| | Classic mode (default) | PQ mode |
|---|---|---|
| What a holder needs to receive | A public key revealed by any spend | A reception key published once with `depinpublishkemkey` |
| Wrapping of the content key, per recipient | ECDH secp256k1 | ML-KEM-768, 1182 bytes per recipient |
| Message content | AES-256-GCM | AES-256-GCM |
| Remote requests | Signed, readable by the proxy (submissions encrypted to the pool key) | Signed and sealed to the pool transport key: a proxy sees neither the address nor the section |
| Pool identity and signature | ECDSA key of a legacy BIP44 wallet | Strict PQ address and ML-DSA-44 signature of a PQ BIP44 wallet |
| Member addresses | Legacy, strict ECDSA | Legacy, strict ECDSA, strict PQ |
| RPC protocol / envelope / state | 6 / format 3 / `depinstate-v3` | 7 / format 4 / `depinstate-v4pq` |
| Message to 20 recipients, 1024 bytes of text | about 3.2 kB | about 25 kB (about 29 kB from a strict PQ sender) |

The mode is fixed while the node runs. A pool serves one protocol: a client of
the other one gets an `unsupported_protocol` error that names the right one.
Message limits (recipients, text size, expiry, pool size) are the same in both
modes.

### Running a PQ pool

1. Create a dedicated, unencrypted PQ wallet for the service. It needs no XNA.

   ```bash
   neuraid -testnet -addresstype=pq -wallet=depin.dat
   ```

2. Configure the pool:

   ```ini
   assetindex=1
   pubkeyindex=1
   depinmsg=1
   depinmsgtoken=&MYTOKEN
   depinmode=pq
   # Only when more than one wallet is loaded
   depinwallet=depin.dat
   # Optional: another pool address of the same wallet (default 0)
   # depinidentityslot=0
   ```

3. Check the identity with `neurai-cli depinpoolpkey`: `mode` is `pq`,
   `address` is the strict PQ address that signs every response
   (`m_pq/100'/C'/200'/0'/slot'`) and `transport_key_id` identifies the
   ML-KEM-768 key that requests are sealed to. Publish `address` to your
   members by a channel they trust: clients pin it on first contact.

The same seed and slot give the same pool address after a restore. If only the
keys of the pool address leak, move to the next slot; if the seed leaks, create
a new service wallet. An inconsistent configuration (a legacy or encrypted
service wallet, a slot without the PQ mode, no `-pubkeyindex`) leaves the node
running without the service and says why, as described above.

### Publishing a reception key (holders)

A holder can receive PQ messages only after publishing the reception key of its
address on chain. The key is derived from the wallet seed, the network and the
address: one fixed key per address, with no rotation.

```bash
# State of the key: none, pending, confirmed or mismatch
neurai-cli depinkeminfo "ADDRESS"

# Publish it (optional fee rate in XNA/kB)
neurai-cli depinpublishkemkey "ADDRESS"
```

`depinpublishkemkey` sends a self-transfer of the address:

- one input that spends plain XNA of the address (it must cover the fee),
  signed with `SIGHASH_ALL`, so nobody can replace the key in transit;
- output 0 returns the rest to the same address;
- output 1 is a data output of 1194 bytes: `"NKEM"`, a version, the suite and
  the 1184-byte ML-KEM-768 key.

Rules that follow from the index:

- The key is usable once its transaction is in a block. Nodes find it while
  they connect blocks; there is nothing else to announce.
- **The first registration of an address wins, for good.** A later one is
  stored and ignored, even with the same key. It only takes over if the block
  of the first one is reorganized out of the chain. The wallet refuses to
  publish while a registration is confirmed or pending.
- `mismatch` means the confirmed key is not the one this wallet derives (for
  example, another seed published it first). This wallet cannot read messages
  for that address: use another address for the PQ chat.
- Only addresses derived from the wallet seed can publish; imported keys
  cannot.
- Publishing reveals the signing key of the address and links the address to
  DePIN publicly.
- New wallets generate 24 words. With a 12-word wallet the reception key cannot
  exceed 128 bits of security against a search of the seed, and
  `depinkeminfo` shows a warning.

### Sending and reading

On a node that runs the pool, `depinsendmsg`, `depingetmsg` and
`depinopenmsg` work as in the classic mode, with format 4 envelopes. Holders
without a confirmed registration are skipped and counted in
`skipped_no_pubkey`; a message whose envelope names one of them is refused.

Remote clients use RPC protocol 7. They read the descriptor with
`depingetmsginfo` (`"protocol":7`), check its ML-DSA-44 signature against the
pinned pool address, fetch recipient keys with `depingetkemkeys` (up to 50
addresses, each key checked against its `key_id`) and seal every authenticated
request to the transport key. `depinsignrpc` signs protocol 7 requests too.

### What it protects, and what it does not

- **Content and private requests:** they do not depend on secp256k1 for
  confidentiality, for any address family. Recorded traffic stays unreadable
  without the private reception keys.
- **Authenticity:** each address still signs with its own scheme. Legacy and
  strict ECDSA addresses sign with secp256k1: an adversary able to derive their
  private key from the revealed public key could spend from them and forge
  their messages and requests. It could not replace a reception key already
  registered, but it could register its own key first for an address that
  never published one. **Full protection needs strict PQ addresses**
  (`-addresstype=pq`), which sign with ML-DSA-44, like the pool.
- **No forward secrecy:** reception keys are static. A leaked reception key
  reads every message sent to its address; a leaked seed, those of every
  address of the wallet.
- **Metadata:** the pool still sees senders, sections, times, recipients and
  sizes; the proxy, the method, sizes and timing.
- **First contact:** the pool address is pinned on first use. A man in the
  middle at that moment can impersonate the pool, but cannot read content.

## Related documents

- [DePIN messaging protocol](depin-messaging-protocol.md)
- [RPC 6 request and response signatures](depin-request-signatures.md)
- [Client integration guide](depinreceivemsg.md)
- [Authorization](depin-authorization.md)
- [Membership epochs](depin-membership.md)
- [Legacy and strict ECDSA messaging](depin-ecdsa.md)
- [PQ mode: ML-KEM-768, RPC protocol 7 and envelope format 4](depin-pq-mode.md)
- [Pool state](depin-pool-state.md)
- [DEPIN assets: rules an operator should know](depin-assets.md)
