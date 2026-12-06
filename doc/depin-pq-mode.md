# DePIN PQ mode: ML-KEM-768 messaging, RPC protocol 7 and envelope format 4

Date: 2026-12-06. **Status: implemented in the node, on regtest and testnet.**
DePIN messaging is not available on mainnet. The only change of this document
with an effect outside DePIN is the data carrier relay limit (§4.4).

A DePIN pool runs in one of two modes, chosen by its operator:

| | Classic mode (`classic`, default) | PQ mode (`pq`) |
|---|---|---|
| RPC protocol / envelope | 6 / format 3 | 7 / format 4 |
| Per-recipient key wrap | ECDH secp256k1 | ML-KEM-768 (FIPS 203) |
| Authenticated requests | Signed, in clear (submit encrypted to the pool key) | Signed, sealed to the pool ML-KEM-768 transport key |
| Private responses | Encrypted to the revealed signing key of the holder | Encrypted with a key of the request's own encapsulation |
| Pool signature | ECDSA, key `m/44'/C'/200'/change/0` | ML-DSA-44 of the pool strict PQ address |
| Service wallet | HD BIP44, not PQ | HD BIP44, PQ |
| Address families | Legacy, strict ECDSA | Legacy, strict ECDSA, strict PQ |
| What a holder needs | A signing key revealed by a spend | A confirmed `NKEM` registration |

The classic mode is specified in [depin-messaging-protocol.md](depin-messaging-protocol.md)
and [depin-request-signatures.md](depin-request-signatures.md) and is unchanged,
except for the `mode` field of its descriptor and of its errors (§6.1). The rest of
this document describes the PQ mode. In it, neither message content nor the
transport of requests depends on secp256k1 for confidentiality, for any address
family: an adversary that records traffic today and has a quantum computer later
cannot read messages or private requests without obtaining private keys by other
means. Authenticity still rests on each address family's signature scheme (§9).

## 1. Notation and primitives

- `SHA256`, `SHA256d` (double SHA-256). `HKDF-SHA512(IKM, salt, info, L)` as in RFC 5869.
- `U8`, `U16`, `U32`, `I64`: little-endian integers.
- `B(x) = U32(len(x)) ‖ x`. `S(x) = B(x)` with `x` ASCII text.
- `H(x)`: the 32 bytes of the hex string `x`, read left to right. `Z32`: 32 zero bytes.
- `str(s)`, `var(x)`: Bitcoin serialization, `CompactSize(len) ‖ bytes`.
- `net`: genesis block hash of the network, 32 bytes in display order
  (`DepinNetworkId()`, the bytes of `getblockhash 0` read as hex).

| Element | Size |
|---|---:|
| ML-KEM-768 public key `ek` / expanded secret key `dk` / seed `d ‖ z` | 1184 / 2400 / 64 B |
| ML-KEM-768 ciphertext `kem_ct` / shared secret `ss` | 1088 / 32 B |
| ML-DSA-44 public key / signature | 1312 / 2420 B |
| PQ message signature (prefix, key and signature) | about 3740 B |
| ECDSA compact signature | 65 B |
| AES-256-GCM key / nonce / tag | 32 / 12 / 16 B |

**Message signature of an address** (`signmessage`, `verifymessage`): Legacy
signs the message hash with a compact recoverable signature; strict ECDSA signs
that hash bound to the strict address; strict PQ signs it with ML-DSA-44 and
serializes the public key with the signature. Verification needs the address
only, no index.

**Randomness.** Encapsulation uses fresh randomness from `GetStrongRandBytes`.
The deterministic variants (`*_derand`) are used for key derivation (§3) and in
tests only. Encapsulation checks the received public key, including the modulus
check of FIPS 203 §7.2, and fails if it is invalid.

Implementation: [crypto/mlkem.h](../src/crypto/mlkem.h) (liboqs 0.16 with
`KEM_ml_kem_768`), [crypto/hkdf_sha512.h](../src/crypto/hkdf_sha512.h).

## 2. Address families and recipient ids

| Holder address | `dest_id` | Signs with |
|---|---|---|
| Legacy P2PKH | `00 ‖ hash160` (21 B) | ECDSA secp256k1 |
| Strict ECDSA, witness v3 (`tnq1…`/`nq1…`) | `03 ‖ commitment` (33 B) | ECDSA bound to the strict address |
| Strict PQ, witness v2 (`tpq1…`/`pq1…`) | `02 ‖ commitment` (33 B) | ML-DSA-44 bound to the strict address |

The commitment is the 32-byte witness program of the address default template,
in the order it appears in the `scriptPubKey`. Every participating address has
two keys: the signing key of its family, which controls it, and one ML-KEM-768
reception key, published once with `NKEM` (§4), which only lets others encrypt
to it.

## 3. Reception keys: profile `receive/v1`

```text
suite    = ASCII("ML-KEM-768")
salt     = ASCII("Neurai/DePIN/") ‖ suite ‖ ASCII("/receive/v1")
info     = net ‖ dest_id
kem_seed = HKDF-SHA512(IKM = bip39_seed, salt, info, L = 64)
(ek, dk) = ML-KEM-768.KeyGen_internal(d = kem_seed[0:32], z = kem_seed[32:64])
key_id   = SHA256(ek), hex of the digest bytes in order
```

- `bip39_seed = PBKDF2-HMAC-SHA512(NFKD(mnemonic), "mnemonic" ‖ NFKD(passphrase), 2048, 64)`.
- One fixed key per address and network. **There is no rotation**: a
  compromised address is cut off with the existing membership rules (owner
  freeze or self-revocation) and its holder moves to another address, or to a new
  wallet if the seed leaked. Messages already encrypted to the old address stay
  readable by whoever has its key.
- HKDF with its own label keeps this derivation apart from BIP32. A leaked
  reception key gives neither the key of another address nor the seed.
- `dk` is never stored: the wallet derives it when needed and wipes it.
- Only addresses derived from the wallet HD seed can publish; imported keys cannot.
- Control vector (testnet, mnemonic `abandon` ×11 + `about`, empty passphrase,
  P2PKH `m/44'/1'/0'/0/0`): `dest_id = 003a2d4145a4f098523b3e8127f1da87cfc55b8e79`,
  `kem_seed = f8655d6a…2c95bc16`, `key_id = 4e7c3c3b223ce4c4bbb258c4bef05f76fd759096265ec2ca9b923d456f8794be`.
  The Neurai BIP39 converter (0.5.6.8 and later) implements the same profile.

New BIP44 wallets generate 24 words (256 bits). With 12 words a derived key
cannot exceed 128 bits against a search of the seed; `depinkeminfo` and
`depinpublishkemkey` then return a `warning`. Twelve-word wallets keep working.

Implementation: [depinkem.cpp](../src/depinkem.cpp),
[wallet/depinkemwallet.cpp](../src/wallet/depinkemwallet.cpp).

## 4. On-chain registration (`NKEM`)

### 4.1 Template v1

A transaction is a valid registration of address A when all of these hold:

| Field | Rule |
|---|---|
| Inputs | Exactly one. It spends plain XNA (no asset) whose `scriptPubKey` is exactly the one of A, a Legacy, strict ECDSA or strict PQ address. The signature hash type is exactly `SIGHASH_ALL`: the last byte of the signature in the `scriptSig` (P2PKH) or of witness element 1 (strict). |
| Outputs | Exactly two. |
| Output 0 | Any value, to the same `scriptPubKey` as the spent output. |
| Output 1 | Value 0, script exactly `6a 4d a604 ‖ "NKEM" ‖ 01 ‖ 02 ‖ ek` (`OP_RETURN OP_PUSHDATA2`, 1194 bytes). |
| Key | 1184 bytes that pass the FIPS 203 §7.2 modulus check. |

`SIGHASH_ALL` makes the signature cover the data output, so no one else can
replace the published key. Any other version, suite or length is ignored.

### 4.2 Index

Built with `-pubkeyindex`, from `nOptInFeaturesHeight` (at least height 1).

- A record is `(dest type, payload, suite) → (ek, height, block hash, txid)`.
  Transactions are processed in block order. **The first valid registration of
  an address in the active chain wins**; later ones are ignored, even with the
  same key.
- The index keeps every valid registration of every connected block,
  including the ignored ones, and answers for the active chain. Finding
  candidates costs a size and magic comparison per output; the full check uses
  the block's undo data, with no UTXO lookup, and each block is written in one
  batch. A query reads the registrations of one address only.
- A later key, or the same key again, never takes over while the first
  registration is in the active chain. Disconnecting a block removes its
  registrations from the active view; the next valid registration in the
  active chain becomes the one of the address.
- At startup the node indexes the active chain from the last indexed block (or
  from the start height). A pruned node missing those blocks fails to start and
  asks for `-reindex`. `-reindex` rebuilds the same index.
- In the PQ mode, the first registration of an address and the disconnection
  of a block with registrations renew the membership revision of the pool, as a
  first key reveal does in the classic mode.

Implementation: [depinkemindex.cpp](../src/depinkemindex.cpp).

### 4.3 Queries and wallet

- `getpubkey "address"` accepts strict PQ addresses and adds `kem_keys`: `[]`,
  or the registration `{suite, pubkey, key_id, height, blockhash, txid}`. It fails
  with `RPC_MISC_ERROR` "KEM index not ready" if the index is not loaded.
- `depinkeminfo "address"` (wallet): the derived `key_id` and `pubkey`, the
  registration, a pending txid, `state` (`none`, `pending`, `confirmed` or
  `mismatch`), `mnemonic_words` and warnings. `mismatch` means the confirmed key
  is not the one this wallet derives: the wallet cannot read messages for that
  address, and the PQ chat must use another address.
- `depinpublishkemkey "address" ( fee_rate )` (wallet): builds, signs and sends
  the registration from one plain XNA output of the address. It does nothing if
  a registration is confirmed or pending. Publishing reveals the signing key of
  the address and links it publicly to DePIN.

### 4.4 Relay policy

`MAX_NULL_DATA_RELAY_FORK = 1600` bytes for `TX_NULL_DATA` scripts from
`nOptInFeaturesHeight` (83 bytes before it). Restricted asset data stays at 512.
`-datacarrier=0`, `-datacarriersize` and one data output per transaction still
apply. The mempool does not check the `NKEM` template: a malformed registration
is relayed and mined like any other data output, and the index ignores it. This
is policy, not consensus; on mainnet the constant enters with the unified fork.

## 5. Message envelope format 4

### 5.1 Message and context

The fields of `CDepinMessage` are unchanged: `token`, `senderAddress` (Legacy,
strict ECDSA or strict PQ), `timestamp` (seconds), `messageType` (`01` private,
`02` group), `encryptedPayload` (the envelope) and `signature`. The serialized
message is `var(token) ‖ var(senderAddress) ‖ I64(timestamp) ‖ U8(messageType)
‖ var(encryptedPayload) ‖ var(signature)`.

```text
context = SHA256( str("Neurai/DePIN/message/v4") ‖ net ‖ str(token) ‖ str(senderAddress)
                  ‖ I64(timestamp) ‖ U8(messageType) ‖ U8(suite) )
```

### 5.2 Wire format

```text
envelope := 00 04 ‖ U8(suite = 02) ‖ commitment (32) ‖ var(payload) ‖ CompactSize(n) ‖ n × entry
payload  := nonce (12) ‖ ciphertext ‖ tag (16)
entry    := var(dest_id) ‖ kem_ct (1088) ‖ wrap (60)
wrap     := nonce (12) ‖ encrypted K (32) ‖ tag (16)
```

Entries are in ascending order of `dest_id` and unique. Readers and pools
reject another prefix or suite, an empty ciphertext, `n = 0` or more entries
than the limit, an unknown recipient type or a wrong id length, unordered or
duplicate entries, non-minimal `CompactSize` and trailing bytes.

### 5.3 Encryption and reading

```text
K ← 32 random bytes, n ← 12 random bytes
payload    = n ‖ AES-256-GCM(K, n, text, aad = context)
commitment = SHA256( str("Neurai/DePIN/commit/v4") ‖ context ‖ K )
for each recipient (dest_id, registered ek):
    (kem_ct, ss) = ML-KEM-768.Encaps(ek)
    info  = str("Neurai/DePIN/wrap/v4") ‖ var(dest_id) ‖ SHA256(ek) ‖ commitment ‖ SHA256(kem_ct)
    W     = HKDF-SHA512(IKM = ss, salt = context, info, L = 32)
    wrap  = n_r ‖ AES-256-GCM(W, n_r, K, aad = context ‖ var(dest_id))
```

A reader finds its entry (no entry is not an error), derives its key pair,
computes `ss = Decaps(dk, kem_ct)` and `W` with `SHA256` of its own `ek`, opens
`K`, checks the commitment in constant time and opens the payload. Any failure
after decapsulation is reported uniformly as a non-authentic envelope. The
envelope opens only under its header (sender, section, time, type, network,
suite); the commitment makes every recipient that accepts it read the same text;
binding `SHA256(ek)` and `SHA256(kem_ct)` in the HKDF covers the binding
properties ML-KEM lacks against manipulated keys or ciphertexts.

### 5.4 Id and signature

```text
digest    = SHA256d( context ‖ var(encryptedPayload) )
hash      = hex(reverse(digest))            # message id and paging cursor
signature = message signature of senderAddress over "DEPIN-MSG-v4|" ‖ hex(digest)
```

The reader verifies the signature against `senderAddress` with no index. The
pool does not serve `sender_pubkey_hex` for format 4.

### 5.5 Admission

A message is stored only if, in this order: its token is the pool root or
inside it; the type is `01` or `02`; `timestamp ≤ now + 60 s` and above the
durable retention floor; it is not expired; the envelope passes the strict
decoder (§5.2) within `-depinmsgsize` and the recipient limit; the signature
verifies (§5.4); the sender has inherited access to the token; **every entry is
for an address with current inherited access and a confirmed `NKEM`
registration** (otherwise `-26`, "no confirmed ML-KEM-768 reception key"); the
pool has room; the hash is new. A PQ pool accepts format 4 only; a classic pool
format 3 only. The pool cannot open envelopes nor check that each entry was made
for the registered key: if it was not, its recipient cannot open it.

The durable state of a PQ pool is a separate file (`depinstate-v4pq`, state
format 4); restoring it verifies the format 4 signatures again.

Implementation: [depinpq.cpp](../src/depinpq.cpp),
[depinmsgpool.cpp](../src/depinmsgpool.cpp), [depinstate.cpp](../src/depinstate.cpp).

## 6. RPC protocol 7

The methods, authentication classes (`0` public, `1` timestamped, `2` read with
challenge, `3` administration with challenge), argument encodings, time window,
challenges, replay register and membership rules are those of protocol 6
([depin-request-signatures.md](depin-request-signatures.md)), with the changes
below.

### 6.1 Mode and discovery

A pool serves one protocol. A request object of the other protocol, on any
DePIN RPC method, gets the unsigned JSON-RPC error `-8`
"DePIN unsupported_protocol: this pool serves protocol N (mode mode)" with
`data = {"depin_error": "unsupported_protocol", "expected_protocol": 6|7, "mode": "classic"|"pq"}`.
The client repeats discovery with that protocol. A wallet that has pinned a pool
in the PQ mode never follows this unsigned hint to the classic mode.

**Bootstrap.** `depingetmsginfo {"protocol":7, "request_id":<32 B hex>, "timestamp_ms":n}`.
Its `R7` (§6.3) uses `Z32` for `network`, `instance_id`, `outer_hash` and
`membership_revision`, empty text for `pool_address`, `pool_root`, `token` and
`address`, and empty `challenge` and arguments.

**Descriptor** (a signed public body): the fields of the classic descriptor that
apply, and `protocol: 7`, `mode: "pq"`, `accepted_protocols: [7]`, `network`,
`instance_id`, `server_time_ms`, `membership_revision`, `membership_height`,
`membership_blockhash`, `pool_root`, `pool_address`, `transport_kem_suite:
"ML-KEM-768"`, `transport_kem_pubkey` (hex of 1184 bytes), `transport_key_id`,
`address_types: ["legacy","ecdsa","pq"]`, `content_formats: [4]`,
`state_format: 4`, `max_message_wire_bytes: 81920`, `max_signature_bytes: 4000`,
`depinpooladdress`, `depinpoolslot`. It has no `depinpoolpkey` nor
`ecies_formats`.

The client verifies the signature against `pool_address` and its pin, checks
`transport_key_id = SHA256(transport_kem_pubkey)` and the modulus of the key.
The first contact pins `pool_address` (trust on first use); a change of mode or
pool address needs a new pin confirmed by the user.

### 6.2 What travels sealed

Public requests (class 0) travel in clear, with `outer_hash = Z32`; one with
another `outer_hash`, or an authenticated request in clear, gets an unsigned
`-8` `invalid_parameters` error. Requests of classes 1 to 3 travel sealed to the
transport key, and their answers are encrypted with a key of the same
encapsulation. `depinsubmitmsg` carries the message itself inside the sealed
request: `args = {"message": <lowercase hex of the serialized message>}`,
`method_args = B(message bytes)`, and `token` must be empty.

**`depingetkemkeys`** (class 0, protocol 7 only):
`args = {"addresses": [1 to 50 addresses]}`,
`method_args = U32(n) ‖ S(address_1) ‖ … ‖ S(address_n)`. The result is
`{"keys": [{"address", "kem_key": null | {suite, pubkey, key_id, height, blockhash, txid}}]}`
for the active chain. Clients cache `ek` by `key_id` and check `SHA256(ek) = key_id`.

**`depingetancestorrecipients`** lists only holders with a confirmed
registration and gives each one's `key_id` instead of `pubkey`.

### 6.3 Private request

The client encapsulates first, then computes `outer_hash`, then signs a preimage
that includes it, and seals last. A signed inner request is valid only inside
its own encapsulation.

```text
1. (kem_ct, ss) = ML-KEM-768.Encaps(transport_kem_pubkey)
2. outer_hash = SHA256( S("Neurai/DePIN/RPC/outer") ‖ U16(7) ‖ S(method) ‖ H(network)
                        ‖ S(pool_address) ‖ H(instance_id) ‖ H(transport_key_id) ‖ SHA256(kem_ct) )
3. R7 = S("Neurai/DePIN/RPC/request") ‖ U16(7) ‖ S(method) ‖ U8(auth_kind) ‖ H(network)
        ‖ S(pool_address) ‖ S(pool_root) ‖ H(instance_id) ‖ H(outer_hash) ‖ H(membership_revision)
        ‖ H(request_id) ‖ I64(timestamp_ms) ‖ S(token) ‖ S(address) ‖ B(challenge) ‖ B(method_args)
   request_hash = SHA256(R7)
   signature = message signature of address over "DEPIN-RPC-REQUEST-v7|" ‖ hex(request_hash)
4. K_req  = HKDF-SHA512(IKM = ss, salt = outer_hash, info = S("Neurai/DePIN/RPC/request-key"), L = 32)
   sealed = n ‖ AES-256-GCM(K_req, n, UTF-8 JSON of the inner object, aad = outer_hash)
```

**Inner object**: the keys of protocol 6 with `pool_pubkey` replaced by
`pool_address` (a canonical strict PQ address) and `outer_hash` added:
`protocol, network, pool_address, pool_root, instance_id, outer_hash,
membership_revision, request_id, timestamp_ms, token, address, challenge, args,
signature`. `address` may be of any of the three families. The Base64
signature takes up to 5000 characters. `depinsignrpc method request` signs
protocol 7 requests too (strict PQ addresses included); `outer_hash` is public,
and `ss` never leaves the client.

**Outer object** (all a proxy sees):
`{"protocol":7, "network", "pool_address", "instance_id", "transport_key_id", "kem_ct", "sealed"}`.

**The pool** checks that network, pool address, instance and `transport_key_id`
are its current ones, decapsulates, computes `outer_hash`, opens `sealed`, and
parses the inner JSON with the strict rules of protocol 6 for the method named
by the call. It requires protocol 7, an authenticated class, and the signed
`outer_hash`, network, pool address and instance to match the outer object and
the encapsulation. It then follows the order of protocol 6: normalization,
time window, signature, membership revision, challenge, access, replay and
quota. No signing-key lookup is needed: ECDSA signatures are recoverable and PQ
signatures carry their key.

### 6.4 Response

```text
Q7 = S("Neurai/DePIN/RPC/response") ‖ U16(7) ‖ S(method) ‖ H(network) ‖ S(pool_address)
     ‖ S(pool_root) ‖ H(instance_id) ‖ H(transport_key_id) ‖ H(outer_hash) ‖ H(membership_revision)
     ‖ I64(membership_height) ‖ H(membership_blockhash) ‖ H(request_hash) ‖ U8(body_kind) ‖ B(body)
poolsig = message signature of pool_address over "DEPIN-RPC-RESPONSE-v7|" ‖ hex(SHA256(Q7))
```

The response object has `protocol, network, pool_address, pool_root,
instance_id, transport_key_id, outer_hash, membership_revision,
membership_height, membership_blockhash, request_hash, body_kind, poolsig` and
either `body` (`body_kind = 0`, hex of the public JSON) or `encrypted`
(`body_kind = 1`):

```text
K_resp    = HKDF-SHA512(IKM = ss, salt = outer_hash, info = S("Neurai/DePIN/RPC/response-key"), L = 32)
encrypted = n ‖ AES-256-GCM(K_resp, n, JSON body, aad = outer_hash ‖ request_hash)
```

The client verifies `poolsig` with `verifymessage` against its pinned pool
address, requires its own `outer_hash` (`Z32` for public requests) and its own
`request_hash` or `Z32` (with `Z32` it accepts an error only, never a result),
opens the body with `K_resp`, and applies the instance and membership checks of
protocol 6. A body `{"error": {...}}` is an error.

**Errors**

| When | Answer |
|---|---|
| Before `sealed` opens: shape of the outer object, another pool address, instance or transport key, a GCM failure (including a tampered `kem_ct`) | Unsigned JSON-RPC error `-32600` "DePIN transport error", without details. |
| `sealed` opens, but the inner object is not JSON, does not parse, is not an authenticated protocol 7 request, or is not bound to this encapsulation | Signed error `invalid_parameters` (`-8`), encrypted with `K_resp`, with `request_hash = Z32`. |
| A valid inner request | Every result and error is signed and encrypted with `K_resp`, under its `request_hash`. No private result travels in clear. |

The transport key is the reception key of the pool address (§7). It does not
change with the instance. `instance_id` is random and changes on start, on a
service reset and on a clock rollback; requests of a previous instance and
their challenges are refused.

Implementation: [depinrpc.cpp](../src/depinrpc.cpp), [rpc/depin.cpp](../src/rpc/depin.cpp).

## 7. Pool identity

- **Service wallet:** HD BIP44, PQ, unencrypted; `-depinwallet` when more than
  one wallet is loaded. It needs no XNA.
- **Pool address:** the strict PQ address of `m_pq/100'/C'/200'/0'/slot'`
  (`C` = 1900 on mainnet, 1 on testnet and regtest; account 200 as the classic
  pool key). `slot` is `-depinidentityslot` (default 0) and lets one wallet hold
  several identities.
- **Signing key:** the ML-DSA-44 key of that address; it signs every response.
- **Transport key:** the `receive/v1` key (§3) of the pool address, with
  `dest_id = 02 ‖ commitment`. It is not published on chain; the signed
  descriptor announces it.
- **`depinpoolpkey`** (local): `mode`, `address`, `pubkey` (ML-DSA-44), `slot`,
  `path`, `transport_kem_suite`, `transport_key_id`.
- **Restoration:** the same seed and slot give the same address and transport
  key, with a new instance.
- **Compromise:** if only the keys of the pool address leak, move to
  `slot + 1`; if the seed leaks, a new service wallet with a new seed is needed,
  since one seed derives every slot. Whoever has a leaked transport key can open
  recorded requests and responses of that address (metadata, challenges,
  operations), not message content.

Implementation: [wallet/depinpoolkeyload.cpp](../src/wallet/depinpoolkeyload.cpp),
[depinpoolkey.cpp](../src/depinpoolkey.cpp).

## 8. Configuration and limits

| Option | Meaning |
|---|---|
| `-depinmode=classic\|pq` | Mode of the pool, fixed for the life of the process (default `classic`). |
| `-depinidentityslot=n` | PQ mode only: slot of the pool address, 0 to 2^31−1 (default 0). |
| `-pubkeyindex` | Required by the DePIN service; builds the `NKEM` index. |

An incoherent configuration (an invalid mode, a slot with the classic mode, the
PQ mode with a non-PQ or non-BIP44 service wallet, an encrypted wallet, the PQ
mode without the `NKEM` index) leaves the node running without the DePIN
service, and the reason appears in the warnings and in the answers of the DePIN
commands.

Limits in the PQ mode: 20 recipients by default (50 at most) and 1024 bytes of
text by default (10,240 at most), as in the classic mode. An entry takes at most
1182 bytes; a serialized message at most 81,920 bytes (50 recipients and 10,240
bytes take 73,440); a message signature at most 4000 bytes. Every response
carries a PQ pool signature; pages stop before 4 MiB of JSON and set `has_more`.

## 9. Security notes

- **Metadata.** The pool sees senders, sections, times, recipient ids, sizes
  and, through the proxy, IP addresses. The proxy sees the method, sizes, the
  pool address, the instance and timing, but no longer the holder address or
  the section of private requests.
- **Malicious pool.** It can withhold messages and lie about its directory or
  the registrations; it cannot read content or forge sender signatures. Wallets
  check recipients and `key_id`s against other RPC services before encrypting.
- **First contact.** The pool is added by hand and pinned on first use. A
  man in the middle at that moment can impersonate the pool (metadata,
  directory) and can present itself as a classic pool to a client with no pin.
- **Static reception keys.** No forward secrecy for content: a leaked reception
  key reads every message to its address; a leaked seed, those of every address
  of the wallet.
- **Legacy and strict ECDSA against a relevant quantum computer.** Whoever
  derives the private key from a revealed public key can spend and forge
  signatures of that address. It cannot replace an existing registration (the
  first one wins), but can register its own key first for an address that never
  published one. Strict PQ addresses, and the pool, avoid this.

## 10. Tests

- Unit: [test/depinkem_tests.cpp](../src/test/depinkem_tests.cpp) (HKDF-SHA512,
  ML-KEM-768, `receive/v1` against the converter vector, `NKEM` rules, recipient
  ids, format 4 and the protocol 7 keys).
- Functional: [feature_depin_kem_registration.py](../test/functional/feature_depin_kem_registration.py)
  (registration, index, policy, reorgs, restarts and `-reindex`) and
  [feature_depin_pq.py](../test/functional/feature_depin_pq.py) (a PQ pool with the
  three families, sealed requests, tampering, membership, restoration and
  configuration). Their client, [test_framework/depin_pq.py](../test/functional/test_framework/depin_pq.py)
  with [test_framework/mlkem.py](../test/functional/test_framework/mlkem.py),
  shares no code with the node: ML-KEM-768 in pure Python.
