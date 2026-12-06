// Copyright (c) 2026 The Neurai developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef NEURAI_DEPINPOOLKEY_H
#define NEURAI_DEPINPOOLKEY_H

#include "key.h"
#include "pubkey.h"
#include "support/allocators/secure.h"
#include "uint256.h"

#include <string>
#include <vector>
#include <univalue.h>

/**
 * The DePIN service pool key.
 *
 * One secp256k1 key per service node, derived from the node's dedicated legacy
 * wallet at startup (wallet/depinpoolkeyload.cpp) and held here for the life
 * of the process. It does two things:
 *
 *  - opens the ECIES envelope clients wrap around depinsubmitmsg payloads, and
 *  - signs every DePIN RPC response ("poolsig"), so a client that has anchored
 *    the pool's public key can tell a genuine response from one fabricated by
 *    whatever sits between it and the node (typically an RPC proxy).
 *
 * Clients learn the public key from depingetmsginfo and pin it on first use
 * (TOFU): from then on every reply must verify against the pinned key, and a
 * change is something to alert on, not to accept silently.
 *
 * This module has no wallet dependency so the RPC layer links the same way
 * with and without wallet support. Without a wallet nothing ever loads a key
 * and every DePIN RPC fails closed.
 */

/** Bumped whenever the DePIN RPC contract changes incompatibly. Protocol 6 is
 *  the classic mode; protocol 7 the PQ mode (doc/depin-pq-mode.md). */
static const int DEPIN_RPC_PROTOCOL_VERSION = 6;
static const int DEPIN_RPC_PROTOCOL_VERSION_PQ = 7;

/**
 * The mode of the pool (-depinmode). A node serves one pool in one mode:
 *  - classic: ECDH secp256k1 envelopes (format 3), protocol 6, a secp256k1
 *    pool key from a legacy BIP44 wallet;
 *  - pq: ML-KEM-768 envelopes (format 4), protocol 7, a strict PQ pool address
 *    from a PQ wallet with its ML-DSA-44 key and its ML-KEM-768 key.
 * Set once at startup, before the service starts.
 */
enum class DepinMode { CLASSIC, PQ };
void SetDepinMode(DepinMode mode);
DepinMode GetDepinMode();
bool IsDepinPQMode();
std::string DepinModeName(DepinMode mode);
bool ParseDepinMode(const std::string& name, DepinMode& mode);
/** The RPC protocol of the mode: 6 or 7. */
int DepinActiveProtocol();

/** Installs the pool key for the process. `walletName` is informational (depingetmsginfo). */
void SetDepinPoolKey(const CKey& key, const std::string& walletName);
void ClearDepinPoolKey();
bool HaveDepinPoolKey();
/** The signing key of the pool: secp256k1 (classic) or ML-DSA-44 (PQ). */
bool GetDepinPoolKey(CKey& key, CPubKey& pubkey);
std::string GetDepinPoolKeyWalletName();

/**
 * The identity of a pool in the PQ mode: the strict PQ address of
 * m_pq/100'/C'/200'/0'/slot' of the service wallet, its ML-DSA-44 key, and the
 * ML-KEM-768 key the same address derives with receive/v1. The transport key
 * is announced in the signed descriptor; it is not published on chain.
 */
void SetDepinPoolIdentityPQ(const CKey& signingKey, const std::string& address, uint32_t slot,
                            const std::vector<unsigned char>& kemPublicKey, const SecureVector& kemSecretKey,
                            const std::string& walletName, const std::string& path);
/** The address that signs the answers: the strict PQ address, or the P2PKH address of the classic key. */
bool GetDepinPoolAddress(std::string& address);
bool GetDepinPoolTransportKey(std::vector<unsigned char>& ek, uint256& keyId);
bool GetDepinPoolTransportSecret(SecureVector& dk);
uint32_t GetDepinPoolSlot();
std::string GetDepinPoolPath();

/**
 * "DEPIN-RESP|method|token|address|nonce|sha256hex(body)": the canonical
 * preimage of a response signature. `body` is the string value of the reply's
 * `encrypted` field (hex ECIES blob) or of its `body` field (hex of the JSON),
 * hashed exactly as transported. `nonce` is the challenge the request
 * consumed, "" when there was none.
 */
std::string DepinResponsePreimage(const std::string& method, const std::string& token,
                                  const std::string& address, const std::string& nonce,
                                  const std::string& body);

/** Base64 compact signature of DepinResponsePreimage with the pool key. */
bool SignDepinResponse(const std::string& method, const std::string& token,
                       const std::string& address, const std::string& nonce,
                       const std::string& body, std::string& signatureOut, std::string& error);

/** What a client does with "poolsig": verify against the anchored pool public key. */
bool VerifyDepinResponseSignature(const CPubKey& poolPubKey, const std::string& method,
                                  const std::string& token, const std::string& address,
                                  const std::string& nonce, const std::string& body,
                                  const std::string& signatureBase64, std::string& error);

/**
 * Applies the transport layer to an RPC result and returns what the RPC
 * answers:
 *
 *   with clientPubKey:    {"encrypted": <hex ECIES of the JSON>, "poolsig": ...}
 *   without:              {"body": <hex of the UTF-8 JSON>,     "poolsig": ...}
 *
 * Either way the signature is over the field's string value exactly as sent
 * (DepinResponsePreimage hashes that string), so a client never has to
 * re-serialise JSON to verify: hash the `encrypted` or `body` string, check
 * poolsig, then decrypt or hex-decode. Encrypt-then-sign. Throws
 * JSONRPCError when no pool key is loaded -- a DePIN response is never sent
 * unsigned.
 */
UniValue FinishDepinResponse(const UniValue& result, const std::string& method,
                             const std::string& token, const std::string& address,
                             const std::string& nonce, const CPubKey* clientPubKey);

/** Decodes a plain reply's "body" back into the JSON value it carries. */
UniValue DepinPlainBody(const UniValue& response);

#endif // NEURAI_DEPINPOOLKEY_H
