// Copyright (c) 2026 The Neurai developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef NEURAI_DEPINKEM_H
#define NEURAI_DEPINKEM_H

#include "depinaddress.h"
#include "script/script.h"
#include "support/allocators/secure.h"

#include <cstdint>
#include <string>
#include <vector>

class CTransaction;
class CTxOut;

/**
 * DePIN reception keys (PQ mode): one fixed ML-KEM-768 key per address.
 *
 * The key is derived from the BIP39 seed of the wallet, the network and the
 * exact destination (profile receive/v1), and published once on chain by a
 * self-send whose second output is an NKEM data carrier. The first valid
 * registration of an address in the active chain is the one that counts; an
 * address that has been compromised is annulled with the membership rules
 * that already exist (owner freeze, self-revocation), never re-keyed.
 *
 * See doc/depin-pq-mode.md for the byte-exact contract.
 */

/** Suites. Only ML-KEM-768 is accepted; the byte leaves room for another. */
static const uint8_t DEPIN_KEM_SUITE_ML_KEM_512 = 1;
static const uint8_t DEPIN_KEM_SUITE_ML_KEM_768 = 2;
static const uint8_t DEPIN_KEM_SUITE_ML_KEM_1024 = 3;
static const uint8_t DEPIN_KEM_SUITE = DEPIN_KEM_SUITE_ML_KEM_768;
std::string DepinKemSuiteName(uint8_t suite);

/** NKEM template v1 */
static const uint8_t DEPIN_NKEM_VERSION = 1;
static const size_t DEPIN_NKEM_HEADER_SIZE = 6;     //!< "NKEM" || version || suite
static const size_t DEPIN_NKEM_PUSH_SIZE = 1190;    //!< header || ek
static const size_t DEPIN_NKEM_SCRIPT_SIZE = 1194;  //!< OP_RETURN OP_PUSHDATA2 LE16(1190) || push

/**
 * receive/v1: kem_seed = HKDF-SHA512(IKM = BIP39 seed, salt = "Neurai/DePIN/"
 * || suite name || "/receive/v1", info = network || dest_id, L = 64).
 * `network` is the genesis hash in display order (32 bytes).
 */
bool DepinReceiveKemSeed(const unsigned char* bip39Seed, size_t seedSize,
                         const std::vector<unsigned char>& network, const DepinRecipient& destination,
                         SecureVector& kemSeed, uint8_t suite = DEPIN_KEM_SUITE);

/** The key pair of receive/v1: KeyGen_internal(d = kem_seed[0:32], z = kem_seed[32:64]). */
bool DepinDeriveReceiveKeys(const unsigned char* bip39Seed, size_t seedSize,
                            const std::vector<unsigned char>& network, const DepinRecipient& destination,
                            std::vector<unsigned char>& ek, SecureVector& dk);

/** key_id = SHA256(ek), as served by getpubkey and the pool. */
uint256 DepinKemKeyId(const std::vector<unsigned char>& ek);
/** key_id in hex, in the byte order of the hash (not the reversed uint256 display). */
std::string DepinKemKeyIdHex(const std::vector<unsigned char>& ek);

/** The data carrier script of a registration: exactly DEPIN_NKEM_SCRIPT_SIZE bytes. */
CScript BuildNkemScript(const std::vector<unsigned char>& ek, uint8_t suite = DEPIN_KEM_SUITE);

/** The key of an NKEM script of the exact v1 form, suite DEPIN_KEM_SUITE and a valid key. */
bool ParseNkemScript(const CScript& script, std::vector<unsigned char>& ek);

/** Does the transaction carry an NKEM output at all (the cheap filter before the full check)? */
bool HasNkemOutput(const CTransaction& tx);

/**
 * Is `tx` a valid registration? `spent` is the output its only input spends.
 * One input of XNA, without asset, of a Legacy P2PKH, strict PQ or strict
 * ECDSA address A, signed with exactly SIGHASH_ALL; exactly two outputs, the
 * first back to the same scriptPubKey and the second the NKEM script with value 0.
 */
bool CheckNkemRegistration(const CTransaction& tx, const CTxOut& spent, DepinRecipient& owner,
                           std::vector<unsigned char>& ek, std::string* reason = nullptr);

#endif // NEURAI_DEPINKEM_H
