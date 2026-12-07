// Copyright (c) 2026 The Neurai developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef NEURAI_CRYPTO_MLKEM_H
#define NEURAI_CRYPTO_MLKEM_H

#include "support/allocators/secure.h"

#include <cstddef>
#include <vector>

/**
 * ML-KEM-768 (FIPS 203) over liboqs.
 *
 * Key pairs come from a 64-byte seed d || z (KeyGen_internal), so a wallet can
 * derive them again instead of storing them. Encapsulation draws its 32 bytes
 * of randomness from GetStrongRandBytes; the variant that takes them is for
 * tests and test vectors only. Every encapsulation first checks the public key
 * (FIPS 203, 7.2) and fails on one that does not pass.
 */
namespace mlkem768 {

static const size_t PUBLIC_KEY_SIZE = 1184;
static const size_t SECRET_KEY_SIZE = 2400;
static const size_t CIPHERTEXT_SIZE = 1088;
static const size_t SHARED_SECRET_SIZE = 32;
static const size_t KEYPAIR_SEED_SIZE = 64;
static const size_t ENCAPS_SEED_SIZE = 32;

/** FIPS 203, 7.2: the right size, and every coefficient of t below q = 3329. */
bool CheckPublicKey(const unsigned char* ek, size_t size);
bool CheckPublicKey(const std::vector<unsigned char>& ek);

/** KeyGen_internal(d = seed[0:32], z = seed[32:64]). */
bool KeyPairFromSeed(const unsigned char* seed, std::vector<unsigned char>& ek, SecureVector& dk);

/** Encaps(ek) with fresh randomness. */
bool Encapsulate(const std::vector<unsigned char>& ek, std::vector<unsigned char>& ct, SecureVector& ss);

/** Encaps_internal(ek, m): deterministic, for tests and vectors. */
bool EncapsulateDerand(const std::vector<unsigned char>& ek, const unsigned char* m,
                       std::vector<unsigned char>& ct, SecureVector& ss);

/** Decaps(dk, ct). A ciphertext made for another key gives an unrelated secret
 *  (implicit rejection), not an error: the caller authenticates what it opens. */
bool Decapsulate(const SecureVector& dk, const std::vector<unsigned char>& ct, SecureVector& ss);

/** Check the library against a known-answer vector (seeded key pair, deterministic
 *  encapsulation, decapsulation and implicit rejection), then one encapsulation
 *  with fresh randomness. Returns false on failure, including exceptions. Run once
 *  during startup, after the RNG sanity check. */
bool SanityCheck() noexcept;

} // namespace mlkem768

#endif // NEURAI_CRYPTO_MLKEM_H
