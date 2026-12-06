// Copyright (c) 2026 The Neurai developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef NEURAI_CRYPTO_HKDF_SHA512_H
#define NEURAI_CRYPTO_HKDF_SHA512_H

#include <cstddef>
#include <cstdint>

/** Largest output of HKDF-SHA512: 255 blocks of 64 bytes (RFC 5869, 2.3). */
static const size_t HKDF_SHA512_MAX_OUTPUT = 255 * 64;

/**
 * HKDF with HMAC-SHA512 (RFC 5869): extract with `salt` (an empty salt is a
 * block of zeros), then expand with `info` into `outlen` bytes.
 * Returns false only when `outlen` is 0 or above HKDF_SHA512_MAX_OUTPUT.
 */
bool HKDF_SHA512(const unsigned char* ikm, size_t ikmlen,
                 const unsigned char* salt, size_t saltlen,
                 const unsigned char* info, size_t infolen,
                 unsigned char* out, size_t outlen);

#endif // NEURAI_CRYPTO_HKDF_SHA512_H
