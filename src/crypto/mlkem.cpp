// Copyright (c) 2026 The Neurai developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "crypto/mlkem.h"

#include "random.h"
#include "support/cleanse.h"

#include <cstring>

#include <oqs/oqs.h>

namespace mlkem768 {

bool CheckPublicKey(const unsigned char* ek, size_t size)
{
    if (!ek || size != PUBLIC_KEY_SIZE) return false;
    // t is k * 256 = 768 coefficients of 12 bits, two in every three bytes;
    // the last 32 bytes are rho
    for (size_t i = 0; i < 1152; i += 3) {
        const unsigned c0 = ek[i] | ((ek[i + 1] & 0x0f) << 8);
        const unsigned c1 = (ek[i + 1] >> 4) | (ek[i + 2] << 4);
        if (c0 >= 3329 || c1 >= 3329) return false;
    }
    return true;
}

bool CheckPublicKey(const std::vector<unsigned char>& ek)
{
    return CheckPublicKey(ek.data(), ek.size());
}

bool KeyPairFromSeed(const unsigned char* seed, std::vector<unsigned char>& ek, SecureVector& dk)
{
#if defined(OQS_ENABLE_KEM_ml_kem_768)
    std::vector<unsigned char> publicKey(PUBLIC_KEY_SIZE);
    SecureVector secretKey(SECRET_KEY_SIZE);
    if (!seed || OQS_KEM_ml_kem_768_keypair_derand(publicKey.data(), secretKey.data(), seed) != OQS_SUCCESS)
        return false;
    ek.swap(publicKey);
    dk.swap(secretKey);
    return true;
#else
    return false;
#endif
}

bool EncapsulateDerand(const std::vector<unsigned char>& ek, const unsigned char* m,
                       std::vector<unsigned char>& ct, SecureVector& ss)
{
#if defined(OQS_ENABLE_KEM_ml_kem_768)
    if (!m || !CheckPublicKey(ek)) return false;
    std::vector<unsigned char> ciphertext(CIPHERTEXT_SIZE);
    SecureVector secret(SHARED_SECRET_SIZE);
    if (OQS_KEM_ml_kem_768_encaps_derand(ciphertext.data(), secret.data(), ek.data(), m) != OQS_SUCCESS)
        return false;
    ct.swap(ciphertext);
    ss.swap(secret);
    return true;
#else
    return false;
#endif
}

bool Encapsulate(const std::vector<unsigned char>& ek, std::vector<unsigned char>& ct, SecureVector& ss)
{
    unsigned char m[ENCAPS_SEED_SIZE];
    GetStrongRandBytes(m, sizeof(m));
    const bool ok = EncapsulateDerand(ek, m, ct, ss);
    memory_cleanse(m, sizeof(m));
    return ok;
}

bool Decapsulate(const SecureVector& dk, const std::vector<unsigned char>& ct, SecureVector& ss)
{
#if defined(OQS_ENABLE_KEM_ml_kem_768)
    if (dk.size() != SECRET_KEY_SIZE || ct.size() != CIPHERTEXT_SIZE) return false;
    SecureVector secret(SHARED_SECRET_SIZE);
    if (OQS_KEM_ml_kem_768_decaps(secret.data(), ct.data(), dk.data()) != OQS_SUCCESS)
        return false;
    ss.swap(secret);
    return true;
#else
    return false;
#endif
}

bool SanityCheck()
{
    unsigned char seed[KEYPAIR_SEED_SIZE];
    for (size_t i = 0; i < sizeof(seed); ++i) seed[i] = static_cast<unsigned char>(i);
    std::vector<unsigned char> ek, ct;
    SecureVector dk, sent, received;
    if (!KeyPairFromSeed(seed, ek, dk) || !CheckPublicKey(ek) || !Encapsulate(ek, ct, sent) ||
        !Decapsulate(dk, ct, received))
        return false;
    return sent == received;
}

} // namespace mlkem768
