// Copyright (c) 2026 The Neurai developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "crypto/mlkem.h"

#include "crypto/sha256.h"
#include "random.h"
#include "support/cleanse.h"
#include "utilstrencodings.h"

#include <cstring>

#include <oqs/oqs.h>

// configure checks the library; this checks the headers it was built with.
#if !defined(OQS_ENABLE_KEM_ml_kem_768)
#error "liboqs was built without ML-KEM-768 (KEM_ml_kem_768), which DePIN reception keys need"
#endif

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
    std::vector<unsigned char> publicKey(PUBLIC_KEY_SIZE);
    SecureVector secretKey(SECRET_KEY_SIZE);
    if (!seed || OQS_KEM_ml_kem_768_keypair_derand(publicKey.data(), secretKey.data(), seed) != OQS_SUCCESS)
        return false;
    ek.swap(publicKey);
    dk.swap(secretKey);
    return true;
}

bool EncapsulateDerand(const std::vector<unsigned char>& ek, const unsigned char* m,
                       std::vector<unsigned char>& ct, SecureVector& ss)
{
    if (!m || !CheckPublicKey(ek)) return false;
    std::vector<unsigned char> ciphertext(CIPHERTEXT_SIZE);
    SecureVector secret(SHARED_SECRET_SIZE);
    if (OQS_KEM_ml_kem_768_encaps_derand(ciphertext.data(), secret.data(), ek.data(), m) != OQS_SUCCESS)
        return false;
    ct.swap(ciphertext);
    ss.swap(secret);
    return true;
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
    if (dk.size() != SECRET_KEY_SIZE || ct.size() != CIPHERTEXT_SIZE) return false;
    SecureVector secret(SHARED_SECRET_SIZE);
    if (OQS_KEM_ml_kem_768_decaps(secret.data(), ct.data(), dk.data()) != OQS_SUCCESS)
        return false;
    ss.swap(secret);
    return true;
}

namespace {
// Public known-answer vector: seed d || z = 00 01 .. 3f, encapsulation
// randomness m = 80 81 .. 9f. The values come from an implementation that
// shares no code with liboqs (test/functional/test_framework/mlkem.py).
constexpr char EXPECTED_EK_HASH[] = "0b7934c83125c788995e2ba6bd761e33046b3e40571be53e023309a29f398cc9";
constexpr char EXPECTED_DK_HASH[] = "dac268bde6a8dd238e9887117d6b664e7a7a9350ad6b7c08a948e504809572a5";
constexpr char EXPECTED_CT_HASH[] = "1f16e217ad23771f7f72522c602dcf10cd1e2eea2648e72d29c1255a3949c33e";
constexpr char EXPECTED_SECRET[] = "ef91db44b6cd5b2c50f483481a3d6e2a08cc149764fcb8dc568851332da45ed9";
// The secret of implicit rejection, J(z || ct) with the first byte of ct flipped
constexpr char EXPECTED_REJECTED[] = "016b585c8abc901fa45387c496d0ed74332aa06501ace2bb65ab9f8458a35bfc";

template <typename T>
std::string Sha256Hex(const T& data)
{
    unsigned char digest[CSHA256::OUTPUT_SIZE];
    CSHA256().Write(data.data(), data.size()).Finalize(digest);
    return HexStr(digest, digest + sizeof(digest));
}
} // namespace

bool SanityCheck() noexcept
{
    try {
        unsigned char seed[KEYPAIR_SEED_SIZE];
        for (size_t i = 0; i < sizeof(seed); ++i) seed[i] = static_cast<unsigned char>(i);
        unsigned char m[ENCAPS_SEED_SIZE];
        for (size_t i = 0; i < sizeof(m); ++i) m[i] = static_cast<unsigned char>(0x80 + i);

        std::vector<unsigned char> ek, ct;
        SecureVector dk, sent, received;
        if (!KeyPairFromSeed(seed, ek, dk) || !CheckPublicKey(ek) ||
            Sha256Hex(ek) != EXPECTED_EK_HASH || Sha256Hex(dk) != EXPECTED_DK_HASH)
            return false;
        if (!EncapsulateDerand(ek, m, ct, sent) || Sha256Hex(ct) != EXPECTED_CT_HASH ||
            HexStr(sent.begin(), sent.end()) != EXPECTED_SECRET)
            return false;
        if (!Decapsulate(dk, ct, received) || received != sent) return false;

        // A changed ciphertext opens to the rejection secret, not to an error
        ct[0] ^= 1;
        if (!Decapsulate(dk, ct, received) || HexStr(received.begin(), received.end()) != EXPECTED_REJECTED)
            return false;

        // Fresh randomness from the installed RNG, without touching its configuration
        if (!Encapsulate(ek, ct, sent) || !Decapsulate(dk, ct, received)) return false;
        return received == sent;
    } catch (...) {
        return false;
    }
}

} // namespace mlkem768
