// Copyright (c) 2026 The Neurai developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "crypto/hkdf_sha512.h"

#include "crypto/hmac_sha512.h"
#include "support/cleanse.h"

#include <algorithm>
#include <cstring>

bool HKDF_SHA512(const unsigned char* ikm, size_t ikmlen,
                 const unsigned char* salt, size_t saltlen,
                 const unsigned char* info, size_t infolen,
                 unsigned char* out, size_t outlen)
{
    if (outlen == 0 || outlen > HKDF_SHA512_MAX_OUTPUT) return false;

    // Extract. RFC 5869: a missing salt is HashLen zeros, which HMAC pads to
    // the same key as an empty one.
    static const unsigned char zeros[CHMAC_SHA512::OUTPUT_SIZE] = {0};
    unsigned char prk[CHMAC_SHA512::OUTPUT_SIZE];
    CHMAC_SHA512(saltlen ? salt : zeros, saltlen ? saltlen : sizeof(zeros)).Write(ikm, ikmlen).Finalize(prk);

    // Expand: T(i) = HMAC(PRK, T(i-1) || info || i)
    unsigned char block[CHMAC_SHA512::OUTPUT_SIZE];
    size_t done = 0;
    for (unsigned char counter = 1; done < outlen; ++counter) {
        CHMAC_SHA512 hmac(prk, sizeof(prk));
        if (counter > 1) hmac.Write(block, sizeof(block));
        hmac.Write(info, infolen).Write(&counter, 1).Finalize(block);
        const size_t take = std::min(sizeof(block), outlen - done);
        memcpy(out + done, block, take);
        done += take;
    }
    memory_cleanse(prk, sizeof(prk));
    memory_cleanse(block, sizeof(block));
    return true;
}
