// Copyright (c) 2026 The Neurai developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef NEURAI_DEPINPQ_H
#define NEURAI_DEPINPQ_H

#include "depinaddress.h"
#include "depinecies.h"
#include "depinkem.h"
#include "depinserialization.h"
#include "support/allocators/secure.h"
#include "uint256.h"

#include <map>
#include <string>
#include <vector>

/**
 * The PQ mode of DePIN messaging (doc/depin-pq-mode.md).
 *
 * Envelope format 4. One text, one AES-256-GCM encryption under a random
 * content key K. For each recipient, an ML-KEM-768 encapsulation to the key
 * the recipient registered on chain gives a shared secret; HKDF-SHA512 turns
 * it into the key that wraps K. A commitment to K under the context makes
 * every recipient that accepts the envelope read the same text.
 *
 * Wire: 00 04 || suite || commitment (32) || var(payload) || CompactSize(n)
 *       || n x (var(dest_id) || kem_ct (1088) || wrap (60))
 * payload = nonce (12) || ciphertext || tag (16)
 * wrap = nonce (12) || encrypted K (32) || tag (16)
 */

static const uint8_t DEPIN_ENVELOPE_FORMAT_PQ = 4;
/** var(dest_id) of 33 bytes, the encapsulation and the wrapped key */
static const size_t DEPIN_KEM_ENTRY_MAX_SIZE = 1 + 33 + 1088 + DEPIN_WRAPPED_KEY_SIZE;
/** A serialized message in the PQ mode: 50 recipients and 10,240 bytes take 73,440 */
static const size_t MAX_DEPIN_MESSAGE_WIRE_BYTES_PQ = 81920;
/** A PQ message signature (prefix, ML-DSA-44 key and signature) takes about 3,740 bytes */
static const size_t MAX_DEPIN_SIGNATURE_BYTES_PQ = 4000;

struct CDepinKemEntry {
    std::vector<unsigned char> kemCiphertext; //!< 1088 bytes
    std::vector<unsigned char> wrapped;       //!< 60 bytes
};

class CDepinKemEnvelope {
public:
    uint8_t suite = DEPIN_KEM_SUITE;
    uint256 commitment;
    std::vector<unsigned char> encryptedPayload;
    std::map<DepinRecipient, CDepinKemEntry> entries;

    void SetNull() { suite = DEPIN_KEM_SUITE; commitment.SetNull(); encryptedPayload.clear(); entries.clear(); }

    template <typename Stream> void Serialize(Stream& s) const {
        s << uint8_t(0) << DEPIN_ENVELOPE_FORMAT_PQ << suite << commitment << encryptedPayload;
        WriteCompactSize(s, entries.size());
        for (const auto& entry : entries) {
            s << entry.first.Id();
            s.write(reinterpret_cast<const char*>(entry.second.kemCiphertext.data()), entry.second.kemCiphertext.size());
            s.write(reinterpret_cast<const char*>(entry.second.wrapped.data()), entry.second.wrapped.size());
        }
    }
    template <typename Stream> void Read(Stream& s, size_t maxPlaintext, size_t maxRecipients);
};

/** Upper bound of the serialized envelope */
size_t DepinKemWireLimit(size_t maxPlaintext, size_t maxRecipients);
/** Does the payload start like a format 4 envelope? */
bool IsDepinKemEnvelope(const std::vector<unsigned char>& bytes);
bool DecodeDepinKemEnvelope(const std::vector<unsigned char>& bytes, size_t maxPlaintext, size_t maxRecipients,
                            CDepinKemEnvelope& envelope, std::string& error,
                            const DepinRecipient* requiredRecipient = nullptr);

/** Context of a message envelope of format 4: its signed header on one network, and the suite. */
uint256 DepinMessageContextV4(const std::vector<unsigned char>& network, const std::string& token,
                              const std::string& sender, int64_t timestamp, uint8_t type,
                              uint8_t suite = DEPIN_KEM_SUITE);
uint256 DepinKemCommitment(const uint256& context, const std::vector<unsigned char>& contentKey);

/**
 * Encrypt a text for recipients, each with the ML-KEM-768 key it registered.
 * `encapsSeeds`, for test vectors only, gives the 32 bytes of each encapsulation
 * and `randomness` the content key, nonce and wrap nonces (32 + 12 + 12 n bytes).
 */
bool DepinKemEncrypt(const std::string& plaintext,
                     const std::map<DepinRecipient, std::vector<unsigned char>>& recipientKeys,
                     const uint256& context, CDepinKemEnvelope& envelope, std::string& error,
                     const std::vector<std::vector<unsigned char>>* encapsSeeds = nullptr,
                     const std::vector<unsigned char>* randomness = nullptr);

/** Open the entry of `recipient` with its key pair. NOT_RECIPIENT is not an error. */
bool DepinKemOpen(const CDepinKemEnvelope& envelope, const DepinRecipient& recipient,
                  const std::vector<unsigned char>& ek, const SecureVector& dk, const uint256& context,
                  std::string& plaintext, std::string& error, DepinOpenFailure* failure = nullptr);

/** What the sender of a format 4 message signs: "DEPIN-MSG-v4|" || hex(digest). */
std::string DepinMessageSigningText(const uint256& digest);

// --- RPC protocol 7 ----------------------------------------------------------

/** outer_hash = SHA256(OH): the request is bound to its encapsulation */
uint256 DepinRpcOuterHash(const std::string& method, const std::string& networkHex, const std::string& poolAddress,
                          const std::string& instanceHex, const std::string& transportKeyIdHex,
                          const std::vector<unsigned char>& kemCiphertext);
/** K_req or K_resp: HKDF-SHA512(ss, salt = outer_hash, info = S(label), 32) */
SecureVector DepinRpcTransportKey(const SecureVector& sharedSecret, const uint256& outerHash, bool response);
/** n (12) || AES-256-GCM(key, n, plaintext, aad) || tag (16), with a fresh nonce */
bool DepinSeal(const SecureVector& key, const std::string& plaintext, const std::vector<unsigned char>& aad,
               std::vector<unsigned char>& sealed, const std::vector<unsigned char>* nonce = nullptr);
bool DepinUnseal(const SecureVector& key, const std::vector<unsigned char>& sealed,
                 const std::vector<unsigned char>& aad, std::string& plaintext);

// --- Implementation of the decoder ---------------------------------------------

template <typename Stream>
void CDepinKemEnvelope::Read(Stream& s, size_t maxPlaintext, size_t maxRecipients)
{
    SetNull();
    uint8_t marker, format;
    s >> marker >> format;
    if (marker != 0 || format != DEPIN_ENVELOPE_FORMAT_PQ) throw std::ios_base::failure("unsupported envelope format");
    s >> suite;
    if (suite != DEPIN_KEM_SUITE) throw std::ios_base::failure("unsupported KEM suite");
    s >> commitment;
    encryptedPayload = ReadDepinBytes(s, maxPlaintext + DEPIN_GCM_OVERHEAD, DEPIN_GCM_OVERHEAD + 1);
    const uint64_t count = ReadCompactSize(s);
    if (!count || count > maxRecipients) throw std::ios_base::failure("number of recipients out of range");
    DepinRecipient previous;
    for (uint64_t i = 0; i < count; ++i) {
        const auto id = ReadDepinBytes(s, 33, 21);
        DepinRecipient recipient;
        if (!DepinRecipient::FromId(id, recipient)) throw std::ios_base::failure("unsupported DePIN recipient type");
        if (i && !(previous < recipient)) throw std::ios_base::failure("duplicate or unordered recipient");
        CDepinKemEntry entry;
        entry.kemCiphertext.resize(1088);
        s.read(reinterpret_cast<char*>(entry.kemCiphertext.data()), entry.kemCiphertext.size());
        entry.wrapped.resize(DEPIN_WRAPPED_KEY_SIZE);
        s.read(reinterpret_cast<char*>(entry.wrapped.data()), entry.wrapped.size());
        entries.emplace(recipient, std::move(entry));
        previous = recipient;
    }
}

#endif // NEURAI_DEPINPQ_H
