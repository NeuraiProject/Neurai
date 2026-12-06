// Copyright (c) 2026 The Neurai developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "depinpq.h"

#include "crypto/hkdf_sha512.h"
#include "crypto/mlkem.h"
#include "crypto/sha256.h"
#include "random.h"
#include "streams.h"
#include "support/cleanse.h"
#include "utilstrencodings.h"
#include "version.h"

#include <stdexcept>

namespace {
const char* const MESSAGE_CONTEXT_TAG = "Neurai/DePIN/message/v4";
const char* const WRAP_TAG = "Neurai/DePIN/wrap/v4";
const char* const COMMIT_TAG = "Neurai/DePIN/commit/v4";

uint256 Sha256(const unsigned char* data, size_t size)
{
    uint256 out;
    CSHA256().Write(data, size).Finalize(out.begin());
    return out;
}

uint256 Sha256(const CDataStream& data)
{
    const std::vector<unsigned char> bytes(data.begin(), data.end());
    return Sha256(bytes.data(), bytes.size());
}

bool SameBytes(const unsigned char* a, const unsigned char* b, size_t size)
{
    unsigned char difference = 0;
    for (size_t i = 0; i < size; ++i) difference |= a[i] ^ b[i];
    return difference == 0;
}

// The binary fields of the RPC preimages: U32 length || bytes, and 32 bytes of
// hex read left to right
void Text(std::vector<unsigned char>& out, const std::string& text)
{
    const uint32_t size = text.size();
    for (unsigned i = 0; i < 4; ++i) out.push_back(size >> (8 * i));
    out.insert(out.end(), text.begin(), text.end());
}

void Fixed(std::vector<unsigned char>& out, const std::string& hex)
{
    const auto bytes = ParseHex(hex);
    if (bytes.size() != 32) throw std::invalid_argument("expected 32 bytes of hex");
    out.insert(out.end(), bytes.begin(), bytes.end());
}

/** W = HKDF-SHA512(ss, salt = context, info = str(tag) || var(dest_id) || SHA256(ek) || commitment || SHA256(kem_ct)) */
SecureVector WrapKey(const SecureVector& sharedSecret, const uint256& context, const DepinRecipient& recipient,
                     const uint256& keyHash, const uint256& commitment, const uint256& ciphertextHash)
{
    CDataStream info(SER_NETWORK, PROTOCOL_VERSION);
    info << std::string(WRAP_TAG) << recipient.Id() << keyHash << commitment << ciphertextHash;
    const std::vector<unsigned char> infoBytes(info.begin(), info.end());
    SecureVector key(32);
    HKDF_SHA512(sharedSecret.data(), sharedSecret.size(), context.begin(), context.size(),
                infoBytes.data(), infoBytes.size(), key.data(), key.size());
    return key;
}

std::vector<unsigned char> WrapAad(const uint256& context, const DepinRecipient& recipient)
{
    CDataStream aad(SER_NETWORK, PROTOCOL_VERSION);
    aad << context << recipient.Id();
    return std::vector<unsigned char>(aad.begin(), aad.end());
}
} // namespace

size_t DepinKemWireLimit(size_t maxPlaintext, size_t maxRecipients)
{
    // Prefix and suite, commitment, CompactSizes, payload and entries
    return 3 + DEPIN_KEY_COMMITMENT_SIZE + 9 + DEPIN_GCM_OVERHEAD + maxPlaintext + 9 +
           maxRecipients * DEPIN_KEM_ENTRY_MAX_SIZE;
}

bool IsDepinKemEnvelope(const std::vector<unsigned char>& bytes)
{
    return bytes.size() >= 2 && bytes[0] == 0 && bytes[1] == DEPIN_ENVELOPE_FORMAT_PQ;
}

bool DecodeDepinKemEnvelope(const std::vector<unsigned char>& bytes, size_t maxPlaintext, size_t maxRecipients,
                            CDepinKemEnvelope& envelope, std::string& error, const DepinRecipient* requiredRecipient)
{
    envelope.SetNull();
    try {
        if (bytes.size() > DepinKemWireLimit(maxPlaintext, maxRecipients))
            throw std::ios_base::failure("wire size exceeds budget");
        CDataStream stream(bytes, SER_NETWORK, PROTOCOL_VERSION);
        CDepinKemEnvelope decoded;
        decoded.Read(stream, maxPlaintext, maxRecipients);
        if (!stream.empty()) throw std::ios_base::failure("trailing bytes");
        if (requiredRecipient && !decoded.entries.count(*requiredRecipient))
            throw std::ios_base::failure("required recipient missing");
        envelope = std::move(decoded);
        return true;
    } catch (const std::exception& e) {
        error = std::string("Invalid KEM message payload: ") + e.what();
        return false;
    }
}

uint256 DepinMessageContextV4(const std::vector<unsigned char>& network, const std::string& token,
                              const std::string& sender, int64_t timestamp, uint8_t type, uint8_t suite)
{
    if (network.size() != 32) throw std::invalid_argument("DePIN network id must be 32 bytes");
    CDataStream data(SER_NETWORK, PROTOCOL_VERSION);
    data << std::string(MESSAGE_CONTEXT_TAG);
    data.write(reinterpret_cast<const char*>(network.data()), network.size());
    data << token << sender << timestamp << type << suite;
    return Sha256(data);
}

uint256 DepinKemCommitment(const uint256& context, const std::vector<unsigned char>& contentKey)
{
    CDataStream data(SER_NETWORK, PROTOCOL_VERSION);
    data << std::string(COMMIT_TAG) << context;
    data.write(reinterpret_cast<const char*>(contentKey.data()), contentKey.size());
    const uint256 commitment = Sha256(data);
    if (!data.empty()) memory_cleanse(&data[0], data.size());
    return commitment;
}

bool DepinKemEncrypt(const std::string& plaintext,
                     const std::map<DepinRecipient, std::vector<unsigned char>>& recipientKeys,
                     const uint256& context, CDepinKemEnvelope& envelope, std::string& error,
                     const std::vector<std::vector<unsigned char>>* encapsSeeds,
                     const std::vector<unsigned char>* randomness)
{
    envelope.SetNull();
    if (plaintext.empty()) { error = "Plaintext is empty"; return false; }
    if (recipientKeys.empty()) { error = "No recipients provided"; return false; }
    if (encapsSeeds && encapsSeeds->size() != recipientKeys.size()) { error = "Wrong number of encapsulation seeds"; return false; }
    if (randomness && randomness->size() != 32 + 12 + 12 * recipientKeys.size()) { error = "Wrong amount of randomness"; return false; }

    size_t drawn = 0;
    const auto draw = [&](std::vector<unsigned char>& out) {
        if (randomness) {
            std::copy(randomness->begin() + drawn, randomness->begin() + drawn + out.size(), out.begin());
            drawn += out.size();
        } else {
            GetStrongRandBytes(out.data(), out.size());
        }
    };

    std::vector<unsigned char> contentKey(32), nonce(12);
    draw(contentKey);
    draw(nonce);
    const std::vector<unsigned char> text(plaintext.begin(), plaintext.end());
    const std::vector<unsigned char> aad(context.begin(), context.end());
    std::vector<unsigned char> ciphertext, tag;
    if (!AES256_GCM_Encrypt(text, contentKey, nonce, ciphertext, tag, aad)) {
        memory_cleanse(contentKey.data(), contentKey.size());
        error = "AES-GCM encryption failed";
        return false;
    }
    envelope.encryptedPayload = nonce;
    envelope.encryptedPayload.insert(envelope.encryptedPayload.end(), ciphertext.begin(), ciphertext.end());
    envelope.encryptedPayload.insert(envelope.encryptedPayload.end(), tag.begin(), tag.end());
    envelope.commitment = DepinKemCommitment(context, contentKey);

    size_t index = 0;
    for (const auto& recipient : recipientKeys) {
        const std::vector<unsigned char>& ek = recipient.second;
        CDepinKemEntry entry;
        SecureVector sharedSecret;
        const bool encapsulated = encapsSeeds
            ? (*encapsSeeds)[index].size() == mlkem768::ENCAPS_SEED_SIZE &&
              mlkem768::EncapsulateDerand(ek, (*encapsSeeds)[index].data(), entry.kemCiphertext, sharedSecret)
            : mlkem768::Encapsulate(ek, entry.kemCiphertext, sharedSecret);
        ++index;
        if (!encapsulated) {
            memory_cleanse(contentKey.data(), contentKey.size());
            envelope.SetNull();
            error = "ML-KEM encapsulation failed for recipient " + recipient.first.Address();
            return false;
        }
        const SecureVector wrapKey = WrapKey(sharedSecret, context, recipient.first, DepinKemKeyId(ek),
                                             envelope.commitment,
                                             Sha256(entry.kemCiphertext.data(), entry.kemCiphertext.size()));
        std::vector<unsigned char> wrapNonce(12), wrapped, wrapTag;
        draw(wrapNonce);
        const std::vector<unsigned char> key(wrapKey.begin(), wrapKey.end());
        const bool sealed = AES256_GCM_Encrypt(contentKey, key, wrapNonce, wrapped, wrapTag, WrapAad(context, recipient.first));
        if (!sealed) {
            memory_cleanse(contentKey.data(), contentKey.size());
            envelope.SetNull();
            error = "Failed to wrap the content key for recipient " + recipient.first.Address();
            return false;
        }
        entry.wrapped = wrapNonce;
        entry.wrapped.insert(entry.wrapped.end(), wrapped.begin(), wrapped.end());
        entry.wrapped.insert(entry.wrapped.end(), wrapTag.begin(), wrapTag.end());
        envelope.entries.emplace(recipient.first, std::move(entry));
    }
    memory_cleanse(contentKey.data(), contentKey.size());
    return true;
}

bool DepinKemOpen(const CDepinKemEnvelope& envelope, const DepinRecipient& recipient,
                  const std::vector<unsigned char>& ek, const SecureVector& dk, const uint256& context,
                  std::string& plaintext, std::string& error, DepinOpenFailure* failure)
{
    const auto fail = [&](DepinOpenFailure why, const std::string& reason) {
        if (failure) *failure = why;
        error = reason;
        return false;
    };
    if (failure) *failure = DepinOpenFailure::NONE;
    if (dk.size() != mlkem768::SECRET_KEY_SIZE || !mlkem768::CheckPublicKey(ek))
        return fail(DepinOpenFailure::INVALID_KEY, "Invalid ML-KEM key pair");
    const auto it = envelope.entries.find(recipient);
    if (it == envelope.entries.end())
        return fail(DepinOpenFailure::NOT_RECIPIENT, "This message is not encrypted for this recipient");
    const CDepinKemEntry& entry = it->second;
    if (entry.wrapped.size() != DEPIN_WRAPPED_KEY_SIZE || entry.kemCiphertext.size() != mlkem768::CIPHERTEXT_SIZE)
        return fail(DepinOpenFailure::UNWRAP, "Recipient entry has the wrong size");

    SecureVector sharedSecret;
    if (!mlkem768::Decapsulate(dk, entry.kemCiphertext, sharedSecret))
        return fail(DepinOpenFailure::INVALID_KEY, "ML-KEM decapsulation failed");
    // The key hash of the reader's own key: an entry made for another key does not open
    const SecureVector wrapKey = WrapKey(sharedSecret, context, recipient, DepinKemKeyId(ek), envelope.commitment,
                                         Sha256(entry.kemCiphertext.data(), entry.kemCiphertext.size()));
    const std::vector<unsigned char> key(wrapKey.begin(), wrapKey.end());
    const std::vector<unsigned char> wrapNonce(entry.wrapped.begin(), entry.wrapped.begin() + 12);
    const std::vector<unsigned char> wrapped(entry.wrapped.begin() + 12, entry.wrapped.end() - 16);
    const std::vector<unsigned char> wrapTag(entry.wrapped.end() - 16, entry.wrapped.end());
    std::vector<unsigned char> contentKey;
    const bool unwrapped = AES256_GCM_Decrypt(wrapped, key, wrapNonce, wrapTag, contentKey, WrapAad(context, recipient));
    if (!unwrapped || contentKey.size() != 32) {
        if (!contentKey.empty()) memory_cleanse(contentKey.data(), contentKey.size());
        return fail(DepinOpenFailure::UNWRAP, "Failed to decrypt the content key (authentication failed)");
    }
    const uint256 commitment = DepinKemCommitment(context, contentKey);
    if (!SameBytes(commitment.begin(), envelope.commitment.begin(), DEPIN_KEY_COMMITMENT_SIZE)) {
        memory_cleanse(contentKey.data(), contentKey.size());
        return fail(DepinOpenFailure::COMMITMENT, "The content key is not the one the envelope commits to");
    }
    const std::vector<unsigned char>& payload = envelope.encryptedPayload;
    if (payload.size() <= DEPIN_GCM_OVERHEAD) {
        memory_cleanse(contentKey.data(), contentKey.size());
        return fail(DepinOpenFailure::DECRYPT, "Encrypted payload is too small");
    }
    const std::vector<unsigned char> nonce(payload.begin(), payload.begin() + 12);
    const std::vector<unsigned char> ciphertext(payload.begin() + 12, payload.end() - 16);
    const std::vector<unsigned char> tag(payload.end() - 16, payload.end());
    const std::vector<unsigned char> aad(context.begin(), context.end());
    std::vector<unsigned char> text;
    const bool opened = AES256_GCM_Decrypt(ciphertext, contentKey, nonce, tag, text, aad);
    memory_cleanse(contentKey.data(), contentKey.size());
    if (!opened) return fail(DepinOpenFailure::DECRYPT, "Failed to decrypt message (authentication failed)");
    plaintext.assign(text.begin(), text.end());
    return true;
}

std::string DepinMessageSigningText(const uint256& digest)
{
    return "DEPIN-MSG-v4|" + HexStr(digest.begin(), digest.end());
}

uint256 DepinRpcOuterHash(const std::string& method, const std::string& networkHex, const std::string& poolAddress,
                          const std::string& instanceHex, const std::string& transportKeyIdHex,
                          const std::vector<unsigned char>& kemCiphertext)
{
    std::vector<unsigned char> oh;
    Text(oh, "Neurai/DePIN/RPC/outer");
    oh.push_back(7);
    oh.push_back(0);
    Text(oh, method);
    Fixed(oh, networkHex);
    Text(oh, poolAddress);
    Fixed(oh, instanceHex);
    Fixed(oh, transportKeyIdHex);
    const uint256 ctHash = Sha256(kemCiphertext.data(), kemCiphertext.size());
    oh.insert(oh.end(), ctHash.begin(), ctHash.end());
    return Sha256(oh.data(), oh.size());
}

SecureVector DepinRpcTransportKey(const SecureVector& sharedSecret, const uint256& outerHash, bool response)
{
    std::vector<unsigned char> info;
    Text(info, response ? "Neurai/DePIN/RPC/response-key" : "Neurai/DePIN/RPC/request-key");
    SecureVector key(32);
    HKDF_SHA512(sharedSecret.data(), sharedSecret.size(), outerHash.begin(), outerHash.size(),
                info.data(), info.size(), key.data(), key.size());
    return key;
}

bool DepinSeal(const SecureVector& key, const std::string& plaintext, const std::vector<unsigned char>& aad,
               std::vector<unsigned char>& sealed, const std::vector<unsigned char>* givenNonce)
{
    std::vector<unsigned char> nonce(12);
    if (givenNonce) {
        if (givenNonce->size() != 12) return false;
        nonce = *givenNonce;
    } else {
        GetStrongRandBytes(nonce.data(), nonce.size());
    }
    const std::vector<unsigned char> k(key.begin(), key.end()), text(plaintext.begin(), plaintext.end());
    std::vector<unsigned char> ciphertext, tag;
    if (!AES256_GCM_Encrypt(text, k, nonce, ciphertext, tag, aad)) return false;
    sealed = nonce;
    sealed.insert(sealed.end(), ciphertext.begin(), ciphertext.end());
    sealed.insert(sealed.end(), tag.begin(), tag.end());
    return true;
}

bool DepinUnseal(const SecureVector& key, const std::vector<unsigned char>& sealed,
                 const std::vector<unsigned char>& aad, std::string& plaintext)
{
    if (sealed.size() <= DEPIN_GCM_OVERHEAD) return false;
    const std::vector<unsigned char> k(key.begin(), key.end());
    const std::vector<unsigned char> nonce(sealed.begin(), sealed.begin() + 12);
    const std::vector<unsigned char> ciphertext(sealed.begin() + 12, sealed.end() - 16);
    const std::vector<unsigned char> tag(sealed.end() - 16, sealed.end());
    std::vector<unsigned char> text;
    if (!AES256_GCM_Decrypt(ciphertext, k, nonce, tag, text, aad)) return false;
    plaintext.assign(text.begin(), text.end());
    return true;
}
