// Copyright (c) 2026 The Neurai developers
// Distributed under the MIT software license, see COPYING.
#ifndef NEURAI_DEPINADDRESS_H
#define NEURAI_DEPINADDRESS_H

#include "pubkey.h"
#include "script/standard.h"
#include "serialize.h"
#include "uint256.h"
#include <algorithm>
#include <string>
#include <cstdint>
#include <ios>
#include <vector>

class CKeyStore;

// Exact destination identity, not the hash of the encryption key. The same
// secp256k1 key may own two different destinations with different permissions.
//
// Its binary form, dest_id, is the type followed by the payload: 00 || hash160
// (21 bytes) for Legacy P2PKH, 02 || commitment or 03 || commitment (33 bytes)
// for the strict PQ and ECDSA families. Format 3 envelopes and the classic mode
// know types 0 and 3 only; the PQ mode (format 4) adds type 2.
class DepinRecipient {
    uint8_t type = 0; // 0: Legacy P2PKH; 2: strict PQ witness v2; 3: strict ECDSA witness v3.
    uint256 payload;
public:
    static const uint8_t TYPE_LEGACY = 0;
    static const uint8_t TYPE_STRICT_PQ = 2;
    static const uint8_t TYPE_STRICT_ECDSA = 3;

    DepinRecipient() = default;
    DepinRecipient(const uint160& id) { std::copy(id.begin(), id.end(), payload.begin()); }
    /** Canonical Legacy P2PKH or strict ECDSA address; with allowPQ, strict PQ as well. */
    static bool FromAddress(const std::string& address, DepinRecipient& out, bool allowPQ = false);
    /** The same from a decoded destination, without going through the address codec. */
    static bool FromDestination(const CTxDestination& dest, DepinRecipient& out, bool allowPQ = false);
    /** dest_id of any of the three families. */
    static bool FromId(const std::vector<unsigned char>& id, DepinRecipient& out);
    std::string Address() const;
    std::vector<unsigned char> Id() const;
    uint8_t Type() const { return type; }
    const uint256& Payload() const { return payload; }
    bool IsLegacy() const { return type == TYPE_LEGACY; }
    bool IsPQ() const { return type == TYPE_STRICT_PQ; }
    uint160 LegacyID() const { uint160 id; std::copy(payload.begin(), payload.begin() + 20, id.begin()); return id; }
    friend bool operator<(const DepinRecipient& a, const DepinRecipient& b) {
        return a.type != b.type ? a.type < b.type : a.payload < b.payload;
    }
    friend bool operator==(const DepinRecipient& a, const DepinRecipient& b) { return a.type == b.type && a.payload == b.payload; }

    ADD_SERIALIZE_METHODS;
    template <typename Stream, typename Operation>
    void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(type);
        if (type == TYPE_LEGACY) {
            uint160 id = LegacyID();
            READWRITE(id);
            if (ser_action.ForRead()) { payload.SetNull(); std::copy(id.begin(), id.end(), payload.begin()); }
        } else if (type == TYPE_STRICT_ECDSA || type == TYPE_STRICT_PQ) READWRITE(payload);
        else throw std::ios_base::failure("unsupported DePIN recipient type");
    }
};

bool DepinPubKeyMatchesAddress(const std::string& address, const CPubKey& pubkey);
/** The signing key of an address of any of the three families: the Legacy
 *  key, or the key of the default template of a strict address (ML-DSA-44 for
 *  v2, compressed secp256k1 for v3). */
bool DepinSignerMatchesAddress(const std::string& address, const CPubKey& pubkey);
// Caller holds the wallet/keystore lock. Strict destinations use the wallet's
// AuthScript spend data and are checked against the actual public key. With
// allowPQ, the key of a strict PQ address too (it can sign, not decrypt).
bool GetDepinKeyID(const CKeyStore& store, const std::string& address, CKeyID& key, bool allowPQ = false);
#endif
