// Copyright (c) 2026 The Neurai developers
// Distributed under the MIT software license, see COPYING.
#include "depinaddress.h"
#include "base58.h"
#include "keystore.h"
#include "script/standard.h"

bool DepinRecipient::FromAddress(const std::string& address, DepinRecipient& out, bool allowPQ)
{
    const auto dest = DecodeDestination(address);
    if (!IsValidDestination(dest) || EncodeDestination(dest) != address) return false;
    return FromDestination(dest, out, allowPQ);
}

bool DepinRecipient::FromDestination(const CTxDestination& dest, DepinRecipient& out, bool allowPQ)
{
    if (const auto* id = boost::get<CKeyID>(&dest)) { out = DepinRecipient(*id); return true; }
    const auto* strict = boost::get<WitnessStrictAuthScript>(&dest);
    if (!strict || !strict->IsValid() || !(strict->IsECDSA() || (allowPQ && strict->IsPQ()))) return false;
    out = DepinRecipient();
    out.type = strict->IsPQ() ? TYPE_STRICT_PQ : TYPE_STRICT_ECDSA;
    out.payload = strict->commitment;
    return true;
}

bool DepinRecipient::FromId(const std::vector<unsigned char>& id, DepinRecipient& out)
{
    if (id.size() == 21 && id[0] == TYPE_LEGACY) {
        out = DepinRecipient(uint160(std::vector<unsigned char>(id.begin() + 1, id.end())));
        return true;
    }
    if (id.size() == 33 && (id[0] == TYPE_STRICT_PQ || id[0] == TYPE_STRICT_ECDSA)) {
        out = DepinRecipient();
        out.type = id[0];
        std::copy(id.begin() + 1, id.end(), out.payload.begin());
        return true;
    }
    return false;
}

std::vector<unsigned char> DepinRecipient::Id() const
{
    std::vector<unsigned char> id(1, type);
    id.insert(id.end(), payload.begin(), payload.begin() + (IsLegacy() ? 20 : 32));
    return id;
}

std::string DepinRecipient::Address() const
{
    if (IsLegacy()) return EncodeDestination(CKeyID(LegacyID()));
    return EncodeDestination(WitnessStrictAuthScript(IsPQ() ? STRICT_AUTHSCRIPT_WITNESS_V2_PQ : STRICT_AUTHSCRIPT_WITNESS_V3_ECDSA, payload));
}

bool DepinPubKeyMatchesAddress(const std::string& address, const CPubKey& pubkey)
{
    DepinRecipient recipient;
    if (!DepinRecipient::FromAddress(address, recipient) || !pubkey.IsFullyValid() || pubkey.IsPQ()) return false;
    const auto dest = DecodeDestination(address);
    if (const auto* id = boost::get<CKeyID>(&dest)) return pubkey.GetID() == *id;
    WitnessStrictAuthScript derived;
    return GetStrictAuthScriptDestinationForPubKey(pubkey, derived) &&
        derived == *boost::get<WitnessStrictAuthScript>(&dest);
}

bool DepinSignerMatchesAddress(const std::string& address, const CPubKey& pubkey)
{
    DepinRecipient recipient;
    if (!DepinRecipient::FromAddress(address, recipient, /*allowPQ=*/true) || !pubkey.IsValid()) return false;
    if (!recipient.IsPQ()) return DepinPubKeyMatchesAddress(address, pubkey);
    const auto dest = DecodeDestination(address);
    const auto* strict = boost::get<WitnessStrictAuthScript>(&dest);
    WitnessStrictAuthScript derived;
    return strict && pubkey.IsPQ() && GetStrictAuthScriptDestinationForPubKey(pubkey, derived) && derived == *strict;
}

bool GetDepinKeyID(const CKeyStore& store, const std::string& address, CKeyID& key, bool allowPQ)
{
    DepinRecipient recipient;
    if (!DepinRecipient::FromAddress(address, recipient, allowPQ)) return false;
    const auto dest = DecodeDestination(address);
    if (const auto* id = boost::get<CKeyID>(&dest)) { key = *id; return true; }
    const auto& strict = *boost::get<WitnessStrictAuthScript>(&dest);
    AuthScriptSpendData spend;
    CPubKey pubkey;
    if (!store.GetAuthScriptSpendData(strict.version, strict.commitment, spend) ||
        !store.GetPubKey(spend.key_id, pubkey) || !DepinSignerMatchesAddress(address, pubkey)) return false;
    key = spend.key_id;
    return true;
}
