// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2016 The Bitcoin Core developers
// Copyright (c) 2017-2021 The Neurai developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <base58.h>
#include <assets/assets.h>
#include <hash.h>
#include <validation.h>
#include "script/standard.h"
#include "chainparams.h"

#include "pubkey.h"
#include "script/script.h"
#include "util.h"
#include "utilstrencodings.h"

typedef std::vector<unsigned char> valtype;

bool fAcceptDatacarrier = DEFAULT_ACCEPT_DATACARRIER;
unsigned nMaxDatacarrierBytes = MAX_OP_RETURN_RELAY;
bool fMaxDatacarrierBytesSet = false;

unsigned int GetMaxOPReturnRelay()
{
    // The larger limit belongs to the unified fork. Relay policy judges a
    // transaction for the block after the tip.
    if (GetSignatureOpcodeCandidateHeight() >= GetParams().GetConsensus().nOptInFeaturesHeight) {
        return MAX_OP_RETURN_RELAY_FORK;
    }
    return MAX_OP_RETURN_RELAY;
}

unsigned int GetMaxNullDataRelay()
{
    if (GetSignatureOpcodeCandidateHeight() >= GetParams().GetConsensus().nOptInFeaturesHeight) {
        return MAX_NULL_DATA_RELAY_FORK;
    }
    return MAX_OP_RETURN_RELAY;
}

unsigned int GetMaxDatacarrierBytes()
{
    return fMaxDatacarrierBytesSet ? nMaxDatacarrierBytes : GetMaxNullDataRelay();
}

CScriptID::CScriptID(const CScript& in) : uint160(Hash160(in.begin(), in.end())) {}

const char* GetTxnOutputType(txnouttype t)
{
    switch (t)
    {
    case TX_NONSTANDARD: return "nonstandard";
    case TX_PUBKEY: return "pubkey";
    case TX_PUBKEYHASH: return "pubkeyhash";
    case TX_SCRIPTHASH: return "scripthash";
    case TX_MULTISIG: return "multisig";
    case TX_NULL_DATA: return "nulldata";
    case TX_RESTRICTED_ASSET_DATA: return "nullassetdata";
    case TX_WITNESS_V0_KEYHASH: return "witness_v0_keyhash";
    case TX_WITNESS_V0_SCRIPTHASH: return "witness_v0_scripthash";
    case TX_WITNESS_V1_AUTHSCRIPT: return "witness_v1_authscript";
    case TX_WITNESS_V2_STRICT_PQ: return "witness_v2_strict_pq";
    case TX_WITNESS_V3_STRICT_ECDSA: return "witness_v3_strict_ecdsa";

    /** XNA START */
    case TX_NEW_ASSET: return ASSET_NEW_STRING;
    case TX_TRANSFER_ASSET: return ASSET_TRANSFER_STRING;
    case TX_REISSUE_ASSET: return ASSET_REISSUE_STRING;
    /** XNA END */
    }
    return nullptr;
}

txnouttype StrictAuthScriptTxnOutType(int witnessVersion)
{
    if (witnessVersion == STRICT_AUTHSCRIPT_WITNESS_V2_PQ) return TX_WITNESS_V2_STRICT_PQ;
    if (witnessVersion == STRICT_AUTHSCRIPT_WITNESS_V3_ECDSA) return TX_WITNESS_V3_STRICT_ECDSA;
    return TX_NONSTANDARD;
}

int StrictAuthScriptDestIndexType(int witnessVersion)
{
    if (witnessVersion == STRICT_AUTHSCRIPT_WITNESS_V2_PQ) return DEST_INDEX_WITNESS_V2_STRICT_PQ;
    if (witnessVersion == STRICT_AUTHSCRIPT_WITNESS_V3_ECDSA) return DEST_INDEX_WITNESS_V3_STRICT_ECDSA;
    return DEST_INDEX_NONE;
}

CScript GetStrictAuthScriptTemplate()
{
    CScript script;
    script << OP_TRUE;
    return script;
}

bool GetStrictAuthScriptDestinationForPubKey(const CPubKey& pubkey, WitnessStrictAuthScript& dest)
{
    if (!pubkey.IsValid()) {
        return false;
    }
    int version = 0;
    if (pubkey.IsPQ()) {
        version = STRICT_AUTHSCRIPT_WITNESS_V2_PQ;
    } else if (pubkey.IsCompressed()) {
        version = STRICT_AUTHSCRIPT_WITNESS_V3_ECDSA;
    } else {
        return false;
    }
    const uint256 commitment = GetAuthScriptCommitment(StrictAuthScriptAuthType(version), &pubkey, GetStrictAuthScriptTemplate(), (uint8_t)version);
    if (commitment.IsNull()) {
        return false;
    }
    dest = WitnessStrictAuthScript((uint8_t)version, commitment);
    return true;
}

namespace {
/** Witness program (version 1..3, 32 bytes) -> destination. */
bool MakeAuthScriptDestination(int witnessversion, const std::vector<unsigned char>& program, CTxDestination& destinationRet)
{
    if (program.size() != 32) {
        return false;
    }
    if (witnessversion == 1) {
        destinationRet = WitnessV1AuthScript(uint256(program));
        return true;
    }
    if (IsStrictAuthScriptWitnessVersion(witnessversion)) {
        destinationRet = WitnessStrictAuthScript((uint8_t)witnessversion, uint256(program));
        return true;
    }
    return false;
}

bool IsAuthScriptWitnessVersion(int witnessversion)
{
    return witnessversion == 1 || IsStrictAuthScriptWitnessVersion(witnessversion);
}

bool ExtractAssetDestinationData(const CScript& scriptPubKey, CTxDestination* destinationRet, std::vector<unsigned char>* hashBytesRet, int* prefixSizeRet, int* witnessversionRet, std::vector<unsigned char>* witnessprogramRet)
{
    if (witnessversionRet) {
        *witnessversionRet = 0;
    }
    if (witnessprogramRet) {
        witnessprogramRet->clear();
    }

    if (scriptPubKey.size() >= 25 &&
        scriptPubKey[0] == OP_DUP &&
        scriptPubKey[1] == OP_HASH160 &&
        scriptPubKey[2] == 0x14 &&
        scriptPubKey[23] == OP_EQUALVERIFY &&
        scriptPubKey[24] == OP_CHECKSIG) {
        std::vector<unsigned char> hashBytes(scriptPubKey.begin() + 3, scriptPubKey.begin() + 23);
        if (destinationRet) {
            *destinationRet = CKeyID(uint160(hashBytes));
        }
        if (hashBytesRet) {
            *hashBytesRet = hashBytes;
        }
        if (prefixSizeRet) {
            *prefixSizeRet = 25;
        }
        return true;
    }

    if (scriptPubKey.size() >= 34) {
        CScript prefix(scriptPubKey.begin(), scriptPubKey.begin() + 34);
        int witnessversion = 0;
        std::vector<unsigned char> witnessprogram;
        if (prefix.IsWitnessProgram(witnessversion, witnessprogram) && IsAuthScriptWitnessVersion(witnessversion) && witnessprogram.size() == 32) {
            if (destinationRet) {
                MakeAuthScriptDestination(witnessversion, witnessprogram, *destinationRet);
            }
            if (hashBytesRet) {
                *hashBytesRet = witnessprogram;
            }
            if (prefixSizeRet) {
                *prefixSizeRet = 34;
            }
            if (witnessversionRet) {
                *witnessversionRet = witnessversion;
            }
            if (witnessprogramRet) {
                *witnessprogramRet = witnessprogram;
            }
            return true;
        }
    }

    return false;
}
} // namespace

bool Solver(const CScript& scriptPubKey, txnouttype& typeRet, std::vector<std::vector<unsigned char> >& vSolutionsRet)
{
    // Templates
    static std::multimap<txnouttype, CScript> mTemplates;
    if (mTemplates.empty())
    {
        // Standard tx, sender provides pubkey, receiver adds signature
        mTemplates.insert(std::make_pair(TX_PUBKEY, CScript() << OP_PUBKEY << OP_CHECKSIG));

        // Neurai address tx, sender provides hash of pubkey, receiver provides signature and pubkey
        mTemplates.insert(std::make_pair(TX_PUBKEYHASH, CScript() << OP_DUP << OP_HASH160 << OP_PUBKEYHASH << OP_EQUALVERIFY << OP_CHECKSIG));

        // Sender provides N pubkeys, receivers provides M signatures
        mTemplates.insert(std::make_pair(TX_MULTISIG, CScript() << OP_SMALLINTEGER << OP_PUBKEYS << OP_SMALLINTEGER << OP_CHECKMULTISIG));
    }

    vSolutionsRet.clear();

    // Shortcut for pay-to-script-hash, which are more constrained than the other types:
    // it is always OP_HASH160 20 [20 byte hash] OP_EQUAL
    if (scriptPubKey.IsPayToScriptHash())
    {
        typeRet = TX_SCRIPTHASH;
        std::vector<unsigned char> hashBytes(scriptPubKey.begin()+2, scriptPubKey.begin()+22);
        vSolutionsRet.push_back(hashBytes);
        return true;
    }
    /** XNA START */
    int nType = 0;
    bool fIsOwner = false;
    if (scriptPubKey.IsAssetScript(nType, fIsOwner)) {
        typeRet = (txnouttype)nType;
        std::vector<unsigned char> hashBytes;
        if (!IsStrictAuthScriptActiveInContext()) {
            // Below the unified fork, as 1.0.7: bytes 3..23 whatever the prefix.
            // The burn check of an issuance and the holder of the asset come
            // from here.
            hashBytes.assign(scriptPubKey.begin() + 3, scriptPubKey.begin() + 23);
        } else if (!ExtractAssetDestinationData(scriptPubKey, nullptr, &hashBytes, nullptr, nullptr, nullptr)) {
            return false;
        }
        vSolutionsRet.push_back(hashBytes);
        return true;
    }
    /** XNA END */

    int witnessversion;
    std::vector<unsigned char> witnessprogram;
    if (scriptPubKey.IsWitnessProgram(witnessversion, witnessprogram)) {
        if (witnessversion == 0 && witnessprogram.size() == 20) {
            typeRet = TX_WITNESS_V0_KEYHASH;
            vSolutionsRet.push_back(witnessprogram);
            return true;
        }
        if (witnessversion == 0 && witnessprogram.size() == 32) {
            typeRet = TX_WITNESS_V0_SCRIPTHASH;
            vSolutionsRet.push_back(witnessprogram);
            return true;
        }
        if (witnessversion == 1 && witnessprogram.size() == 32) {
            typeRet = TX_WITNESS_V1_AUTHSCRIPT;
            vSolutionsRet.push_back(witnessprogram);
            return true;
        }
        if (IsStrictAuthScriptWitnessVersion(witnessversion) && witnessprogram.size() == 32) {
            typeRet = StrictAuthScriptTxnOutType(witnessversion);
            vSolutionsRet.push_back(witnessprogram);
            return true;
        }
        return false;
    }

    // Provably prunable, data-carrying output
    //
    // So long as script passes the IsUnspendable() test and all but the first
    // byte passes the IsPushOnly() test we don't care what exactly is in the
    // script.
    if (scriptPubKey.size() >= 1 && scriptPubKey[0] == OP_RETURN && scriptPubKey.IsPushOnly(scriptPubKey.begin()+1)) {
        typeRet = TX_NULL_DATA;
        return true;
    }

    // Provably prunable, asset data-carrying output
    //
    // So long as script passes the IsUnspendable() test and all but the first three
    // byte passes the IsPushOnly()
    if (scriptPubKey.size() >= 1 && scriptPubKey[0] == OP_XNA_ASSET && scriptPubKey.IsPushOnly(scriptPubKey.begin()+1)) {
        typeRet = TX_RESTRICTED_ASSET_DATA;

        if (!IsStrictAuthScriptActiveInContext()) {
            // Below the unified fork, as 1.0.7: bytes 2..22 unless byte 1 is
            // OP_RESERVED, whatever the push. The burn check of an issuance
            // reads this destination.
            if (scriptPubKey.size() >= 23 && scriptPubKey[1] != OP_RESERVED) {
                vSolutionsRet.emplace_back(scriptPubKey.begin() + 2, scriptPubKey.begin() + 22);
            }
        } else if (scriptPubKey.size() >= 23 && scriptPubKey[1] == 0x14) {
            // Legacy: hash at bytes [2..22)
            std::vector<unsigned char> hashBytes(scriptPubKey.begin() + 2, scriptPubKey.begin() + 22);
            vSolutionsRet.push_back(hashBytes);
            vSolutionsRet.push_back({0x00}); // version 0 = legacy
        } else if (scriptPubKey.size() >= 36 && (scriptPubKey[1] == OP_1 || scriptPubKey[1] == OP_2 || scriptPubKey[1] == OP_3) && scriptPubKey[2] == 0x20) {
            // AuthScript (generic v1 or strict v2/v3): commitment at bytes [3..35)
            std::vector<unsigned char> hashBytes(scriptPubKey.begin() + 3, scriptPubKey.begin() + 35);
            vSolutionsRet.push_back(hashBytes);
            vSolutionsRet.push_back({(unsigned char)CScript::DecodeOP_N((opcodetype)scriptPubKey[1])}); // witness version
        }
        return true;
    }

    // Scan templates
    const CScript& script1 = scriptPubKey;
    for (const std::pair<txnouttype, CScript>& tplate : mTemplates)
    {
        const CScript& script2 = tplate.second;
        vSolutionsRet.clear();

        opcodetype opcode1, opcode2;
        std::vector<unsigned char> vch1, vch2;

        // Compare
        CScript::const_iterator pc1 = script1.begin();
        CScript::const_iterator pc2 = script2.begin();
        while (true)
        {
            if (pc1 == script1.end() && pc2 == script2.end())
            {
                // Found a match
                typeRet = tplate.first;
                if (typeRet == TX_MULTISIG)
                {
                    // Additional checks for TX_MULTISIG:
                    unsigned char m = vSolutionsRet.front()[0];
                    unsigned char n = vSolutionsRet.back()[0];
                    if (m < 1 || n < 1 || m > n || vSolutionsRet.size()-2 != n)
                        return false;
                }
                return true;
            }
            if (!script1.GetOp(pc1, opcode1, vch1))
                break;
            if (!script2.GetOp(pc2, opcode2, vch2))
                break;

            // Template matching opcodes:
            if (opcode2 == OP_PUBKEYS)
            {
                while (vch1.size() >= 33 && vch1.size() <= 65)
                {
                    vSolutionsRet.push_back(vch1);
                    if (!script1.GetOp(pc1, opcode1, vch1))
                        break;
                }
                if (!script2.GetOp(pc2, opcode2, vch2))
                    break;
                // Normal situation is to fall through
                // to other if/else statements
            }

            if (opcode2 == OP_PUBKEY)
            {
                if (vch1.size() < 33 || vch1.size() > 65)
                    break;
                vSolutionsRet.push_back(vch1);
            }
            else if (opcode2 == OP_PUBKEYHASH)
            {
                if (vch1.size() != sizeof(uint160))
                    break;
                vSolutionsRet.push_back(vch1);
            }
            else if (opcode2 == OP_SMALLINTEGER)
            {   // Single-byte small integer pushed onto vSolutions
                if (opcode1 == OP_0 ||
                    (opcode1 >= OP_1 && opcode1 <= OP_16))
                {
                    char n = (char)CScript::DecodeOP_N(opcode1);
                    vSolutionsRet.push_back(valtype(1, n));
                }
                else
                    break;
            }
            else if (opcode1 != opcode2 || vch1 != vch2)
            {
                // Others must match exactly
                break;
            }
        }
    }

    vSolutionsRet.clear();
    typeRet = TX_NONSTANDARD;
    return false;
}

bool ExtractDestination(const CScript& scriptPubKey, CTxDestination& addressRet)
{
    std::vector<valtype> vSolutions;
    txnouttype whichType;
    if (!Solver(scriptPubKey, whichType, vSolutions)) {
        return false;
    }

    if (whichType == TX_PUBKEY)
    {
        CPubKey pubKey(vSolutions[0]);
        if (!pubKey.IsValid())
            return false;

        addressRet = pubKey.GetID();
        return true;
    }
    else if (whichType == TX_PUBKEYHASH)
    {
        addressRet = CKeyID(uint160(vSolutions[0]));
        return true;
    }
    else if (whichType == TX_SCRIPTHASH)
    {
        addressRet = CScriptID(uint160(vSolutions[0]));
        return true;
    /** XNA START */
    } else if (whichType == TX_NEW_ASSET || whichType == TX_REISSUE_ASSET || whichType == TX_TRANSFER_ASSET) {
        if (!IsStrictAuthScriptActiveInContext()) {
            // Below the unified fork, as 1.0.7 (see Solver)
            addressRet = CKeyID(uint160(vSolutions[0]));
            return true;
        }
        return ExtractAssetDestination(scriptPubKey, addressRet);
    } else if (whichType == TX_RESTRICTED_ASSET_DATA) {
        if (vSolutions.size() >= 2) {
            if (vSolutions[1].size() == 1 && vSolutions[1][0] != 0x00) {
                return MakeAuthScriptDestination(vSolutions[1][0], vSolutions[0], addressRet);
            } else {
                addressRet = CKeyID(uint160(vSolutions[0]));
            }
            return true;
        } else if (vSolutions.size() == 1) {
            addressRet = CKeyID(uint160(vSolutions[0]));
            return true;
        }
    }
     /** XNA END */
    else if (whichType == TX_WITNESS_V1_AUTHSCRIPT) {
        addressRet = WitnessV1AuthScript(uint256(vSolutions[0]));
        return true;
    }
    else if (whichType == TX_WITNESS_V2_STRICT_PQ) {
        addressRet = WitnessStrictAuthScript(STRICT_AUTHSCRIPT_WITNESS_V2_PQ, uint256(vSolutions[0]));
        return true;
    }
    else if (whichType == TX_WITNESS_V3_STRICT_ECDSA) {
        addressRet = WitnessStrictAuthScript(STRICT_AUTHSCRIPT_WITNESS_V3_ECDSA, uint256(vSolutions[0]));
        return true;
    }
    // Multisig txns have more than one address...
    return false;
}

bool ExtractAssetDestination(const CScript& scriptPubKey, CTxDestination& addressRet)
{
    return ExtractAssetDestinationData(scriptPubKey, &addressRet, nullptr, nullptr, nullptr, nullptr);
}

bool GetAssetScriptWitnessProgram(const CScript& scriptPubKey, int& witnessversion, std::vector<unsigned char>& witnessprogram, std::vector<unsigned char>* assetData)
{
    return GetAssetScriptWitnessProgram(scriptPubKey, witnessversion, witnessprogram, assetData, IsStrictAuthScriptActiveInContext());
}

bool GetAssetScriptWitnessProgram(const CScript& scriptPubKey, int& witnessversion, std::vector<unsigned char>& witnessprogram, std::vector<unsigned char>* assetData, bool fStrictActive)
{
    // AuthScript assets exist from the unified fork only. Below it an asset
    // script is never a witness program, whatever its first bytes, as in 1.0.7.
    if (!fStrictActive) {
        return false;
    }

    int nType = 0;
    bool fIsOwner = false;
    int nStartingIndex = 0;
    AssetMarker marker;
    if (!scriptPubKey.IsAssetScript(nType, fIsOwner, nStartingIndex, marker, fStrictActive)) {
        return false;
    }

    int prefixSize = 0;
    if (!ExtractAssetDestinationData(scriptPubKey, nullptr, nullptr, &prefixSize, &witnessversion, &witnessprogram)) {
        return false;
    }

    if (!IsAuthScriptWitnessVersion(witnessversion) || witnessprogram.size() != 32) {
        return false;
    }

    if (assetData) {
        assetData->assign(scriptPubKey.begin() + prefixSize, scriptPubKey.end());
    }

    return true;
}

bool GetAuthScriptDescriptor(uint8_t authType, const CPubKey* pubkey, std::vector<unsigned char>& authDescriptor)
{
    authDescriptor.clear();
    switch (authType) {
    case 0x00:
        authDescriptor.push_back(0x00);
        return true;
    case 0x01:
    case 0x02: {
        if (pubkey == nullptr || !pubkey->IsValid()) {
            return false;
        }
        authDescriptor.push_back(authType);
        const uint160 keyHash = Hash160(pubkey->begin(), pubkey->end());
        authDescriptor.insert(authDescriptor.end(), keyHash.begin(), keyHash.end());
        return true;
    }
    default:
        return false;
    }
}

uint256 GetAuthScriptCommitment(uint8_t authType, const CPubKey* pubkey, const CScript& witnessScript, uint8_t commitmentVersion)
{
    // 0x01: generic witness v1 (historical). 0x02 / 0x03: strict families,
    // where the lead byte equals the witness version. Anything else is not a
    // defined commitment domain.
    if (commitmentVersion != 0x01 && !IsStrictAuthScriptWitnessVersion(commitmentVersion)) {
        return uint256();
    }
    std::vector<unsigned char> authDescriptor;
    if (!GetAuthScriptDescriptor(authType, pubkey, authDescriptor)) {
        return uint256();
    }

    uint256 witnessScriptHash;
    if (!witnessScript.empty()) {
        CSHA256().Write(witnessScript.data(), witnessScript.size()).Finalize(witnessScriptHash.begin());
    } else {
        CSHA256().Finalize(witnessScriptHash.begin());
    }

    std::vector<unsigned char> preimage;
    preimage.reserve(1 + authDescriptor.size() + witnessScriptHash.size());
    preimage.push_back(commitmentVersion);
    preimage.insert(preimage.end(), authDescriptor.begin(), authDescriptor.end());
    preimage.insert(preimage.end(), witnessScriptHash.begin(), witnessScriptHash.end());
    return TaggedHash("NeuraiAuthScript", preimage);
}

bool GetDestinationIndexKey(const CTxDestination& dest, uint160& hashBytes, int& type)
{
    if (const CKeyID* keyID = boost::get<CKeyID>(&dest)) {
        hashBytes = *keyID;
        type = DEST_INDEX_KEY;
        return true;
    }
    if (const CScriptID* scriptID = boost::get<CScriptID>(&dest)) {
        hashBytes = *scriptID;
        type = DEST_INDEX_SCRIPT;
        return true;
    }
    if (const WitnessV1AuthScript* authScript = boost::get<WitnessV1AuthScript>(&dest)) {
        hashBytes = Hash160(authScript->begin(), authScript->end());
        type = DEST_INDEX_WITNESS_V1_AUTHSCRIPT;
        return true;
    }
    if (const WitnessStrictAuthScript* strict = boost::get<WitnessStrictAuthScript>(&dest)) {
        if (!strict->IsValid()) {
            hashBytes.SetNull();
            type = DEST_INDEX_NONE;
            return false;
        }
        hashBytes = Hash160(strict->commitment.begin(), strict->commitment.end());
        type = StrictAuthScriptDestIndexType(strict->version);
        return true;
    }

    hashBytes.SetNull();
    type = DEST_INDEX_NONE;
    return false;
}

static bool IsDestinationIndexPayloadSizeValid(int type, size_t size)
{
    switch (type) {
    case DEST_INDEX_KEY:
    case DEST_INDEX_SCRIPT:
        return size == 20;
    case DEST_INDEX_WITNESS_V1_AUTHSCRIPT:
    case DEST_INDEX_WITNESS_V2_STRICT_PQ:
    case DEST_INDEX_WITNESS_V3_STRICT_ECDSA:
        return size == 32;
    default:
        return false;
    }
}

bool GetDestinationIndexData(const CTxDestination& dest, CDestinationIndexData& data)
{
    data.SetNull();

    if (const CKeyID* keyID = boost::get<CKeyID>(&dest)) {
        data.type = DEST_INDEX_KEY;
        data.payload.assign(keyID->begin(), keyID->end());
        return true;
    }
    if (const CScriptID* scriptID = boost::get<CScriptID>(&dest)) {
        data.type = DEST_INDEX_SCRIPT;
        data.payload.assign(scriptID->begin(), scriptID->end());
        return true;
    }
    if (const WitnessV1AuthScript* authScript = boost::get<WitnessV1AuthScript>(&dest)) {
        data.type = DEST_INDEX_WITNESS_V1_AUTHSCRIPT;
        data.payload.assign(authScript->begin(), authScript->end());
        return true;
    }
    if (const WitnessStrictAuthScript* strict = boost::get<WitnessStrictAuthScript>(&dest)) {
        if (!strict->IsValid()) {
            return false;
        }
        data.type = StrictAuthScriptDestIndexType(strict->version);
        data.payload.assign(strict->commitment.begin(), strict->commitment.end());
        return true;
    }

    return false;
}

bool GetScriptDestinationIndexKey(const CScript& scriptPubKey, uint160& hashBytes, int& type)
{
    std::vector<valtype> vSolutions;
    txnouttype whichType;
    if (!Solver(scriptPubKey, whichType, vSolutions)) {
        hashBytes.SetNull();
        type = DEST_INDEX_NONE;
        return false;
    }

    CTxDestination destination;
    switch (whichType) {
    case TX_PUBKEY: {
        CPubKey pubKey(vSolutions[0]);
        if (!pubKey.IsValid()) {
            hashBytes.SetNull();
            type = DEST_INDEX_NONE;
            return false;
        }
        destination = pubKey.GetID();
        break;
    }
    case TX_PUBKEYHASH:
        destination = CKeyID(uint160(vSolutions[0]));
        break;
    case TX_SCRIPTHASH:
        destination = CScriptID(uint160(vSolutions[0]));
        break;
    case TX_WITNESS_V1_AUTHSCRIPT:
        destination = WitnessV1AuthScript(uint256(vSolutions[0]));
        break;
    case TX_WITNESS_V2_STRICT_PQ:
        destination = WitnessStrictAuthScript(STRICT_AUTHSCRIPT_WITNESS_V2_PQ, uint256(vSolutions[0]));
        break;
    case TX_WITNESS_V3_STRICT_ECDSA:
        destination = WitnessStrictAuthScript(STRICT_AUTHSCRIPT_WITNESS_V3_ECDSA, uint256(vSolutions[0]));
        break;
    case TX_NEW_ASSET:
    case TX_REISSUE_ASSET:
    case TX_TRANSFER_ASSET:
        if (!ExtractAssetDestination(scriptPubKey, destination)) {
            hashBytes.SetNull();
            type = DEST_INDEX_NONE;
            return false;
        }
        break;
    default:
        hashBytes.SetNull();
        type = DEST_INDEX_NONE;
        return false;
    }

    return GetDestinationIndexKey(destination, hashBytes, type);
}

bool GetScriptDestinationIndexData(const CScript& scriptPubKey, CDestinationIndexData& data)
{
    data.SetNull();

    std::vector<valtype> vSolutions;
    txnouttype whichType;
    if (!Solver(scriptPubKey, whichType, vSolutions)) {
        return false;
    }

    CTxDestination destination;
    switch (whichType) {
    case TX_PUBKEY: {
        CPubKey pubKey(vSolutions[0]);
        if (!pubKey.IsValid()) {
            return false;
        }
        destination = pubKey.GetID();
        break;
    }
    case TX_PUBKEYHASH:
        destination = CKeyID(uint160(vSolutions[0]));
        break;
    case TX_SCRIPTHASH:
        destination = CScriptID(uint160(vSolutions[0]));
        break;
    case TX_WITNESS_V1_AUTHSCRIPT:
        destination = WitnessV1AuthScript(uint256(vSolutions[0]));
        break;
    case TX_WITNESS_V2_STRICT_PQ:
        destination = WitnessStrictAuthScript(STRICT_AUTHSCRIPT_WITNESS_V2_PQ, uint256(vSolutions[0]));
        break;
    case TX_WITNESS_V3_STRICT_ECDSA:
        destination = WitnessStrictAuthScript(STRICT_AUTHSCRIPT_WITNESS_V3_ECDSA, uint256(vSolutions[0]));
        break;
    case TX_NEW_ASSET:
    case TX_REISSUE_ASSET:
    case TX_TRANSFER_ASSET:
        if (!ExtractAssetDestination(scriptPubKey, destination)) {
            return false;
        }
        break;
    default:
        return false;
    }

    if (!GetDestinationIndexData(destination, data)) {
        data.SetNull();
        return false;
    }

    if (!IsDestinationIndexPayloadSizeValid(data.type, data.payload.size())) {
        data.SetNull();
        return false;
    }

    return true;
}

bool ExtractDestinations(const CScript& scriptPubKey, txnouttype& typeRet, std::vector<CTxDestination>& addressRet, int& nRequiredRet)
{
    addressRet.clear();
    typeRet = TX_NONSTANDARD;
    std::vector<valtype> vSolutions;
    if (!Solver(scriptPubKey, typeRet, vSolutions))
        return false;
    if (typeRet == TX_NULL_DATA) {
        // This is data, not addresses
        return false;
    }

    if (typeRet == TX_MULTISIG)
    {
        nRequiredRet = vSolutions.front()[0];
        for (unsigned int i = 1; i < vSolutions.size()-1; i++)
        {
            CPubKey pubKey(vSolutions[i]);
            if (!pubKey.IsValid())
                continue;

            CTxDestination address = pubKey.GetID();
            addressRet.push_back(address);
        }

        if (addressRet.empty())
            return false;
    }
    else
    {
        nRequiredRet = 1;
        CTxDestination address;
        if (!ExtractDestination(scriptPubKey, address))
           return false;
        addressRet.push_back(address);
    }

    return true;
}

namespace
{
class CScriptVisitor : public boost::static_visitor<bool>
{
private:
    CScript *script;
public:
    explicit CScriptVisitor(CScript *scriptin) { script = scriptin; }

    bool operator()(const CNoDestination &dest) const {
        script->clear();
        return false;
    }

    bool operator()(const CKeyID &keyID) const {
        script->clear();
        *script << OP_DUP << OP_HASH160 << ToByteVector(keyID) << OP_EQUALVERIFY << OP_CHECKSIG;
        return true;
    }

    bool operator()(const CScriptID &scriptID) const {
        script->clear();
        *script << OP_HASH160 << ToByteVector(scriptID) << OP_EQUAL;
        return true;
    }

    bool operator()(const WitnessV1AuthScript &id) const {
        script->clear();
        *script << OP_1 << ToByteVector(id);
        return true;
    }

    bool operator()(const WitnessStrictAuthScript &id) const {
        script->clear();
        if (!id.IsValid()) {
            return false;
        }
        *script << CScript::EncodeOP_N(id.version) << ToByteVector(id.commitment);
        return true;
    }
};
} // namespace

namespace
{
    class CNullAssetScriptVisitor : public boost::static_visitor<bool>
    {
    private:
        CScript *script;
    public:
        explicit CNullAssetScriptVisitor(CScript *scriptin) { script = scriptin; }

        bool operator()(const CNoDestination &dest) const {
            script->clear();
            return false;
        }

        bool operator()(const CKeyID &keyID) const {
            script->clear();
            *script << OP_XNA_ASSET << ToByteVector(keyID);
            return true;
        }

        bool operator()(const CScriptID &scriptID) const {
            script->clear();
            *script << OP_XNA_ASSET << ToByteVector(scriptID);
            return true;
        }

        bool operator()(const WitnessV1AuthScript &id) const {
            script->clear();
            *script << OP_XNA_ASSET << OP_1 << ToByteVector(id);
            return true;
        }

        bool operator()(const WitnessStrictAuthScript &id) const {
            script->clear();
            if (!id.IsValid()) {
                return false;
            }
            *script << OP_XNA_ASSET << CScript::EncodeOP_N(id.version) << ToByteVector(id.commitment);
            return true;
        }
    };
} // namespace

CScript GetScriptForDestination(const CTxDestination& dest)
{
    CScript script;

    boost::apply_visitor(CScriptVisitor(&script), dest);
    return script;
}

CScript GetScriptForNullAssetDataDestination(const CTxDestination &dest)
{
    CScript script;

    boost::apply_visitor(CNullAssetScriptVisitor(&script), dest);
    return script;
}

CScript GetScriptForRawPubKey(const CPubKey& pubKey)
{
    return CScript() << std::vector<unsigned char>(pubKey.begin(), pubKey.end()) << OP_CHECKSIG;
}

CScript GetScriptForMultisig(int nRequired, const std::vector<CPubKey>& keys)
{
    CScript script;

    script << CScript::EncodeOP_N(nRequired);
    for (const CPubKey& key : keys)
        script << ToByteVector(key);
    script << CScript::EncodeOP_N(keys.size()) << OP_CHECKMULTISIG;
    return script;
}

CScript GetScriptForWitness(const CScript& redeemscript)
{
    CScript ret;

    txnouttype typ;
    std::vector<std::vector<unsigned char> > vSolutions;
    if (Solver(redeemscript, typ, vSolutions)) {
        if (typ == TX_PUBKEY) {
            unsigned char h160[20];
            CHash160().Write(&vSolutions[0][0], vSolutions[0].size()).Finalize(h160);
            ret << OP_0 << std::vector<unsigned char>(&h160[0], &h160[20]);
            return ret;
        } else if (typ == TX_PUBKEYHASH) {
           ret << OP_0 << vSolutions[0];
           return ret;
        }
    }
    uint256 hash;
    CSHA256().Write(&redeemscript[0], redeemscript.size()).Finalize(hash.begin());
    ret << OP_0 << ToByteVector(hash);
    return ret;
}

bool IsValidDestination(const CTxDestination& dest) {
    return dest.which() != 0;
}
