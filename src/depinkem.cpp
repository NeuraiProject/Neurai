// Copyright (c) 2026 The Neurai developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "depinkem.h"

#include "base58.h"
#include "crypto/hkdf_sha512.h"
#include "crypto/mlkem.h"
#include "crypto/sha256.h"
#include "primitives/transaction.h"
#include "script/interpreter.h"
#include "script/standard.h"
#include "utilstrencodings.h"

#include <cstring>

namespace {
const char NKEM_MAGIC[4] = {'N', 'K', 'E', 'M'};

bool Fail(std::string* reason, const char* why)
{
    if (reason) *reason = why;
    return false;
}

/** The hash type is the last byte of the signature in every family. */
bool SignedWithSighashAll(const std::vector<unsigned char>& signature)
{
    return !signature.empty() && signature.back() == SIGHASH_ALL;
}
} // namespace

std::string DepinKemSuiteName(uint8_t suite)
{
    switch (suite) {
    case DEPIN_KEM_SUITE_ML_KEM_512: return "ML-KEM-512";
    case DEPIN_KEM_SUITE_ML_KEM_768: return "ML-KEM-768";
    case DEPIN_KEM_SUITE_ML_KEM_1024: return "ML-KEM-1024";
    }
    return "";
}

bool DepinReceiveKemSeed(const unsigned char* bip39Seed, size_t seedSize,
                         const std::vector<unsigned char>& network, const DepinRecipient& destination,
                         SecureVector& kemSeed, uint8_t suite)
{
    const std::string name = DepinKemSuiteName(suite);
    if (!bip39Seed || !seedSize || network.size() != 32 || name.empty()) return false;
    const std::string salt = "Neurai/DePIN/" + name + "/receive/v1";
    std::vector<unsigned char> info(network);
    const auto id = destination.Id();
    info.insert(info.end(), id.begin(), id.end());
    SecureVector out(64);
    if (!HKDF_SHA512(bip39Seed, seedSize, reinterpret_cast<const unsigned char*>(salt.data()), salt.size(),
                     info.data(), info.size(), out.data(), out.size()))
        return false;
    kemSeed.swap(out);
    return true;
}

bool DepinDeriveReceiveKeys(const unsigned char* bip39Seed, size_t seedSize,
                            const std::vector<unsigned char>& network, const DepinRecipient& destination,
                            std::vector<unsigned char>& ek, SecureVector& dk)
{
    SecureVector seed;
    return DepinReceiveKemSeed(bip39Seed, seedSize, network, destination, seed, DEPIN_KEM_SUITE) &&
           mlkem768::KeyPairFromSeed(seed.data(), ek, dk);
}

uint256 DepinKemKeyId(const std::vector<unsigned char>& ek)
{
    uint256 id;
    CSHA256().Write(ek.data(), ek.size()).Finalize(id.begin());
    return id;
}

std::string DepinKemKeyIdHex(const std::vector<unsigned char>& ek)
{
    const uint256 id = DepinKemKeyId(ek);
    return HexStr(id.begin(), id.end());
}

CScript BuildNkemScript(const std::vector<unsigned char>& ek, uint8_t suite)
{
    std::vector<unsigned char> push(NKEM_MAGIC, NKEM_MAGIC + 4);
    push.push_back(DEPIN_NKEM_VERSION);
    push.push_back(suite);
    push.insert(push.end(), ek.begin(), ek.end());
    CScript script;
    script << OP_RETURN << push; // 1190 bytes: OP_PUSHDATA2
    return script;
}

bool ParseNkemScript(const CScript& script, std::vector<unsigned char>& ek)
{
    // Exact bytes: OP_RETURN OP_PUSHDATA2 LE16(1190) || NKEM || 01 || 02 || ek
    if (script.size() != DEPIN_NKEM_SCRIPT_SIZE || script[0] != OP_RETURN || script[1] != OP_PUSHDATA2 ||
        script[2] != (DEPIN_NKEM_PUSH_SIZE & 0xff) || script[3] != (DEPIN_NKEM_PUSH_SIZE >> 8))
        return false;
    const unsigned char* push = script.data() + 4;
    if (memcmp(push, NKEM_MAGIC, 4) != 0 || push[4] != DEPIN_NKEM_VERSION || push[5] != DEPIN_KEM_SUITE)
        return false;
    std::vector<unsigned char> key(push + DEPIN_NKEM_HEADER_SIZE, push + DEPIN_NKEM_PUSH_SIZE);
    if (!mlkem768::CheckPublicKey(key)) return false;
    ek.swap(key);
    return true;
}

bool HasNkemOutput(const CTransaction& tx)
{
    for (const auto& out : tx.vout) {
        const CScript& script = out.scriptPubKey;
        if (script.size() == DEPIN_NKEM_SCRIPT_SIZE && script[0] == OP_RETURN &&
            memcmp(script.data() + 4, NKEM_MAGIC, 4) == 0)
            return true;
    }
    return false;
}

bool CheckNkemRegistration(const CTransaction& tx, const CTxOut& spent, DepinRecipient& owner,
                           std::vector<unsigned char>& ek, std::string* reason)
{
    if (tx.IsCoinBase()) return Fail(reason, "coinbase");
    if (tx.vin.size() != 1) return Fail(reason, "exactly one input required");
    if (tx.vout.size() != 2) return Fail(reason, "exactly two outputs required");

    // The input spends plain XNA of one of the three families: the script is
    // exactly the one of its destination, so it carries no asset
    CTxDestination dest;
    if (!ExtractDestination(spent.scriptPubKey, dest) || GetScriptForDestination(dest) != spent.scriptPubKey)
        return Fail(reason, "the input does not spend plain XNA of a supported address");
    DepinRecipient who;
    if (!DepinRecipient::FromDestination(dest, who, /*allowPQ=*/true))
        return Fail(reason, "the input does not spend a Legacy, strict PQ or strict ECDSA address");

    // Signed with exactly SIGHASH_ALL: the signature covers the data output
    const CTxIn& in = tx.vin[0];
    if (who.IsLegacy()) {
        CScript::const_iterator pc = in.scriptSig.begin();
        opcodetype opcode;
        std::vector<unsigned char> signature, pubkey;
        if (!in.scriptSig.GetOp(pc, opcode, signature) || opcode > OP_PUSHDATA4 ||
            !in.scriptSig.GetOp(pc, opcode, pubkey) || opcode > OP_PUSHDATA4 || pc != in.scriptSig.end() ||
            !in.scriptWitness.IsNull())
            return Fail(reason, "unexpected P2PKH unlocking data");
        if (!SignedWithSighashAll(signature)) return Fail(reason, "the signature is not SIGHASH_ALL");
    } else {
        const auto& stack = in.scriptWitness.stack;
        if (!in.scriptSig.empty() || stack.size() != 4) return Fail(reason, "unexpected strict witness");
        if (!SignedWithSighashAll(stack[1])) return Fail(reason, "the signature is not SIGHASH_ALL");
    }

    // Back to the same address, and the key in the exact template
    if (tx.vout[0].scriptPubKey != spent.scriptPubKey) return Fail(reason, "the first output does not return to the address");
    if (tx.vout[1].nValue != 0) return Fail(reason, "the data output carries value");
    std::vector<unsigned char> key;
    if (!ParseNkemScript(tx.vout[1].scriptPubKey, key)) return Fail(reason, "not an NKEM v1 script with a valid ML-KEM-768 key");
    owner = who;
    ek.swap(key);
    return true;
}
