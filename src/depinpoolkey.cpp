// Copyright (c) 2026 The Neurai developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "depinpoolkey.h"
#include "depinrpc.h"

#include "base58.h"
#include "crypto/sha256.h"
#include "depinchallenge.h" // message-magic signing/verification helpers
#include "depinecies.h"
#include "rpc/protocol.h"
#include "streams.h"
#include "sync.h"
#include "tinyformat.h"
#include "utilstrencodings.h"
#include "version.h"
#include "validation.h"

#include <atomic>
#include <map>

namespace {

std::atomic<int> g_depinMode{static_cast<int>(DepinMode::CLASSIC)};
CCriticalSection cs_depinPoolKey;
bool g_havePoolKey = false;
CKey g_poolKey;
CPubKey g_poolPubKey;
std::string g_poolKeyWallet;
// PQ mode
std::string g_poolAddress;
uint32_t g_poolSlot = 0;
std::string g_poolPath;
std::vector<unsigned char> g_transportKey;
SecureVector g_transportSecret;
uint256 g_transportKeyId;

std::string Sha256Hex(const std::string& data)
{
    unsigned char digest[CSHA256::OUTPUT_SIZE];
    CSHA256().Write(reinterpret_cast<const unsigned char*>(data.data()), data.size()).Finalize(digest);
    return HexStr(digest, digest + CSHA256::OUTPUT_SIZE);
}

} // namespace

void SetDepinMode(DepinMode mode)
{
    g_depinMode = static_cast<int>(mode);
}

DepinMode GetDepinMode()
{
    return static_cast<DepinMode>(g_depinMode.load());
}

bool IsDepinPQMode()
{
    return GetDepinMode() == DepinMode::PQ;
}

std::string DepinModeName(DepinMode mode)
{
    return mode == DepinMode::PQ ? "pq" : "classic";
}

bool ParseDepinMode(const std::string& name, DepinMode& mode)
{
    if (name == "classic") { mode = DepinMode::CLASSIC; return true; }
    if (name == "pq") { mode = DepinMode::PQ; return true; }
    return false;
}

int DepinActiveProtocol()
{
    return IsDepinPQMode() ? DEPIN_RPC_PROTOCOL_VERSION_PQ : DEPIN_RPC_PROTOCOL_VERSION;
}

void SetDepinPoolIdentityPQ(const CKey& signingKey, const std::string& address, uint32_t slot,
                            const std::vector<unsigned char>& kemPublicKey, const SecureVector& kemSecretKey,
                            const std::string& walletName, const std::string& path)
{
    LOCK(cs_main);
    {
        LOCK(cs_depinPoolKey);
        g_poolKey = signingKey;
        g_poolPubKey = signingKey.GetPubKey();
        g_poolKeyWallet = walletName;
        g_poolAddress = address;
        g_poolSlot = slot;
        g_poolPath = path;
        g_transportKey = kemPublicKey;
        g_transportSecret = kemSecretKey;
        CSHA256().Write(kemPublicKey.data(), kemPublicKey.size()).Finalize(g_transportKeyId.begin());
        g_havePoolKey = signingKey.IsValid() && !address.empty() && !kemPublicKey.empty() && !kemSecretKey.empty();
    }
    ResetDepinRpcInstance();
}

bool GetDepinPoolAddress(std::string& address)
{
    LOCK(cs_depinPoolKey);
    if (!g_havePoolKey) return false;
    address = g_poolAddress.empty() ? EncodeDestination(g_poolPubKey.GetID()) : g_poolAddress;
    return true;
}

bool GetDepinPoolTransportKey(std::vector<unsigned char>& ek, uint256& keyId)
{
    LOCK(cs_depinPoolKey);
    if (!g_havePoolKey || g_transportKey.empty()) return false;
    ek = g_transportKey;
    keyId = g_transportKeyId;
    return true;
}

bool GetDepinPoolTransportSecret(SecureVector& dk)
{
    LOCK(cs_depinPoolKey);
    if (!g_havePoolKey || g_transportSecret.empty()) return false;
    dk = g_transportSecret;
    return true;
}

uint32_t GetDepinPoolSlot()
{
    LOCK(cs_depinPoolKey);
    return g_poolSlot;
}

std::string GetDepinPoolPath()
{
    LOCK(cs_depinPoolKey);
    return g_poolPath;
}

void SetDepinPoolKey(const CKey& key, const std::string& walletName)
{
    LOCK(cs_main);
    {
        LOCK(cs_depinPoolKey);
        g_poolKey = key;
        g_poolPubKey = key.GetPubKey();
        g_poolKeyWallet = walletName;
        g_havePoolKey = key.IsValid();
    }
    ResetDepinRpcInstance();
}

void ClearDepinPoolKey()
{
    LOCK(cs_main);
    {
        LOCK(cs_depinPoolKey);
        g_havePoolKey = false;
        g_poolKey = CKey();
        g_poolPubKey = CPubKey();
        g_poolKeyWallet.clear();
        g_poolAddress.clear();
        g_poolSlot = 0;
        g_poolPath.clear();
        g_transportKey.clear();
        g_transportSecret.clear();
        g_transportKeyId.SetNull();
    }
    ResetDepinRpcInstance();
}


bool HaveDepinPoolKey()
{
    LOCK(cs_depinPoolKey);
    return g_havePoolKey;
}

bool GetDepinPoolKey(CKey& key, CPubKey& pubkey)
{
    LOCK(cs_depinPoolKey);
    if (!g_havePoolKey) return false;
    key = g_poolKey;
    pubkey = g_poolPubKey;
    return true;
}

std::string GetDepinPoolKeyWalletName()
{
    LOCK(cs_depinPoolKey);
    return g_poolKeyWallet;
}

std::string DepinResponsePreimage(const std::string& method, const std::string& token,
                                  const std::string& address, const std::string& nonce,
                                  const std::string& body)
{
    return strprintf("DEPIN-RESP|%s|%s|%s|%s|%s", method, token, address, nonce, Sha256Hex(body));
}

bool SignDepinResponse(const std::string& method, const std::string& token,
                       const std::string& address, const std::string& nonce,
                       const std::string& body, std::string& signatureOut, std::string& error)
{
    CKey key;
    CPubKey pubkey;
    if (!GetDepinPoolKey(key, pubkey)) {
        error = "DePIN pool key not loaded";
        return false;
    }
    return SignDepinChallengePreimage(key, DepinResponsePreimage(method, token, address, nonce, body),
                                      signatureOut, error);
}

bool VerifyDepinResponseSignature(const CPubKey& poolPubKey, const std::string& method,
                                  const std::string& token, const std::string& address,
                                  const std::string& nonce, const std::string& body,
                                  const std::string& signatureBase64, std::string& error)
{
    if (!poolPubKey.IsFullyValid()) {
        error = "Invalid pool public key";
        return false;
    }
    return VerifyDepinChallengeSignature(EncodeDestination(poolPubKey.GetID()), signatureBase64,
                                         DepinResponsePreimage(method, token, address, nonce, body),
                                         error);
}

UniValue FinishDepinResponse(const UniValue& result, const std::string& method,
                             const std::string& token, const std::string& address,
                             const std::string& nonce, const CPubKey* clientPubKey)
{
    if (!HaveDepinPoolKey()) {
        throw JSONRPCError(RPC_MISC_ERROR,
                           "DePIN pool key not loaded: the service is not available on this node");
    }

    UniValue out(UniValue::VOBJ);
    std::string body;

    if (clientPubKey != nullptr) {
        if (!clientPubKey->IsFullyValid()) {
            throw JSONRPCError(RPC_INTERNAL_ERROR, "Invalid client public key for response encryption");
        }
        std::map<std::string, CPubKey> recipients;
        recipients[address.empty() ? EncodeDestination(clientPubKey->GetID()) : address] = *clientPubKey;

        CECIESEncryptedMessage ecies;
        std::string error;
        const std::string plaintext = result.write();
        if (plaintext.size() > MAX_DEPIN_REPLY_PLAINTEXT)
            throw JSONRPCError(RPC_INVALID_PARAMETER, "DePIN response exceeds 4 MiB plaintext budget; use smaller pages");
        if (!ECIESEncryptMessage(plaintext, recipients, DepinTransportContext(DepinTransport::REPLY), ecies, error)) {
            throw JSONRPCError(RPC_INTERNAL_ERROR, strprintf("Failed to encrypt response: %s", error));
        }
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << ecies;
        body = HexStr(ss.begin(), ss.end());
        out.push_back(Pair("encrypted", body));
    } else {
        // Hex of the canonical JSON: the exact bytes the signature covers, so
        // the client hashes the string it received instead of re-serialising.
        const std::string json = result.write();
        if (json.size() > MAX_DEPIN_REPLY_PLAINTEXT)
            throw JSONRPCError(RPC_INVALID_PARAMETER, "DePIN response exceeds 4 MiB plaintext budget");
        body = HexStr(json.begin(), json.end());
        out.push_back(Pair("body", body));
    }

    std::string signature;
    std::string error;
    if (!SignDepinResponse(method, token, address, nonce, body, signature, error)) {
        throw JSONRPCError(RPC_INTERNAL_ERROR, strprintf("Failed to sign response: %s", error));
    }
    out.push_back(Pair("poolsig", signature));
    return out;
}

UniValue DepinPlainBody(const UniValue& response)
{
    if (!response.isObject() || !response.exists("body") || !response["body"].isStr()) {
        throw JSONRPCError(RPC_INTERNAL_ERROR, "Reply has no body");
    }
    const std::string hex = response["body"].get_str();
    if (!IsHex(hex)) {
        throw JSONRPCError(RPC_INTERNAL_ERROR, "Reply body is not hex");
    }
    const std::vector<unsigned char> bytes = ParseHex(hex);
    UniValue decoded;
    if (!decoded.read(std::string(bytes.begin(), bytes.end()))) {
        throw JSONRPCError(RPC_INTERNAL_ERROR, "Reply body is not JSON");
    }
    return decoded;
}
