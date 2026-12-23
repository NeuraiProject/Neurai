// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2016 The Bitcoin Core developers
// Copyright (c) 2017-2021 The Neurai developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "wallet/wallet.h"

#include "base58.h"
#include "checkpoints.h"
#include "chain.h"
#include "wallet/coincontrol.h"
#include "consensus/consensus.h"
#include "consensus/merkle.h"
#include "consensus/validation.h"
#include "hash.h"
#include "fs.h"
#include "init.h"
#include <init.h>  // For StartShutdown
#include "key.h"
#include "keystore.h"
#include "validation.h"
#include "net.h"
#include "policy/fees.h"
#include "policy/policy.h"
#include "primitives/block.h"
#include "primitives/transaction.h"
#include "script/script.h"
#include "script/sign.h"
#include "scheduler.h"
#include "timedata.h"
#include "txmempool.h"
#include "util.h"
#include "ui_interface.h"
#include "utilmoneystr.h"
#include "wallet/fees.h"
#include "wallet/bip39.h"
#include "wallet/unicode_nfkd.h"

#include <algorithm>
#include <assert.h>

#include <boost/algorithm/string/replace.hpp>
#include <boost/thread.hpp>
#include <random>
#include <tinyformat.h>

#include "assets/assets.h"
#ifdef ENABLE_SELDON
#include <wallet_history_impl.h>
#endif

std::vector<CWalletRef> vpwallets;
/** Transaction fee set by the user */
CFeeRate payTxFee(DEFAULT_TRANSACTION_FEE);
unsigned int nTxConfirmTarget = DEFAULT_TX_CONFIRM_TARGET;
bool bSpendZeroConfChange = DEFAULT_SPEND_ZEROCONF_CHANGE;

const char * DEFAULT_WALLET_DAT = "wallet.dat";
const uint32_t BIP32_HARDENED_KEY_LIMIT = 0x80000000;

std::string my_words;
std::string my_passphrase;
bool my_passphrase_legacy = false;
bool my_mnemonic_restore = false;
std::optional<WalletAddressType> my_address_type;

/**
 * Fees smaller than this (in satoshi) are considered zero fee (for transaction creation)
 * Override with -mintxfee
 */
CFeeRate CWallet::minTxFee = CFeeRate(DEFAULT_TRANSACTION_MINFEE);
/**
 * If fee estimation does not have enough data to provide estimates, use this fee instead.
 * Has no effect if not using fee estimation
 * Override with -fallbackfee
 */
CFeeRate CWallet::fallbackFee = CFeeRate(DEFAULT_FALLBACK_FEE);

CFeeRate CWallet::m_discard_rate = CFeeRate(DEFAULT_DISCARD_FEE);

const uint256 CMerkleTx::ABANDON_HASH(uint256S("0000000000000000000000000000000000000000000000000000000000000001"));

/** @defgroup mapWallet
 *
 * @{
 */

struct CompareValueOnly
{
    bool operator()(const CInputCoin& t1,
                    const CInputCoin& t2) const
    {
        return t1.txout.nValue < t2.txout.nValue;
    }
};

struct CompareAssetValueOnly
{
    bool operator()(const std::pair<CInputCoin, CAmount>& t1,
                    const std::pair<CInputCoin, CAmount>& t2) const
    {
        return t1.second < t2.second;
    }
};

std::string COutput::ToString() const
{
    return strprintf("COutput(%s, %d, %d) [%s]", tx->GetHash().ToString(), i, nDepth, FormatMoney(tx->tx->vout[i].nValue));
}

class CAffectedKeysVisitor : public boost::static_visitor<void> {
private:
    const CKeyStore &keystore;
    std::vector<CKeyID> &vKeys;

public:
    CAffectedKeysVisitor(const CKeyStore &keystoreIn, std::vector<CKeyID> &vKeysIn) : keystore(keystoreIn), vKeys(vKeysIn) {}

    void Process(const CScript &script) {
        txnouttype type;
        std::vector<CTxDestination> vDest;
        int nRequired;
        if (ExtractDestinations(script, type, vDest, nRequired)) {
            for (const CTxDestination &dest : vDest)
                boost::apply_visitor(*this, dest);
        }
    }

    void operator()(const CKeyID &keyId) {
        if (keystore.HaveKey(keyId))
            vKeys.push_back(keyId);
    }

    void operator()(const CScriptID &scriptId) {
        CScript script;
        if (keystore.GetCScript(scriptId, script))
            Process(script);
    }

    void operator()(const CNoDestination &none) {}

    void operator()(const WitnessV1AuthScript &authscript) {
        AuthScriptSpendData spendData;
        if (keystore.GetAuthScriptSpendData(uint256(authscript), spendData) &&
            keystore.HaveKey(spendData.key_id)) {
            vKeys.push_back(spendData.key_id);
        }
    }

    void operator()(const WitnessStrictAuthScript &strict) {
        AuthScriptSpendData spendData;
        if (keystore.GetAuthScriptSpendData(strict.version, strict.commitment, spendData) &&
            keystore.HaveKey(spendData.key_id)) {
            vKeys.push_back(spendData.key_id);
        }
    }
};

const CWalletTx* CWallet::GetWalletTx(const uint256& hash) const
{
    LOCK(cs_wallet);
    std::map<uint256, CWalletTx>::const_iterator it = mapWallet.find(hash);
    if (it == mapWallet.end())
        return nullptr;
    return &(it->second);
}

// ---- CXpqpub ---------------------------------------------------------------

std::vector<unsigned char> CXpqpub::Serialize() const
{
    // Header: version(4) + depth(1) + fingerprint(4) + chain(4) + offset(4) + count(4) + merkle_root(32)
    // = 53 bytes, then count × 1313 bytes pubkeys
    std::vector<unsigned char> out;
    out.reserve(53 + (size_t)count * 1313);

    auto push32le = [&](uint32_t v) {
        out.push_back(v & 0xFF); out.push_back((v >> 8) & 0xFF);
        out.push_back((v >> 16) & 0xFF); out.push_back((v >> 24) & 0xFF);
    };
    push32le(version);
    out.push_back(depth);
    out.insert(out.end(), fingerprint, fingerprint + 4);
    push32le(chain);
    push32le(offset);
    push32le(count);
    out.insert(out.end(), merkle_root.begin(), merkle_root.end());

    for (const CPubKey& pk : pubkeys)
        out.insert(out.end(), pk.begin(), pk.end());
    return out;
}

bool CXpqpub::Deserialize(const std::vector<unsigned char>& data)
{
    if (data.size() < 53) return false;
    size_t pos = 0;
    auto read32le = [&]() -> uint32_t {
        uint32_t v = data[pos] | ((uint32_t)data[pos+1] << 8) |
                     ((uint32_t)data[pos+2] << 16) | ((uint32_t)data[pos+3] << 24);
        pos += 4; return v;
    };
    version = read32le();
    depth   = data[pos++];
    memcpy(fingerprint, data.data() + pos, 4); pos += 4;
    chain   = read32le();
    offset  = read32le();
    count   = read32le();
    memcpy(merkle_root.begin(), data.data() + pos, 32); pos += 32;

    if (data.size() != 53 + (size_t)count * 1313) return false;
    pubkeys.clear();
    pubkeys.reserve(count);
    for (uint32_t i = 0; i < count; ++i) {
        CPubKey pk;
        pk.Set(data.begin() + pos, data.begin() + pos + 1313);
        if (!pk.IsValid() || !pk.IsPQ()) return false;
        pubkeys.push_back(pk);
        pos += 1313;
    }
    return true;
}

bool CXpqpub::VerifyPubKey(uint32_t i, const CPubKey& pk) const
{
    if (i < offset || i >= offset + count) return false;
    uint32_t idx = i - offset;
    if (idx >= pubkeys.size()) return false;
    if (!(pk == pubkeys[idx])) return false;

    // Verify Merkle inclusion: leaf = SHA256d(serialized_pubkey)
    uint256 leaf;
    {
        std::vector<unsigned char> pkdata(pk.begin(), pk.end());
        leaf = Hash(pkdata.begin(), pkdata.end());
    }
    // Recompute root from all leaves and compare
    std::vector<uint256> leaves;
    leaves.reserve(count);
    for (const CPubKey& p : pubkeys) {
        std::vector<unsigned char> pdata(p.begin(), p.end());
        leaves.push_back(Hash(pdata.begin(), pdata.end()));
    }
    uint256 root = ComputeMerkleRoot(leaves);
    return root == merkle_root;
}

CXpqpub CWallet::GenerateXpqpub(uint32_t chain, uint32_t count, uint32_t offset)
{
    AssertLockHeld(cs_wallet);

    if (chain != 0 && chain != 1)
        throw std::runtime_error(std::string(__func__) + ": chain must be 0 (external) or 1 (change)");
    // Indices are OR-ed with the hardened bit below: past 2^31 they would
    // alias low indices (the OR is idempotent), and offset + count could wrap
    // uint32_t. Check in 64-bit arithmetic to avoid wrapping in the check.
    if ((uint64_t)offset + (uint64_t)count > 0x80000000ULL)
        throw std::runtime_error(std::string(__func__) + ": offset + count exceeds the hardened index space");

    const uint32_t PQ_PURPOSE   = 100;
    const uint32_t PQ_COIN_TYPE = (GetParams().NetworkIDString() == "main") ? 1900 : 1;
    const uint32_t nAccountIndex = 0;

    CExtKeyPQ masterKey = GetMasterExtKeyPQ();

    CExtKeyPQ purposeKey, coinTypeKey, accountKey, chainKey, leafKey;
    if (!masterKey.Derive(purposeKey,   PQ_PURPOSE    | BIP32_HARDENED_KEY_LIMIT) ||
        !purposeKey.Derive(coinTypeKey, PQ_COIN_TYPE  | BIP32_HARDENED_KEY_LIMIT) ||
        !coinTypeKey.Derive(accountKey, nAccountIndex | BIP32_HARDENED_KEY_LIMIT) ||
        !accountKey.Derive(chainKey,    chain         | BIP32_HARDENED_KEY_LIMIT))
        throw std::runtime_error(std::string(__func__) + ": PQ key derivation failed");

    CXpqpub result;
    result.depth  = accountKey.nDepth + 1;
    memcpy(result.fingerprint, chainKey.vchFingerprint, 4);
    result.chain  = chain;
    result.offset = offset;
    result.count  = count;

    result.pubkeys.reserve(count);
    std::vector<uint256> leaves;
    leaves.reserve(count);

    for (uint32_t i = offset; i < offset + count; ++i) {
        if (!chainKey.Derive(leafKey, i | BIP32_HARDENED_KEY_LIMIT))
            throw std::runtime_error(std::string(__func__) + ": PQ key derivation failed");
        CPubKey pk = leafKey.GetPubKey();
        result.pubkeys.push_back(pk);
        std::vector<unsigned char> pkdata(pk.begin(), pk.end());
        leaves.push_back(Hash(pkdata.begin(), pkdata.end()));
    }

    result.merkle_root = ComputeMerkleRoot(leaves);
    return result;
}

CExtKeyPQ CWallet::GetMasterExtKeyPQ() const
{
    if (IsLocked())
        throw std::runtime_error(std::string(__func__) + ": PQ key derivation requires an unlocked wallet");
    // PQ keys derive exclusively from the BIP44 (BIP39) seed, which is 64
    // bytes. An empty seed would make SetSeed() HMAC an empty message under a
    // fixed public key, producing the SAME master key for every wallet; a
    // short seed is likewise a corrupt state. Fail closed on both.
    if (g_vchSeed.size() < 32)
        throw std::runtime_error(std::string(__func__) +
            ": PQ key derivation requires the BIP44 seed, but none (or a truncated one) is loaded "
            "(non-BIP44 wallet, or encrypted seed not yet decrypted)");
    CExtKeyPQ master;
    master.SetSeed(g_vchSeed.data(), g_vchSeed.size());
    return master;
}

CPubKey CWallet::GenerateNewKeyPQ(CWalletDB& walletdb, bool internal)
{
    AssertLockHeld(cs_wallet);

    int64_t nCreationTime = GetTime();
    CKeyMetadata metadata(nCreationTime);

    // Native PQ-HD derivation (NIP-022): m_pq/purpose'/coin_type'/account'/chain'/index'
    // All levels hardened — no EC-bridge, no secp256k1 in the derivation path.
    const uint32_t PQ_PURPOSE   = 100;
    const uint32_t PQ_COIN_TYPE = (GetParams().NetworkIDString() == "main") ? 1900 : 1;
    const uint32_t nAccountIndex = 0;
    const uint32_t nChain = internal ? 1 : 0;
    uint32_t& nChildIndex = internal ? hdChain.nInternalChainCounter : hdChain.nExternalChainCounter;

    CExtKeyPQ masterKey = GetMasterExtKeyPQ();

    CExtKeyPQ purposeKey, coinTypeKey, accountKey, chainKey, leafKey;
    if (!masterKey.Derive(purposeKey,   PQ_PURPOSE    | BIP32_HARDENED_KEY_LIMIT) ||
        !purposeKey.Derive(coinTypeKey, PQ_COIN_TYPE  | BIP32_HARDENED_KEY_LIMIT) ||
        !coinTypeKey.Derive(accountKey, nAccountIndex | BIP32_HARDENED_KEY_LIMIT) ||
        !accountKey.Derive(chainKey,    nChain        | BIP32_HARDENED_KEY_LIMIT) ||
        !chainKey.Derive(leafKey,       nChildIndex   | BIP32_HARDENED_KEY_LIMIT))
        throw std::runtime_error(std::string(__func__) + ": PQ key derivation failed");
    nChildIndex++;

    CKey secret = leafKey.GetKey();

    metadata.hdKeypath = strprintf("m_pq/%d'/%d'/%d'/%d'/%d'",
                                    PQ_PURPOSE,
                                    PQ_COIN_TYPE,
                                    nAccountIndex,
                                    nChain,
                                    nChildIndex - 1);
    metadata.hd_seed_id = hdChain.seed_id;

    if (!walletdb.WriteHDChain(hdChain))
        throw std::runtime_error(std::string(__func__) + ": Writing HD chain model failed");

    CPubKey pubkey = secret.GetPubKey();
    assert(secret.VerifyPubKey(pubkey));

    mapKeyMetadata[pubkey.GetID()] = metadata;
    UpdateTimeFirstKey(nCreationTime);

    if (!AddKeyPubKeyWithDB(walletdb, secret, pubkey))
        throw std::runtime_error(std::string(__func__) + ": AddKey failed");

    // A PQ key is a wallet key through its strict v2 form only; generic
    // AuthScript v1 is a contract family the wallet never manages.
    if (!RegisterStrictAuthScriptForKey(pubkey))
        throw std::runtime_error(std::string(__func__) + ": AddAuthScriptSpendData failed");

    return pubkey;
}

CPubKey CWallet::GenerateNewKey(CWalletDB &walletdb, bool internal)
{
    AssertLockHeld(cs_wallet); // mapKeyMetadata
    bool fCompressed = CanSupportFeature(FEATURE_COMPRPUBKEY); // default to compressed public keys if we want 0.6.0 wallets

    // PQ wallets generate keys via a separate derivation path while still honoring internal/external selection.
    if (IsPQEnabled()) {
        return GenerateNewKeyPQ(walletdb, internal);
    }

    CKey secret;

    // Create new metadata
    int64_t nCreationTime = GetTime();
    CKeyMetadata metadata(nCreationTime);

    // use HD key derivation if HD was enabled during wallet creation
    if (IsHDEnabled()) {
        DeriveNewChildKey(walletdb, metadata, secret, (CanSupportFeature(FEATURE_HD_SPLIT) ? internal : false));
    } else {
        secret.MakeNewKey(fCompressed);
    }

    // Compressed public keys were introduced in version 0.6.0
    if (fCompressed) {
        SetMinVersion(FEATURE_COMPRPUBKEY);
    }

    CPubKey pubkey = secret.GetPubKey();
    assert(secret.VerifyPubKey(pubkey));

    mapKeyMetadata[pubkey.GetID()] = metadata;
    UpdateTimeFirstKey(nCreationTime);

    if (!AddKeyPubKeyWithDB(walletdb, secret, pubkey)) {
        throw std::runtime_error(std::string(__func__) + ": AddKey failed");
    }
    return pubkey;
}

void CWallet::DeriveNewChildKey(CWalletDB &walletdb, CKeyMetadata& metadata, CKey& secret, bool internal)
{
    // for now we use a fixed keypath scheme of m/0'/0'/k
    CExtKey masterKey;             //hd master key

    CExtKey purposeKey;             //key at m/purpose'
    CExtKey coinTypeKey;            //key at m/purpose'/coin_type'

    CExtKey accountKey;            //key at m/0'
    CExtKey chainChildKey;         //key at m/0'/0' (external) or m/0'/1' (internal)
    CExtKey childKey;              //key at m/0'/0'/<n>'


    uint32_t nAccountIndex = 0; // TODO add HDAccounts management

    // try to get the seed
    if (!hdChain.IsBip44()) {
        CKey seed;                     //seed (256bit)
        if (!GetKey(hdChain.seed_id, seed))
            throw std::runtime_error(std::string(__func__) + ": seed not found");
        masterKey.SetSeed(seed.begin(), seed.size());
    } else {
        masterKey.SetSeed(g_vchSeed.data(), g_vchSeed.size());
    }

    // Select which chain we are using depending on if this is a change address or not
    uint32_t& nChildIndex = internal ? hdChain.nInternalChainCounter : hdChain.nExternalChainCounter;

    do {

			if(hdChain.IsBip44())
			{
				// Use BIP44 keypath scheme i.e. m / purpose' / coin_type' / account' / change / address_index

				// derive m/purpose'
				masterKey.Derive(purposeKey, 44 | BIP32_HARDENED_KEY_LIMIT);
				// derive m/purpose'/coin_type'
				purposeKey.Derive(coinTypeKey, GetParams().ExtCoinType() | BIP32_HARDENED_KEY_LIMIT);
				// derive m/purpose'/coin_type'/account'
				coinTypeKey.Derive(accountKey, nAccountIndex | BIP32_HARDENED_KEY_LIMIT);
				// derive m/purpose'/coin_type'/account'/change
				accountKey.Derive(chainChildKey, internal ? 1 : 0);
				// derive m/purpose'/coin_type'/account'/change/address_index
				chainChildKey.Derive(childKey, nChildIndex);
			}
			else
			{
				// Use BIP32 keypath scheme i.e. m / account' / change' / address_index'

				// derive m/account'
				masterKey.Derive(accountKey, nAccountIndex | BIP32_HARDENED_KEY_LIMIT);
				// derive m/account'/change
				accountKey.Derive(chainChildKey, BIP32_HARDENED_KEY_LIMIT + (internal ? 1 : 0));
				// derive m/account'/change/address_index
				chainChildKey.Derive(childKey, BIP32_HARDENED_KEY_LIMIT |  nChildIndex);
			}

        // increment childkey index
        nChildIndex++;
    } while (HaveKey(childKey.key.GetPubKey().GetID()));

    secret = childKey.key;

    if(hdChain.IsBip44())
        metadata.hdKeypath = strprintf("m/44'/%d'/%d'/%d/%d", GetParams().ExtCoinType(), nAccountIndex, internal, nChildIndex - 1);
    else
        metadata.hdKeypath = strprintf("m/%d'/%d'/%d'", nAccountIndex, internal, nChildIndex - 1);

    metadata.hd_seed_id = hdChain.seed_id;

    // update the chain model in the database
    if (!walletdb.WriteHDChain(hdChain))
        throw std::runtime_error(std::string(__func__) + ": Writing HD chain model failed");

}

bool CWallet::AddKeyPubKeyWithDB(CWalletDB &walletdb, const CKey& secret, const CPubKey &pubkey)
{
    AssertLockHeld(cs_wallet); // mapKeyMetadata

    // CCryptoKeyStore has no concept of wallet databases, but calls AddCryptedKey
    // which is overridden below.  To avoid flushes, the database handle is
    // tunneled through to it.
    bool needsDB = !pwalletdbEncryption;
    if (needsDB) {
        pwalletdbEncryption = &walletdb;
    }
    if (!CCryptoKeyStore::AddKeyPubKey(secret, pubkey)) {
        if (needsDB) pwalletdbEncryption = nullptr;
        return false;
    }
    if (needsDB) pwalletdbEncryption = nullptr;

    // check if we need to remove from watch-only
    CScript script;
    script = GetScriptForDestination(pubkey.GetID());
    if (HaveWatchOnly(script)) {
        RemoveWatchOnly(script);
    }
    script = GetScriptForRawPubKey(pubkey);
    if (HaveWatchOnly(script)) {
        RemoveWatchOnly(script);
    }

    // A PQ key is a wallet key through its strict v2 destination (generic
    // AuthScript v1 is for contracts). Register it as soon as the key exists
    // (generation, keypool refill after a mnemonic restore, imports), so a
    // rescan discovers strict payments without the user re-requesting addresses.
    if (pubkey.IsPQ()) {
        RegisterStrictAuthScriptForKey(pubkey);
    }

    if (!IsCrypted()) {
        if (IsSilentPaymentKey(pubkey.GetID())) {
            return walletdb.WriteSilentPaymentKey(pubkey, secret.GetPrivKey(), mapKeyMetadata[pubkey.GetID()]);
        }
        return walletdb.WriteKey(pubkey,
                                                 secret.GetPrivKey(),
                                                 mapKeyMetadata[pubkey.GetID()]);
    }
    return true;
}

bool CWallet::AddKeyPubKey(const CKey& secret, const CPubKey &pubkey)
{
    CWalletDB walletdb(*dbw);
    return CWallet::AddKeyPubKeyWithDB(walletdb, secret, pubkey);
}

bool CWallet::AddCryptedKey(const CPubKey &vchPubKey,
                            const std::vector<unsigned char> &vchCryptedSecret)
{
    if (!CCryptoKeyStore::AddCryptedKey(vchPubKey, vchCryptedSecret))
        return false;
    {
        LOCK(cs_wallet);
        // Also reached for every key when the wallet gets encrypted: a
        // received silent payment key keeps its own record type.
        const CKeyID keyID = vchPubKey.GetID();
        auto write = [&](CWalletDB& walletdb) {
            return IsSilentPaymentKey(keyID) ?
                walletdb.WriteSilentPaymentCryptedKey(vchPubKey, vchCryptedSecret, mapKeyMetadata[keyID]) :
                walletdb.WriteCryptedKey(vchPubKey, vchCryptedSecret, mapKeyMetadata[keyID]);
        };
        if (pwalletdbEncryption)
            return write(*pwalletdbEncryption);
        CWalletDB walletdb(*dbw);
        return write(walletdb);
    }
}

bool CWallet::LoadKeyMetadata(const CTxDestination& keyID, const CKeyMetadata &meta)
{
    AssertLockHeld(cs_wallet); // mapKeyMetadata
    UpdateTimeFirstKey(meta.nCreateTime);
    mapKeyMetadata[keyID] = meta;
    return true;
}

bool CWallet::LoadCryptedKey(const CPubKey &vchPubKey, const std::vector<unsigned char> &vchCryptedSecret)
{
    return CCryptoKeyStore::AddCryptedKey(vchPubKey, vchCryptedSecret);
}

bool CWallet::LoadCryptedWords(const uint256& hash, const std::vector<unsigned char> &vchCryptedWords)
{
    return CCryptoKeyStore::AddCryptedWords(hash, vchCryptedWords);
}

bool CWallet::LoadCryptedPassphrase(const std::vector<unsigned char> &vchCryptedPassphrase)
{
    return CCryptoKeyStore::AddCryptedPassphrase(vchCryptedPassphrase);
}

bool CWallet::LoadCryptedVchSeed(const std::vector<unsigned char> &vchCryptedVchSeed)
{
    return CCryptoKeyStore::AddCryptedVchSeed(vchCryptedVchSeed);
}

bool CWallet::LoadWords(const uint256& hash, const std::vector<unsigned char> &vchWords)
{
    return CCryptoKeyStore::AddWords(hash, vchWords);
}

bool CWallet::LoadPassphrase(const std::vector<unsigned char> &vchPassphrase)
{
    return CCryptoKeyStore::AddPassphrase(vchPassphrase);
}

bool CWallet::LoadVchSeed(const std::vector<unsigned char> &vchSeed)
{
    return CCryptoKeyStore::AddVchSeed(vchSeed);
}

void CWallet::GetBip39Data(uint256& hash, SecureVector& vchWords, SecureVector& vchPassphrase, SecureVector& vchSeed)
{
    CCryptoKeyStore::GetBip39Data(hash, vchWords, vchPassphrase, vchSeed);
}

/**
 * Update wallet first key creation time. This should be called whenever keys
 * are added to the wallet, with the oldest key creation time.
 */
void CWallet::UpdateTimeFirstKey(int64_t nCreateTime)
{
    AssertLockHeld(cs_wallet);
    if (nCreateTime <= 1) {
        // Cannot determine birthday information, so set the wallet birthday to
        // the beginning of time.
        nTimeFirstKey = 1;
    } else if (!nTimeFirstKey || nCreateTime < nTimeFirstKey) {
        nTimeFirstKey = nCreateTime;
    }
}

bool CWallet::AddCScript(const CScript& redeemScript)
{
    if (!CCryptoKeyStore::AddCScript(redeemScript))
        return false;
    return CWalletDB(*dbw).WriteCScript(Hash160(redeemScript), redeemScript);
}

bool CWallet::LoadCScript(const CScript& redeemScript)
{
    /* A sanity check was added in pull #3843 to avoid adding redeemScripts
     * that never can be redeemed. However, old wallets may still contain
     * these. Do not add them to the wallet and warn.
     *
     * NIP-019: cap raised to MAX_PQ_SCRIPT_ELEMENT_SIZE. Without this, any
     * redeemScript persisted via NIP-019's raised AddCScript cap would be
     * silently dropped from the live keystore on restart. */
    if (redeemScript.size() > MAX_PQ_SCRIPT_ELEMENT_SIZE)
    {
        std::string strAddr = EncodeDestination(CScriptID(redeemScript));
        LogPrintf("%s: Warning: This wallet contains a redeemScript of size %i which exceeds maximum size %i thus can never be redeemed. Do not use address %s.\n",
            __func__, redeemScript.size(), MAX_PQ_SCRIPT_ELEMENT_SIZE, strAddr);
        return true;
    }

    return CCryptoKeyStore::AddCScript(redeemScript);
}

bool CWallet::AddAuthScriptSpendData(const uint256& commitment, const AuthScriptSpendData& spendData)
{
    // Generic AuthScript v1 is a contract family the wallet never manages.
    return false;
}

bool CWallet::LoadAuthScriptSpendData(const uint256& commitment, const AuthScriptSpendData& spendData)
{
    return false; // see AddAuthScriptSpendData(commitment, ...)
}

bool CWallet::AddAuthScriptSpendData(uint8_t witnessVersion, const uint256& commitment, const AuthScriptSpendData& spendData)
{
    if (witnessVersion == 1)
        return false; // generic AuthScript v1: never managed by the wallet
    if (!CCryptoKeyStore::AddAuthScriptSpendData(witnessVersion, commitment, spendData)) {
        return false;
    }
    return CWalletDB(*dbw, "r+", false).WriteAuthScriptSpendData(witnessVersion, commitment, spendData);
}

bool CWallet::LoadAuthScriptSpendData(uint8_t witnessVersion, const uint256& commitment, const AuthScriptSpendData& spendData)
{
    return CCryptoKeyStore::AddAuthScriptSpendData(witnessVersion, commitment, spendData);
}

bool CWallet::AddWatchOnly(const CScript& dest)
{
    if (!CCryptoKeyStore::AddWatchOnly(dest))
        return false;
    const CKeyMetadata& meta = mapKeyMetadata[CScriptID(dest)];
    UpdateTimeFirstKey(meta.nCreateTime);
    NotifyWatchonlyChanged(true);
    return CWalletDB(*dbw).WriteWatchOnly(dest, meta);
}

bool CWallet::AddWatchOnly(const CScript& dest, int64_t nCreateTime)
{
    mapKeyMetadata[CScriptID(dest)].nCreateTime = nCreateTime;
    return AddWatchOnly(dest);
}

bool CWallet::RemoveWatchOnly(const CScript &dest)
{
    AssertLockHeld(cs_wallet);
    if (!CCryptoKeyStore::RemoveWatchOnly(dest))
        return false;
    if (!HaveWatchOnly())
        NotifyWatchonlyChanged(false);
    if (!CWalletDB(*dbw).EraseWatchOnly(dest))
        return false;

    return true;
}

bool CWallet::LoadWatchOnly(const CScript &dest)
{
    return CCryptoKeyStore::AddWatchOnly(dest);
}

bool CWallet::Lock()
{
    LOCK(cs_wallet);
    // Do not erase an unencrypted wallet if the keystore cannot lock it.
    if (!SetCrypted()) return false;
    hdChain.ClearSensitiveData();
    silentPaymentKeyCache.reset(); // secure memory, wiped on release
    return CCryptoKeyStore::Lock();
}

#ifdef ENABLE_WALLET_SQLITE
// A structurally valid SQLite file can still be missing a seed record.
static bool SQLiteSeedMatches(CWallet& wallet)
{
    uint256 hash;
    SecureVector words, passphrase, seed, derived;
    wallet.GetBip39Data(hash, words, passphrase, seed);
    if (words.empty() || seed.size() != 64 || Hash(words.begin(), words.end()) != hash) return false;
    CMnemonic::ToSeed(SecureString(words.begin(), words.end()),
                      SecureString(passphrase.begin(), passphrase.end()), derived);
    return seed == derived;
}
#endif

bool CWallet::Unlock(const SecureString& strWalletPassphrase)
{
    CCrypter crypter;
    CKeyingMaterial _vMasterKey;

    {
        LOCK(cs_wallet);
        for (const MasterKeyMap::value_type& pMasterKey : mapMasterKeys)
        {
            if(!crypter.SetKeyFromPassphrase(strWalletPassphrase, pMasterKey.second.vchSalt, pMasterKey.second.nDeriveIterations, pMasterKey.second.nDerivationMethod))
                return false;
            if (!crypter.Decrypt(pMasterKey.second.vchCryptedKey, _vMasterKey))
                continue; // try another master key
            if (CCryptoKeyStore::Unlock(_vMasterKey)) {
#ifdef ENABLE_WALLET_SQLITE
                if (dbw->sqlite && !SQLiteSeedMatches(*this)) {
                    Lock();
                    return false;
                }
#endif
                return true;
            }
        }
    }
    return false;
}

#ifdef ENABLE_WALLET_SQLITE
std::atomic<bool> g_sqliteWalletFailStop{false};

// Refuse every later wallet write and stop the node in order, so the chain
// state is still flushed. CloseWallets() then exits with code 88. With a
// transaction still open the shutdown could block: exit now.
namespace {
void SQLiteFailStop(CWalletDBWrapper& handle)
{
    if (!handle.sqlite || !handle.sqlite->FailStop()) std::_Exit(88);
    g_sqliteWalletFailStop = true;
    StartShutdown();
}

// Key conversion and refills mutate the keystore in place. If persistence
// fails after mutation starts, never store or hand out anything from the
// partial keystore.
struct SQLiteKeyUpdate {
    CWalletDBWrapper& handle;
    bool pending{false};
    explicit SQLiteKeyUpdate(CWalletDBWrapper& wrapper) : handle(wrapper) {}
    ~SQLiteKeyUpdate()
    {
        if (pending) {
            LogPrintf("SQLite key update incomplete, restart required\n");
            SQLiteFailStop(handle);
        }
    }
};

// Group the HD counters, keys, scripts and reservations across CWalletDB
// instances. An outer initialization or refill owns nested writes. Roll
// back the batch before the fail-stop guard runs on an incomplete update.
class SQLiteWalletGroup {
    SQLiteKeyUpdate update;
    std::optional<walletdb::sqlite::Batch> batch;
public:
    SQLiteWalletGroup(CWalletDBWrapper& handle, bool needed) : update(handle)
    {
        if (!needed || !handle.sqlite || !handle.sqlite->NeedsWriteGroup()) return;
        batch.emplace(*handle.sqlite, true);
        walletdb::sqlite::Require(batch->BeginGroup(), "Could not begin SQLite wallet update");
        update.pending = true;
    }
    void Commit()
    {
        if (!batch) return;
        walletdb::sqlite::Require(batch->TxnCommit(), "Could not commit SQLite wallet update");
        update.pending = false;
    }
};
}
#endif

bool CWallet::ChangeWalletPassphrase(const SecureString& strOldWalletPassphrase, const SecureString& strNewWalletPassphrase)
{
    bool fWasLocked = IsLocked();

    {
        LOCK(cs_wallet);
#ifdef ENABLE_WALLET_SQLITE
        std::unique_lock<std::mutex> maintenance;
        SQLiteKeyUpdate update(*dbw);
        if (dbw->sqlite) {
            maintenance = dbw->sqlite->TryMaintenance();
            if (!maintenance) return false;
        }
#endif
        Lock();

        CCrypter crypter;
        CKeyingMaterial _vMasterKey;
        for (MasterKeyMap::value_type& pMasterKey : mapMasterKeys)
        {
            if(!crypter.SetKeyFromPassphrase(strOldWalletPassphrase, pMasterKey.second.vchSalt, pMasterKey.second.nDeriveIterations, pMasterKey.second.nDerivationMethod))
                return false;
            if (!crypter.Decrypt(pMasterKey.second.vchCryptedKey, _vMasterKey))
                return false;
            if (CCryptoKeyStore::Unlock(_vMasterKey))
            {
#ifdef ENABLE_WALLET_SQLITE
                if (dbw->sqlite && !SQLiteSeedMatches(*this)) {
                    Lock();
                    return false;
                }
                update.pending = bool(dbw->sqlite);
#endif
                int64_t nStartTime = GetTimeMillis();
                crypter.SetKeyFromPassphrase(strNewWalletPassphrase, pMasterKey.second.vchSalt, pMasterKey.second.nDeriveIterations, pMasterKey.second.nDerivationMethod);
                pMasterKey.second.nDeriveIterations = static_cast<unsigned int>(pMasterKey.second.nDeriveIterations * (100 / ((double)(GetTimeMillis() - nStartTime))));

                nStartTime = GetTimeMillis();
                crypter.SetKeyFromPassphrase(strNewWalletPassphrase, pMasterKey.second.vchSalt, pMasterKey.second.nDeriveIterations, pMasterKey.second.nDerivationMethod);
                pMasterKey.second.nDeriveIterations = (pMasterKey.second.nDeriveIterations + static_cast<unsigned int>(pMasterKey.second.nDeriveIterations * 100 / ((double)(GetTimeMillis() - nStartTime)))) / 2;

                if (pMasterKey.second.nDeriveIterations < 25000)
                    pMasterKey.second.nDeriveIterations = 25000;

                LogPrintf("Wallet passphrase changed to an nDeriveIterations of %i\n", pMasterKey.second.nDeriveIterations);

                if (!crypter.SetKeyFromPassphrase(strNewWalletPassphrase, pMasterKey.second.vchSalt, pMasterKey.second.nDeriveIterations, pMasterKey.second.nDerivationMethod))
                    return false;
                if (!crypter.Encrypt(_vMasterKey, pMasterKey.second.vchCryptedKey))
                    return false;
#ifdef ENABLE_WALLET_SQLITE
                if (dbw->sqlite) {
                    if (!CWalletDB(*dbw).WriteMasterKey(pMasterKey.first, pMasterKey.second) ||
                        !dbw->sqlite->Flush(true)) return false;
                    update.pending = false;
                } else
#endif
                {
                    CWalletDB(*dbw).WriteMasterKey(pMasterKey.first, pMasterKey.second);
                }
                if (fWasLocked)
                    Lock();
                return true;
            }
        }
    }

    return false;
}

void CWallet::SetBestChain(const CBlockLocator& loc)
{
#ifdef ENABLE_WALLET_SQLITE
    // The file keeps its state after a storage failure has requested the
    // shutdown. With the older locator the next start scans the blocks in
    // between.
    if (dbw->sqlite && g_sqliteWalletFailStop) return;
#endif
    CWalletDB walletdb(*dbw);
    walletdb.WriteBestBlock(loc);
}

bool CWallet::SetMinVersion(enum WalletFeature nVersion, CWalletDB* pwalletdbIn, bool fExplicit)
{
    LOCK(cs_wallet); // nWalletVersion
    if (nWalletVersion >= nVersion)
        return true;

    // when doing an explicit upgrade, if we pass the max version permitted, upgrade all the way
    if (fExplicit && nVersion > nWalletMaxVersion)
            nVersion = FEATURE_LATEST;

    nWalletVersion = nVersion;

    if (nVersion > nWalletMaxVersion)
        nWalletMaxVersion = nVersion;

    {
        CWalletDB* pwalletdb = pwalletdbIn ? pwalletdbIn : new CWalletDB(*dbw);
        if (nWalletVersion > 40000)
            pwalletdb->WriteMinVersion(nWalletVersion);
        if (!pwalletdbIn)
            delete pwalletdb;
    }

    return true;
}

bool CWallet::SetMaxVersion(int nVersion)
{
    LOCK(cs_wallet); // nWalletVersion, nWalletMaxVersion
    // cannot downgrade below current version
    if (nWalletVersion > nVersion)
        return false;

    nWalletMaxVersion = nVersion;

    return true;
}

std::set<uint256> CWallet::GetConflicts(const uint256& txid) const
{
    std::set<uint256> result;
    AssertLockHeld(cs_wallet);

    std::map<uint256, CWalletTx>::const_iterator it = mapWallet.find(txid);
    if (it == mapWallet.end())
        return result;
    const CWalletTx& wtx = it->second;

    std::pair<TxSpends::const_iterator, TxSpends::const_iterator> range;

#ifdef ENABLE_SELDON
    if (wtx.tx.Deferred()) {
        if (mapTxSpends.count(wtx.tx.Funding()) <= 1) return result;
        range = mapTxSpends.equal_range(wtx.tx.Funding());
        for (auto item = range.first; item != range.second; ++item) result.insert(item->second);
        return result;
    }
#endif
    for (const CTxIn& txin : wtx.tx->vin)
    {
        if (mapTxSpends.count(txin.prevout) <= 1)
            continue;  // No conflict if zero or one spends
        range = mapTxSpends.equal_range(txin.prevout);
        for (TxSpends::const_iterator _it = range.first; _it != range.second; ++_it)
            result.insert(_it->second);
    }
    return result;
}

bool CWallet::HasWalletSpend(const uint256& txid) const
{
    AssertLockHeld(cs_wallet);
    auto iter = mapTxSpends.lower_bound(COutPoint(txid, 0));
    return (iter != mapTxSpends.end() && iter->first.hash == txid);
}

void CWallet::Flush(bool shutdown)
{
    dbw->Flush(shutdown);
}

void CWallet::SyncMetaData(std::pair<TxSpends::iterator, TxSpends::iterator> range)
{
    // We want all the wallet transactions in range to have the same metadata as
    // the oldest (smallest nOrderPos).
    // So: find smallest nOrderPos:

    int nMinOrderPos = std::numeric_limits<int>::max();
    const CWalletTx* copyFrom = nullptr;
    for (TxSpends::iterator it = range.first; it != range.second; ++it)
    {
        const uint256& hash = it->second;
        int n = mapWallet[hash].nOrderPos;
        if (n < nMinOrderPos)
        {
            nMinOrderPos = n;
            copyFrom = &mapWallet[hash];
        }
    }
    // Now copy data from copyFrom to rest:
    for (TxSpends::iterator it = range.first; it != range.second; ++it)
    {
        const uint256& hash = it->second;
        CWalletTx* copyTo = &mapWallet[hash];
        if (copyFrom == copyTo) continue;
        assert(copyFrom && "Oldest wallet transaction in range assumed to have been found.");
        if (!copyFrom->IsEquivalentTo(*copyTo)) continue;
        copyTo->mapValue = copyFrom->mapValue;
        copyTo->vOrderForm = copyFrom->vOrderForm;
        // fTimeReceivedIsTxTime not copied on purpose
        // nTimeReceived not copied on purpose
        copyTo->nTimeSmart = copyFrom->nTimeSmart;
        copyTo->fFromMe = copyFrom->fFromMe;
        copyTo->strFromAccount = copyFrom->strFromAccount;
        // nOrderPos not copied on purpose
        // cached members not copied on purpose
    }
}

/**
 * Outpoint is spent if any non-conflicted transaction
 * spends it:
 */
bool CWallet::IsSpent(const uint256& hash, unsigned int n) const
{
    const COutPoint outpoint(hash, n);
    std::pair<TxSpends::const_iterator, TxSpends::const_iterator> range;
    range = mapTxSpends.equal_range(outpoint);

    for (TxSpends::const_iterator it = range.first; it != range.second; ++it)
    {
        const uint256& wtxid = it->second;
        std::map<uint256, CWalletTx>::const_iterator mit = mapWallet.find(wtxid);
        if (mit != mapWallet.end()) {
            int depth = mit->second.GetDepthInMainChain();
            if (depth > 0  || (depth == 0 && !mit->second.isAbandoned()))
                return true; // Spent
        }
    }
    return false;
}

void CWallet::AddToSpends(const COutPoint& outpoint, const uint256& wtxid)
{
    mapTxSpends.insert(std::make_pair(outpoint, wtxid));

    std::pair<TxSpends::iterator, TxSpends::iterator> range;
    range = mapTxSpends.equal_range(outpoint);
    SyncMetaData(range);
}


void CWallet::AddToSpends(const uint256& wtxid)
{
    auto it = mapWallet.find(wtxid);
    assert(it != mapWallet.end());
    CWalletTx& thisTx = it->second;
    if (thisTx.IsCoinBase()) // Coinbases don't spend anything!
        return;

    for (const CTxIn& txin : thisTx.tx->vin)
        AddToSpends(txin.prevout, wtxid);
}

bool CWallet::EncryptWallet(const SecureString& strWalletPassphrase)
{
#ifdef ENABLE_WALLET_SQLITE
    std::unique_lock<std::mutex> maintenance;
    SQLiteKeyUpdate update(*dbw);
    if (dbw->sqlite) {
        if (!IsBip44Enabled()) return false;
#ifdef ENABLE_SELDON
        if (seldon_wallet::IsolatedWallet() && !gArgs.GetBoolArg("-seldonsqliteencrypt", false)) return false;
#endif
        maintenance = dbw->sqlite->TryMaintenance();
        if (!maintenance) return false;
    }
#endif
    if (IsCrypted())
        return false;
    // An imported silent payment view key is stored unencrypted and scans
    // while locked; such a watch wallet stays unencrypted.
    if (HasSilentPaymentViewKey())
        return false;

    CKeyingMaterial _vMasterKey;

    _vMasterKey.resize(WALLET_CRYPTO_KEY_SIZE);
    GetStrongRandBytes(&_vMasterKey[0], WALLET_CRYPTO_KEY_SIZE);

    CMasterKey kMasterKey;

    kMasterKey.vchSalt.resize(WALLET_CRYPTO_SALT_SIZE);
    GetStrongRandBytes(&kMasterKey.vchSalt[0], WALLET_CRYPTO_SALT_SIZE);

    CCrypter crypter;
    int64_t nStartTime = GetTimeMillis();
    crypter.SetKeyFromPassphrase(strWalletPassphrase, kMasterKey.vchSalt, 25000, kMasterKey.nDerivationMethod);
    kMasterKey.nDeriveIterations = static_cast<unsigned int>(2500000 / ((double)(GetTimeMillis() - nStartTime)));

    nStartTime = GetTimeMillis();
    crypter.SetKeyFromPassphrase(strWalletPassphrase, kMasterKey.vchSalt, kMasterKey.nDeriveIterations, kMasterKey.nDerivationMethod);
    kMasterKey.nDeriveIterations = (kMasterKey.nDeriveIterations + static_cast<unsigned int>(kMasterKey.nDeriveIterations * 100 / ((double)(GetTimeMillis() - nStartTime)))) / 2;

    if (kMasterKey.nDeriveIterations < 25000)
        kMasterKey.nDeriveIterations = 25000;

    LogPrintf("Encrypting Wallet with an nDeriveIterations of %i\n", kMasterKey.nDeriveIterations);

    if (!crypter.SetKeyFromPassphrase(strWalletPassphrase, kMasterKey.vchSalt, kMasterKey.nDeriveIterations, kMasterKey.nDerivationMethod))
        return false;
    if (!crypter.Encrypt(_vMasterKey, kMasterKey.vchCryptedKey))
        return false;

    {
        LOCK(cs_wallet);
#ifdef ENABLE_WALLET_SQLITE
        update.pending = bool(dbw->sqlite);
        // Runs before the fail-stop guard and before cs_wallet is released:
        // roll back and release an unfinished encryption batch on early
        // returns and on exceptions alike.
        struct PendingEncryption {
            CWallet& wallet;
            ~PendingEncryption()
            {
                if (!wallet.dbw->sqlite || !wallet.pwalletdbEncryption) return;
                delete wallet.pwalletdbEncryption;
                wallet.pwalletdbEncryption = nullptr;
            }
        } pendingEncryption{*this};
#endif
        mapMasterKeys[++nMasterKeyMaxID] = kMasterKey;
        assert(!pwalletdbEncryption);
        pwalletdbEncryption = new CWalletDB(*dbw);
        if (!pwalletdbEncryption->TxnBegin()) {
            delete pwalletdbEncryption;
            pwalletdbEncryption = nullptr;
            return false;
        }
#ifdef ENABLE_WALLET_SQLITE
        if (dbw->sqlite) {
            if (!pwalletdbEncryption->WriteMasterKey(nMasterKeyMaxID, kMasterKey)) return false;
        } else
#endif
        {
            pwalletdbEncryption->WriteMasterKey(nMasterKeyMaxID, kMasterKey);
        }

        if (!EncryptKeys(_vMasterKey))
        {
            pwalletdbEncryption->TxnAbort();
            delete pwalletdbEncryption;
            // We now probably have half of our keys encrypted in memory, and half not...
            // die and let the user reload the unencrypted wallet.
            assert(false);
        }

        if(hdChain.IsBip44()) {
            pwalletdbEncryption->EraseBip39Words( false);
            pwalletdbEncryption->EraseBip39Passphrase(false);
            pwalletdbEncryption->EraseBip39VchSeed(false);

            if (!EncryptBip39(_vMasterKey))
            {
                pwalletdbEncryption->TxnAbort();
                delete pwalletdbEncryption;
                // We now probably have half of our keys encrypted in memory, and half not...
                // die and let the user reload the unencrypted wallet.
                assert(false);
            }

            if (!pwalletdbEncryption->WriteBip39Words(nWordHash, vchCryptedBip39Words, true)) {
                pwalletdbEncryption->TxnAbort();
                delete pwalletdbEncryption;
                assert(false);
            }

            if (!vchCryptedBip39Passphrase.empty()) {
                if (!pwalletdbEncryption->WriteBip39Passphrase(vchCryptedBip39Passphrase, true)) {
                    pwalletdbEncryption->TxnAbort();
                    delete pwalletdbEncryption;
                    assert(false);
                }
            }

            if (!vchCryptedBip39VchSeed.empty()) {
                if (!pwalletdbEncryption->WriteBip39VchSeed(vchCryptedBip39VchSeed, true)) {
                    pwalletdbEncryption->TxnAbort();
                    delete pwalletdbEncryption;
                    assert(false);
                }
            }
        }

        // Encryption was introduced in version 0.4.0
        SetMinVersion(FEATURE_WALLETCRYPT, pwalletdbEncryption, true);

#ifdef ENABLE_WALLET_SQLITE
        if (dbw->sqlite && !dbw->sqlite->CheckKeys(true)) return false;
#endif
        if (!pwalletdbEncryption->TxnCommit()) {
#ifdef ENABLE_WALLET_SQLITE
            if (dbw->sqlite) return false;
#endif
            delete pwalletdbEncryption;
            // We now have keys encrypted in memory, but not on disk...
            // die to avoid confusion and let the user reload the unencrypted wallet.
            assert(false);
        }

        delete pwalletdbEncryption;
        pwalletdbEncryption = nullptr;

        Lock();
#ifdef ENABLE_WALLET_SQLITE
        if (dbw->sqlite) {
            // The BIP39 ciphertext was already written in the transaction.
            if (!Unlock(strWalletPassphrase) || !Lock()) return false;
            if (!dbw->Rewrite()) return false;
            if (!CWalletDB(*dbw).WriteEncryptedRewrite() || !dbw->sqlite->Flush(true)) return false;
            update.pending = false;
            NotifyStatusChanged(this);
            return true;
        }
#endif
        Unlock(strWalletPassphrase);

        // if we are using HD, replace the HD seed with a new one
        if (IsHDEnabled() && !hdChain.IsBip44()) {
            if (!SetHDSeed(GenerateNewSeed())) {
                return false;
            }
        }

        if (!hdChain.IsBip44())
            NewKeyPool();

        Lock();

        // Need to completely rewrite the wallet file; if we don't, bdb might keep
        // bits of the unencrypted private key in slack space in the database file.
        if (dbw->Rewrite())
            CWalletDB(*dbw).WriteEncryptedRewrite();

        if (hdChain.IsBip44()) {
            CWalletDB walletdb(*dbw);
            walletdb.WriteBip39Words(nWordHash, vchCryptedBip39Words, true);
            walletdb.WriteBip39VchSeed(vchCryptedBip39VchSeed, true);
            if (!vchCryptedBip39Passphrase.empty())
                walletdb.WriteBip39Passphrase(vchCryptedBip39Passphrase, true);
        }
    }
    NotifyStatusChanged(this);

    return true;
}

DBErrors CWallet::ReorderTransactions()
{
    LOCK(cs_wallet);
    CWalletDB walletdb(*dbw);

    // Old wallets didn't have any defined order for transactions
    // Probably a bad idea to change the output of this

    // First: get all CWalletTx and CAccountingEntry into a sorted-by-time multimap.
    typedef std::pair<CWalletTx*, CAccountingEntry*> TxPair;
    typedef std::multimap<int64_t, TxPair > TxItems;
    TxItems txByTime;

    for (std::map<uint256, CWalletTx>::iterator it = mapWallet.begin(); it != mapWallet.end(); ++it)
    {
        CWalletTx* wtx = &((*it).second);
        txByTime.insert(std::make_pair(wtx->nTimeReceived, TxPair(wtx, nullptr)));
    }
    std::list<CAccountingEntry> acentries;
    walletdb.ListAccountCreditDebit("", acentries);
    for (CAccountingEntry& entry : acentries)
    {
        txByTime.insert(std::make_pair(entry.nTime, TxPair(nullptr, &entry)));
    }

    nOrderPosNext = 0;
    std::vector<int64_t> nOrderPosOffsets;
    for (TxItems::iterator it = txByTime.begin(); it != txByTime.end(); ++it)
    {
        CWalletTx *const pwtx = (*it).second.first;
        CAccountingEntry *const pacentry = (*it).second.second;
        int64_t& nOrderPos = (pwtx != nullptr) ? pwtx->nOrderPos : pacentry->nOrderPos;

        if (nOrderPos == -1)
        {
            nOrderPos = nOrderPosNext++;
            nOrderPosOffsets.push_back(nOrderPos);

            if (pwtx)
            {
                if (!walletdb.WriteTx(*pwtx))
                    return DB_LOAD_FAIL;
            }
            else
                if (!walletdb.WriteAccountingEntry(pacentry->nEntryNo, *pacentry))
                    return DB_LOAD_FAIL;
        }
        else
        {
            int64_t nOrderPosOff = 0;
            for (const int64_t& nOffsetStart : nOrderPosOffsets)
            {
                if (nOrderPos >= nOffsetStart)
                    ++nOrderPosOff;
            }
            nOrderPos += nOrderPosOff;
            nOrderPosNext = std::max(nOrderPosNext, nOrderPos + 1);

            if (!nOrderPosOff)
                continue;

            // Since we're changing the order, write it back
            if (pwtx)
            {
                if (!walletdb.WriteTx(*pwtx))
                    return DB_LOAD_FAIL;
            }
            else
                if (!walletdb.WriteAccountingEntry(pacentry->nEntryNo, *pacentry))
                    return DB_LOAD_FAIL;
        }
    }
    walletdb.WriteOrderPosNext(nOrderPosNext);

    return DB_LOAD_OK;
}

int64_t CWallet::IncOrderPosNext(CWalletDB *pwalletdb)
{
    AssertLockHeld(cs_wallet); // nOrderPosNext
    int64_t nRet = nOrderPosNext++;
    if (pwalletdb) {
        pwalletdb->WriteOrderPosNext(nOrderPosNext);
    } else {
        CWalletDB(*dbw).WriteOrderPosNext(nOrderPosNext);
    }
    return nRet;
}

bool CWallet::AccountMove(std::string strFrom, std::string strTo, CAmount nAmount, std::string strComment)
{
    CWalletDB walletdb(*dbw);
    if (!walletdb.TxnBegin())
        return false;

    int64_t nNow = GetAdjustedTime();

    // Debit
    CAccountingEntry debit;
    debit.nOrderPos = IncOrderPosNext(&walletdb);
    debit.strAccount = strFrom;
    debit.nCreditDebit = -nAmount;
    debit.nTime = nNow;
    debit.strOtherAccount = strTo;
    debit.strComment = strComment;
    AddAccountingEntry(debit, &walletdb);

    // Credit
    CAccountingEntry credit;
    credit.nOrderPos = IncOrderPosNext(&walletdb);
    credit.strAccount = strTo;
    credit.nCreditDebit = nAmount;
    credit.nTime = nNow;
    credit.strOtherAccount = strFrom;
    credit.strComment = strComment;
    AddAccountingEntry(credit, &walletdb);

    if (!walletdb.TxnCommit())
        return false;

    return true;
}

bool CWallet::GetAccountPubkey(CPubKey &pubKey, std::string strAccount, bool bForceNew)
{
    CWalletDB walletdb(*dbw);

    CAccount account;
    walletdb.ReadAccount(strAccount, account);

    if (!bForceNew) {
        if (!account.vchPubKey.IsValid())
            bForceNew = true;
        else {
            // Check if the current key has been used, in the form the wallet
            // hands it out (strict v2 for PQ keys, v3 in a strict ECDSA wallet).
            std::vector<CScript> accountScripts;
            CTxDestination accountDest;
            if (!GetDestinationForOwnKey(account.vchPubKey, accountDest))
                return false;
            accountScripts.push_back(GetScriptForDestination(accountDest));
            for (std::map<uint256, CWalletTx>::iterator it = mapWallet.begin();
                 it != mapWallet.end() && account.vchPubKey.IsValid() && !bForceNew;
                 ++it) {
#ifdef ENABLE_SELDON
                if (it->second.tx.Deferred()) continue;
#endif
                for (const CTxOut& txout : (*it).second.tx->vout)
                    if (std::find(accountScripts.begin(), accountScripts.end(), txout.scriptPubKey) != accountScripts.end()) {
                        bForceNew = true;
                        break;
                    }
            }
        }
    }

    // Generate a new key of the wallet's own family.
    if (bForceNew) {
        CTxDestination accountDest;
        std::string error;
        if (!GetNewDestinationOfType(WalletAddressTypeName(GetAddressType()), false, accountDest, error, &account.vchPubKey))
            return false;
        if (!SetAddressBook(accountDest, strAccount, "receive") ||
            !walletdb.WriteAccount(strAccount, account)) return false;
    }

    pubKey = account.vchPubKey;

    return true;
}

bool CWallet::GetStrictAuthScriptDestination(const CPubKey& pubKey, CTxDestination& dest, bool persist)
{
    WitnessStrictAuthScript strict;
    if (!GetStrictAuthScriptDestinationForPubKey(pubKey, strict)) {
        return false;
    }

    if (persist) {
        AuthScriptSpendData spendData;
        spendData.auth_type = StrictAuthScriptAuthType(strict.version);
        spendData.witnessScript = GetStrictAuthScriptTemplate();
        spendData.pubkey = pubKey;
        spendData.key_id = pubKey.GetID();
        spendData.is_default_template = true;
        if (!AddAuthScriptSpendData(strict.version, strict.commitment, spendData)) {
            return false;
        }
    }

    dest = CTxDestination(strict);
    return true;
}

bool CWallet::RegisterStrictAuthScriptForKey(const CPubKey& pubKey)
{
    // Registration only lets the wallet recognise its own strict outputs. It
    // does not depend on activation: handing addresses out does, so a wallet
    // loaded before the activation height still sees payments made after it.
    WitnessStrictAuthScript strict;
    if (!GetStrictAuthScriptDestinationForPubKey(pubKey, strict)) {
        return true; // uncompressed keys have no strict destination
    }
    if (HaveAuthScriptSpendData(strict.version, strict.commitment)) {
        return true;
    }
    CTxDestination dest;
    return GetStrictAuthScriptDestination(pubKey, dest, true);
}

void CWallet::BackfillStrictAuthScriptSpendData()
{
    LOCK(cs_wallet);
    for (const CKeyID& keyID : GetKeys()) {
        CPubKey pubkey;
        if (GetPubKey(keyID, pubkey) && pubkey.IsPQ()) {
            RegisterStrictAuthScriptForKey(pubkey);
        }
    }
}

CPubKey CWallet::GenerateNewStrictEcdsaKey(CWalletDB& walletdb, bool internal)
{
    AssertLockHeld(cs_wallet);

    if (!IsBip44Enabled()) {
        throw std::runtime_error(std::string(__func__) + ": strict ECDSA derivation requires a BIP44 HD wallet");
    }
    if (g_vchSeed.size() < 32) {
        throw std::runtime_error(std::string(__func__) + ": BIP44 seed is not loaded (wallet locked or corrupt)");
    }

    int64_t nCreationTime = GetTime();
    CKeyMetadata metadata(nCreationTime);

    // Own branch for the strict ECDSA family (witness v3):
    //   m / 84' / coin_type' / account' / chain / index
    // Purpose 84' marks "native witness ECDSA" and keeps this branch apart
    // from the legacy BIP44 (44') keys and from the PQ (m_pq) tree, so the
    // three families can be recovered independently from the same seed.
    // Coin type: the canonical Neurai SLIP-44 value (1900) on mainnet and 1 on
    // testnet/regtest, the same convention as the PQ tree. This deliberately
    // does NOT use GetParams().ExtCoinType(): the node's legacy BIP44 branch
    // keeps its historical coin type for compatibility with existing wallets,
    // while new families follow the value external (web) wallets derive with.
    const uint32_t STRICT_ECDSA_PURPOSE = 84;
    const uint32_t nCoinType = (GetParams().NetworkIDString() == "main") ? 1900 : 1;
    const uint32_t nAccountIndex = 0;
    const uint32_t nChain = internal ? 1 : 0;
    uint32_t& nChildIndex = internal ? hdChain.nStrictEcdsaInternalCounter : hdChain.nStrictEcdsaExternalCounter;

    CExtKey masterKey;
    masterKey.SetSeed(g_vchSeed.data(), g_vchSeed.size());

    CExtKey purposeKey, coinTypeKey, accountKey, chainKey, childKey;
    if (!masterKey.Derive(purposeKey, STRICT_ECDSA_PURPOSE | BIP32_HARDENED_KEY_LIMIT) ||
        !purposeKey.Derive(coinTypeKey, nCoinType | BIP32_HARDENED_KEY_LIMIT) ||
        !coinTypeKey.Derive(accountKey, nAccountIndex | BIP32_HARDENED_KEY_LIMIT) ||
        !accountKey.Derive(chainKey, nChain) ||
        !chainKey.Derive(childKey, nChildIndex)) {
        throw std::runtime_error(std::string(__func__) + ": strict ECDSA key derivation failed");
    }

    metadata.hdKeypath = strprintf("m/%d'/%d'/%d'/%d/%d", STRICT_ECDSA_PURPOSE, nCoinType, nAccountIndex, nChain, nChildIndex);
    metadata.hd_seed_id = hdChain.seed_id;
    nChildIndex++;

    // The counters only exist from VERSION_HD_STRICT_ECDSA on; upgrade the
    // persisted chain record so they survive a reload.
    hdChain.nVersion = CHDChain::CURRENT_VERSION;
    if (!walletdb.WriteHDChain(hdChain)) {
        throw std::runtime_error(std::string(__func__) + ": Writing HD chain model failed");
    }

    CKey secret = childKey.key;
    CPubKey pubkey = secret.GetPubKey();
    assert(secret.VerifyPubKey(pubkey));
    if (!pubkey.IsCompressed()) {
        throw std::runtime_error(std::string(__func__) + ": derived key is not compressed");
    }

    mapKeyMetadata[pubkey.GetID()] = metadata;
    UpdateTimeFirstKey(nCreationTime);

    if (!AddKeyPubKeyWithDB(walletdb, secret, pubkey)) {
        throw std::runtime_error(std::string(__func__) + ": AddKey failed");
    }

    CTxDestination strictDest;
    if (!GetStrictAuthScriptDestination(pubkey, strictDest, true)) {
        throw std::runtime_error(std::string(__func__) + ": AddAuthScriptSpendData failed");
    }

    return pubkey;
}

bool CWallet::GetNewDestinationOfType(const std::string& addressType, bool internal, CTxDestination& dest, std::string& error, CPubKey* pPubKey)
{
    AssertLockHeld(cs_wallet);

    // Handing out an address does not depend on activation: payments to a
    // strict family are refused until it is active (the address does not
    // decode for paying, policy rejects the output, and change and mining
    // check IsAddressTypeActive()).

    if (addressType == "pq") {
        if (!IsPQEnabled()) {
            error = "Strict PQ addresses require a post-quantum wallet (-addresstype=pq)";
            return false;
        }
        CPubKey pubkey;
        if (!GetKeyFromPool(pubkey, internal)) {
            error = "Keypool ran out, please call keypoolrefill first";
            return false;
        }
        if (!pubkey.IsPQ() || !GetStrictAuthScriptDestination(pubkey, dest)) {
            error = "Failed to derive strict PQ destination";
            return false;
        }
        if (pPubKey) *pPubKey = pubkey;
        return true;
    }

    if (addressType == "ecdsa") {
        if (!IsBip44Enabled()) {
            error = "Strict ECDSA addresses require a BIP44 HD wallet";
            return false;
        }
        CPubKey pubkey;
        if (!GetStrictEcdsaKeyFromPool(pubkey, internal)) {
            error = "Strict ECDSA keypool ran out, please unlock the wallet or call keypoolrefill first";
            return false;
        }
        if (!GetStrictAuthScriptDestination(pubkey, dest, false)) {
            error = "Failed to derive strict ECDSA destination";
            return false;
        }
        if (pPubKey) *pPubKey = pubkey;
        return true;
    }

    if (addressType == "legacy") {
        if (IsPQEnabled()) {
            error = "Legacy addresses are not available in a post-quantum wallet";
            return false;
        }
        if (GetAddressType() == WalletAddressType::ECDSA) {
            error = "Legacy addresses are not available in a strict ECDSA wallet (-addresstype=ecdsa)";
            return false;
        }
        CPubKey pubkey;
        if (!GetKeyFromPool(pubkey, internal)) {
            error = "Keypool ran out, please call keypoolrefill first";
            return false;
        }
        dest = pubkey.GetID();
        if (pPubKey) *pPubKey = pubkey;
        return true;
    }

    error = "Unknown address type '" + addressType + "' (expected \"legacy\", \"pq\" or \"ecdsa\")";
    return false;
}

bool CWallet::GetNewDestination(bool internal, CTxDestination& dest, std::string& error)
{
    return GetNewDestinationOfType(WalletAddressTypeName(GetAddressType()), internal, dest, error);
}

bool CWallet::GetDestinationForOwnKey(const CPubKey& pubKey, CTxDestination& dest)
{
    if (pubKey.IsPQ()) {
        return GetStrictAuthScriptDestination(pubKey, dest, false);
    }
    if (GetAddressType() == WalletAddressType::ECDSA) {
        return GetStrictAuthScriptDestination(pubKey, dest, false);
    }
    dest = pubKey.GetID();
    return true;
}

void CWallet::MarkDirty()
{
    {
        LOCK(cs_wallet);
        for (std::pair<const uint256, CWalletTx>& item : mapWallet)
            item.second.MarkDirty();
    }
}

bool CWallet::MarkReplaced(const uint256& originalHash, const uint256& newHash)
{
    LOCK(cs_wallet);

    auto mi = mapWallet.find(originalHash);

    // There is a bug if MarkReplaced is not called on an existing wallet transaction.
    assert(mi != mapWallet.end());

    CWalletTx& wtx = (*mi).second;

    // Ensure for now that we're not overwriting data
    assert(wtx.mapValue.count("replaced_by_txid") == 0);

    wtx.mapValue["replaced_by_txid"] = newHash.ToString();

    CWalletDB walletdb(*dbw, "r+");

    bool success = true;
    if (!walletdb.WriteTx(wtx)) {
        LogPrintf("%s: Updating walletdb tx %s failed", __func__, wtx.GetHash().ToString());
        success = false;
    }

    NotifyTransactionChanged(this, originalHash, CT_UPDATED);

    return success;
}

static void NotifyWalletEntry(CWallet& wallet, const uint256& hash, bool inserted)
{
    wallet.NotifyTransactionChanged(&wallet, hash, inserted ? CT_NEW : CT_UPDATED);
    std::string command = gArgs.GetArg("-walletnotify", "");
    if (!command.empty()) {
        boost::replace_all(command, "%s", hash.GetHex());
        boost::thread t(runCommand, command);
    }
}

#if defined(ENABLE_SELDON) && defined(ENABLE_WALLET_SQLITE)
#include <wallet_sqlite_block_impl.h>
#endif

bool CWallet::AddToWallet(const CWalletTx& wtxIn, bool fFlushOnClose)
{
    LOCK(cs_wallet);

    CWalletDB walletdb(*dbw, "r+", fFlushOnClose);

    uint256 hash = wtxIn.GetHash();

    // Inserts only if not already there, returns tx inserted or tx found
    std::pair<std::map<uint256, CWalletTx>::iterator, bool> ret = mapWallet.insert(std::make_pair(hash, wtxIn));
    CWalletTx& wtx = (*ret.first).second;
    wtx.BindWallet(this);
    bool fInsertedNew = ret.second;
#ifdef ENABLE_WALLET_SQLITE
    // Store the history position and the new transaction together. An outer
    // startup group already covers both. Failures throw, as single writes do.
    const bool group = fInsertedNew && dbw->sqlite && dbw->sqlite->NeedsWriteGroup();
    if (group) walletdb::sqlite::Require(walletdb.TxnBegin(), "Could not begin SQLite wallet transaction update");
#endif
    if (fInsertedNew)
    {
        wtx.nTimeReceived = GetAdjustedTime();
        wtx.nOrderPos = IncOrderPosNext(&walletdb);
        wtxOrdered.insert(std::make_pair(wtx.nOrderPos, TxPair(&wtx, nullptr)));
        wtx.nTimeSmart = ComputeTimeSmart(wtx);
        AddToSpends(hash);
    }

    bool fUpdated = false;
    if (!fInsertedNew)
    {
        // Merge
        if (!wtxIn.hashUnset() && wtxIn.hashBlock != wtx.hashBlock)
        {
            wtx.hashBlock = wtxIn.hashBlock;
            fUpdated = true;
        }
        // If no longer abandoned, update
        if (wtxIn.hashBlock.IsNull() && wtx.isAbandoned())
        {
            wtx.hashBlock = wtxIn.hashBlock;
            fUpdated = true;
        }
        if (wtxIn.nIndex != -1 && (wtxIn.nIndex != wtx.nIndex))
        {
            wtx.nIndex = wtxIn.nIndex;
            fUpdated = true;
        }
        if (wtxIn.fFromMe && wtxIn.fFromMe != wtx.fFromMe)
        {
            wtx.fFromMe = wtxIn.fFromMe;
            fUpdated = true;
        }
        // If we have a witness-stripped version of this transaction, and we
        // see a new version with a witness, then we must be upgrading a pre-segwit
        // wallet.  Store the new version of the transaction with the witness,
        // as the stripped-version must be invalid.
        // TODO: Store all versions of the transaction, instead of just one.
        if (wtxIn.tx->HasWitness() && !wtx.tx->HasWitness()) {
            wtx.SetTx(wtxIn.tx);
            fUpdated = true;
        }
    }

    //// debug print
    LogPrintf("AddToWallet %s  %s%s\n", wtxIn.GetHash().ToString(), (fInsertedNew ? "new" : ""), (fUpdated ? "update" : ""));

    // Write to disk
    if (fInsertedNew || fUpdated)
        if (!walletdb.WriteTx(wtx))
            return false;
#ifdef ENABLE_WALLET_SQLITE
    if (group) walletdb::sqlite::Require(walletdb.TxnCommit(), "Could not commit SQLite wallet transaction update");
#endif

#ifdef ENABLE_SELDON
    // Only drop the in-memory body after the complete record is on disk.
    if ((fInsertedNew || fUpdated) && !wtx.hashUnset() && wtx.nIndex >= 0) wtx.tx.Defer(dbw);
#endif
    // Break debit/credit balance caches:
    wtx.MarkDirty();

    NotifyWalletEntry(*this, hash, fInsertedNew);

    return true;
}

bool CWallet::LoadToWallet(const CWalletTx& wtxIn)
{
    uint256 hash = wtxIn.GetHash();

    mapWallet[hash] = wtxIn;
    CWalletTx& wtx = mapWallet[hash];
    wtx.BindWallet(this);
    wtxOrdered.insert(std::make_pair(wtx.nOrderPos, TxPair(&wtx, nullptr)));
    AddToSpends(hash);
    for (const CTxIn& txin : wtx.tx->vin) {
        auto it = mapWallet.find(txin.prevout.hash);
        if (it != mapWallet.end()) {
            CWalletTx& prevtx = it->second;
            if (prevtx.nIndex == -1 && !prevtx.hashUnset()) {
                MarkConflicted(prevtx.hashBlock, wtx.GetHash());
            }
        }
    }

#ifdef ENABLE_SELDON
    if (!wtx.hashUnset() && wtx.nIndex >= 0) wtx.tx.Defer(dbw);
#endif
    return true;
}

/**
 * Add a transaction to the wallet, or update it.  pIndex and posInBlock should
 * be set when the transaction was known to be included in a block.  When
 * pIndex == nullptr, then wallet state is not updated in AddToWallet, but
 * notifications happen and cached balances are marked dirty.
 *
 * If fUpdate is true, existing transactions will be updated.
 * TODO: One exception to this is that the abandoned state is cleared under the
 * assumption that any further notification of a transaction that was considered
 * abandoned is an indication that it is not safe to be considered abandoned.
 * Abandoned state should probably be more carefully tracked via different
 * posInBlock signals or by checking mempool presence when necessary.
 */
bool CWallet::AddToWalletIfInvolvingMe(const CTransactionRef& ptx, const CBlockIndex* pIndex, int posInBlock, bool fUpdate)
{
    const CTransaction& tx = *ptx;
    {
        AssertLockHeld(cs_wallet);

        if (pIndex != nullptr) {
            for (const CTxIn& txin : tx.vin) {
                std::pair<TxSpends::const_iterator, TxSpends::const_iterator> range = mapTxSpends.equal_range(txin.prevout);
                while (range.first != range.second) {
                    if (range.first->second != tx.GetHash()) {
                        LogPrintf("Transaction %s (in block %s) conflicts with wallet transaction %s (both spend %s:%i)\n", tx.GetHash().ToString(), pIndex->GetBlockHash().ToString(), range.first->second.ToString(), range.first->first.hash.ToString(), range.first->first.n);
                        MarkConflicted(pIndex->GetBlockHash(), range.first->second);
                    }
                    range.first++;
                }
            }
        }

        bool fExisted = mapWallet.count(tx.GetHash()) != 0;
        if (fExisted && !fUpdate) return false;
        if (fExisted || IsMine(tx) || IsFromMe(tx))
        {
            /* Check if any keys in the wallet keypool that were supposed to be unused
             * have appeared in a new transaction. If so, remove those keys from the keypool.
             * This can happen when restoring an old wallet backup that does not contain
             * the mostly recently created transactions from newer versions of the wallet.
             */

            // loop though all outputs
            for (const CTxOut& txout: tx.vout) {
                // extract addresses and check if they match with an unused keypool key
                std::vector<CKeyID> vAffected;
                CAffectedKeysVisitor(*this, vAffected).Process(txout.scriptPubKey);
                for (const CKeyID &keyid : vAffected) {
                    std::map<CKeyID, int64_t>::const_iterator mi = m_pool_key_to_index.find(keyid);
                    if (mi != m_pool_key_to_index.end()) {
                        LogPrintf("%s: Detected a used keypool key, mark all keypool key up to this key as used\n", __func__);
                        MarkReserveKeysAsUsed(mi->second);

                        if (!TopUpKeyPool()) {
                            LogPrintf("%s: Topping up keypool failed (locked wallet)\n", __func__);
                        }
                    }
                    std::map<CKeyID, int64_t>::const_iterator si = m_strict_pool_key_to_index.find(keyid);
                    if (si != m_strict_pool_key_to_index.end()) {
                        LogPrintf("%s: Detected a used strict ECDSA keypool key, mark all keys up to this key as used\n", __func__);
                        MarkStrictEcdsaReserveKeysAsUsed(si->second);
                        if (!TopUpStrictEcdsaKeyPool()) {
                            LogPrintf("%s: Topping up strict ECDSA keypool failed (locked wallet)\n", __func__);
                        }
                    }
                }
            }

            CWalletTx wtx(this, ptx);

            // Get merkle branch if transaction was found in a block
            if (pIndex != nullptr)
                wtx.SetMerkleBranch(pIndex, posInBlock);

            return AddToWallet(wtx, false);
        }
    }
    return false;
}

bool CWallet::TransactionCanBeAbandoned(const uint256& hashTx) const
{
    LOCK2(cs_main, cs_wallet);
    const CWalletTx* wtx = GetWalletTx(hashTx);
    return wtx && !wtx->isAbandoned() && wtx->GetDepthInMainChain() <= 0 && !wtx->InMempool();
}

bool CWallet::AbandonTransaction(const uint256& hashTx)
{
    LOCK2(cs_main, cs_wallet);

    CWalletDB walletdb(*dbw, "r+");

    std::set<uint256> todo;
    std::set<uint256> done;

    // Can't mark abandoned if confirmed or in mempool
    auto it = mapWallet.find(hashTx);
    assert(it != mapWallet.end());
    CWalletTx& origtx = it->second;
    if (origtx.GetDepthInMainChain() > 0 || origtx.InMempool()) {
        return false;
    }

    todo.insert(hashTx);

    while (!todo.empty()) {
        uint256 now = *todo.begin();
        todo.erase(now);
        done.insert(now);
        auto it = mapWallet.find(now);
        assert(it != mapWallet.end());
        CWalletTx& wtx = it->second;
        int currentconfirm = wtx.GetDepthInMainChain();
        // If the orig tx was not in block, none of its spends can be
        assert(currentconfirm <= 0);
        // if (currentconfirm < 0) {Tx and spends are already conflicted, no need to abandon}
        if (currentconfirm == 0 && !wtx.isAbandoned()) {
            // If the orig tx was not in block/mempool, none of its spends can be in mempool
            assert(!wtx.InMempool());
            wtx.nIndex = -1;
            wtx.setAbandoned();
            wtx.MarkDirty();
            walletdb.WriteTx(wtx);
            NotifyTransactionChanged(this, wtx.GetHash(), CT_UPDATED);
            // Iterate over all its outputs, and mark transactions in the wallet that spend them abandoned too
            TxSpends::const_iterator iter = mapTxSpends.lower_bound(COutPoint(hashTx, 0));
            while (iter != mapTxSpends.end() && iter->first.hash == now) {
                if (!done.count(iter->second)) {
                    todo.insert(iter->second);
                }
                iter++;
            }
            // If a transaction changes 'conflicted' state, that changes the balance
            // available of the outputs it spends. So force those to be recomputed
            for (const CTxIn& txin : wtx.tx->vin)
            {
                auto it = mapWallet.find(txin.prevout.hash);
                if (it != mapWallet.end()) {
                    it->second.MarkDirty();
                }
            }
        }
    }

    return true;
}

void CWallet::MarkConflicted(const uint256& hashBlock, const uint256& hashTx)
{
    LOCK2(cs_main, cs_wallet);

    int conflictconfirms = 0;
    if (mapBlockIndex.count(hashBlock)) {
        CBlockIndex* pindex = mapBlockIndex[hashBlock];
        if (chainActive.Contains(pindex)) {
            conflictconfirms = -(chainActive.Height() - pindex->nHeight + 1);
        }
    }
    // If number of conflict confirms cannot be determined, this means
    // that the block is still unknown or not yet part of the main chain,
    // for example when loading the wallet during a reindex. Do nothing in that
    // case.
    if (conflictconfirms >= 0)
        return;

    // Do not flush the wallet here for performance reasons
    CWalletDB walletdb(*dbw, "r+", false);

    std::set<uint256> todo;
    std::set<uint256> done;

    todo.insert(hashTx);

    while (!todo.empty()) {
        uint256 now = *todo.begin();
        todo.erase(now);
        done.insert(now);
        auto it = mapWallet.find(now);
        assert(it != mapWallet.end());
        CWalletTx& wtx = it->second;
        int currentconfirm = wtx.GetDepthInMainChain();
        if (conflictconfirms < currentconfirm) {
            // Block is 'more conflicted' than current confirm; update.
            // Mark transaction as conflicted with this block.
            wtx.nIndex = -1;
            wtx.hashBlock = hashBlock;
            wtx.MarkDirty();
            walletdb.WriteTx(wtx);
            // Iterate over all its outputs, and mark transactions in the wallet that spend them conflicted too
            TxSpends::const_iterator iter = mapTxSpends.lower_bound(COutPoint(now, 0));
            while (iter != mapTxSpends.end() && iter->first.hash == now) {
                 if (!done.count(iter->second)) {
                     todo.insert(iter->second);
                 }
                 iter++;
            }
            // If a transaction changes 'conflicted' state, that changes the balance
            // available of the outputs it spends. So force those to be recomputed
            for (const CTxIn& txin : wtx.tx->vin) {
                auto it = mapWallet.find(txin.prevout.hash);
                if (it != mapWallet.end()) {
                    it->second.MarkDirty();
                }
            }
        }
    }
}

void CWallet::SyncTransaction(const CTransactionRef& ptx, const CBlockIndex *pindex, int posInBlock) {
    const CTransaction& tx = *ptx;

    if (!AddToWalletIfInvolvingMe(ptx, pindex, posInBlock, true))
        return; // Not one of ours

    // If a transaction changes 'conflicted' state, that changes the balance
    // available of the outputs it spends. So force those to be
    // recomputed, also:
    for (const CTxIn& txin : tx.vin) {
        auto it = mapWallet.find(txin.prevout.hash);
        if (it != mapWallet.end()) {
            it->second.MarkDirty();
        }
    }
}

void CWallet::TransactionAddedToMempool(const CTransactionRef& ptx) {
    LOCK2(cs_main, cs_wallet);
    // Silent payments first: a found payment registers its key, so the
    // transaction below is already recognised as ours.
    ScanSilentPaymentsInMempoolTx(ptx);
    SyncTransaction(ptx);
}

#ifdef ENABLE_WALLET_SQLITE
namespace {
// Validation has already advanced when a block callback fails. A locator
// stored later would point beyond changes that never reached the file, and
// they would stay missing until a manual rescan. Called under cs_main and
// cs_wallet, so no locator can be stored before the wallet refuses writes.
// The next start scans again from the last stored locator.
void SQLiteBlockFailStop(CWalletDBWrapper& handle, const uint256& block, const std::exception& e)
{
    LogPrintf("SQLite wallet could not store the changes of block %s: %s. Restart required\n", block.ToString(), e.what());
    SQLiteFailStop(handle);
}
}
#endif

void CWallet::BlockConnected(const std::shared_ptr<const CBlock>& pblock, const CBlockIndex *pindex, const std::vector<CTransactionRef>& vtxConflicted) {
#ifdef ENABLE_WALLET_SQLITE
    if (dbw->sqlite && !dbw->sqlite->Isolated()) {
        LOCK2(cs_main, cs_wallet);
        try {
            SyncBlockConnected(pblock, pindex, vtxConflicted);
        } catch (const std::exception& e) {
            SQLiteBlockFailStop(*dbw, pblock->GetHash(), e);
        }
        return;
    }
#endif
    SyncBlockConnected(pblock, pindex, vtxConflicted);
}

void CWallet::SyncBlockConnected(const std::shared_ptr<const CBlock>& pblock, const CBlockIndex *pindex, const std::vector<CTransactionRef>& vtxConflicted) {
    LOCK2(cs_main, cs_wallet);
    // TODO: Temporarily ensure that mempool removals are notified before
    // connected transactions.  This shouldn't matter, but the abandoned
    // state of transactions in our wallet is currently cleared when we
    // receive another notification and there is a race condition where
    // notification of a connected conflict might cause an outside process
    // to abandon a transaction and then have it inadvertently cleared by
    // the notification that the conflicted transaction was evicted.

    for (const CTransactionRef& ptx : vtxConflicted) {
        SyncTransaction(ptx);
    }
    // Silent payments of this block are registered before the transactions
    // are synced; a long gap behind the cursor is left to the catch-up.
    SyncSilentPaymentsOnBlock(pindex, pblock.get());
    for (size_t i = 0; i < pblock->vtx.size(); i++) {
#if defined(ENABLE_SELDON) && defined(ENABLE_WALLET_SQLITE)
        // Process coinbase, silent payments and conflict callbacks as usual.
        if (i == 1 && dbw->sqlite && vtxConflicted.empty() && gArgs.GetBoolArg("-seldonsqlitebatch", false)) {
            try {
                if (SyncSQLiteDeposits(*pblock, pindex)) return;
            } catch (...) {
                // Validation already advanced. A shutdown flush could record a
                // locator beyond an uncommitted wallet block. Stop under both
                // locks and restart from the last persisted state instead.
                LogPrintf("Seldon v1 SQLite deposit callback failed at height %d, restart required\n", pindex->nHeight);
                std::_Exit(85);
            }
        }
#endif
        SyncTransaction(pblock->vtx[i], pindex, i);
    }
}

void CWallet::BlockDisconnected(const std::shared_ptr<const CBlock>& pblock) {
#ifdef ENABLE_WALLET_SQLITE
    if (dbw->sqlite && !dbw->sqlite->Isolated()) {
        LOCK2(cs_main, cs_wallet);
        try {
            SyncBlockDisconnected(pblock);
        } catch (const std::exception& e) {
            SQLiteBlockFailStop(*dbw, pblock->GetHash(), e);
        }
        return;
    }
#endif
    SyncBlockDisconnected(pblock);
}

void CWallet::SyncBlockDisconnected(const std::shared_ptr<const CBlock>& pblock) {
    LOCK2(cs_main, cs_wallet);

    for (const CTransactionRef& ptx : pblock->vtx) {
        SyncTransaction(ptx);
    }
    SilentPaymentsBlockDisconnected(pblock->GetHash());
}



isminetype CWallet::IsMine(const CTxIn &txin) const
{
    {
        LOCK(cs_wallet);
        std::map<uint256, CWalletTx>::const_iterator mi = mapWallet.find(txin.prevout.hash);
        if (mi != mapWallet.end())
        {
            const CWalletTx& prev = (*mi).second;
            if (txin.prevout.n < prev.tx->vout.size())
                return IsMine(prev.tx->vout[txin.prevout.n]);
        }
    }
    return ISMINE_NO;
}

bool CWalletTx::StrictAssetContext() const
{
    AssertLockHeld(cs_main);
    const CBlockIndex* block = nullptr;
    const int height = GetDepthInMainChain(block) > 0 ? block->nHeight : chainActive.Height() + 1;
    return GetParams().GetConsensus().IsStrictAuthScriptActive(height);
}

CAmount CWallet::GetDebit(const CTxIn& txin, const isminefilter& filter, CAssetOutputEntry* assetData) const
{
    LOCK(cs_wallet);
    const auto it = mapWallet.find(txin.prevout.hash);
    if (it == mapWallet.end()) return 0;
    const CWalletTx& prev = it->second;
    if (txin.prevout.n >= prev.tx->vout.size()) return 0;
    const CTxOut& output = prev.tx->vout[txin.prevout.n];
    if (assetData) {
        const CStrictAuthScriptContext inputContext(prev.StrictAssetContext());
        if (!(IsMine(output) & filter)) return 0;
        if (output.scriptPubKey.IsAssetScript()) GetAssetData(output.scriptPubKey, *assetData);
    } else if (!(IsMine(output) & filter)) {
        return 0;
    }
    return output.nValue;
}

isminetype CWallet::IsMine(const CTxOut& txout) const
{
    return ::IsMine(*this, txout.scriptPubKey);
}

CAmount CWallet::GetCredit(const CTxOut& txout, const isminefilter& filter) const
{
    if (!MoneyRange(txout.nValue))
        throw std::runtime_error(std::string(__func__) + ": value out of range");
    return ((IsMine(txout) & filter) ? txout.nValue : 0);
}

bool CWallet::IsChange(const CTxOut& txout) const
{
    // TODO: fix handling of 'change' outputs. The assumption is that any
    // payment to a script that is ours, but is not in the address book
    // is change. That assumption is likely to break when we implement multisignature
    // wallets that return change back into a multi-signature-protected address;
    // a better way of identifying which outputs are 'the send' and which are
    // 'the change' will need to be implemented (maybe extend CWalletTx to remember
    // which output, if any, was change).
    if (::IsMine(*this, txout.scriptPubKey))
    {
        // A received silent payment is never change, although its key is
        // not in the address book.
        if (IsSilentPaymentScript(txout.scriptPubKey))
            return false;

        CTxDestination address;
        if (!ExtractDestination(txout.scriptPubKey, address))
            return true;

        LOCK(cs_wallet);
        if (!mapAddressBook.count(address))
            return true;
    }
    return false;
}

CAmount CWallet::GetChange(const CTxOut& txout) const
{
    if (!MoneyRange(txout.nValue))
        throw std::runtime_error(std::string(__func__) + ": value out of range");
    return (IsChange(txout) ? txout.nValue : 0);
}

bool CWallet::IsMine(const CTransaction& tx) const
{
    for (const CTxOut& txout : tx.vout)
        if (IsMine(txout))
            return true;
    return false;
}

bool CWallet::IsFromMe(const CTransaction& tx) const
{
    return (GetDebit(tx, ISMINE_ALL) > 0 || HasMyAssets(tx));
}

CAmount CWallet::HasMyAssets(const CTransaction& tx) const
{
    for (const CTxIn& txin : tx.vin)
    {
        CAssetOutputEntry assetData;
        GetDebit(txin, ISMINE_ALL, &assetData);
        if (assetData.nAmount > 0)
            return true;
    }

    return false;
}

CAmount CWallet::GetDebit(const CTransaction& tx, const isminefilter& filter) const
{
    CAmount nDebit = 0;
    for (const CTxIn& txin : tx.vin)
    {
        nDebit += GetDebit(txin, filter);
        if (!MoneyRange(nDebit))
            throw std::runtime_error(std::string(__func__) + ": value out of range");
    }
    return nDebit;
}

bool CWallet::IsAllFromMe(const CTransaction& tx, const isminefilter& filter) const
{
    LOCK(cs_wallet);

    for (const CTxIn& txin : tx.vin)
    {
        auto mi = mapWallet.find(txin.prevout.hash);
        if (mi == mapWallet.end())
            return false; // any unknown inputs can't be from us

        const CWalletTx& prev = (*mi).second;

        if (txin.prevout.n >= prev.tx->vout.size())
            return false; // invalid input!

        if (!(IsMine(prev.tx->vout[txin.prevout.n]) & filter))
            return false;
    }
    return true;
}

CAmount CWallet::GetCredit(const CTransaction& tx, const isminefilter& filter) const
{
    CAmount nCredit = 0;
    for (const CTxOut& txout : tx.vout)
    {
        nCredit += GetCredit(txout, filter);
        if (!MoneyRange(nCredit))
            throw std::runtime_error(std::string(__func__) + ": value out of range");
    }
    return nCredit;
}

CAmount CWallet::GetChange(const CTransaction& tx) const
{
    CAmount nChange = 0;
    for (const CTxOut& txout : tx.vout)
    {
        nChange += GetChange(txout);
        if (!MoneyRange(nChange))
            throw std::runtime_error(std::string(__func__) + ": value out of range");
    }
    return nChange;
}

std::string LegacyPassphraseWarning(const SecureVector& passphrase)
{
    const SecureString stored(passphrase.begin(), passphrase.end());
    SecureString normalized;
    if (NormalizeNFKD(stored, normalized) && normalized == stored) return "";
    return _("An earlier version created this wallet without the BIP39 normalization of the passphrase. "
             "To restore it from the recovery words, use -mnemonicpassphraselegacy or the matching option of the setup window. "
             "Other BIP39 wallets open a different wallet with this passphrase.");
}

CPubKey CWallet::GenerateNewSeed()
{
    // If bip44 is not set to true on wallet creation
    if (!hdChain.IsBip44()) {
        hdChain.nVersion = CHDChain::VERSION_HD_CHAIN_SPLIT;
        CKey key;
        key.MakeNewKey(true);
        return DeriveNewSeed(key);
    }

    CHDChain newHdChain(this);
	newHdChain.UseBip44(hdChain.IsBip44());

	// NOTE: empty mnemonic means "generate a new one for me"
	std::string strMnemonic = gArgs.GetArg("-mnemonic", "");
	// NOTE: default mnemonic passphrase is an empty string
	std::string strMnemonicPassphrase = gArgs.GetArg("-mnemonicpassphrase", "");
    // Only to restore: a new wallet always follows BIP39.
    bool legacyPassphrase = !strMnemonic.empty() && gArgs.GetBoolArg("-mnemonicpassphraselegacy", false);

    if (!my_words.empty()) {
        strMnemonic = my_words;
        legacyPassphrase = my_passphrase_legacy;
    }

    if (!my_passphrase.empty()) {
        strMnemonicPassphrase = my_passphrase;
    }

	SecureString vchMnemonic(strMnemonic.begin(), strMnemonic.end());
	SecureString vchMnemonicPassphrase(strMnemonicPassphrase.begin(), strMnemonicPassphrase.end());

	SecureVector& vchSeed = newHdChain.vchSeed;
	if (!newHdChain.SetMnemonic(vchMnemonic, vchMnemonicPassphrase, vchSeed, legacyPassphrase))
		throw std::invalid_argument(_("Invalid mnemonic. Check the recovery words and checksum."));

	g_vchSeed = vchSeed;

	CPubKey seed(vchSeed.begin(), vchSeed.end());
	newHdChain.seed_id = seed.GetID();

    // The address type (and so the PQ flag) is decided before the seed.
    if (hdChain.IsPQEnabled())
        newHdChain.UsePQ(true);

	SetHDChain(newHdChain, false);

	my_passphrase.clear();
	my_passphrase_legacy = false;
	my_words.clear();

	return seed;

}

CPubKey CWallet::DeriveNewSeed(const CKey& key)
{
    int64_t nCreationTime = GetTime();
    CKeyMetadata metadata(nCreationTime);

    // calculate the seed
    CPubKey seed = key.GetPubKey();
    assert(key.VerifyPubKey(seed));

    // set the hd keypath to "s" -> Seed, refers the seed to itself
    metadata.hdKeypath     = "s";
    metadata.hd_seed_id = seed.GetID();

    {
        LOCK(cs_wallet);

        // mem store the metadata
        mapKeyMetadata[seed.GetID()] = metadata;

        // write the key&metadata to the database
        if (!AddKeyPubKey(key, seed))
            throw std::runtime_error(std::string(__func__) + ": AddKeyPubKey failed");
    }

    return seed;
}

bool CWallet::SetHDSeed(const CPubKey& seed)
{
    LOCK(cs_wallet);
    // store the keyid (hash160) together with
    // the child index counter in the database
    // as a hdchain object
    CHDChain newHdChain(this);
    newHdChain.nVersion = CanSupportFeature(FEATURE_HD_SPLIT) ? CHDChain::VERSION_HD_CHAIN_SPLIT : CHDChain::VERSION_HD_BASE;
    newHdChain.seed_id = seed.GetID();
    SetHDChain(newHdChain, false);

    return true;
}

bool CWallet::SetHDChain(const CHDChain& chain, bool memonly)
{
    LOCK(cs_wallet);
    if (!memonly && !CWalletDB(*dbw).WriteHDChain(chain))
        throw std::runtime_error(std::string(__func__) + ": writing chain failed");

    hdChain = chain;
    return true;
}

bool CWallet::IsHDEnabled() const
{
    return !hdChain.seed_id.IsNull();
}

bool CWallet::IsBip44Enabled() const
{
    return IsHDEnabled() && hdChain.bUse_bip44;
}

bool CWallet::IsPQEnabled() const
{
    // PQ derivation requires the BIP44 seed. A chain with bUsePQ set but no
    // BIP44 is a corrupt legacy state (see NIP revision 007): treat it as
    // non-PQ at runtime, without touching the persisted flag — reporting code
    // that needs the raw historical state must read hdChain.IsPQEnabled().
    return IsHDEnabled() && hdChain.IsPQEnabled() && hdChain.IsBip44();
}

bool ParseWalletAddressType(const std::string& name, WalletAddressType& type)
{
    if (name == "legacy") {
        type = WalletAddressType::LEGACY;
    } else if (name == "pq") {
        type = WalletAddressType::PQ;
    } else if (name == "ecdsa") {
        type = WalletAddressType::ECDSA;
    } else {
        return false;
    }
    return true;
}

std::string WalletAddressTypeName(WalletAddressType type)
{
    switch (type) {
    case WalletAddressType::PQ: return "pq";
    case WalletAddressType::ECDSA: return "ecdsa";
    case WalletAddressType::LEGACY: break;
    }
    return "legacy";
}

WalletAddressType CWallet::GetAddressType() const
{
    if (nStoredAddressType == static_cast<uint8_t>(WalletAddressType::ECDSA)) {
        return WalletAddressType::ECDSA;
    }
    // Legacy and PQ are told apart by the HD chain, which also selects the key
    // derivation; this covers wallet files created before the record existed.
    return IsPQEnabled() ? WalletAddressType::PQ : WalletAddressType::LEGACY;
}

bool CWallet::SetAddressType(WalletAddressType type)
{
    LOCK(cs_wallet);
    if (!CWalletDB(*dbw).WriteAddressType(static_cast<uint8_t>(type))) {
        return false;
    }
    nStoredAddressType = static_cast<uint8_t>(type);
    return true;
}

bool CWallet::IsAddressTypeActive(const std::string& addressType, std::string& error)
{
    if (addressType != "pq" && addressType != "ecdsa") {
        return true;
    }
    // Strict v2/v3 outputs are only protected once AuthScript and the strict
    // families apply to the next block; before that none is handed out.
    const Consensus::Params& consensus = GetParams().GetConsensus();
    if (consensus.IsPQWitnessActive(GetSignatureOpcodeCandidateHeight()) && IsStrictAuthScriptActiveInContext()) {
        return true;
    }
    const std::string family = addressType == "pq" ? "Post-quantum addresses" : "Strict ECDSA addresses";
    const int nActivation = std::max(consensus.nOptInFeaturesHeight, consensus.nStrictAuthScriptHeight);
    if (!consensus.nPQWitnessEnabled || nActivation == std::numeric_limits<int>::max()) {
        error = family + " are not active yet on this chain; their activation is not scheduled";
    } else {
        error = strprintf("%s are not active yet on this chain; they apply from block %d", family, nActivation);
    }
    return false;
}

uint32_t GetAntiFeeSnipingLockTime()
{
    AssertLockHeld(cs_main);
    // Discourage fee sniping: a transaction is only valid in the next block,
    // not at a lower height in a fork of the best chain.
    uint32_t nLockTime = chainActive.Height();

    // Occasionally pick a nLockTime further back, so that transactions that
    // are delayed after signing for whatever reason (high-latency mix
    // networks, some CoinJoin implementations) have better privacy.
    if (GetRandInt(10) == 0)
        nLockTime = std::max(0, (int)nLockTime - GetRandInt(100));
    return nLockTime;
}

int64_t CWalletTx::GetTxTime() const
{
    int64_t n = nTimeSmart;
    return n ? n : nTimeReceived;
}

void CWalletTx::GetAmounts(std::list<COutputEntry>& listReceived,
                           std::list<COutputEntry>& listSent, CAmount& nFee, std::string& strSentAccount, const isminefilter& filter) const {

    std::list<CAssetOutputEntry> assetsReceived;
    std::list<CAssetOutputEntry> assetsSent;
    GetAmounts(listReceived, listSent, nFee, strSentAccount, filter, assetsReceived, assetsSent);
}

void CWalletTx::GetAmounts(std::list<COutputEntry>& listReceived,
                           std::list<COutputEntry>& listSent, CAmount& nFee, std::string& strSentAccount, const isminefilter& filter, std::list<CAssetOutputEntry>& assetsReceived, std::list<CAssetOutputEntry>& assetsSent) const
{
#ifdef ENABLE_SELDON
    if (tx.Deferred()) {
        CWalletTx view(*this);
        view.SetTx(tx.Read());
        view.GetAmounts(listReceived, listSent, nFee, strSentAccount, filter, assetsReceived, assetsSent);
        return;
    }
#endif
    nFee = 0;
    listReceived.clear();
    listSent.clear();
    strSentAccount = strFromAccount;

    // Compute fee:
    CAmount nDebit = GetDebit(filter);
    if (nDebit > 0) // debit>0 means we signed/sent this transaction
    {
        CAmount nValueOut = tx->GetValueOut(AreEnforcedValuesDeployed());
        nFee = nDebit - nValueOut;
    }

    // Sent/received.
    const CStrictAuthScriptContext outputContext(StrictAssetContext());
    for (unsigned int i = 0; i < tx->vout.size(); ++i)
    {
        const CTxOut& txout = tx->vout[i];
        isminetype fIsMine = pwallet->IsMine(txout);
        // Only need to handle txouts if AT LEAST one of these is true:
        //   1) they debit from us (sent)
        //   2) the output is to us (received)
        if (nDebit > 0)
        {
            // Don't report 'change' txouts
            if (pwallet->IsChange(txout))
                continue;
        }
        else if (!(fIsMine & filter))
            continue;

        // In either case, we need to get the destination address
        CTxDestination address;

        if (!ExtractDestination(txout.scriptPubKey, address) && !txout.scriptPubKey.IsUnspendable())
        {
            LogPrintf("%s: Failing on the %d tx\n", __func__, i);
            LogPrintf("CWalletTx::GetAmounts: Unknown transaction type found, txid %s\n",
                     this->GetHash().ToString());
            address = CNoDestination();
        }

        if (!txout.scriptPubKey.IsAssetScript()) {
            COutputEntry output = {address, txout.nValue, (int) i};

            // If we are debited by the transaction, add the output as a "sent" entry
            if (nDebit > 0)
                listSent.push_back(output);

            // If we are receiving the output, add it as a "received" entry
            if (fIsMine & filter)
                listReceived.push_back(output);
        }

        /** XNA START */
        if (AreAssetsDeployed()) {
            if (txout.scriptPubKey.IsAssetScript()) {
                CAssetOutputEntry assetoutput;
                assetoutput.vout = i;
                GetAssetData(txout.scriptPubKey, assetoutput);

                // The only asset type we send is transfer_asset. We need to skip all other types for the sent category
                if (nDebit > 0 && assetoutput.type == TX_TRANSFER_ASSET)
                    assetsSent.emplace_back(assetoutput);

                if (fIsMine & filter)
                    assetsReceived.emplace_back(assetoutput);
            }
        }
        /** XNA END */
    }

}

/**
 * Scan active chain for relevant transactions after importing keys. This should
 * be called whenever new keys are added to the wallet, with the oldest key
 * creation time.
 *
 * @return Earliest timestamp that could be successfully scanned from. Timestamp
 * returned will be higher than startTime if relevant blocks could not be read.
 */
int64_t CWallet::RescanFromTime(int64_t startTime, bool update)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(cs_wallet);

    // Find starting block. May be null if nCreateTime is greater than the
    // highest blockchain timestamp, in which case there is nothing that needs
    // to be scanned.
    CBlockIndex* const startBlock = chainActive.FindEarliestAtLeast(startTime - TIMESTAMP_WINDOW);
    LogPrintf("%s: Rescanning last %i blocks\n", __func__, startBlock ? chainActive.Height() - startBlock->nHeight + 1 : 0);

    if (startBlock) {
        const CBlockIndex* const failedBlock = ScanForWalletTransactions(startBlock, nullptr, update);
        if (failedBlock) {
            return failedBlock->GetBlockTimeMax() + TIMESTAMP_WINDOW + 1;
        }
    }
    return startTime;
}

/**
 * Scan the block chain (starting in pindexStart) for transactions
 * from or to us. If fUpdate is true, found transactions that already
 * exist in the wallet will be updated.
 *
 * Returns null if scan was successful. Otherwise, if a complete rescan was not
 * possible (due to pruning or corruption), returns pointer to the most recent
 * block that could not be scanned.
 *
 * If pindexStop is not a nullptr, the scan will stop at the block-index
 * defined by pindexStop
 */
CBlockIndex* CWallet::ScanForWalletTransactions(CBlockIndex* pindexStart, CBlockIndex* pindexStop, bool fUpdate, bool startup)
{
    int64_t nNow = GetTime();
    const CChainParams& chainParams = GetParams();

    if (pindexStop) {
        assert(pindexStop->nHeight >= pindexStart->nHeight);
    }

    CBlockIndex* pindex = pindexStart;
    CBlockIndex* ret = nullptr;
    {
        LOCK2(cs_main, cs_wallet);
        fAbortRescan = false;
        fScanningWallet = true;

        ShowProgress(_("Rescanning..."), 0); // show rescan progress in GUI as dialog or on splashscreen, if -rescan on startup
        double dProgressStart = GuessVerificationProgress(chainParams.TxData(), pindex);
        double dProgressTip = GuessVerificationProgress(chainParams.TxData(), chainActive.Tip());
#ifdef ENABLE_WALLET_SQLITE
        // Only group scans before publication. A failed startup discards the
        // wallet, and the persisted locator still precedes every chunk.
        std::optional<walletdb::sqlite::Batch> chunk;
        if (startup && dbw->sqlite && dbw->sqlite->NeedsWriteGroup()) chunk.emplace(*dbw->sqlite, true);
        unsigned blocks = 0;
#endif
        while (pindex && !fAbortRescan)
        {
            if (pindex->nHeight % 100 == 0 && dProgressTip - dProgressStart > 0.0)
                ShowProgress(_("Rescanning..."), std::max(1, std::min(99, (int)((GuessVerificationProgress(chainParams.TxData(), pindex) - dProgressStart) / (dProgressTip - dProgressStart) * 100))));
            if (GetTime() >= nNow + 60) {
                nNow = GetTime();
                LogPrintf("Still rescanning. At block %d. Progress=%f\n", pindex->nHeight, GuessVerificationProgress(chainParams.TxData(), pindex));
            }

            CBlock block;
            if (ReadBlockFromDisk(block, pindex, GetParams().GetConsensus())) {
#ifdef ENABLE_WALLET_SQLITE
                if (chunk && !blocks) walletdb::sqlite::Require(chunk->BeginGroup());
#endif
                for (size_t posInBlock = 0; posInBlock < block.vtx.size(); ++posInBlock) {
                    AddToWalletIfInvolvingMe(block.vtx[posInBlock], pindex, posInBlock, fUpdate);
                }
#ifdef ENABLE_WALLET_SQLITE
                if (chunk && ++blocks == 128) {
                    walletdb::sqlite::Require(chunk->TxnCommit(), "Could not commit SQLite wallet scan");
                    blocks = 0;
                }
#endif
            } else {
                ret = pindex;
            }
            if (pindex == pindexStop) {
                break;
            }
            pindex = chainActive.Next(pindex);
        }
#ifdef ENABLE_WALLET_SQLITE
        if (blocks) walletdb::sqlite::Require(chunk->TxnCommit(), "Could not commit SQLite wallet scan");
#endif
        if (pindex && fAbortRescan) {
            LogPrintf("Rescan aborted at block %d. Progress=%f\n", pindex->nHeight, GuessVerificationProgress(chainParams.TxData(), pindex));
        }
        ShowProgress(_("Rescanning..."), 100); // hide progress dialog in GUI

        fScanningWallet = false;
    }
    return ret;
}

void CWallet::ReacceptWalletTransactions()
{
    // If transactions aren't being broadcasted, don't let them into local mempool either
    if (!fBroadcastTransactions)
        return;
    LOCK2(cs_main, cs_wallet);
    std::map<int64_t, CWalletTx*> mapSorted;

    // Sort pending wallet transactions based on their initial wallet insertion order
    for (std::pair<const uint256, CWalletTx>& item : mapWallet)
    {
        const uint256& wtxid = item.first;
        CWalletTx& wtx = item.second;
        assert(wtx.GetHash() == wtxid);

        int nDepth = wtx.GetDepthInMainChain();

        if (!wtx.IsCoinBase() && (nDepth == 0 && !wtx.isAbandoned())) {
            mapSorted.insert(std::make_pair(wtx.nOrderPos, &wtx));
        }
    }

    // Try to add wallet transactions to memory pool
    for (std::pair<const int64_t, CWalletTx*>& item : mapSorted)
    {
        CWalletTx& wtx = *(item.second);

        LOCK(mempool.cs);
        CValidationState state;
        wtx.AcceptToMemoryPool(maxTxFee, state);
    }
}

bool CWalletTx::RelayWalletTransaction(CConnman* connman)
{
    assert(pwallet->GetBroadcastTransactions());
    if (!IsCoinBase() && !isAbandoned() && GetDepthInMainChain() == 0)
    {
        /* GetDepthInMainChain already catches known conflicts. */
        CValidationState state;
        if (InMempool() || AcceptToMemoryPool(maxTxFee, state)) {
            LogPrintf("Relaying wtx %s\n", GetHash().ToString());
            if (connman) {
                CInv inv(MSG_TX, GetHash());
                connman->ForEachNode([&inv](CNode* pnode)
                {
                    pnode->PushInventory(inv);
                });
                return true;
            }
        }
    }
    return false;
}

std::set<uint256> CWalletTx::GetConflicts() const
{
    std::set<uint256> result;
    if (pwallet != nullptr)
    {
        uint256 myHash = GetHash();
        result = pwallet->GetConflicts(myHash);
        result.erase(myHash);
    }
    return result;
}

CAmount CWalletTx::GetDebit(const isminefilter& filter) const
{
#ifdef ENABLE_SELDON
    if (!tx.Deferred() && tx->vin.empty())
#else
    if (tx->vin.empty())
#endif
        return 0;

    auto computeDebit = [this](const isminefilter& scope) {
#ifdef ENABLE_SELDON
        if (tx.Deferred()) {
            const CAmount value = pwallet->GetDebit(CTxIn(tx.Funding()), scope);
            if (!MoneyRange(value)) throw std::runtime_error("GetDebit: value out of range");
            return value;
        }
#endif
        return pwallet->GetDebit(*this, scope);
    };
    CAmount debit = 0;
    if(filter & ISMINE_SPENDABLE)
    {
        if (fDebitCached)
            debit += nDebitCached;
        else
        {
            nDebitCached = computeDebit(ISMINE_SPENDABLE);
            fDebitCached = true;
            debit += nDebitCached;
        }
    }
    if(filter & ISMINE_WATCH_ONLY)
    {
        if(fWatchDebitCached)
            debit += nWatchDebitCached;
        else
        {
            nWatchDebitCached = computeDebit(ISMINE_WATCH_ONLY);
            fWatchDebitCached = true;
            debit += nWatchDebitCached;
        }
    }
    return debit;
}

CAmount CWalletTx::GetCredit(const isminefilter& filter) const
{
    // Must wait until coinbase is safely deep enough in the chain before valuing it
    if (IsCoinBase() && GetBlocksToMaturity() > 0)
        return 0;

    CAmount credit = 0;
    if (filter & ISMINE_SPENDABLE)
    {
        // GetBalance can assume transactions in mapWallet won't change
        if (fCreditCached)
            credit += nCreditCached;
        else
        {
            nCreditCached = pwallet->GetCredit(*this, ISMINE_SPENDABLE);
            fCreditCached = true;
            credit += nCreditCached;
        }
    }
    if (filter & ISMINE_WATCH_ONLY)
    {
        if (fWatchCreditCached)
            credit += nWatchCreditCached;
        else
        {
            nWatchCreditCached = pwallet->GetCredit(*this, ISMINE_WATCH_ONLY);
            fWatchCreditCached = true;
            credit += nWatchCreditCached;
        }
    }
    return credit;
}

CAmount CWalletTx::GetImmatureCredit(bool fUseCache) const
{
    if (IsCoinBase() && GetBlocksToMaturity() > 0 && IsInMainChain())
    {
        if (fUseCache && fImmatureCreditCached)
            return nImmatureCreditCached;
        nImmatureCreditCached = pwallet->GetCredit(*this, ISMINE_SPENDABLE);
        fImmatureCreditCached = true;
        return nImmatureCreditCached;
    }

    return 0;
}

CAmount CWalletTx::GetAvailableCredit(bool fUseCache) const
{
#ifdef ENABLE_SELDON
    // The sole OP_RETURN output cannot be spent.
    if (tx.Deferred()) return 0;
#endif
    if (pwallet == nullptr)
        return 0;

    // Must wait until coinbase is safely deep enough in the chain before valuing it
    if (IsCoinBase() && GetBlocksToMaturity() > 0)
        return 0;

    if (fUseCache && fAvailableCreditCached)
        return nAvailableCreditCached;

    CAmount nCredit = 0;
    uint256 hashTx = GetHash();
    for (unsigned int i = 0; i < tx->vout.size(); i++)
    {
        if (!pwallet->IsSpent(hashTx, i))
        {
            const CTxOut &txout = tx->vout[i];
            nCredit += pwallet->GetCredit(txout, ISMINE_SPENDABLE);
            if (!MoneyRange(nCredit))
                throw std::runtime_error(std::string(__func__) + " : value out of range");
        }
    }

    nAvailableCreditCached = nCredit;
    fAvailableCreditCached = true;
    return nCredit;
}

CAmount CWalletTx::GetImmatureWatchOnlyCredit(const bool& fUseCache) const
{
    if (IsCoinBase() && GetBlocksToMaturity() > 0 && IsInMainChain())
    {
        if (fUseCache && fImmatureWatchCreditCached)
            return nImmatureWatchCreditCached;
        nImmatureWatchCreditCached = pwallet->GetCredit(*this, ISMINE_WATCH_ONLY);
        fImmatureWatchCreditCached = true;
        return nImmatureWatchCreditCached;
    }

    return 0;
}

CAmount CWalletTx::GetAvailableWatchOnlyCredit(const bool& fUseCache) const
{
#ifdef ENABLE_SELDON
    if (tx.Deferred() && pwallet) {
        if (pwallet->UnwatchedDeposit(tx)) return 0;
        CWalletTx view(*this);
        view.SetTx(tx.Read());
        return view.GetAvailableWatchOnlyCredit(fUseCache);
    }
#endif
    if (pwallet == nullptr)
        return 0;

    // Must wait until coinbase is safely deep enough in the chain before valuing it
    if (IsCoinBase() && GetBlocksToMaturity() > 0)
        return 0;

    if (fUseCache && fAvailableWatchCreditCached)
        return nAvailableWatchCreditCached;

    CAmount nCredit = 0;
    for (unsigned int i = 0; i < tx->vout.size(); i++)
    {
        if (!pwallet->IsSpent(GetHash(), i))
        {
            const CTxOut &txout = tx->vout[i];
            nCredit += pwallet->GetCredit(txout, ISMINE_WATCH_ONLY);
            if (!MoneyRange(nCredit))
                throw std::runtime_error(std::string(__func__) + ": value out of range");
        }
    }

    nAvailableWatchCreditCached = nCredit;
    fAvailableWatchCreditCached = true;
    return nCredit;
}

CAmount CWalletTx::GetChange() const
{
    if (fChangeCached)
        return nChangeCached;
    nChangeCached = pwallet->GetChange(*this);
    fChangeCached = true;
    return nChangeCached;
}

bool CWalletTx::InMempool() const
{
    LOCK(mempool.cs);
    return mempool.exists(GetHash());
}

bool CWalletTx::IsTrusted() const
{
    // Quick answer in most cases
#ifdef ENABLE_SELDON
    // Only locktime-zero deposits with a final sequence can be deferred.
    if (!tx.Deferred() && !CheckFinalTx(*this))
#else
    if (!CheckFinalTx(*this))
#endif
        return false;
    int nDepth = GetDepthInMainChain();
    if (nDepth >= 1)
        return true;
    if (nDepth < 0)
        return false;
    if (!bSpendZeroConfChange || !IsFromMe(ISMINE_ALL)) // using wtx's cached debit
        return false;

    // Don't trust unconfirmed transactions from us unless they are in the mempool.
    if (!InMempool())
        return false;

#ifdef ENABLE_SELDON
    if (tx.Deferred()) return pwallet->IsMine(CTxIn(tx.Funding())) == ISMINE_SPENDABLE;
#endif
    // Trusted if all inputs are from us and are in the mempool:
    for (const CTxIn& txin : tx->vin)
    {
        // Transactions not sent by us: not trusted
        const CWalletTx* parent = pwallet->GetWalletTx(txin.prevout.hash);
        if (parent == nullptr)
            return false;
        const CTxOut& parentOut = parent->tx->vout[txin.prevout.n];
        if (pwallet->IsMine(parentOut) != ISMINE_SPENDABLE)
            return false;
    }
    return true;
}

bool CWalletTx::IsEquivalentTo(const CWalletTx& _tx) const
{
        CMutableTransaction tx1 = *this->tx;
        CMutableTransaction tx2 = *_tx.tx;
        for (auto& txin : tx1.vin) txin.scriptSig = CScript();
        for (auto& txin : tx2.vin) txin.scriptSig = CScript();
        return CTransaction(tx1) == CTransaction(tx2);
}

std::vector<uint256> CWallet::ResendWalletTransactionsBefore(int64_t nTime, CConnman* connman)
{
    std::vector<uint256> result;

    LOCK(cs_wallet);

    // Sort them in chronological order
    std::multimap<unsigned int, CWalletTx*> mapSorted;
    for (std::pair<const uint256, CWalletTx>& item : mapWallet)
    {
        CWalletTx& wtx = item.second;
        // Don't rebroadcast if newer than nTime:
        if (wtx.nTimeReceived > nTime)
            continue;
        // Only transactions this wallet signed (they spend its coins): a
        // payment it merely received is the sender's to rebroadcast, and
        // announcing it again would point at the receiver (NIP-047, 047c D1).
        if (!wtx.IsFromMe(ISMINE_SPENDABLE))
            continue;
        mapSorted.insert(std::make_pair(wtx.nTimeReceived, &wtx));
    }
    for (std::pair<const unsigned int, CWalletTx*>& item : mapSorted)
    {
        CWalletTx& wtx = *item.second;
        if (wtx.RelayWalletTransaction(connman))
            result.push_back(wtx.GetHash());
    }
    return result;
}

void CWallet::ResendWalletTransactions(int64_t nBestBlockTime, CConnman* connman)
{
    // Do this infrequently and randomly to avoid giving away
    // that these are our transactions.
    if (GetTime() < nNextResend || !fBroadcastTransactions)
        return;
    bool fFirst = (nNextResend == 0);
    nNextResend = GetTime() + GetRand(30 * 60);
    if (fFirst)
        return;

    // Only do it if there's been a new block since last time
    if (nBestBlockTime < nLastResend)
        return;
    nLastResend = GetTime();

    // Rebroadcast unconfirmed txes older than 5 minutes before the last
    // block was found:
    std::vector<uint256> relayed = ResendWalletTransactionsBefore(nBestBlockTime-5*60, connman);
    if (!relayed.empty())
        LogPrintf("%s: rebroadcast %u unconfirmed transactions\n", __func__, relayed.size());
}

/** @} */ // end of mapWallet




/** @defgroup Actions
 *
 * @{
 */


CAmount CWallet::GetBalance() const
{
    CAmount nTotal = 0;
    {
        LOCK2(cs_main, cs_wallet);
        for (std::map<uint256, CWalletTx>::const_iterator it = mapWallet.begin(); it != mapWallet.end(); ++it)
        {
            const CWalletTx* pcoin = &(*it).second;
            if (pcoin->IsTrusted())
                nTotal += pcoin->GetAvailableCredit();
        }
    }

    return nTotal;
}

CAmount CWallet::GetUnconfirmedBalance() const
{
    CAmount nTotal = 0;
    {
        LOCK2(cs_main, cs_wallet);
        for (std::map<uint256, CWalletTx>::const_iterator it = mapWallet.begin(); it != mapWallet.end(); ++it)
        {
            const CWalletTx* pcoin = &(*it).second;
            if (!pcoin->IsTrusted() && pcoin->GetDepthInMainChain() == 0 && pcoin->InMempool())
                nTotal += pcoin->GetAvailableCredit();
        }
    }
    return nTotal;
}

CAmount CWallet::GetImmatureBalance() const
{
    CAmount nTotal = 0;
    {
        LOCK2(cs_main, cs_wallet);
        for (std::map<uint256, CWalletTx>::const_iterator it = mapWallet.begin(); it != mapWallet.end(); ++it)
        {
            const CWalletTx* pcoin = &(*it).second;
            nTotal += pcoin->GetImmatureCredit();
        }
    }
    return nTotal;
}

CAmount CWallet::GetWatchOnlyBalance() const
{
    CAmount nTotal = 0;
    {
        LOCK2(cs_main, cs_wallet);
        for (std::map<uint256, CWalletTx>::const_iterator it = mapWallet.begin(); it != mapWallet.end(); ++it)
        {
            const CWalletTx* pcoin = &(*it).second;
            if (pcoin->IsTrusted())
                nTotal += pcoin->GetAvailableWatchOnlyCredit();
        }
    }

    return nTotal;
}

CAmount CWallet::GetUnconfirmedWatchOnlyBalance() const
{
    CAmount nTotal = 0;
    {
        LOCK2(cs_main, cs_wallet);
        for (std::map<uint256, CWalletTx>::const_iterator it = mapWallet.begin(); it != mapWallet.end(); ++it)
        {
            const CWalletTx* pcoin = &(*it).second;
            if (!pcoin->IsTrusted() && pcoin->GetDepthInMainChain() == 0 && pcoin->InMempool())
                nTotal += pcoin->GetAvailableWatchOnlyCredit();
        }
    }
    return nTotal;
}

CAmount CWallet::GetImmatureWatchOnlyBalance() const
{
    CAmount nTotal = 0;
    {
        LOCK2(cs_main, cs_wallet);
        for (std::map<uint256, CWalletTx>::const_iterator it = mapWallet.begin(); it != mapWallet.end(); ++it)
        {
            const CWalletTx* pcoin = &(*it).second;
            nTotal += pcoin->GetImmatureWatchOnlyCredit();
        }
    }
    return nTotal;
}

// Calculate total balance in a different way from GetBalance. The biggest
// difference is that GetBalance sums up all unspent TxOuts paying to the
// wallet, while this sums up both spent and unspent TxOuts paying to the
// wallet, and then subtracts the values of TxIns spending from the wallet. This
// also has fewer restrictions on which unconfirmed transactions are considered
// trusted.
CAmount CWallet::GetLegacyBalance(const isminefilter& filter, int minDepth, const std::string* account) const
{
    LOCK2(cs_main, cs_wallet);

    CAmount balance = 0;
    for (const auto& entry : mapWallet) {
        const CWalletTx& wtx = entry.second;
        const int depth = wtx.GetDepthInMainChain();
#ifdef ENABLE_SELDON
        if (UnwatchedDeposit(wtx.tx)) {
            if (depth >= 0 && (!account || *account == wtx.strFromAccount)) balance -= wtx.GetDebit(filter);
            continue;
        }
#endif
        if (depth < 0 || !CheckFinalTx(*wtx.tx) || wtx.GetBlocksToMaturity() > 0) {
            continue;
        }

        // Loop through tx outputs and add incoming payments. For outgoing txs,
        // treat change outputs specially, as part of the amount debited.
        CAmount debit = wtx.GetDebit(filter);
        const bool outgoing = debit > 0;
        for (const CTxOut& out : wtx.tx->vout) {
            if (outgoing && IsChange(out)) {
                debit -= out.nValue;
            } else if (IsMine(out) & filter && depth >= minDepth && (!account || *account == GetAccountName(out.scriptPubKey))) {
                balance += out.nValue;
            }
        }

        // For outgoing txs, subtract amount debited.
        if (outgoing && (!account || *account == wtx.strFromAccount)) {
            balance -= debit;
        }
    }

    if (account) {
        balance += CWalletDB(*dbw).GetAccountCreditDebit(*account);
    }

    return balance;
}

CAmount CWallet::GetAvailableBalance(const CCoinControl* coinControl) const
{
    LOCK2(cs_main, cs_wallet);

    CAmount balance = 0;
    std::vector<COutput> vCoins;
    AvailableCoins(vCoins, true, coinControl);
    for (const COutput& out : vCoins) {
        if (out.fSpendable) {
            balance += out.tx->tx->vout[out.i].nValue;
        }
    }
    return balance;
}


void CWallet::AvailableCoins(std::vector<COutput> &vCoins, bool fOnlySafe, const CCoinControl *coinControl, const CAmount &nMinimumAmount, const CAmount &nMaximumAmount, const CAmount &nMinimumSumAmount, const uint64_t &nMaximumCount, const int &nMinDepth, const int &nMaxDepth) const
{
    std::map<std::string, std::vector<COutput> > mapAssetCoins;
    AvailableCoinsAll(vCoins, mapAssetCoins, true, false, fOnlySafe, coinControl, nMinimumAmount, nMaximumAmount, nMinimumSumAmount, nMaximumCount, nMinDepth, nMaxDepth);
}

void CWallet::AvailableAssets(std::map<std::string, std::vector<COutput> > &mapAssetCoins, bool fOnlySafe,
                              const CCoinControl *coinControl, const CAmount &nMinimumAmount,
                              const CAmount &nMaximumAmount, const CAmount &nMinimumSumAmount,
                              const uint64_t &nMaximumCount, const int &nMinDepth, const int &nMaxDepth) const
{
    if (!AreAssetsDeployed())
        return;

    std::vector<COutput> vCoins;

    AvailableCoinsAll(vCoins, mapAssetCoins, false, true, fOnlySafe, coinControl, nMinimumAmount, nMaximumAmount, nMinimumSumAmount, nMaximumCount, nMinDepth, nMaxDepth);
}

void CWallet::AvailableCoinsWithAssets(std::vector<COutput> &vCoins, std::map<std::string, std::vector<COutput> > &mapAssetCoins,
                              bool fOnlySafe, const CCoinControl *coinControl, const CAmount &nMinimumAmount,
                              const CAmount &nMaximumAmount, const CAmount &nMinimumSumAmount,
                              const uint64_t &nMaximumCount, const int &nMinDepth, const int &nMaxDepth) const
{
    AvailableCoinsAll(vCoins, mapAssetCoins, true, AreAssetsDeployed(), fOnlySafe, coinControl, nMinimumAmount, nMaximumAmount, nMinimumSumAmount, nMaximumCount, nMinDepth, nMaxDepth);
}

void CWallet::AvailableCoinsAll(std::vector<COutput>& vCoins, std::map<std::string, std::vector<COutput> >& mapAssetCoins, bool fGetXNA, bool fGetAssets, bool fOnlySafe, const CCoinControl *coinControl, const CAmount& nMinimumAmount, const CAmount& nMaximumAmount, const CAmount& nMinimumSumAmount, const uint64_t& nMaximumCount, const int& nMinDepth, const int& nMaxDepth) const {
    vCoins.clear();

    {
        LOCK2(cs_main, cs_wallet);

        CAmount nTotal = 0;

        /** XNA START */
        bool fXNALimitHit = false;
        // A set of the hashes that have already been used
        std::set<uint256> usedMempoolHashes;

        std::map<std::string, CAmount> mapAssetTotals;
        std::map<uint256, COutPoint> mapOutPoints;
        std::set<std::string> setAssetMaxFound;
        // Turn the OutPoints into a map that is easily interatable.
        for (std::map<uint256, CWalletTx>::const_iterator it = mapWallet.begin(); it != mapWallet.end(); ++it) {
            const uint256 &wtxid = it->first;
            const CWalletTx *pcoin = &(*it).second;

#ifdef ENABLE_SELDON
            if (UnwatchedDeposit(pcoin->tx)) continue;
#endif
            if (!CheckFinalTx(*pcoin))
                continue;

            if (pcoin->IsCoinBase() && pcoin->GetBlocksToMaturity() > 0)
                continue;

            int nDepth = pcoin->GetDepthInMainChain();
            if (nDepth < 0)
                continue;

            // We should not consider coins which aren't at least in our mempool
            // It's possible for these to be conflicted via ancestors which we may never be able to detect
            if (nDepth == 0 && !pcoin->InMempool())
                continue;

            bool safeTx = pcoin->IsTrusted();

            // We should not consider coins from transactions that are replacing
            // other transactions.
            //
            // Example: There is a transaction A which is replaced by bumpfee
            // transaction B. In this case, we want to prevent creation of
            // a transaction B' which spends an output of B.
            //
            // Reason: If transaction A were initially confirmed, transactions B
            // and B' would no longer be valid, so the user would have to create
            // a new transaction C to replace B'. However, in the case of a
            // one-block reorg, transactions B' and C might BOTH be accepted,
            // when the user only wanted one of them. Specifically, there could
            // be a 1-block reorg away from the chain where transactions A and C
            // were accepted to another chain where B, B', and C were all
            // accepted.
            if (nDepth == 0 && pcoin->mapValue.count("replaces_txid")) {
                safeTx = false;
            }

            // Similarly, we should not consider coins from transactions that
            // have been replaced. In the example above, we would want to prevent
            // creation of a transaction A' spending an output of A, because if
            // transaction B were initially confirmed, conflicting with A and
            // A', we wouldn't want to the user to create a transaction D
            // intending to replace A', but potentially resulting in a scenario
            // where A, A', and D could all be accepted (instead of just B and
            // D, or just A and A' like the user would want).
            if (nDepth == 0 && pcoin->mapValue.count("replaced_by_txid")) {
                safeTx = false;
            }

            if (fOnlySafe && !safeTx) {
                continue;
            }

            if (nDepth < nMinDepth || nDepth > nMaxDepth)
                continue;

            const CStrictAuthScriptContext outputContext(pcoin->StrictAssetContext());
            for (unsigned int i = 0; i < pcoin->tx->vout.size(); i++) {

                int nType;
                bool fIsOwner;
                bool isAssetScript = pcoin->tx->vout[i].scriptPubKey.IsAssetScript(nType, fIsOwner);
                if (coinControl && !isAssetScript && coinControl->HasSelected() && !coinControl->fAllowOtherInputs && !coinControl->IsSelected(COutPoint((*it).first, i)))
                    continue;

                if (coinControl && isAssetScript && coinControl->HasAssetSelected() && !coinControl->fAllowOtherInputs && !coinControl->IsAssetSelected(COutPoint((*it).first, i)))
                    continue;

                if (IsLockedCoin((*it).first, i))
                    continue;

                if (IsSpent(wtxid, i))
                    continue;

                isminetype mine = IsMine(pcoin->tx->vout[i]);

                if (mine == ISMINE_NO) {
                    continue;
                }

                bool fSpendableIn = ((mine & ISMINE_SPENDABLE) != ISMINE_NO) ||
                                    (coinControl && coinControl->fAllowWatchOnly &&
                                     (mine & ISMINE_WATCH_SOLVABLE) != ISMINE_NO);
                bool fSolvableIn = (mine & (ISMINE_SPENDABLE | ISMINE_WATCH_SOLVABLE)) != ISMINE_NO;

                std::string address;

                // Looking for Asset Tx OutPoints Only
                if (fGetAssets && AreAssetsDeployed() && isAssetScript) {

                    CAssetOutputEntry output_data;
                    if (!GetAssetData(pcoin->tx->vout[i].scriptPubKey, output_data))
                        continue;

                    address = EncodeDestination(output_data.destination);

                    // If we already have the maximum amount or size for this asset, skip it
                    if (setAssetMaxFound.count(output_data.assetName))
                        continue;

                    if (IsAssetNameAnRestricted(output_data.assetName)) {
                        if (passets->CheckForAddressRestriction(output_data.assetName, address, true)) {
                            continue;
                        }
                    }

                    // Initialize the map vector is it doesn't exist yet
                    if (!mapAssetCoins.count(output_data.assetName)) {
                        std::vector<COutput> vOutput;
                        mapAssetCoins.insert(std::make_pair(output_data.assetName, vOutput));
                    }

                    // Add the COutput to the map of available Asset Coins
                    mapAssetCoins.at(output_data.assetName).push_back(
                            COutput(pcoin, i, nDepth, fSpendableIn, fSolvableIn, safeTx));

                    // Initialize the map of current asset totals
                    if (!mapAssetTotals.count(output_data.assetName))
                        mapAssetTotals[output_data.assetName] = 0;

                    // Update the map of totals depending the which type of asset tx we are looking at
                    mapAssetTotals[output_data.assetName] += output_data.nAmount;

                    // Checks the sum amount of all UTXO's, and adds to the set of assets that we found the max for
                    if (nMinimumSumAmount != MAX_MONEY) {
                        if (mapAssetTotals[output_data.assetName] >= nMinimumSumAmount)
                            setAssetMaxFound.insert(output_data.assetName);
                    }

                    // Checks the maximum number of UTXO's, and addes to set of of asset that we found the max for
                    if (nMaximumCount > 0 && mapAssetCoins[output_data.assetName].size() >= nMaximumCount) {
                        setAssetMaxFound.insert(output_data.assetName);
                    }
                }

                if (fGetXNA) { // Looking for XNA Tx OutPoints Only
                    if (fXNALimitHit) // We hit our limit
                        continue;

                    // We only want XNA OutPoints. Don't include Asset OutPoints
                    if (isAssetScript)
                        continue;

                    vCoins.push_back(COutput(pcoin, i, nDepth, fSpendableIn, fSolvableIn, safeTx));

                    // Checks the sum amount of all UTXO's.
                    if (nMinimumSumAmount != MAX_MONEY) {
                        nTotal += pcoin->tx->vout[i].nValue;

                        if (nTotal >= nMinimumSumAmount) {
                            fXNALimitHit = true;
                        }
                    }

                    // Checks the maximum number of UTXO's.
                    if (nMaximumCount > 0 && vCoins.size() >= nMaximumCount) {
                        fXNALimitHit = true;
                    }
                    continue;
                }
            }
        }
        /** XNA END */
    }
}

/** XNA START */

std::map<CTxDestination, std::vector<COutput>> CWallet::ListAssets() const
{
    // TODO: Add AssertLockHeld(cs_wallet) here.
    //
    // Because the return value from this function contains pointers to
    // CWalletTx objects, callers to this function really should acquire the
    // cs_wallet lock before calling it. However, the current caller doesn't
    // acquire this lock yet. There was an attempt to add the missing lock in
    // https://github.com/bitcoin/bitcoin/pull/10340, but that change has been
    // postponed until after https://github.com/bitcoin/bitcoin/pull/10244 to
    // avoid adding some extra complexity to the Qt code.

    std::map<CTxDestination, std::vector<COutput>> result;

    std::map<std::string, std::vector<COutput> > mapAssets;
    AvailableAssets(mapAssets);

    LOCK2(cs_main, cs_wallet);
    for (auto asset : mapAssets) {
        for (auto &coin : asset.second) {
            CTxDestination address;
            if (coin.fSpendable &&
                ExtractDestination(FindNonChangeParentOutput(*coin.tx->tx, coin.i).scriptPubKey, address)) {
                result[address].emplace_back(std::move(coin));
            }
        }
    }

    std::vector<COutPoint> lockedCoins;
    ListLockedCoins(lockedCoins);
    for (const auto& output : lockedCoins) {
        auto it = mapWallet.find(output.hash);
        if (it != mapWallet.end()) {
            if (output.n >= it->second.tx->vout.size()) continue;
            const CStrictAuthScriptContext outputContext(it->second.StrictAssetContext());
            if (!it->second.tx->vout[output.n].scriptPubKey.IsAssetScript()) continue;
            int depth = it->second.GetDepthInMainChain();
            if (depth >= 0 &&
                IsMine(it->second.tx->vout[output.n]) == ISMINE_SPENDABLE) {
                CTxDestination address;
                if (ExtractDestination(FindNonChangeParentOutput(*it->second.tx, output.n).scriptPubKey, address)) {
                    result[address].emplace_back(
                        &it->second, output.n, depth, true /* spendable */, true /* solvable */, false /* safe */);
                }
            }
        }
    }

    return result;
}

/** XNA END */

std::map<CTxDestination, std::vector<COutput>> CWallet::ListCoins() const
{
    // TODO: Add AssertLockHeld(cs_wallet) here.
    //
    // Because the return value from this function contains pointers to
    // CWalletTx objects, callers to this function really should acquire the
    // cs_wallet lock before calling it. However, the current caller doesn't
    // acquire this lock yet. There was an attempt to add the missing lock in
    // https://github.com/bitcoin/bitcoin/pull/10340, but that change has been
    // postponed until after https://github.com/bitcoin/bitcoin/pull/10244 to
    // avoid adding some extra complexity to the Qt code.

    std::map<CTxDestination, std::vector<COutput>> result;

    std::vector<COutput> availableCoins;
    AvailableCoins(availableCoins);

    LOCK2(cs_main, cs_wallet);
    for (auto& coin : availableCoins) {
        CTxDestination address;
        if (coin.fSpendable &&
            ExtractDestination(FindNonChangeParentOutput(*coin.tx->tx, coin.i).scriptPubKey, address)) {
            result[address].emplace_back(std::move(coin));
        }
    }

    std::vector<COutPoint> lockedCoins;
    ListLockedCoins(lockedCoins);
    for (const auto& output : lockedCoins) {
        auto it = mapWallet.find(output.hash);
        if (it != mapWallet.end()) {
            int depth = it->second.GetDepthInMainChain();
            if (depth >= 0 && output.n < it->second.tx->vout.size() &&
                IsMine(it->second.tx->vout[output.n]) == ISMINE_SPENDABLE) {
                CTxDestination address;
                if (ExtractDestination(FindNonChangeParentOutput(*it->second.tx, output.n).scriptPubKey, address)) {
                    result[address].emplace_back(
                            &it->second, output.n, depth, true /* spendable */, true /* solvable */, false /* safe */);
                }
            }
        }
    }

    return result;
}

const CTxOut& CWallet::FindNonChangeParentOutput(const CTransaction& tx, int output) const
{
    const CTransaction* ptx = &tx;
    int n = output;
    while (IsChange(ptx->vout[n]) && ptx->vin.size() > 0) {
        const COutPoint& prevout = ptx->vin[0].prevout;
        auto it = mapWallet.find(prevout.hash);
        if (it == mapWallet.end() || it->second.tx->vout.size() <= prevout.n ||
            !IsMine(it->second.tx->vout[prevout.n])) {
            break;
        }
        ptx = it->second.tx.get();
        n = prevout.n;
    }
    return ptx->vout[n];
}

static void ApproximateBestSubset(const std::vector<CInputCoin>& vValue, const CAmount& nTotalLower, const CAmount& nTargetValue,
                                  std::vector<char>& vfBest, CAmount& nBest, int iterations = 1000)
{
    std::vector<char> vfIncluded;

    vfBest.assign(vValue.size(), true);
    nBest = nTotalLower;

    FastRandomContext insecure_rand;

    for (int nRep = 0; nRep < iterations && nBest != nTargetValue; nRep++)
    {
        vfIncluded.assign(vValue.size(), false);
        CAmount nTotal = 0;
        bool fReachedTarget = false;
        for (int nPass = 0; nPass < 2 && !fReachedTarget; nPass++)
        {
            for (unsigned int i = 0; i < vValue.size(); i++)
            {
                //The solver here uses a randomized algorithm,
                //the randomness serves no real security purpose but is just
                //needed to prevent degenerate behavior and it is important
                //that the rng is fast. We do not use a constant random sequence,
                //because there may be some privacy improvement by making
                //the selection random.
                if (nPass == 0 ? insecure_rand.randbool() : !vfIncluded[i])
                {
                    nTotal += vValue[i].txout.nValue;
                    vfIncluded[i] = true;
                    if (nTotal >= nTargetValue)
                    {
                        fReachedTarget = true;
                        if (nTotal < nBest)
                        {
                            nBest = nTotal;
                            vfBest = vfIncluded;
                        }
                        nTotal -= vValue[i].txout.nValue;
                        vfIncluded[i] = false;
                    }
                }
            }
        }
    }
}

static void ApproximateBestAssetSubset(const std::vector<std::pair<CInputCoin, CAmount> >& vValue, const CAmount& nTotalLower, const CAmount& nTargetValue,
                                  std::vector<char>& vfBest, CAmount& nBest, int iterations = 1000)
{
    std::vector<char> vfIncluded;

    vfBest.assign(vValue.size(), true);
    nBest = nTotalLower;

    FastRandomContext insecure_rand;

    for (int nRep = 0; nRep < iterations && nBest != nTargetValue; nRep++)
    {
        vfIncluded.assign(vValue.size(), false);
        CAmount nTotal = 0;
        bool fReachedTarget = false;
        for (int nPass = 0; nPass < 2 && !fReachedTarget; nPass++)
        {
            for (unsigned int i = 0; i < vValue.size(); i++)
            {
                //The solver here uses a randomized algorithm,
                //the randomness serves no real security purpose but is just
                //needed to prevent degenerate behavior and it is important
                //that the rng is fast. We do not use a constant random sequence,
                //because there may be some privacy improvement by making
                //the selection random.
                if (nPass == 0 ? insecure_rand.randbool() : !vfIncluded[i])
                {
                    nTotal += vValue[i].second;
                    vfIncluded[i] = true;
                    if (nTotal >= nTargetValue)
                    {
                        fReachedTarget = true;
                        if (nTotal < nBest)
                        {
                            nBest = nTotal;
                            vfBest = vfIncluded;
                        }
                        nTotal -= vValue[i].second;
                        vfIncluded[i] = false;
                    }
                }
            }
        }
    }
}

bool CWallet::SelectCoinsMinConf(const CAmount& nTargetValue, const int nConfMine, const int nConfTheirs, const uint64_t nMaxAncestors, std::vector<COutput> vCoins,
                                 std::set<CInputCoin>& setCoinsRet, CAmount& nValueRet) const
{
    setCoinsRet.clear();
    nValueRet = 0;

    // List of values less than target
    boost::optional<CInputCoin> coinLowestLarger;
    std::vector<CInputCoin> vValue;
    CAmount nTotalLower = 0;

    Shuffle(vCoins.begin(), vCoins.end(), FastRandomContext());

    for (const COutput &output : vCoins)
    {
        if (!output.fSpendable)
            continue;

        const CWalletTx *pcoin = output.tx;

        if (output.nDepth < (pcoin->IsFromMe(ISMINE_ALL) ? nConfMine : nConfTheirs))
            continue;

        if (!mempool.TransactionWithinChainLimit(pcoin->GetHash(), nMaxAncestors))
            continue;

        int i = output.i;

        CInputCoin coin = CInputCoin(pcoin, i);

        if (coin.txout.nValue == nTargetValue)
        {
            setCoinsRet.insert(coin);
            nValueRet += coin.txout.nValue;
            return true;
        }
        else if (coin.txout.nValue < nTargetValue + MIN_CHANGE)
        {
            vValue.push_back(coin);
            nTotalLower += coin.txout.nValue;
        }
        else if (!coinLowestLarger || coin.txout.nValue < coinLowestLarger->txout.nValue)
        {
            coinLowestLarger = coin;
        }
    }

    if (nTotalLower == nTargetValue)
    {
        for (const auto& input : vValue)
        {
            setCoinsRet.insert(input);
            nValueRet += input.txout.nValue;
        }
        return true;
    }

    if (nTotalLower < nTargetValue)
    {
        if (!coinLowestLarger)
            return false;
        setCoinsRet.insert(coinLowestLarger.get());
        nValueRet += coinLowestLarger->txout.nValue;
        return true;
    }

    // Solve subset sum by stochastic approximation
    std::sort(vValue.begin(), vValue.end(), CompareValueOnly());
    std::reverse(vValue.begin(), vValue.end());
    std::vector<char> vfBest;
    CAmount nBest;

    ApproximateBestSubset(vValue, nTotalLower, nTargetValue, vfBest, nBest);
    if (nBest != nTargetValue && nTotalLower >= nTargetValue + MIN_CHANGE)
        ApproximateBestSubset(vValue, nTotalLower, nTargetValue + MIN_CHANGE, vfBest, nBest);

    // If we have a bigger coin and (either the stochastic approximation didn't find a good solution,
    //                                   or the next bigger coin is closer), return the bigger coin
    if (coinLowestLarger &&
        ((nBest != nTargetValue && nBest < nTargetValue + MIN_CHANGE) || coinLowestLarger->txout.nValue <= nBest))
    {
        setCoinsRet.insert(coinLowestLarger.get());
        nValueRet += coinLowestLarger->txout.nValue;
    }
    else {
        for (unsigned int i = 0; i < vValue.size(); i++)
            if (vfBest[i])
            {
                setCoinsRet.insert(vValue[i]);
                nValueRet += vValue[i].txout.nValue;
            }

        if (LogAcceptCategory(BCLog::SELECTCOINS)) {
            LogPrint(BCLog::SELECTCOINS, "SelectCoins() best subset: ");
            for (unsigned int i = 0; i < vValue.size(); i++) {
                if (vfBest[i]) {
                    LogPrint(BCLog::SELECTCOINS, "%s ", FormatMoney(vValue[i].txout.nValue));
                }
            }
            LogPrint(BCLog::SELECTCOINS, "total %s\n", FormatMoney(nBest));
        }
    }

    return true;
}

bool CWallet::SelectCoins(const std::vector<COutput>& vAvailableCoins, const CAmount& nTargetValue, std::set<CInputCoin>& setCoinsRet, CAmount& nValueRet, const CCoinControl* coinControl, bool* fMixNeeded) const
{
    if (fMixNeeded) *fMixNeeded = false;
    std::vector<COutput> vCoins(vAvailableCoins);

    // coin control -> return all selected outputs (we want all selected to go into the transaction for sure)
    if (coinControl && coinControl->HasSelected() && !coinControl->fAllowOtherInputs)
    {
        for (const COutput& out : vCoins)
        {
            if (!out.fSpendable)
                 continue;
            nValueRet += out.tx->tx->vout[out.i].nValue;
            setCoinsRet.insert(CInputCoin(out.tx, out.i));
        }
        return (nValueRet >= nTargetValue);
    }

    // calculate value from preset inputs and store them
    std::set<CInputCoin> setPresetCoins;
    CAmount nValueFromPresetInputs = 0;

    std::vector<COutPoint> vPresetInputs;
    if (coinControl)
        coinControl->ListSelected(vPresetInputs);
    for (const COutPoint& outpoint : vPresetInputs)
    {
        std::map<uint256, CWalletTx>::const_iterator it = mapWallet.find(outpoint.hash);
        if (it != mapWallet.end())
        {
            const CWalletTx* pcoin = &it->second;
            // Clearly invalid input, fail
            if (pcoin->tx->vout.size() <= outpoint.n)
                return false;
            nValueFromPresetInputs += pcoin->tx->vout[outpoint.n].nValue;
            setPresetCoins.insert(CInputCoin(pcoin, outpoint.n));
        }
        // Allow non-wallet inputs
    }

    // remove preset inputs from vCoins
    for (std::vector<COutput>::iterator it = vCoins.begin(); it != vCoins.end() && coinControl && coinControl->HasSelected();)
    {
        if (setPresetCoins.count(CInputCoin(it->tx, it->i)))
            it = vCoins.erase(it);
        else
            ++it;
    }

    size_t nMaxChainLength = std::min(gArgs.GetArg("-limitancestorcount", DEFAULT_ANCESTOR_LIMIT), gArgs.GetArg("-limitdescendantcount", DEFAULT_DESCENDANT_LIMIT));
    bool fRejectLongChains = gArgs.GetBoolArg("-walletrejectlongchains", DEFAULT_WALLET_REJECT_LONG_CHAINS);

    struct Level { int nConfMine; int nConfTheirs; uint64_t nMaxAncestors; };
    std::vector<Level> levels{{1, 6, 0}, {1, 1, 0}};
    if (bSpendZeroConfChange) {
        levels.push_back({0, 1, 2});
        levels.push_back({0, 1, std::min((size_t)4, nMaxChainLength/3)});
        levels.push_back({0, 1, nMaxChainLength/2});
        levels.push_back({0, 1, nMaxChainLength});
        if (!fRejectLongChains) levels.push_back({0, 1, std::numeric_limits<uint64_t>::max()});
    }

    // NIP-047 (047c D2): other coins and each received silent payment are
    // tried as separate groups. Each confirmation level tries every group
    // before relaxing, so separation never costs confirmed coins.
    std::vector<COutPoint> vOutpoints;
    vOutpoints.reserve(vCoins.size());
    for (const COutput& out : vCoins) vOutpoints.emplace_back(out.tx->GetHash(), out.i);
    std::vector<std::vector<COutput>> groups;
    for (const std::vector<size_t>& indexes : SilentPaymentSelectionGroups(vOutpoints, vPresetInputs)) {
        std::vector<COutput> group;
        group.reserve(indexes.size());
        for (size_t i : indexes) group.push_back(vCoins[i]);
        groups.push_back(std::move(group));
    }
    const bool fSeparated = !groups.empty() && groups.back().size() != vCoins.size();

    auto select = [&](const std::vector<std::vector<COutput>>& candidates) {
        for (const Level& level : levels) {
            for (const std::vector<COutput>& group : candidates) {
                if (SelectCoinsMinConf(nTargetValue - nValueFromPresetInputs, level.nConfMine, level.nConfTheirs, level.nMaxAncestors, group, setCoinsRet, nValueRet))
                    return true;
            }
        }
        return false;
    };
    bool res = nTargetValue <= nValueFromPresetInputs || select(groups);
    if (!res && fSeparated && fMixNeeded) {
        // Tell the caller whether combining both kinds would have worked.
        *fMixNeeded = select({vCoins});
        setCoinsRet.clear();
        nValueRet = 0;
    }

    // because SelectCoinsMinConf clears the setCoinsRet, we now add the possible inputs to the coinset
    setCoinsRet.insert(setPresetCoins.begin(), setPresetCoins.end());

    // add preset inputs to the total value selected
    nValueRet += nValueFromPresetInputs;

    return res;
}

/** XNA START */
bool CWallet::CreateNewChangeAddress(CReserveKey& reservekey, CTxDestination& dest, std::string& strFailReason)
{
    // Called with coin control doesn't have a change_address
    // no coin control: send change to newly generated address
    // Note: We use a new key here to keep it from being obvious which side is the change.
    //  The drawback is that by not reusing a previous key, the change may be lost if a
    //  backup is restored, if the backup doesn't have the new private key for the change.
    //  If we reused the old key, it would be possible to add code to look for and
    //  rediscover unknown transactions that were written with keys of ours to recover
    //  post-backup change.

    if (GetAddressType() == WalletAddressType::ECDSA) {
        // A strict ECDSA wallet only hands out witness v3: change is reserved
        // from the strict ECDSA keypool (internal chain).
        std::string error;
        if (!IsAddressTypeActive("ecdsa", error)) {
            strFailReason = error;
            return false;
        }
        CPubKey pubkey;
        if (!reservekey.GetReservedStrictEcdsaKey(pubkey, true)) {
            strFailReason = _("Strict ECDSA keypool ran out, please unlock the wallet or call keypoolrefill first");
            return false;
        }
        if (!GetStrictAuthScriptDestination(pubkey, dest, false)) {
            strFailReason = _("Failed to derive strict ECDSA change destination");
            return false;
        }
        return true;
    }

    // Reserve a new key pair from key pool
    CPubKey vchPubKey;
    bool ret;
    ret = reservekey.GetReservedKey(vchPubKey, true);
    if (!ret)
    {
        strFailReason = _("Keypool ran out, please call keypoolrefill first");
        return false;
    }

    if (vchPubKey.IsPQ()) {
        // PQ change goes to strict PQ (witness v2), like receive addresses;
        // consensus only protects it once AuthScript and the strict families
        // apply to the next block.
        if (!GetParams().GetConsensus().IsPQWitnessActive(GetSignatureOpcodeCandidateHeight()) ||
            !IsStrictAuthScriptActiveInContext()) {
            strFailReason = _("Post-quantum change outputs are not active yet on this chain");
            return false;
        }
        if (!GetStrictAuthScriptDestination(vchPubKey, dest)) {
            strFailReason = _("Failed to derive strict PQ destination for reserved PQ key");
            return false;
        }
    } else {
        dest = CTxDestination(CKeyID(vchPubKey.GetID()));
    }
    return true;
}

namespace {
// Address families for change purposes. Higher value = stricter family; used
// as the tie-breaker when a transaction mixes inputs of several families.
enum ChangeFamily {
    CHANGE_FAMILY_NONE = -1,
    CHANGE_FAMILY_LEGACY = 0,
    CHANGE_FAMILY_AUTHSCRIPT_V1 = 1,
    CHANGE_FAMILY_STRICT_ECDSA = 2,
    CHANGE_FAMILY_STRICT_PQ = 3,
};

int ChangeFamilyOfScript(const CScript& scriptPubKey)
{
    CTxDestination dest;
    if (!ExtractDestination(scriptPubKey, dest)) {
        return CHANGE_FAMILY_LEGACY;
    }
    if (const WitnessStrictAuthScript* strict = boost::get<WitnessStrictAuthScript>(&dest)) {
        return strict->IsPQ() ? CHANGE_FAMILY_STRICT_PQ : CHANGE_FAMILY_STRICT_ECDSA;
    }
    if (boost::get<WitnessV1AuthScript>(&dest)) {
        return CHANGE_FAMILY_AUTHSCRIPT_V1;
    }
    return CHANGE_FAMILY_LEGACY;
}

// The family the change goes back to. Single-family inputs: that family.
// Mixed inputs: the family contributing the most value (asset inputs carry no
// XNA value, so they are weighed by count); ties go to the stricter family.
int DominantChangeFamily(const std::set<CInputCoin>& coins)
{
    std::map<int, CAmount> mapValue;
    std::map<int, int> mapCount;
    CAmount nTotal = 0;
    for (const CInputCoin& coin : coins) {
        const int family = ChangeFamilyOfScript(coin.txout.scriptPubKey);
        mapValue[family] += coin.txout.nValue;
        mapCount[family] += 1;
        nTotal += coin.txout.nValue;
    }
    int best = CHANGE_FAMILY_NONE;
    CAmount bestWeight = -1;
    for (const auto& entry : mapCount) {
        const CAmount weight = (nTotal > 0) ? mapValue[entry.first] : (CAmount)entry.second;
        if (weight > bestWeight || (weight == bestWeight && entry.first > best)) {
            best = entry.first;
            bestWeight = weight;
        }
    }
    return best;
}
} // namespace

bool CWallet::GetChangeScriptForFamily(int family, CReserveKey& reservekey, CScript& scriptRet, std::string& strFailReason)
{
    AssertLockHeld(cs_wallet);

    CTxDestination dest;
    if (family == CHANGE_FAMILY_STRICT_PQ && IsPQEnabled()) {
        // Same reserved PQ keypool key as the default change, strict (v2) destination.
        CPubKey vchPubKey;
        if (!reservekey.GetReservedKey(vchPubKey, true)) {
            strFailReason = _("Keypool ran out, please call keypoolrefill first");
            return false;
        }
        if (!vchPubKey.IsPQ() || !GetStrictAuthScriptDestination(vchPubKey, dest)) {
            strFailReason = _("Failed to derive strict PQ change destination");
            return false;
        }
    } else if (family == CHANGE_FAMILY_STRICT_ECDSA && IsBip44Enabled()) {
        // Reserved from the strict ECDSA keypool (internal chain): returned to
        // the pool if the transaction is not committed, exactly like the
        // default change key.
        CPubKey pubkey;
        if (!reservekey.GetReservedStrictEcdsaKey(pubkey, true)) {
            strFailReason = _("Strict ECDSA keypool ran out, please unlock the wallet or call keypoolrefill first");
            return false;
        }
        if (!GetStrictAuthScriptDestination(pubkey, dest, false)) {
            strFailReason = _("Failed to derive strict ECDSA change destination");
            return false;
        }
    } else {
        // Any other family goes to the wallet's own one.
        if (!CreateNewChangeAddress(reservekey, dest, strFailReason)) {
            return false;
        }
    }
    scriptRet = GetScriptForDestination(dest);
    return true;
}

bool CWallet::SelectAssetsMinConf(const CAmount& nTargetValue, const int nConfMine, const int nConfTheirs, const uint64_t nMaxAncestors, const std::string& strAssetName, std::vector<COutput> vCoins,
                                 std::set<CInputCoin>& setCoinsRet, CAmount& nValueRet) const
{
    setCoinsRet.clear();
    nValueRet = 0;

    // List of values less than target
    boost::optional<CInputCoin> coinLowestLarger;
    boost::optional<CAmount> coinLowestLargerAmount;
    std::vector<std::pair<CInputCoin, CAmount> > vValue;
    std::map<COutPoint, CAmount> mapValueAmount;
    CAmount nTotalLower = 0;

    Shuffle(vCoins.begin(), vCoins.end(), FastRandomContext());
    #pragma GCC diagnostic ignored "-Wmaybe-uninitialized"
    for (const COutput &output : vCoins)
    {
        if (!output.fSpendable)
            continue;

        const CWalletTx *pcoin = output.tx;

        if (output.nDepth < (pcoin->IsFromMe(ISMINE_ALL) ? nConfMine : nConfTheirs))
            continue;

        if (!mempool.TransactionWithinChainLimit(pcoin->GetHash(), nMaxAncestors))
            continue;

        int i = output.i;

        CInputCoin coin = CInputCoin(pcoin, i);

        //-------------------------------

        int nType = -1;
        bool fIsOwner = false;
        const CStrictAuthScriptContext inputContext(pcoin->StrictAssetContext());
        if (!coin.txout.scriptPubKey.IsAssetScript(nType, fIsOwner)) {
            continue;
        }

        CAmount nTempAmount = 0;
        if (nType == TX_NEW_ASSET && !fIsOwner) { // Root/Sub Asset
            CNewAsset assetTemp;
            std::string address;
            if (!AssetFromScript(coin.txout.scriptPubKey, assetTemp, address))
                continue;
            nTempAmount = assetTemp.nAmount;
        } else if (nType == TX_TRANSFER_ASSET) { // Transfer Asset
            CAssetTransfer transferTemp;
            std::string address;
            if (!TransferAssetFromScript(coin.txout.scriptPubKey, transferTemp, address))
                continue;
            nTempAmount = transferTemp.nAmount;
        } else if (nType == TX_NEW_ASSET && fIsOwner) { // Owner Asset
            std::string ownerName;
            std::string address;
            if (!OwnerAssetFromScript(coin.txout.scriptPubKey, ownerName, address))
                continue;
            nTempAmount = OWNER_ASSET_AMOUNT;
        } else if (nType == TX_REISSUE_ASSET) { // Reissue Asset
            CReissueAsset reissueTemp;
            std::string address;
            if (!ReissueAssetFromScript(coin.txout.scriptPubKey, reissueTemp, address))
                continue;
            nTempAmount = reissueTemp.nAmount;
        } else {
            continue;
        }

        if (nTempAmount == nTargetValue)
        {
            setCoinsRet.insert(coin);
            nValueRet += nTempAmount;
            return true;
        }
        else if (nTempAmount < nTargetValue + MIN_CHANGE)
        {
            vValue.push_back(std::make_pair(coin, nTempAmount));
            nTotalLower += nTempAmount;
        }
        else if (!coinLowestLarger || !coinLowestLargerAmount || nTempAmount < coinLowestLargerAmount)
        {
            coinLowestLarger = coin;
            coinLowestLargerAmount = nTempAmount;
        }
    }

    if (nTotalLower == nTargetValue)
    {
        for (const auto& pair : vValue)
        {
            setCoinsRet.insert(pair.first);
            nValueRet += pair.second;
        }
        return true;
    }

    if (nTotalLower < nTargetValue)
    {
        if (!coinLowestLarger || !coinLowestLargerAmount)
            return false;
        setCoinsRet.insert(coinLowestLarger.get());

        #pragma GCC diagnostic ignored "-Wmaybe-uninitialized"
        nValueRet += coinLowestLargerAmount.get();
        return true;
    }

    // Solve subset sum by stochastic approximation
    std::sort(vValue.begin(), vValue.end(), CompareAssetValueOnly());
    std::reverse(vValue.begin(), vValue.end());
    std::vector<char> vfBest;
    CAmount nBest;

    ApproximateBestAssetSubset(vValue, nTotalLower, nTargetValue, vfBest, nBest);
    if (nBest != nTargetValue && nTotalLower >= nTargetValue + MIN_CHANGE)
        ApproximateBestAssetSubset(vValue, nTotalLower, nTargetValue + MIN_CHANGE, vfBest, nBest);

    // If we have a bigger coin and (either the stochastic approximation didn't find a good solution,
    //                                   or the next bigger coin is closer), return the bigger coin
    if (coinLowestLarger && coinLowestLargerAmount &&
        ((nBest != nTargetValue && nBest < nTargetValue + MIN_CHANGE) || coinLowestLargerAmount <= nBest))
    {
        setCoinsRet.insert(coinLowestLarger.get());
        nValueRet += coinLowestLargerAmount.get();
    }
    else {
        for (unsigned int i = 0; i < vValue.size(); i++)
            if (vfBest[i])
            {
                setCoinsRet.insert(vValue[i].first);
                nValueRet += vValue[i].second;
            }

        if (LogAcceptCategory(BCLog::SELECTCOINS)) {
            LogPrint(BCLog::SELECTCOINS, "SelectAssets() best subset: ");
            for (unsigned int i = 0; i < vValue.size(); i++) {
                if (vfBest[i]) {
                    LogPrint(BCLog::SELECTCOINS, "%s : %s", strAssetName, FormatMoney(vValue[i].second));
                }
            }
            LogPrint(BCLog::SELECTCOINS, "total %s : %s\n", strAssetName, FormatMoney(nBest));
        }
    }

    return true;
}


bool CWallet::SelectAssets(const std::map<std::string, std::vector<COutput> >& mapAvailableAssets, const std::map<std::string, CAmount>& mapAssetTargetValue, std::set<CInputCoin>& setCoinsRet, std::map<std::string, CAmount>& mapValueRet) const
{
    if (!AreAssetsDeployed())
        return false;

    size_t nMaxChainLength = std::min(gArgs.GetArg("-limitancestorcount", DEFAULT_ANCESTOR_LIMIT), gArgs.GetArg("-limitdescendantcount", DEFAULT_DESCENDANT_LIMIT));
    bool fRejectLongChains = gArgs.GetBoolArg("-walletrejectlongchains", DEFAULT_WALLET_REJECT_LONG_CHAINS);

    for (auto assetVector : mapAvailableAssets) {
        // Setup temporay variables
        std::vector<COutput> vAssets(assetVector.second);

        std::set<CInputCoin> tempCoinsRet;
        CAmount nTempAmountRet;
        CAmount nTempTargetValue;
        std::string strAssetName = assetVector.first;

        CAmount nValueFromPresetInputs = 0; // This is used with coincontrol, which assets doesn't support yet

        // If we dont have a target value for this asset, don't select coins for it
        if (!mapAssetTargetValue.count(strAssetName))
            continue;

        // If we dont have a target value greater than zero, don't select coins for it
        if (mapAssetTargetValue.at(strAssetName) <= 0)
            continue;

        // Add the starting value into the mapValueRet
        if (!mapValueRet.count(strAssetName))
            mapValueRet.insert(std::make_pair(strAssetName, 0));

        // assign our temporary variable
        nTempAmountRet = mapValueRet.at(strAssetName);
        nTempTargetValue = mapAssetTargetValue.at(strAssetName);

        bool res = nTempTargetValue <= nValueFromPresetInputs ||
                   SelectAssetsMinConf(nTempTargetValue - nValueFromPresetInputs, 1, 6, 0, strAssetName, vAssets, tempCoinsRet, nTempAmountRet) ||
                   SelectAssetsMinConf(nTempTargetValue - nValueFromPresetInputs, 1, 1, 0, strAssetName, vAssets, tempCoinsRet, nTempAmountRet) ||
                   (bSpendZeroConfChange && SelectAssetsMinConf(nTempTargetValue - nValueFromPresetInputs, 0, 1, 2, strAssetName, vAssets, tempCoinsRet, nTempAmountRet)) ||
                   (bSpendZeroConfChange && SelectAssetsMinConf(nTempTargetValue - nValueFromPresetInputs, 0, 1, std::min((size_t)4, nMaxChainLength/3), strAssetName, vAssets, tempCoinsRet, nTempAmountRet)) ||
                   (bSpendZeroConfChange && SelectAssetsMinConf(nTempTargetValue - nValueFromPresetInputs, 0, 1, nMaxChainLength/2, strAssetName, vAssets, tempCoinsRet, nTempAmountRet)) ||
                   (bSpendZeroConfChange && SelectAssetsMinConf(nTempTargetValue - nValueFromPresetInputs, 0, 1, nMaxChainLength, strAssetName, vAssets, tempCoinsRet, nTempAmountRet)) ||
                   (bSpendZeroConfChange && !fRejectLongChains && SelectAssetsMinConf(nTempTargetValue - nValueFromPresetInputs, 0, 1, std::numeric_limits<uint64_t>::max(), strAssetName, vAssets, tempCoinsRet, nTempAmountRet));

        if (res) {
            setCoinsRet.insert(tempCoinsRet.begin(), tempCoinsRet.end());
            mapValueRet.at(strAssetName) = nTempAmountRet + nValueFromPresetInputs;
        } else {
            return false;
        }
    }

    return true;
}

/** XNA END */

bool CWallet::SignTransaction(CMutableTransaction &tx)
{
    AssertLockHeld(cs_wallet); // mapWallet

    // sign the new tx
    CTransaction txNewConst(tx);
    int nIn = 0;
    for (const auto& input : tx.vin) {
        std::map<uint256, CWalletTx>::const_iterator mi = mapWallet.find(input.prevout.hash);
        if(mi == mapWallet.end() || input.prevout.n >= mi->second.tx->vout.size()) {
            return false;
        }
        const CScript& scriptPubKey = mi->second.tx->vout[input.prevout.n].scriptPubKey;
        const CAmount& amount = mi->second.tx->vout[input.prevout.n].nValue;
        SignatureData sigdata;
        if (!ProduceSignature(TransactionSignatureCreator(this, &txNewConst, nIn, amount, SIGHASH_ALL), scriptPubKey, sigdata)) {
            return false;
        }
        UpdateTransaction(tx, nIn, sigdata);
        nIn++;
    }
    return true;
}

bool CWallet::FundTransaction(CMutableTransaction& tx, CAmount& nFeeRet, int& nChangePosInOut, std::string& strFailReason, bool lockUnspents, const std::set<int>& setSubtractFeeFromOutputs, CCoinControl coinControl)
{
    std::vector<CRecipient> vecSend;

    // Turn the txout set into a CRecipient vector.
    for (size_t idx = 0; idx < tx.vout.size(); idx++) {
        const CTxOut& txOut = tx.vout[idx];
        CRecipient recipient = {txOut.scriptPubKey, txOut.nValue, setSubtractFeeFromOutputs.count(idx) == 1};
        vecSend.push_back(recipient);
    }

    coinControl.fAllowOtherInputs = true;

    for (const CTxIn& txin : tx.vin) {
        coinControl.Select(txin.prevout);
    }

    // Acquire the locks to prevent races to the new locked unspents between the
    // CreateTransaction call and LockCoin calls (when lockUnspents is true).
    LOCK2(cs_main, cs_wallet);

    CReserveKey reservekey(this);
    CWalletTx wtx;
    if (!CreateTransaction(vecSend, wtx, reservekey, nFeeRet, nChangePosInOut, strFailReason, coinControl, false)) {
        return false;
    }

    if (nChangePosInOut != -1) {
        tx.vout.insert(tx.vout.begin() + nChangePosInOut, wtx.tx->vout[nChangePosInOut]);
        // We don't have the normal Create/Commit cycle, and don't want to risk
        // reusing change, so just remove the key from the keypool here.
        reservekey.KeepKey();
    }

    // Copy output sizes from new transaction; they may have had the fee
    // subtracted from them.
    for (unsigned int idx = 0; idx < tx.vout.size(); idx++) {
        tx.vout[idx].nValue = wtx.tx->vout[idx].nValue;
    }

    // Add new txins while keeping original txin scriptSig/order.
    for (const CTxIn& txin : wtx.tx->vin) {
        if (!coinControl.IsSelected(txin.prevout)) {
            tx.vin.push_back(txin);

            if (lockUnspents) {
                LockCoin(txin.prevout);
            }
        }
    }

    return true;
}

bool CWallet::CreateTransactionWithAssets(const std::vector<CRecipient>& vecSend, CWalletTx& wtxNew, CReserveKey& reservekey, CAmount& nFeeRet, int& nChangePosInOut,
                               std::string& strFailReason, const CCoinControl& coin_control, const std::vector<CNewAsset> assets, const CTxDestination destination, const AssetType& type, AssetMarker assetMarker, bool sign)
{
    CReissueAsset reissueAsset;
    return CreateTransactionAll(vecSend, wtxNew, reservekey, nFeeRet, nChangePosInOut, strFailReason, coin_control, true, assets, destination, false, false, reissueAsset, type, assetMarker, sign);
}

bool CWallet::CreateTransactionWithTransferAsset(const std::vector<CRecipient>& vecSend, CWalletTx& wtxNew, CReserveKey& reservekey, CAmount& nFeeRet, int& nChangePosInOut,
                                         std::string& strFailReason, const CCoinControl& coin_control, AssetMarker assetMarker, bool sign)
{
    CNewAsset asset;
    CReissueAsset reissueAsset;
    CTxDestination destination;
    AssetType assetType = AssetType::INVALID;
    return CreateTransactionAll(vecSend, wtxNew, reservekey, nFeeRet, nChangePosInOut, strFailReason, coin_control, false, asset, destination, true, false, reissueAsset, assetType, assetMarker, sign);
}

bool CWallet::CreateTransactionWithReissueAsset(const std::vector<CRecipient>& vecSend, CWalletTx& wtxNew, CReserveKey& reservekey, CAmount& nFeeRet, int& nChangePosInOut,
                                         std::string& strFailReason, const CCoinControl& coin_control, const CReissueAsset& reissueAsset, const CTxDestination destination, AssetMarker assetMarker, bool sign)
{
    CNewAsset asset;
    AssetType assetType = AssetType::REISSUE;
    return CreateTransactionAll(vecSend, wtxNew, reservekey, nFeeRet, nChangePosInOut, strFailReason, coin_control, false, asset, destination, false, true, reissueAsset, assetType, assetMarker, sign);
}

bool CWallet::CreateTransaction(const std::vector<CRecipient>& vecSend, CWalletTx& wtxNew, CReserveKey& reservekey, CAmount& nFeeRet, int& nChangePosInOut,
                                        std::string& strFailReason, const CCoinControl& coin_control, bool sign)
{

    CNewAsset asset;
    CReissueAsset reissueAsset;
    CTxDestination destination;
    AssetType assetType = AssetType::INVALID;
    // NIP-040: this path selects no asset coins and constructs no asset
    // outputs, so the marker is unused — don't take cs_main to resolve one.
    return CreateTransactionAll(vecSend, wtxNew, reservekey, nFeeRet, nChangePosInOut, strFailReason, coin_control, false,  asset, destination, false, false, reissueAsset, assetType, AssetMarker::LEGACY_RVN, sign);
}

bool CWallet::CreateTransactionAll(const std::vector<CRecipient>& vecSend, CWalletTx& wtxNew, CReserveKey& reservekey,
                                   CAmount& nFeeRet, int& nChangePosInOut, std::string& strFailReason,
                                   const CCoinControl& coin_control, bool fNewAsset, const CNewAsset& asset,
                                   const CTxDestination destination, bool fTransferAsset, bool fReissueAsset,
                                   const CReissueAsset& reissueAsset, const AssetType& assetType,
                                   AssetMarker assetMarker, bool sign)
{
    std::vector<CNewAsset> assets;
    assets.push_back(asset);
    return CreateTransactionAll(vecSend, wtxNew, reservekey, nFeeRet, nChangePosInOut, strFailReason, coin_control,
                                fNewAsset, assets, destination, fTransferAsset, fReissueAsset, reissueAsset, assetType,
                                assetMarker, sign);
}

bool CWallet::CreateTransactionAll(const std::vector<CRecipient>& vecSend, CWalletTx& wtxNew, CReserveKey& reservekey,
                                   CAmount& nFeeRet, int& nChangePosInOut, std::string& strFailReason,
                                   const CCoinControl& coin_control, bool fNewAsset,
                                   const std::vector<CNewAsset> assets, const CTxDestination destination,
                                   bool fTransferAsset, bool fReissueAsset, const CReissueAsset& reissueAsset,
                                   const AssetType& assetType, AssetMarker assetMarker, bool sign)
{
    /** XNA START */
    if (!AreAssetsDeployed() && (fTransferAsset || fNewAsset || fReissueAsset))
        return false;

    if (fNewAsset && (assets.size() < 1 || !IsValidDestination(destination)))
        return error("%s : Tried creating a new asset transaction and the asset was null or the destination was invalid", __func__);

    if ((fNewAsset && fTransferAsset) || (fReissueAsset && fTransferAsset) || (fReissueAsset && fNewAsset))
        return error("%s : Only one type of asset transaction allowed per transaction");

    if (fReissueAsset && (reissueAsset.IsNull() || !IsValidDestination(destination)))
        return error("%s : Tried reissuing an asset and the reissue data was null or the destination was invalid", __func__);
    /** XNA END */

    CAmount nValue = 0;
    std::map<std::string, CAmount> mapAssetValue;
    int nChangePosRequest = nChangePosInOut;
    unsigned int nSubtractFeeFromAmount = 0;
    for (const auto& recipient : vecSend)
    {
        /** XNA START */
        if (fTransferAsset || fReissueAsset || assetType == AssetType::SUB || assetType == AssetType::UNIQUE || assetType == AssetType::MSGCHANNEL || assetType == AssetType::SUB_QUALIFIER || assetType == AssetType::RESTRICTED || assetType == AssetType::DEPIN) {
            CAssetTransfer assetTransfer;
            std::string address;
            if (TransferAssetFromScript(recipient.scriptPubKey, assetTransfer, address)) {
                if (!mapAssetValue.count(assetTransfer.strName))
                    mapAssetValue[assetTransfer.strName] = 0;

                if (assetTransfer.nAmount <= 0) {
                    strFailReason = _("Asset Transfer amounts must be greater than 0");
                    return false;
                }

                mapAssetValue[assetTransfer.strName] += assetTransfer.nAmount;
            }
        }
        /** XNA END */

        if (nValue < 0 || recipient.nAmount < 0)
        {
            strFailReason = _("Transaction amounts must not be negative");
            return false;
        }
        nValue += recipient.nAmount;

        if (recipient.fSubtractFeeFromAmount)
            nSubtractFeeFromAmount++;
    }
    if (vecSend.empty())
    {
        strFailReason = _("Transaction must have at least one recipient");
        return false;
    }

    wtxNew.fTimeReceivedIsTxTime = true;
    wtxNew.BindWallet(this);
    CMutableTransaction txNew;

    // Discourage fee sniping.
    //
    // For a large miner the value of the transactions in the best block and
    // the mempool can exceed the cost of deliberately attempting to mine two
    // blocks to orphan the current best block. By setting nLockTime such that
    // only the next block can include the transaction, we discourage this
    // practice as the height restricted and limited blocksize gives miners
    // considering fee sniping fewer options for pulling off this attack.
    //
    // A simple way to think about this is from the wallet's point of view we
    // always want the blockchain to move forward. By setting nLockTime this
    // way we're basically making the statement that we only want this
    // transaction to appear in the next block; we don't want to potentially
    // encourage reorgs by allowing transactions to appear at lower heights
    // than the next block in forks of the best chain.
    //
    // Of course, the subsidy is high enough, and transaction volume low
    // enough, that fee sniping isn't a problem yet, but by implementing a fix
    // now we ensure code won't be written that makes assumptions about
    // nLockTime that preclude a fix later.
    txNew.nLockTime = GetAntiFeeSnipingLockTime();

    assert(txNew.nLockTime <= (unsigned int)chainActive.Height());
    assert(txNew.nLockTime < LOCKTIME_THRESHOLD);
    FeeCalculation feeCalc;
    CAmount nFeeNeeded;
    unsigned int nBytes;
    {
        std::set<CInputCoin> setCoins;

        std::set<CInputCoin> setAssets;
        LOCK2(cs_main, cs_wallet);
        {
            /** XNA START */
            std::vector<COutput> vAvailableCoins;
            std::map<std::string, std::vector<COutput> > mapAssetCoins;
            if (fTransferAsset || fReissueAsset || assetType == AssetType::SUB || assetType == AssetType::UNIQUE || assetType == AssetType::MSGCHANNEL || assetType == AssetType::SUB_QUALIFIER || assetType == AssetType::RESTRICTED || assetType == AssetType::DEPIN)
                AvailableCoinsWithAssets(vAvailableCoins, mapAssetCoins, true, &coin_control);
            else
                AvailableCoins(vAvailableCoins, true, &coin_control);
            /** XNA END */
            // Create change script that will be used if we need change
            // TODO: pass in scriptChange instead of reservekey so
            // change transaction isn't always pay-to-neurai-address
            CScript scriptChange;
            CScript assetScriptChange;

            // coin control: send change to custom address
            if (!boost::get<CNoDestination>(&coin_control.destChange)) {
                scriptChange = GetScriptForDestination(coin_control.destChange);
            } else {

                // no coin control: send change to newly generated address
                CTxDestination changeDest;
                if (!CreateNewChangeAddress(reservekey, changeDest, strFailReason))
                    return false;

                scriptChange = GetScriptForDestination(changeDest);
            }

            /** XNA START */
            if (!boost::get<CNoDestination>(&coin_control.assetDestChange)) {
                assetScriptChange = GetScriptForDestination(coin_control.assetDestChange);
            } else {
                assetScriptChange = scriptChange;
            }
            /** XNA END */

            // Change returns to the family it was spent from (decided after coin
            // selection below) unless the caller fixed a change destination.
            const bool fCustomChange = !boost::get<CNoDestination>(&coin_control.destChange);
            const bool fCustomAssetChange = !boost::get<CNoDestination>(&coin_control.assetDestChange);
            const int nDefaultChangeFamily = ChangeFamilyOfScript(scriptChange);
            std::map<int, CScript> mapFamilyChangeScripts;
            if (!fCustomChange) {
                mapFamilyChangeScripts[nDefaultChangeFamily] = scriptChange;
            }
            auto changeScriptForFamily = [&](int family, CScript& scriptRet) -> bool {
                if (family == CHANGE_FAMILY_NONE) {
                    family = nDefaultChangeFamily;
                }
                auto it = mapFamilyChangeScripts.find(family);
                if (it == mapFamilyChangeScripts.end()) {
                    CScript script;
                    if (!GetChangeScriptForFamily(family, reservekey, script, strFailReason)) {
                        return false;
                    }
                    it = mapFamilyChangeScripts.emplace(family, script).first;
                }
                scriptRet = it->second;
                return true;
            };

            CTxOut change_prototype_txout(0, scriptChange);
            size_t change_prototype_size = GetSerializeSize(change_prototype_txout, SER_DISK, 0);

            CFeeRate discard_rate = GetDiscardRate(::feeEstimator);
            nFeeRet = 0;
            bool pick_new_inputs = true;
            CAmount nValueIn = 0;

            // Start with no fee and loop until there is enough fee
            while (true)
            {
                std::map<std::string, CAmount> mapAssetsIn;
                nChangePosInOut = nChangePosRequest;
                txNew.vin.clear();
                txNew.vout.clear();
                wtxNew.fFromMe = true;
                bool fFirst = true;

                CAmount nValueToSelect = nValue;

                if (nSubtractFeeFromAmount == 0)
                    nValueToSelect += nFeeRet;

                // vouts to the payees
                for (const auto& recipient : vecSend)
                {
                    CTxOut txout(recipient.nAmount, recipient.scriptPubKey);

                    /** XNA START */
                    // Check to see if you need to make an asset data outpoint OP_XNA_ASSET data
                    if (recipient.scriptPubKey.IsNullAssetTxDataScript()) {
                        assert(txout.nValue == 0);
                        txNew.vout.push_back(txout);
                        continue;
                    }
                    /** XNA END */

                    if (recipient.fSubtractFeeFromAmount)
                    {
                        assert(nSubtractFeeFromAmount != 0);
                        txout.nValue -= nFeeRet / nSubtractFeeFromAmount; // Subtract fee equally from each selected recipient

                        if (fFirst) // first receiver pays the remainder not divisible by output count
                        {
                            fFirst = false;
                            txout.nValue -= nFeeRet % nSubtractFeeFromAmount;
                        }
                    }

                    if (IsDust(txout, ::dustRelayFee) && !IsScriptTransferAsset(recipient.scriptPubKey)) /** XNA START */ /** XNA END */
                    {
                        if (recipient.fSubtractFeeFromAmount && nFeeRet > 0)
                        {
                            if (txout.nValue < 0)
                                strFailReason = _("The transaction amount is too small to pay the fee");
                            else
                                strFailReason = _("The transaction amount is too small to send after the fee has been deducted");
                        }
                        else {
                            strFailReason = _("Transaction amount too small");
                        }
                        return false;
                    }

                    txNew.vout.push_back(txout);
                }

                // Choose coins to use
                if (pick_new_inputs) {
                    nValueIn = 0;
                    setCoins.clear();
                    bool fMixNeeded = false;
                    if (!SelectCoins(vAvailableCoins, nValueToSelect, setCoins, nValueIn, &coin_control, &fMixNeeded))
                    {
                        strFailReason = fMixNeeded ? SilentPaymentMixRefusal() : _("Insufficient funds");
                        return false;
                    }

                    /** XNA START */
                    if (AreAssetsDeployed()) {
                        setAssets.clear();
                        mapAssetsIn.clear();
                        if (!SelectAssets(mapAssetCoins, mapAssetValue, setAssets, mapAssetsIn)) {
                            strFailReason = _("Insufficient asset funds");
                            return false;
                        }
                    }
                    /** XNA END */
                }

                // Route the change back to the family of the selected inputs.
                if (!fCustomChange) {
                    if (!changeScriptForFamily(DominantChangeFamily(setCoins), scriptChange))
                        return false;
                    change_prototype_txout = CTxOut(0, scriptChange);
                    change_prototype_size = GetSerializeSize(change_prototype_txout, SER_DISK, 0);
                    if (!fCustomAssetChange) {
                        if (setAssets.empty()) {
                            assetScriptChange = scriptChange;
                        } else if (!changeScriptForFamily(DominantChangeFamily(setAssets), assetScriptChange)) {
                            return false;
                        }
                    }
                }

                const CAmount nChange = nValueIn - nValueToSelect;

                /** XNA START */
                if (AreAssetsDeployed()) {
                    // Add the change for the assets
                    std::map<std::string, CAmount> mapAssetChange;
                    for (auto asset : mapAssetValue) {
                        if (mapAssetsIn.count(asset.first))
                            mapAssetChange.insert(
                                    std::make_pair(asset.first, (mapAssetsIn.at(asset.first) - asset.second)));
                    }

                    for (auto assetChange : mapAssetChange) {
                        if (assetChange.second > 0) {
                            // Without an asset change address the asset change
                            // goes with the coin change, which may be a script
                            // hash; assets cannot be held there.
                            if (assetScriptChange.IsPayToScriptHash()) {
                                strFailReason = _("The asset change cannot go to a script-hash address: set an asset change address");
                                return false;
                            }
                            if (IsAssetNameAnRestricted(assetChange.first))
                            {
                                // Get the verifier string for the restricted asset
                                CNullAssetTxVerifierString verifier;
                                if (!passets->GetAssetVerifierStringIfExists(assetChange.first, verifier)) {
                                    strFailReason = _("Verifier String for asset trasnfer, not found");
                                    return false;
                                }

                                // Get the change address
                                CTxDestination dest;
                                if (!ExtractDestination(assetScriptChange, dest)) {
                                    strFailReason = _("Failed to extract destination from change script");
                                    return false;
                                }

                                std::string change_address = EncodeDestination(dest);
                                bool fFoundValueChangeAddress = false;
                                // Check the verifier string against the change address, if it fails, we will try to send the change back to the same input that created this transaction
                                if (!ContextualCheckVerifierString(passets, verifier.verifier_string, change_address, strFailReason)) {
                                    // Loop through all assets that are inputs into the transaction
                                    for (const auto& asset : setAssets) {
                                        const auto it = mapWallet.find(asset.outpoint.hash);
                                        if (it == mapWallet.end()) continue;
                                        const CStrictAuthScriptContext inputContext(it->second.StrictAssetContext());
                                        if (asset.txout.scriptPubKey.IsAssetScript()) {
                                            CAssetOutputEntry outputData;
                                            if (!GetAssetData(asset.txout.scriptPubKey, outputData)) {
                                                strFailReason = _("Failed to get asset data from script");
                                                return false;
                                            }

                                            // If the asset names don't match, continue through the set of assets
                                            if (outputData.assetName != assetChange.first)
                                                continue;

                                            std::string check_address = EncodeDestination(outputData.destination);

                                            if (ContextualCheckVerifierString(passets, verifier.verifier_string, check_address, strFailReason)) {
                                                fFoundValueChangeAddress = true;

                                                CScript scriptAssetChange = GetScriptForDestination(outputData.destination);
                                                CAssetTransfer assetTransfer(assetChange.first, assetChange.second);

                                                assetTransfer.ConstructTransaction(scriptAssetChange, assetMarker);
                                                CTxOut newAssetTxOut(0, scriptAssetChange);

                                                txNew.vout.emplace_back(newAssetTxOut);
                                                break;
                                            }
                                        }
                                    }
                                } else  {
                                    fFoundValueChangeAddress = true;
                                    CScript scriptAssetChange = assetScriptChange;
                                    CAssetTransfer assetTransfer(assetChange.first, assetChange.second);

                                    assetTransfer.ConstructTransaction(scriptAssetChange, assetMarker);
                                    CTxOut newAssetTxOut(0, scriptAssetChange);

                                    txNew.vout.emplace_back(newAssetTxOut);
                                }
                                if (!fFoundValueChangeAddress) {
                                    strFailReason = _("Failed to find restricted asset change address from inputs");
                                    return false;
                                }
                            } else {
                                CScript scriptAssetChange = assetScriptChange;
                                CAssetTransfer assetTransfer(assetChange.first, assetChange.second);

                                assetTransfer.ConstructTransaction(scriptAssetChange, assetMarker);
                                CTxOut newAssetTxOut(0, scriptAssetChange);

                                txNew.vout.emplace_back(newAssetTxOut);
                            }
                        }
                    }
                }
                /** XNA END */

                if (nChange > 0)
                {
                    // Fill a vout to ourself
                    CTxOut newTxOut(nChange, scriptChange);

                    // Never create dust outputs; if we would, just
                    // add the dust to the fee.
                    if (IsDust(newTxOut, discard_rate))
                    {
                        nChangePosInOut = -1;
                        nFeeRet += nChange;
                    }
                    else
                    {
                        if (nChangePosInOut == -1)
                        {
                            // Insert change txn at random position:
                            nChangePosInOut = GetRandInt(txNew.vout.size()+1);
                        }
                        else if ((unsigned int)nChangePosInOut > txNew.vout.size())
                        {
                            strFailReason = _("Change index out of range");
                            return false;
                        }

                        std::vector<CTxOut>::iterator position = txNew.vout.begin()+nChangePosInOut;
                        txNew.vout.insert(position, newTxOut);
                    }
                } else {
                    nChangePosInOut = -1;
                }

                /** XNA START */
                if (AreAssetsDeployed()) {
                    if (fNewAsset) {
                        for (auto asset : assets) {
                            // Create the owner token output for non-unique assets
                            if (assetType != AssetType::UNIQUE && assetType != AssetType::MSGCHANNEL && assetType != AssetType::QUALIFIER && assetType != AssetType::SUB_QUALIFIER && assetType != AssetType::RESTRICTED) {
                                CScript ownerScript = GetScriptForDestination(destination);
                                asset.ConstructOwnerTransaction(ownerScript, assetMarker);
                                CTxOut ownerTxOut(0, ownerScript);
                                txNew.vout.push_back(ownerTxOut);
                            }

                            // Create the asset transaction and push it back so it is the last CTxOut in the transaction
                            CScript scriptPubKey = GetScriptForDestination(destination);
                            asset.ConstructTransaction(scriptPubKey, assetMarker);
                            CTxOut newTxOut(0, scriptPubKey);
                            txNew.vout.push_back(newTxOut);
                        }
                    } else if (fReissueAsset) {
                        // Create the asset transaction and push it back so it is the last CTxOut in the transaction
                        CScript reissueScript = GetScriptForDestination(destination);

                        // Create the scriptPubKeys for the reissue data, and that owner asset
                        reissueAsset.ConstructTransaction(reissueScript, assetMarker);

                        CTxOut reissueTxOut(0, reissueScript);
                        txNew.vout.push_back(reissueTxOut);
                    }
                }
                /** XNA END */

                // Fill vin
                //
                // Note how the sequence number is set to non-maxint so that
                // the nLockTime set above actually works. SEQUENCE_FINAL - 1
                // does not signal replaceability, as the no-RBF sequence rule
                // requires.
                const uint32_t nSequence = CTxIn::SEQUENCE_FINAL - 1;
                for (const auto& coin : setCoins)
                    txNew.vin.push_back(CTxIn(coin.outpoint,CScript(),
                                              nSequence));

                /** XNA START */
                if (AreAssetsDeployed()) {
                    for (const auto &asset : setAssets)
                        txNew.vin.push_back(CTxIn(asset.outpoint, CScript(),
                                                  nSequence));
                }
                /** XNA END */

                // Add the new asset inputs into the tempSet so the dummysigntx will add the correct amount of sigsß
                std::set<CInputCoin> tempSet = setCoins;
                tempSet.insert(setAssets.begin(), setAssets.end());

                // Fill in dummy signatures for fee calculation.
                DummySignTx(txNew, tempSet);

                nBytes = GetVirtualTransactionSize(txNew);

                // Remove scriptSigs to eliminate the fee calculation dummy signatures
                for (auto& vin : txNew.vin) {
                    vin.scriptSig = CScript();
                    vin.scriptWitness.SetNull();
                }

                nFeeNeeded = GetMinimumFee(nBytes, coin_control, ::mempool, ::feeEstimator, &feeCalc);

                // If we made it here and we aren't even able to meet the relay fee on the next pass, give up
                // because we must be at the maximum allowed fee.
                if (nFeeNeeded < ::minRelayTxFee.GetFee(nBytes))
                {
                    strFailReason = _("Transaction too large for fee policy");
                    return false;
                }

                if (nFeeRet >= nFeeNeeded) {
                    // Reduce fee to only the needed amount if possible. This
                    // prevents potential overpayment in fees if the coins
                    // selected to meet nFeeNeeded result in a transaction that
                    // requires less fee than the prior iteration.

                    // If we have no change and a big enough excess fee, then
                    // try to construct transaction again only without picking
                    // new inputs. We now know we only need the smaller fee
                    // (because of reduced tx size) and so we should add a
                    // change output. Only try this once.
                    if (nChangePosInOut == -1 && nSubtractFeeFromAmount == 0 && pick_new_inputs) {
                        unsigned int tx_size_with_change = nBytes + change_prototype_size + 2; // Add 2 as a buffer in case increasing # of outputs changes compact size
                        CAmount fee_needed_with_change = GetMinimumFee(tx_size_with_change, coin_control, ::mempool, ::feeEstimator, nullptr);
                        CAmount minimum_value_for_change = GetDustThreshold(change_prototype_txout, discard_rate);
                        if (nFeeRet >= fee_needed_with_change + minimum_value_for_change) {
                            pick_new_inputs = false;
                            nFeeRet = fee_needed_with_change;
                            continue;
                        }
                    }

                    // If we have change output already, just increase it
                    if (nFeeRet > nFeeNeeded && nChangePosInOut != -1 && nSubtractFeeFromAmount == 0) {
                        CAmount extraFeePaid = nFeeRet - nFeeNeeded;
                        std::vector<CTxOut>::iterator change_position = txNew.vout.begin()+nChangePosInOut;
                        change_position->nValue += extraFeePaid;
                        nFeeRet -= extraFeePaid;
                    }
                    break; // Done, enough fee included.
                }
                else if (!pick_new_inputs) {
                    // This shouldn't happen, we should have had enough excess
                    // fee to pay for the new output and still meet nFeeNeeded
                    // Or we should have just subtracted fee from recipients and
                    // nFeeNeeded should not have changed
                    strFailReason = _("Transaction fee and change calculation failed");
                    return false;
                }

                // Try to reduce change to include necessary fee
                if (nChangePosInOut != -1 && nSubtractFeeFromAmount == 0) {
                    CAmount additionalFeeNeeded = nFeeNeeded - nFeeRet;
                    std::vector<CTxOut>::iterator change_position = txNew.vout.begin()+nChangePosInOut;
                    // Only reduce change if remaining amount is still a large enough output.
                    if (change_position->nValue >= MIN_FINAL_CHANGE + additionalFeeNeeded) {
                        change_position->nValue -= additionalFeeNeeded;
                        nFeeRet += additionalFeeNeeded;
                        break; // Done, able to increase fee from change
                    }
                }

                // If subtracting fee from recipients, we now know what fee we
                // need to subtract, we have no reason to reselect inputs
                if (nSubtractFeeFromAmount > 0) {
                    pick_new_inputs = false;
                }

                // Include more fee and try again.
                nFeeRet = nFeeNeeded;
                continue;
            }
        }

        if (nChangePosInOut == -1) reservekey.ReturnKey(); // Return any reserved key if we don't have change
        else {
            // Two reservations may exist (default family and strict ECDSA);
            // give back the one the final change outputs did not use.
            bool fUsesStrictEcdsa = false;
            bool fUsesDefault = false;
            for (const CTxOut& txout : txNew.vout) {
                if (!::IsMine(*this, txout.scriptPubKey)) continue;
                const int family = ChangeFamilyOfScript(txout.scriptPubKey);
                if (family == CHANGE_FAMILY_STRICT_ECDSA) fUsesStrictEcdsa = true; else fUsesDefault = true;
            }
            if (!fUsesStrictEcdsa) reservekey.ReturnStrictEcdsaKey();
            if (!fUsesDefault) reservekey.ReturnDefaultKey();
        }

        if (sign)
        {
            CTransaction txNewConst(txNew);
            int nIn = 0;
            for (const auto& coin : setCoins)
            {
                const CScript& scriptPubKey = coin.txout.scriptPubKey;
                SignatureData sigdata;

                if (!ProduceSignature(TransactionSignatureCreator(this, &txNewConst, nIn, coin.txout.nValue, SIGHASH_ALL), scriptPubKey, sigdata))
                {
                    strFailReason = _("Signing transaction failed");
                    return false;
                } else {
                    UpdateTransaction(txNew, nIn, sigdata);
                }

                nIn++;
            }
            /** XNA START */
            if (AreAssetsDeployed()) {
                for (const auto &asset : setAssets) {
                    const CScript &scriptPubKey = asset.txout.scriptPubKey;
                    SignatureData sigdata;

                    if (!ProduceSignature(
                            TransactionSignatureCreator(this, &txNewConst, nIn, asset.txout.nValue, SIGHASH_ALL),
                            scriptPubKey, sigdata)) {
                        int assetType = -1;
                        bool isOwner = false;
                        int assetWitnessVersion = 0;
                        std::vector<unsigned char> assetWitnessProgram;
                        const bool assetUsesWitness = GetAssetScriptWitnessProgram(scriptPubKey, assetWitnessVersion, assetWitnessProgram);
                        scriptPubKey.IsAssetScript(assetType, isOwner);
                        LogPrintf("%s : Failed to sign asset input %s type=%d owner=%d witness=%d witnessVersion=%d scriptPubKey=%s\n",
                                  __func__, asset.outpoint.ToString(), assetType, isOwner, assetUsesWitness,
                                  assetWitnessVersion, HexStr(scriptPubKey));
                        strFailReason = _("Signing asset transaction failed");
                        return false;
                    } else {
                        UpdateTransaction(txNew, nIn, sigdata);
                    }

                    nIn++;
                }
            }
            /** XNA END */
        }

        // Embed the constructed transaction data in wtxNew.
        wtxNew.SetTx(MakeTransactionRef(std::move(txNew)));

        // Limit size
        if (GetTransactionWeight(wtxNew) >= MAX_STANDARD_TX_WEIGHT)
        {
            strFailReason = _("Transaction too large");
            return false;
        }
    }

    if (gArgs.GetBoolArg("-walletrejectlongchains", DEFAULT_WALLET_REJECT_LONG_CHAINS)) {
        // Lastly, ensure this tx will pass the mempool's chain limits
        LockPoints lp;
        CTxMemPoolEntry entry(wtxNew.tx, 0, 0, 0, false, 0, lp);
        CTxMemPool::setEntries setAncestors;
        size_t nLimitAncestors = gArgs.GetArg("-limitancestorcount", DEFAULT_ANCESTOR_LIMIT);
        size_t nLimitAncestorSize = gArgs.GetArg("-limitancestorsize", DEFAULT_ANCESTOR_SIZE_LIMIT)*1000;
        size_t nLimitDescendants = gArgs.GetArg("-limitdescendantcount", DEFAULT_DESCENDANT_LIMIT);
        size_t nLimitDescendantSize = gArgs.GetArg("-limitdescendantsize", DEFAULT_DESCENDANT_SIZE_LIMIT)*1000;
        std::string errString;
        if (!mempool.CalculateMemPoolAncestors(entry, setAncestors, nLimitAncestors, nLimitAncestorSize, nLimitDescendants, nLimitDescendantSize, errString)) {
            strFailReason = _("Transaction has too long of a mempool chain");
            return false;
        }
    }

    LogPrintf("Fee Calculation: Fee:%d Bytes:%u Needed:%d Tgt:%d (requested %d) Reason:\"%s\" Decay %.5f: Estimation: (%g - %g) %.2f%% %.1f/(%.1f %d mem %.1f out) Fail: (%g - %g) %.2f%% %.1f/(%.1f %d mem %.1f out)\n",
              nFeeRet, nBytes, nFeeNeeded, feeCalc.returnedTarget, feeCalc.desiredTarget, StringForFeeReason(feeCalc.reason), feeCalc.est.decay,
              feeCalc.est.pass.start, feeCalc.est.pass.end,
              100 * feeCalc.est.pass.withinTarget / (feeCalc.est.pass.totalConfirmed + feeCalc.est.pass.inMempool + feeCalc.est.pass.leftMempool),
              feeCalc.est.pass.withinTarget, feeCalc.est.pass.totalConfirmed, feeCalc.est.pass.inMempool, feeCalc.est.pass.leftMempool,
              feeCalc.est.fail.start, feeCalc.est.fail.end,
              100 * feeCalc.est.fail.withinTarget / (feeCalc.est.fail.totalConfirmed + feeCalc.est.fail.inMempool + feeCalc.est.fail.leftMempool),
              feeCalc.est.fail.withinTarget, feeCalc.est.fail.totalConfirmed, feeCalc.est.fail.inMempool, feeCalc.est.fail.leftMempool);
    return true;
}

/**
 * Call after CreateTransaction unless you want to abort
 */
bool CWallet::CommitTransaction(CWalletTx& wtxNew, CReserveKey& reservekey, CConnman* connman, CValidationState& state)
{
    {
        LOCK2(cs_main, cs_wallet);
        LogPrintf("CommitTransaction:\n%s", wtxNew.tx->ToString());
        {
            // Take key pair from key pool so it won't be used again
            reservekey.KeepKey();

            // Add tx to wallet, because if it has change it's also ours,
            // otherwise just for transaction history.
            AddToWallet(wtxNew);

            // Notify that old coins are spent
            for (const CTxIn& txin : wtxNew.tx->vin)
            {
                CWalletTx &coin = mapWallet[txin.prevout.hash];
                coin.BindWallet(this);
                NotifyTransactionChanged(this, coin.GetHash(), CT_UPDATED);
            }
        }

        if (fBroadcastTransactions)
        {
            // Broadcast
            if (!wtxNew.AcceptToMemoryPool(maxTxFee, state)) {
                LogPrintf("CommitTransaction(): Transaction cannot be broadcast immediately, %s\n", state.GetRejectReason());
                // TODO: if we expect the failure to be long term or permanent, instead delete wtx from the wallet and return failure.
                AbandonTransaction(wtxNew.tx->GetHash());
                return false;
            } else {
                wtxNew.RelayWalletTransaction(connman);
            }
        }
    }
    return true;
}

void CWallet::ListAccountCreditDebit(const std::string& strAccount, std::list<CAccountingEntry>& entries) {
    CWalletDB walletdb(*dbw);
    return walletdb.ListAccountCreditDebit(strAccount, entries);
}

bool CWallet::AddAccountingEntry(const CAccountingEntry& acentry)
{
    CWalletDB walletdb(*dbw);

    return AddAccountingEntry(acentry, &walletdb);
}

bool CWallet::AddAccountingEntry(const CAccountingEntry& acentry, CWalletDB *pwalletdb)
{
    if (!pwalletdb->WriteAccountingEntry(++nAccountingEntryNumber, acentry)) {
        return false;
    }

    laccentries.push_back(acentry);
    CAccountingEntry & entry = laccentries.back();
    wtxOrdered.insert(std::make_pair(entry.nOrderPos, TxPair(nullptr, &entry)));

    return true;
}

bool CWallet::IsFirstRun()
{
    return mapKeys.empty() && mapCryptedKeys.empty() && mapWatchKeys.empty() && setWatchOnly.empty() && mapScripts.empty();
}

DBErrors CWallet::LoadWallet(bool& fFirstRunRet, std::vector<uint256>* repair)
{
    LOCK2(cs_main, cs_wallet);

    fFirstRunRet = false;
    DBErrors nLoadWalletRet = CWalletDB(*dbw,"cr+").LoadWallet(this, repair);
    if (nLoadWalletRet == DB_NEED_REWRITE)
    {
        if (dbw->Rewrite("\x04pool"))
        {
            setInternalKeyPool.clear();
            setExternalKeyPool.clear();
            m_pool_key_to_index.clear();
            setStrictEcdsaInternalKeyPool.clear();
            setStrictEcdsaExternalKeyPool.clear();
            m_strict_pool_key_to_index.clear();
            // Note: can't top-up keypool here, because wallet is locked.
            // User will be prompted to unlock wallet the next operation
            // that requires a new key.
        }
    }

    // This wallet is in its first run if all of these are empty
    fFirstRunRet = mapKeys.empty() && mapCryptedKeys.empty() && mapWatchKeys.empty() && setWatchOnly.empty() && mapScripts.empty();

    if (nLoadWalletRet != DB_LOAD_OK)
        return nLoadWalletRet;

    uiInterface.LoadWallet(this);

    // Wallets created before the strict families existed: make their PQ keys
    // recognise the strict v2 destination as well (before any rescan).
    BackfillStrictAuthScriptSpendData();

    return DB_LOAD_OK;
}

DBErrors CWallet::ZapSelectTx(std::vector<uint256>& vHashIn, std::vector<uint256>& vHashOut)
{
    AssertLockHeld(cs_wallet); // mapWallet
    DBErrors nZapSelectTxRet = CWalletDB(*dbw,"cr+").ZapSelectTx(vHashIn, vHashOut);
    for (uint256 hash : vHashOut) {
        const auto it = mapWallet.find(hash);
        if (it == mapWallet.end()) continue;
        // wtxOrdered points into the element being erased: drop that entry
        // too, or ComputeTimeSmart later reads freed memory.
        for (auto ordered = wtxOrdered.begin(); ordered != wtxOrdered.end();) {
            if (ordered->second.first == &it->second) {
                ordered = wtxOrdered.erase(ordered);
            } else {
                ++ordered;
            }
        }
        mapWallet.erase(it);
    }

    if (nZapSelectTxRet == DB_NEED_REWRITE)
    {
        if (dbw->Rewrite("\x04pool"))
        {
            setInternalKeyPool.clear();
            setExternalKeyPool.clear();
            m_pool_key_to_index.clear();
            setStrictEcdsaInternalKeyPool.clear();
            setStrictEcdsaExternalKeyPool.clear();
            m_strict_pool_key_to_index.clear();
            // Note: can't top-up keypool here, because wallet is locked.
            // User will be prompted to unlock wallet the next operation
            // that requires a new key.
        }
    }

    if (nZapSelectTxRet != DB_LOAD_OK)
        return nZapSelectTxRet;

    MarkDirty();

    return DB_LOAD_OK;

}

DBErrors CWallet::ZapWalletTx(WalletRescanRows& vWtx)
{
    DBErrors nZapWalletTxRet = CWalletDB(*dbw,"cr+").ZapWalletTx(vWtx);
    if (nZapWalletTxRet == DB_NEED_REWRITE)
    {
        if (dbw->Rewrite("\x04pool"))
        {
            LOCK(cs_wallet);
            setInternalKeyPool.clear();
            setExternalKeyPool.clear();
            m_pool_key_to_index.clear();
            setStrictEcdsaInternalKeyPool.clear();
            setStrictEcdsaExternalKeyPool.clear();
            m_strict_pool_key_to_index.clear();
            // Note: can't top-up keypool here, because wallet is locked.
            // User will be prompted to unlock wallet the next operation
            // that requires a new key.
        }
    }

    if (nZapWalletTxRet != DB_LOAD_OK)
        return nZapWalletTxRet;

    return DB_LOAD_OK;
}


bool CWallet::SetAddressBook(const CTxDestination& address, const std::string& strName, const std::string& strPurpose)
{
    bool fUpdated = false;
    {
        LOCK(cs_wallet); // mapAddressBook
        // Do not announce an address book entry if its writes failed.
        const auto encoded = EncodeDestination(address);
        CWalletDB walletdb(*dbw);
#ifdef ENABLE_WALLET_SQLITE
        const bool group = dbw->sqlite && dbw->sqlite->NeedsWriteGroup();
        if (group && !walletdb.TxnBegin()) return false;
#endif
        if (!strPurpose.empty() && !walletdb.WritePurpose(encoded, strPurpose)) return false;
        if (!walletdb.WriteName(encoded, strName)) return false;
#ifdef ENABLE_WALLET_SQLITE
        if (group && !walletdb.TxnCommit()) return false;
#endif
        std::map<CTxDestination, CAddressBookData>::iterator mi = mapAddressBook.find(address);
        fUpdated = mi != mapAddressBook.end();
        mapAddressBook[address].name = strName;
        if (!strPurpose.empty()) /* update purpose only if requested */
            mapAddressBook[address].purpose = strPurpose;
    }
    NotifyAddressBookChanged(this, address, strName, ::IsMine(*this, address) != ISMINE_NO,
                             strPurpose, (fUpdated ? CT_UPDATED : CT_NEW) );
    return true;
}

bool CWallet::DelAddressBook(const CTxDestination& address)
{
    {
        LOCK(cs_wallet); // mapAddressBook

        // Delete destdata tuples associated with address
        std::string strAddress = EncodeDestination(address);
        for (const std::pair<std::string, std::string> &item : mapAddressBook[address].destdata)
        {
            CWalletDB(*dbw).EraseDestData(strAddress, item.first);
        }
        mapAddressBook.erase(address);
    }

    NotifyAddressBookChanged(this, address, "", ::IsMine(*this, address) != ISMINE_NO, "", CT_DELETED);

    CWalletDB(*dbw).ErasePurpose(EncodeDestination(address));
    return CWalletDB(*dbw).EraseName(EncodeDestination(address));
}

const std::string& CWallet::GetAccountName(const CScript& scriptPubKey) const
{
    CTxDestination address;
    if (ExtractDestination(scriptPubKey, address) && !scriptPubKey.IsUnspendable()) {
        auto mi = mapAddressBook.find(address);
        if (mi != mapAddressBook.end()) {
            return mi->second.name;
        }
    }
    // A scriptPubKey that doesn't have an entry in the address book is
    // associated with the default account ("").
    const static std::string DEFAULT_ACCOUNT_NAME;
    return DEFAULT_ACCOUNT_NAME;
}

/**
 * Mark old keypool keys as used,
 * and generate all new keys
 */
bool CWallet::NewKeyPool()
{
    {
        LOCK(cs_wallet);
        CWalletDB walletdb(*dbw);

        for (int64_t nIndex : setInternalKeyPool) {
            walletdb.ErasePool(nIndex);
        }
        setInternalKeyPool.clear();

        for (int64_t nIndex : setExternalKeyPool) {
            walletdb.ErasePool(nIndex);
        }
        setExternalKeyPool.clear();

        m_pool_key_to_index.clear();

        for (int64_t nIndex : setStrictEcdsaInternalKeyPool) {
            walletdb.EraseStrictPool(nIndex);
        }
        setStrictEcdsaInternalKeyPool.clear();
        for (int64_t nIndex : setStrictEcdsaExternalKeyPool) {
            walletdb.EraseStrictPool(nIndex);
        }
        setStrictEcdsaExternalKeyPool.clear();
        m_strict_pool_key_to_index.clear();

        if (!TopUpKeyPool()) {
            return false;
        }
        LogPrintf("CWallet::NewKeyPool rewrote keypool\n");
    }
    return true;
}

size_t CWallet::KeypoolCountExternalKeys()
{
    AssertLockHeld(cs_wallet); // setExternalKeyPool
    return setExternalKeyPool.size();
}

void CWallet::LoadKeyPool(int64_t nIndex, const CKeyPool &keypool)
{
    AssertLockHeld(cs_wallet);
    if (keypool.fInternal) {
        setInternalKeyPool.insert(nIndex);
    } else {
        setExternalKeyPool.insert(nIndex);
    }
    m_max_keypool_index = std::max(m_max_keypool_index, nIndex);
    m_pool_key_to_index[keypool.vchPubKey.GetID()] = nIndex;

    // If no metadata exists yet, create a default with the pool key's
    // creation time. Note that this may be overwritten by actually
    // stored metadata for that key later, which is fine.
    CKeyID keyid = keypool.vchPubKey.GetID();
    if (mapKeyMetadata.count(keyid) == 0)
        mapKeyMetadata[keyid] = CKeyMetadata(keypool.nTime);
}

bool CWallet::TopUpKeyPool(unsigned int kpSize)
{
    {
        LOCK(cs_wallet);

        if (IsLocked())
            return false;

        // Top up key pool
        unsigned int nTargetSize;
        if (kpSize > 0)
            nTargetSize = kpSize;
        else
            nTargetSize = std::max(gArgs.GetArg("-keypool", DEFAULT_KEYPOOL_SIZE), (int64_t) 0);

        // count amount of available keys (internal, external)
        // make sure the keypool of external and internal keys fits the user selected target (-keypool)
        int64_t missingExternal = std::max(std::max((int64_t) nTargetSize, (int64_t) 1) - (int64_t)setExternalKeyPool.size(), (int64_t) 0);
        int64_t missingInternal = std::max(std::max((int64_t) nTargetSize, (int64_t) 1) - (int64_t)setInternalKeyPool.size(), (int64_t) 0);

        if (!IsHDEnabled() || !CanSupportFeature(FEATURE_HD_SPLIT))
        {
            // don't create extra internal keys
            missingInternal = 0;
        }
#ifdef ENABLE_WALLET_SQLITE
        SQLiteWalletGroup refill(*dbw, missingExternal + missingInternal > 0);
#endif
        bool internal = false;
        CWalletDB walletdb(*dbw);
        for (int64_t i = missingInternal + missingExternal; i--;)
        {
            if (i < missingInternal) {
                internal = true;
            }

            assert(m_max_keypool_index < std::numeric_limits<int64_t>::max()); // How in the hell did you use so many keys?
            int64_t index = ++m_max_keypool_index;

            CPubKey pubkey(GenerateNewKey(walletdb, internal));
            if (!walletdb.WritePool(index, CKeyPool(pubkey, internal))) {
                throw std::runtime_error(std::string(__func__) + ": writing generated key failed");
            }

            if (internal) {
                setInternalKeyPool.insert(index);
            } else {
                setExternalKeyPool.insert(index);
            }
            m_pool_key_to_index[pubkey.GetID()] = index;
        }
        // Keep the strict ECDSA (witness v3) keypool topped up alongside.
        TopUpStrictEcdsaKeyPool(kpSize);
#ifdef ENABLE_WALLET_SQLITE
        refill.Commit();
#endif
        if (missingInternal + missingExternal > 0) {
            LogPrintf("keypool added %d keys (%d internal), size=%u (%u internal)\n", missingInternal + missingExternal, missingInternal, setInternalKeyPool.size() + setExternalKeyPool.size(), setInternalKeyPool.size());
        }
    }
    return true;
}

bool CWallet::TopUpStrictEcdsaKeyPool(unsigned int kpSize)
{
    LOCK(cs_wallet);

    // Only for wallets that can derive the m/84' branch (BIP44 seed
    // available), and in legacy/PQ wallets only where the strict families
    // are active. For an ecdsa wallet it is the main keypool: always kept.
    if ((!IsStrictAuthScriptActiveInContext() && GetAddressType() != WalletAddressType::ECDSA) ||
        !IsBip44Enabled() || g_vchSeed.size() < 32) {
        return true;
    }
    if (IsLocked()) {
        return false;
    }

    unsigned int nTargetSize;
    if (kpSize > 0)
        nTargetSize = kpSize;
    else
        nTargetSize = std::max(gArgs.GetArg("-keypool", DEFAULT_KEYPOOL_SIZE), (int64_t) 0);

    const int64_t missingExternal = std::max(std::max((int64_t) nTargetSize, (int64_t) 1) - (int64_t)setStrictEcdsaExternalKeyPool.size(), (int64_t) 0);
    const int64_t missingInternal = std::max(std::max((int64_t) nTargetSize, (int64_t) 1) - (int64_t)setStrictEcdsaInternalKeyPool.size(), (int64_t) 0);

#ifdef ENABLE_WALLET_SQLITE
    SQLiteWalletGroup refill(*dbw, missingExternal + missingInternal > 0);
#endif
    CWalletDB walletdb(*dbw);
    for (int64_t i = 0; i < missingExternal + missingInternal; i++) {
        const bool internal = (i >= missingExternal);
        assert(m_max_strict_keypool_index < std::numeric_limits<int64_t>::max());
        const int64_t index = ++m_max_strict_keypool_index;

        const CPubKey pubkey(GenerateNewStrictEcdsaKey(walletdb, internal));
        if (!walletdb.WriteStrictPool(index, CKeyPool(pubkey, internal))) {
            throw std::runtime_error(std::string(__func__) + ": writing generated key failed");
        }
        if (internal) {
            setStrictEcdsaInternalKeyPool.insert(index);
        } else {
            setStrictEcdsaExternalKeyPool.insert(index);
        }
        m_strict_pool_key_to_index[pubkey.GetID()] = index;
    }
#ifdef ENABLE_WALLET_SQLITE
    refill.Commit();
#endif
    if (missingExternal + missingInternal > 0) {
        LogPrintf("strict ECDSA keypool added %d keys (%d internal), size=%u (%u internal)\n", missingExternal + missingInternal, missingInternal,
                  setStrictEcdsaExternalKeyPool.size() + setStrictEcdsaInternalKeyPool.size(), setStrictEcdsaInternalKeyPool.size());
    }
    return true;
}

void CWallet::LoadStrictEcdsaKeyPool(int64_t nIndex, const CKeyPool &keypool)
{
    AssertLockHeld(cs_wallet);
    if (keypool.fInternal) {
        setStrictEcdsaInternalKeyPool.insert(nIndex);
    } else {
        setStrictEcdsaExternalKeyPool.insert(nIndex);
    }
    m_max_strict_keypool_index = std::max(m_max_strict_keypool_index, nIndex);
    m_strict_pool_key_to_index[keypool.vchPubKey.GetID()] = nIndex;

    CKeyID keyid = keypool.vchPubKey.GetID();
    if (mapKeyMetadata.count(keyid) == 0)
        mapKeyMetadata[keyid] = CKeyMetadata(keypool.nTime);
}

void CWallet::ReserveStrictEcdsaKeyFromKeyPool(int64_t& nIndex, CKeyPool& keypool, bool fRequestedInternal)
{
    nIndex = -1;
    keypool.vchPubKey = CPubKey();
    {
        LOCK(cs_wallet);

        if (!IsLocked())
            TopUpStrictEcdsaKeyPool();

        std::set<int64_t>& setKeyPool = fRequestedInternal ? setStrictEcdsaInternalKeyPool : setStrictEcdsaExternalKeyPool;
        if (setKeyPool.empty())
            return;

        CWalletDB walletdb(*dbw);
        auto it = setKeyPool.begin();
        nIndex = *it;
        setKeyPool.erase(it);
        if (!walletdb.ReadStrictPool(nIndex, keypool)) {
            throw std::runtime_error(std::string(__func__) + ": read failed");
        }
        if (!HaveKey(keypool.vchPubKey.GetID())) {
            throw std::runtime_error(std::string(__func__) + ": unknown key in strict ECDSA key pool");
        }
        if (keypool.fInternal != fRequestedInternal) {
            throw std::runtime_error(std::string(__func__) + ": strict ECDSA keypool entry misclassified");
        }
        assert(keypool.vchPubKey.IsValid());
        m_strict_pool_key_to_index.erase(keypool.vchPubKey.GetID());
        LogPrintf("strict ECDSA keypool reserve %d\n", nIndex);
    }
}

void CWallet::KeepStrictEcdsaKey(int64_t nIndex)
{
    CWalletDB walletdb(*dbw);
    walletdb.EraseStrictPool(nIndex);
    LogPrintf("strict ECDSA keypool keep %d\n", nIndex);
}

void CWallet::ReturnStrictEcdsaKey(int64_t nIndex, bool fInternal, const CPubKey& pubkey)
{
    {
        LOCK(cs_wallet);
        if (fInternal) {
            setStrictEcdsaInternalKeyPool.insert(nIndex);
        } else {
            setStrictEcdsaExternalKeyPool.insert(nIndex);
        }
        m_strict_pool_key_to_index[pubkey.GetID()] = nIndex;
    }
    LogPrintf("strict ECDSA keypool return %d\n", nIndex);
}

bool CWallet::GetStrictEcdsaKeyFromPool(CPubKey& result, bool internal)
{
    CKeyPool keypool;
    {
        LOCK(cs_wallet);
        int64_t nIndex = 0;
        ReserveStrictEcdsaKeyFromKeyPool(nIndex, keypool, internal);
        if (nIndex == -1)
        {
            if (IsLocked()) return false;
            CWalletDB walletdb(*dbw);
            result = GenerateNewStrictEcdsaKey(walletdb, internal);
            return true;
        }
        KeepStrictEcdsaKey(nIndex);
        result = keypool.vchPubKey;
    }
    return true;
}

void CWallet::MarkStrictEcdsaReserveKeysAsUsed(int64_t keypool_id)
{
    AssertLockHeld(cs_wallet);
    const bool internal = setStrictEcdsaInternalKeyPool.count(keypool_id);
    std::set<int64_t>* setKeyPool = internal ? &setStrictEcdsaInternalKeyPool : &setStrictEcdsaExternalKeyPool;
    auto it = setKeyPool->begin();

    CWalletDB walletdb(*dbw);
    while (it != std::end(*setKeyPool)) {
        const int64_t& index = *(it);
        if (index > keypool_id) break; // ordered set

        CKeyPool keypool;
        if (walletdb.ReadStrictPool(index, keypool)) {
            m_strict_pool_key_to_index.erase(keypool.vchPubKey.GetID());
        }
        walletdb.EraseStrictPool(index);
        LogPrintf("strict ECDSA keypool index %d removed\n", index);
        it = setKeyPool->erase(it);
    }
}

size_t CWallet::GetStrictEcdsaKeyPoolSize(bool internal)
{
    AssertLockHeld(cs_wallet);
    return internal ? setStrictEcdsaInternalKeyPool.size() : setStrictEcdsaExternalKeyPool.size();
}

void CWallet::ReserveKeyFromKeyPool(int64_t& nIndex, CKeyPool& keypool, bool fRequestedInternal)
{
    nIndex = -1;
    keypool.vchPubKey = CPubKey();
    {
        LOCK(cs_wallet);

        if (!IsLocked())
            TopUpKeyPool();

        bool fReturningInternal = IsHDEnabled() && CanSupportFeature(FEATURE_HD_SPLIT) && fRequestedInternal;
        std::set<int64_t>& setKeyPool = fReturningInternal ? setInternalKeyPool : setExternalKeyPool;

        // Get the oldest key
        if(setKeyPool.empty())
            return;

        CWalletDB walletdb(*dbw);

        auto it = setKeyPool.begin();
        nIndex = *it;
        setKeyPool.erase(it);
        if (!walletdb.ReadPool(nIndex, keypool)) {
            throw std::runtime_error(std::string(__func__) + ": read failed");
        }
        if (!HaveKey(keypool.vchPubKey.GetID())) {
            throw std::runtime_error(std::string(__func__) + ": unknown key in key pool");
        }
        if (keypool.fInternal != fReturningInternal) {
            throw std::runtime_error(std::string(__func__) + ": keypool entry misclassified");
        }

        assert(keypool.vchPubKey.IsValid());
        m_pool_key_to_index.erase(keypool.vchPubKey.GetID());
        LogPrintf("keypool reserve %d\n", nIndex);
    }
}

void CWallet::KeepKey(int64_t nIndex)
{
    // Remove from key pool
    CWalletDB walletdb(*dbw);
    walletdb.ErasePool(nIndex);
    LogPrintf("keypool keep %d\n", nIndex);
}

void CWallet::ReturnKey(int64_t nIndex, bool fInternal, const CPubKey& pubkey)
{
    // Return to key pool
    {
        LOCK(cs_wallet);
        if (fInternal) {
            setInternalKeyPool.insert(nIndex);
        } else {
            setExternalKeyPool.insert(nIndex);
        }
        m_pool_key_to_index[pubkey.GetID()] = nIndex;
    }
    LogPrintf("keypool return %d\n", nIndex);
}

bool CWallet::GetKeyFromPool(CPubKey& result, bool internal)
{
    CKeyPool keypool;
    {
        LOCK(cs_wallet);
        int64_t nIndex = 0;
        ReserveKeyFromKeyPool(nIndex, keypool, internal);
        if (nIndex == -1)
        {
            if (IsLocked()) return false;
            CWalletDB walletdb(*dbw);
            result = GenerateNewKey(walletdb, internal);
            return true;
        }
        KeepKey(nIndex);
        result = keypool.vchPubKey;
    }
    return true;
}

static int64_t GetOldestKeyTimeInPool(const std::set<int64_t>& setKeyPool, CWalletDB& walletdb) {
    if (setKeyPool.empty()) {
        return GetTime();
    }

    CKeyPool keypool;
    int64_t nIndex = *(setKeyPool.begin());
    if (!walletdb.ReadPool(nIndex, keypool)) {
        throw std::runtime_error(std::string(__func__) + ": read oldest key in keypool failed");
    }
    assert(keypool.vchPubKey.IsValid());
    return keypool.nTime;
}

int64_t CWallet::GetOldestKeyPoolTime()
{
    LOCK(cs_wallet);

    CWalletDB walletdb(*dbw);

    // load oldest key from keypool, get time and return
    int64_t oldestKey = GetOldestKeyTimeInPool(setExternalKeyPool, walletdb);
    if (IsHDEnabled() && CanSupportFeature(FEATURE_HD_SPLIT)) {
        oldestKey = std::max(GetOldestKeyTimeInPool(setInternalKeyPool, walletdb), oldestKey);
    }

    return oldestKey;
}

std::map<CTxDestination, CAmount> CWallet::GetAddressBalances()
{
    std::map<CTxDestination, CAmount> balances;

    {
        LOCK(cs_wallet);
        for (const auto& walletEntry : mapWallet)
        {
            const CWalletTx *pcoin = &walletEntry.second;

#ifdef ENABLE_SELDON
            if (pcoin->tx.Deferred()) continue; // No destination for OP_RETURN.
#endif
            if (!pcoin->IsTrusted())
                continue;

            if (pcoin->IsCoinBase() && pcoin->GetBlocksToMaturity() > 0)
                continue;

            int nDepth = pcoin->GetDepthInMainChain();
            if (nDepth < (pcoin->IsFromMe(ISMINE_ALL) ? 0 : 1))
                continue;

            for (unsigned int i = 0; i < pcoin->tx->vout.size(); i++)
            {
                CTxDestination addr;
                if (!IsMine(pcoin->tx->vout[i]))
                    continue;
                if(!ExtractDestination(pcoin->tx->vout[i].scriptPubKey, addr))
                    continue;

                CAmount n = IsSpent(walletEntry.first, i) ? 0 : pcoin->tx->vout[i].nValue;

                if (!balances.count(addr))
                    balances[addr] = 0;
                balances[addr] += n;
            }
        }
    }

    return balances;
}

std::set< std::set<CTxDestination> > CWallet::GetAddressGroupings()
{
    AssertLockHeld(cs_wallet); // mapWallet
    std::set< std::set<CTxDestination> > groupings;
    std::set<CTxDestination> grouping;

    for (const auto& walletEntry : mapWallet)
    {
        const CWalletTx *pcoin = &walletEntry.second;

#ifdef ENABLE_SELDON
        // One input, no change or output address. Its singleton group
        // is already contributed by the owned funding output.
        if (pcoin->tx.Deferred()) continue;
#endif
        if (pcoin->tx->vin.size() > 0)
        {
            bool any_mine = false;
            // group all input addresses with each other
            for (CTxIn txin : pcoin->tx->vin)
            {
                CTxDestination address;
                if(!IsMine(txin)) /* If this input isn't mine, ignore it */
                    continue;
                if(!ExtractDestination(mapWallet[txin.prevout.hash].tx->vout[txin.prevout.n].scriptPubKey, address))
                    continue;
                grouping.insert(address);
                any_mine = true;
            }

            // group change with input addresses
            if (any_mine)
            {
               for (CTxOut txout : pcoin->tx->vout)
                   if (IsChange(txout))
                   {
                       CTxDestination txoutAddr;
                       if(!ExtractDestination(txout.scriptPubKey, txoutAddr))
                           continue;
                       grouping.insert(txoutAddr);
                   }
            }
            if (grouping.size() > 0)
            {
                groupings.insert(grouping);
                grouping.clear();
            }
        }

        // group lone addrs by themselves
        for (const auto& txout : pcoin->tx->vout)
            if (IsMine(txout))
            {
                CTxDestination address;
                if(!ExtractDestination(txout.scriptPubKey, address))
                    continue;
                grouping.insert(address);
                groupings.insert(grouping);
                grouping.clear();
            }
    }

    std::set< std::set<CTxDestination>* > uniqueGroupings; // a set of pointers to groups of addresses
    std::map< CTxDestination, std::set<CTxDestination>* > setmap;  // map addresses to the unique group containing it
    for (std::set<CTxDestination> _grouping : groupings)
    {
        // make a set of all the groups hit by this new group
        std::set< std::set<CTxDestination>* > hits;
        std::map< CTxDestination, std::set<CTxDestination>* >::iterator it;
        for (CTxDestination address : _grouping)
            if ((it = setmap.find(address)) != setmap.end())
                hits.insert((*it).second);

        // merge all hit groups into a new single group and delete old groups
        std::set<CTxDestination>* merged = new std::set<CTxDestination>(_grouping);
        for (std::set<CTxDestination>* hit : hits)
        {
            merged->insert(hit->begin(), hit->end());
            uniqueGroupings.erase(hit);
            delete hit;
        }
        uniqueGroupings.insert(merged);

        // update setmap
        for (CTxDestination element : *merged)
            setmap[element] = merged;
    }

    std::set< std::set<CTxDestination> > ret;
    for (std::set<CTxDestination>* uniqueGrouping : uniqueGroupings)
    {
        ret.insert(*uniqueGrouping);
        delete uniqueGrouping;
    }

    return ret;
}

std::set<CTxDestination> CWallet::GetAccountAddresses(const std::string& strAccount) const
{
    LOCK(cs_wallet);
    std::set<CTxDestination> result;
    for (const std::pair<CTxDestination, CAddressBookData>& item : mapAddressBook)
    {
        const CTxDestination& address = item.first;
        const std::string& strName = item.second.name;
        if (strName == strAccount)
            result.insert(address);
    }
    return result;
}

bool CReserveKey::GetReservedKey(CPubKey& pubkey, bool internal)
{
    if (nIndex == -1)
    {
        CKeyPool keypool;
        pwallet->ReserveKeyFromKeyPool(nIndex, keypool, internal);
        if (nIndex != -1)
            vchPubKey = keypool.vchPubKey;
        else {
            return false;
        }
        fInternal = keypool.fInternal;
    }
    assert(vchPubKey.IsValid());
    pubkey = vchPubKey;
    return true;
}

bool CReserveKey::GetReservedStrictEcdsaKey(CPubKey& pubkey, bool internal)
{
    if (nStrictIndex == -1)
    {
        CKeyPool keypool;
        pwallet->ReserveStrictEcdsaKeyFromKeyPool(nStrictIndex, keypool, internal);
        if (nStrictIndex == -1) {
            return false;
        }
        vchStrictPubKey = keypool.vchPubKey;
        fStrictInternal = keypool.fInternal;
    }
    assert(vchStrictPubKey.IsValid());
    pubkey = vchStrictPubKey;
    return true;
}

void CReserveKey::KeepKey()
{
    if (nIndex != -1)
        pwallet->KeepKey(nIndex);
    nIndex = -1;
    vchPubKey = CPubKey();
    if (nStrictIndex != -1)
        pwallet->KeepStrictEcdsaKey(nStrictIndex);
    nStrictIndex = -1;
    vchStrictPubKey = CPubKey();
}

void CReserveKey::ReturnDefaultKey()
{
    if (nIndex != -1) {
        pwallet->ReturnKey(nIndex, fInternal, vchPubKey);
    }
    nIndex = -1;
    vchPubKey = CPubKey();
}

void CReserveKey::ReturnStrictEcdsaKey()
{
    if (nStrictIndex != -1) {
        pwallet->ReturnStrictEcdsaKey(nStrictIndex, fStrictInternal, vchStrictPubKey);
    }
    nStrictIndex = -1;
    vchStrictPubKey = CPubKey();
}

void CReserveKey::ReturnKey()
{
    ReturnDefaultKey();
    ReturnStrictEcdsaKey();
}

void CWallet::MarkReserveKeysAsUsed(int64_t keypool_id)
{
    AssertLockHeld(cs_wallet);
    bool internal = setInternalKeyPool.count(keypool_id);
    if (!internal) assert(setExternalKeyPool.count(keypool_id));
    std::set<int64_t> *setKeyPool = internal ? &setInternalKeyPool : &setExternalKeyPool;
    auto it = setKeyPool->begin();

    CWalletDB walletdb(*dbw);
    while (it != std::end(*setKeyPool)) {
        const int64_t& index = *(it);
        if (index > keypool_id) break; // set*KeyPool is ordered

        CKeyPool keypool;
        if (walletdb.ReadPool(index, keypool)) { //TODO: This should be unnecessary
            m_pool_key_to_index.erase(keypool.vchPubKey.GetID());
        }
        walletdb.ErasePool(index);
        LogPrintf("keypool index %d removed\n", index);
        it = setKeyPool->erase(it);
    }
}

void CWallet::GetScriptForMining(std::shared_ptr<CReserveScript> &script)
{
    std::shared_ptr<CReserveKey> rKey = std::make_shared<CReserveKey>(this);
    const WalletAddressType type = GetAddressType();
    std::string error;
    if (!IsAddressTypeActive(WalletAddressTypeName(type), error)) {
        // Mining to a strict family before it is active would create an
        // unprotected output: no coinbase script (empty reserveScript).
        script = rKey;
        return;
    }
    CPubKey pubkey;
    if (type == WalletAddressType::ECDSA) {
        CTxDestination dest;
        if (!rKey->GetReservedStrictEcdsaKey(pubkey, false) || !GetStrictAuthScriptDestination(pubkey, dest, false)) {
            return;
        }
        script = rKey;
        script->reserveScript = GetScriptForDestination(dest);
        return;
    }
    if (!rKey->GetReservedKey(pubkey))
    {
        return;
    }

    script = rKey;
    if (pubkey.IsPQ()) {
        // Strict PQ v2, the wallet's PQ family; generic v1 is for contracts.
        CTxDestination dest;
        if (!GetStrictAuthScriptDestination(pubkey, dest)) {
            script.reset();
            return;
        }
        script->reserveScript = GetScriptForDestination(dest);
    } else {
        script->reserveScript = CScript() << ToByteVector(pubkey) << OP_CHECKSIG;
    }
}

void CWallet::LockCoin(const COutPoint& output)
{
    AssertLockHeld(cs_wallet); // setLockedCoins
    setLockedCoins.insert(output);
}

void CWallet::UnlockCoin(const COutPoint& output)
{
    AssertLockHeld(cs_wallet); // setLockedCoins
    setLockedCoins.erase(output);
}

void CWallet::UnlockAllCoins()
{
    AssertLockHeld(cs_wallet); // setLockedCoins
    setLockedCoins.clear();
}

bool CWallet::IsLockedCoin(uint256 hash, unsigned int n) const
{
    AssertLockHeld(cs_wallet); // setLockedCoins
    COutPoint outpt(hash, n);

    return (setLockedCoins.count(outpt) > 0);
}

void CWallet::ListLockedCoins(std::vector<COutPoint>& vOutpts) const
{
    AssertLockHeld(cs_wallet); // setLockedCoins
    for (std::set<COutPoint>::iterator it = setLockedCoins.begin();
         it != setLockedCoins.end(); it++) {
        COutPoint outpt = (*it);
        vOutpts.push_back(outpt);
    }
}

/** @} */ // end of Actions

void CWallet::GetKeyBirthTimes(std::map<CTxDestination, int64_t> &mapKeyBirth) const {
    AssertLockHeld(cs_wallet); // mapKeyMetadata
    mapKeyBirth.clear();

    // get birth times for keys with metadata
    for (const auto& entry : mapKeyMetadata) {
        if (entry.second.nCreateTime) {
            mapKeyBirth[entry.first] = entry.second.nCreateTime;
        }
    }

    // map in which we'll infer heights of other keys
    CBlockIndex *pindexMax = chainActive[std::max(0, chainActive.Height() - 144)]; // the tip can be reorganized; use a 144-block safety margin
    std::map<CKeyID, CBlockIndex*> mapKeyFirstBlock;
    for (const CKeyID &keyid : GetKeys()) {
        if (mapKeyBirth.count(keyid) == 0)
            mapKeyFirstBlock[keyid] = pindexMax;
    }

    // if there are no such keys, we're done
    if (mapKeyFirstBlock.empty())
        return;

    // find first block that affects those keys, if there are any left
    std::vector<CKeyID> vAffected;
    for (std::map<uint256, CWalletTx>::const_iterator it = mapWallet.begin(); it != mapWallet.end(); it++) {
        // iterate over all wallet transactions...
        const CWalletTx &wtx = (*it).second;
#ifdef ENABLE_SELDON
        if (wtx.tx.Deferred()) continue; // No affected keys in OP_RETURN.
#endif
        BlockMap::const_iterator blit = mapBlockIndex.find(wtx.hashBlock);
        if (blit != mapBlockIndex.end() && chainActive.Contains(blit->second)) {
            // ... which are already in a block
            int nHeight = blit->second->nHeight;
            for (const CTxOut &txout : wtx.tx->vout) {
                // iterate over all their outputs
                CAffectedKeysVisitor(*this, vAffected).Process(txout.scriptPubKey);
                for (const CKeyID &keyid : vAffected) {
                    // ... and all their affected keys
                    std::map<CKeyID, CBlockIndex*>::iterator rit = mapKeyFirstBlock.find(keyid);
                    if (rit != mapKeyFirstBlock.end() && nHeight < rit->second->nHeight)
                        rit->second = blit->second;
                }
                vAffected.clear();
            }
        }
    }

    // Extract block timestamps for those keys
    for (std::map<CKeyID, CBlockIndex*>::const_iterator it = mapKeyFirstBlock.begin(); it != mapKeyFirstBlock.end(); it++)
        mapKeyBirth[it->first] = it->second->GetBlockTime() - TIMESTAMP_WINDOW; // block times can be 2h off
}

/**
 * Compute smart timestamp for a transaction being added to the wallet.
 *
 * Logic:
 * - If sending a transaction, assign its timestamp to the current time.
 * - If receiving a transaction outside a block, assign its timestamp to the
 *   current time.
 * - If receiving a block with a future timestamp, assign all its (not already
 *   known) transactions' timestamps to the current time.
 * - If receiving a block with a past timestamp, before the most recent known
 *   transaction (that we care about), assign all its (not already known)
 *   transactions' timestamps to the same timestamp as that most-recent-known
 *   transaction.
 * - If receiving a block with a past timestamp, but after the most recent known
 *   transaction, assign all its (not already known) transactions' timestamps to
 *   the block time.
 *
 * For more information see CWalletTx::nTimeSmart,
 * https://bitcointalk.org/?topic=54527, or
 * https://github.com/bitcoin/bitcoin/pull/1393.
 */
unsigned int CWallet::ComputeTimeSmart(const CWalletTx& wtx) const
{
    unsigned int nTimeSmart = wtx.nTimeReceived;
    if (!wtx.hashUnset()) {
        if (mapBlockIndex.count(wtx.hashBlock)) {
            int64_t latestNow = wtx.nTimeReceived;
            int64_t latestEntry = 0;

            // Tolerate times up to the last timestamp in the wallet not more than 5 minutes into the future
            int64_t latestTolerated = latestNow + 300;
            const TxItems& txOrdered = wtxOrdered;
            for (auto it = txOrdered.rbegin(); it != txOrdered.rend(); ++it) {
                CWalletTx* const pwtx = it->second.first;
                if (pwtx == &wtx) {
                    continue;
                }
                CAccountingEntry* const pacentry = it->second.second;
                int64_t nSmartTime;
                if (pwtx) {
                    nSmartTime = pwtx->nTimeSmart;
                    if (!nSmartTime) {
                        nSmartTime = pwtx->nTimeReceived;
                    }
                } else {
                    nSmartTime = pacentry->nTime;
                }
                if (nSmartTime <= latestTolerated) {
                    latestEntry = nSmartTime;
                    if (nSmartTime > latestNow) {
                        latestNow = nSmartTime;
                    }
                    break;
                }
            }

            int64_t blocktime = mapBlockIndex[wtx.hashBlock]->GetBlockTime();
            nTimeSmart = std::max(latestEntry, std::min(blocktime, latestNow));
        } else {
            LogPrintf("%s: found %s in block %s not in index\n", __func__, wtx.GetHash().ToString(), wtx.hashBlock.ToString());
        }
    }
    return nTimeSmart;
}

bool CWallet::AddDestData(const CTxDestination &dest, const std::string &key, const std::string &value)
{
    if (boost::get<CNoDestination>(&dest))
        return false;

    mapAddressBook[dest].destdata.insert(std::make_pair(key, value));
    return CWalletDB(*dbw).WriteDestData(EncodeDestination(dest), key, value);
}

bool CWallet::EraseDestData(const CTxDestination &dest, const std::string &key)
{
    if (!mapAddressBook[dest].destdata.erase(key))
        return false;
    return CWalletDB(*dbw).EraseDestData(EncodeDestination(dest), key);
}

bool CWallet::LoadDestData(const CTxDestination &dest, const std::string &key, const std::string &value)
{
    mapAddressBook[dest].destdata.insert(std::make_pair(key, value));
    return true;
}

bool CWallet::GetDestData(const CTxDestination &dest, const std::string &key, std::string *value) const
{
    std::map<CTxDestination, CAddressBookData>::const_iterator i = mapAddressBook.find(dest);
    if(i != mapAddressBook.end())
    {
        CAddressBookData::StringMap::const_iterator j = i->second.destdata.find(key);
        if(j != i->second.destdata.end())
        {
            if(value)
                *value = j->second;
            return true;
        }
    }
    return false;
}

std::vector<std::string> CWallet::GetDestValues(const std::string& prefix) const
{
    LOCK(cs_wallet);
    std::vector<std::string> values;
    for (const auto& address : mapAddressBook) {
        for (const auto& data : address.second.destdata) {
            if (!data.first.compare(0, prefix.size(), prefix)) {
                values.emplace_back(data.second);
            }
        }
    }
    return values;
}

CWallet* CWallet:: CreateWalletFromFile(const std::string walletFile)
{
    // needed to restore wallet transaction meta data after -zapwallettxes
    WalletRescanRows vWtx;

    if (gArgs.GetBoolArg("-zapwallettxes", false)) {
        uiInterface.InitMessage(_("Zapping all transactions from wallet..."));

        std::unique_ptr<CWalletDBWrapper> dbw(new CWalletDBWrapper(&bitdb, walletFile));
        std::unique_ptr<CWallet> tempWallet(new CWallet(std::move(dbw)));
        DBErrors nZapWalletRet = tempWallet->ZapWalletTx(vWtx);
        if (nZapWalletRet != DB_LOAD_OK) {
            InitError(strprintf(_("Error loading %s: Wallet corrupted"), walletFile));
            return nullptr;
        }
    }

    uiInterface.InitMessage(_("Loading wallet..."));

    int64_t nStart = GetTimeMillis();
    bool fFirstRun = true;
    std::unique_ptr<CWalletDBWrapper> dbw(new CWalletDBWrapper(&bitdb, walletFile));
#ifdef ENABLE_WALLET_SQLITE
    bool encryptedSQLite = false;
    bool emptySQLite = false;
    bool poolSQLite = false;
    bool resumeSQLiteScan = false;
    bool allowEncrypted = true;
    std::string initRecord = "sqliteinitializing";
#ifdef ENABLE_SELDON
    if (seldon_wallet::IsolatedWallet()) {
        poolSQLite = true;
        initRecord = "seldon-v1-initializing";
        allowEncrypted = gArgs.GetBoolArg("-seldonsqliteencrypt", false);
    }
#endif
    if (gArgs.GetArg("-walletdb", "bdb") == "sqlite") {
        if (!walletFile.ends_with(".sqlite")) return nullptr;
        try {
            using namespace walletdb::sqlite;
            const auto path = (GetDataDir() / walletFile).string();
            const bool recovering = gArgs.IsArgSet("-walletrecoverfrom");
            if (recovering) {
                Require(!poolSQLite && chainActive.Tip() && !fPruneMode,
                        "SQLite recovery needs a complete local chain and an ordinary wallet");
                Database::CopyForRecovery((GetDataDir() / gArgs.GetArg("-walletrecoverfrom", "")).string(), path, initRecord);
            }
            const bool restoring = gArgs.GetBoolArg("-bip44", true) && !gArgs.GetArg("-mnemonic", "").empty();
            const auto requested = !restoring ? EMPTY : gArgs.GetArg("-mnemonicpassphrase", "").empty() ?
                                   RESTORE : RESTORE_WITH_PASSPHRASE;
            dbw->sqlite = std::make_shared<Database>(path, initRecord, recovering ? RECOVERING : requested, poolSQLite);
            encryptedSQLite = dbw->sqlite->CheckKeys(allowEncrypted);
            walletdb::sqlite::Batch init(*dbw->sqlite, true);
            CDataStream record(SER_DISK, CLIENT_VERSION);
            if (init.ReadBounded(initRecord, record, 1)) {
                Require(!recovering, "Cannot recover from an unfinished SQLite wallet. Use a completed backup");
                uint8_t phase;
                record >> phase;
                if (phase == EMPTY || phase == RESTORE || phase == RESTORE_WITH_PASSPHRASE) {
                    if (!dbw->sqlite->IsEmptyInitialization())
                        throw std::runtime_error("Incomplete SQLite key initialization contains wallet records. "
                            "Preserve the file and its sidecars and restore a verified backup under a new name");
                    // A retry without the original restore options must not
                    // silently create an unrelated random wallet.
                    if ((phase == RESTORE && !restoring) ||
                        (phase == RESTORE_WITH_PASSPHRASE && requested != RESTORE_WITH_PASSPHRASE))
                        throw std::runtime_error("Interrupted SQLite mnemonic restore. Retry with the original restore options");
                    if (restoring && phase != requested)
                        Require(init.Write(initRecord, static_cast<uint8_t>(requested), true));
                    emptySQLite = true;
                } else if (phase == REFILL_AND_SCAN) {
                    resumeSQLiteScan = true;
                } else if (phase == RECOVERING) {
                    throw std::runtime_error("Incomplete SQLite recovery. Retry from the original with a new destination");
                } else {
                    throw std::runtime_error("Unknown SQLite wallet initialization phase");
                }
            } else if (recovering) {
                Require(init.Write(initRecord, uint8_t{RECOVERING}, false), "Could not mark SQLite recovery copy");
                dbw->sqliteRecovery = true;
            }
        } catch (const std::exception& e) {
            InitError(strprintf("SQLite wallet open failed: %s", e.what()));
            return nullptr;
        }
    }
#endif
    auto pendingWallet = std::make_unique<CWallet>(std::move(dbw));
    CWallet* walletInstance = pendingWallet.get();
    std::vector<uint256> repair;
    DBErrors nLoadWalletRet = walletInstance->LoadWallet(fFirstRun, &repair);
    if (nLoadWalletRet != DB_LOAD_OK)
    {
        if (nLoadWalletRet == DB_NEED_RESCAN) {
            InitError("Damaged SQLite transaction. Preserve a copy and restart with -rescan to rebuild confirmed history.");
            return nullptr;
        }
        if (nLoadWalletRet == DB_NEED_RECOVERY) {
            InitError("Unreadable SQLite wallet metadata. Check the record type in debug.log. Restore a verified backup "
                      "or use -walletrecoverfrom with a new wallet to omit damaged local records.");
            return nullptr;
        }
        if (nLoadWalletRet == DB_CORRUPT) {
            InitError(strprintf(_("Error loading %s: Wallet corrupted"), walletFile));
            return nullptr;
        }
        else if (nLoadWalletRet == DB_NONCRITICAL_ERROR)
        {
#ifdef ENABLE_WALLET_SQLITE
            if (walletInstance->dbw->sqlite) {
                InitError("Unreadable or inconsistent SQLite wallet record of a type that recovery cannot omit. "
                          "Check the record type in debug.log and restore a verified backup.");
                return nullptr;
            }
#endif
            InitWarning(strprintf(_("Error reading %s! All keys read correctly, but transaction data"
                                         " or address book entries might be missing or incorrect."),
                walletFile));
        }
        else if (nLoadWalletRet == DB_TOO_NEW) {
            InitError(strprintf(_("Error loading %s: Wallet requires newer version of %s"), walletFile, _(PACKAGE_NAME)));
            return nullptr;
        }
        else if (nLoadWalletRet == DB_NEED_REWRITE)
        {
            InitError(strprintf(_("Wallet needed to be rewritten: restart %s to complete"), _(PACKAGE_NAME)));
            return nullptr;
        }
        else {
            InitError(strprintf(_("Error loading %s"), walletFile));
            return nullptr;
        }
    }

#ifdef ENABLE_WALLET_SQLITE
    if (walletInstance->dbw->sqlite) {
        auto& handle = *walletInstance->dbw;
        // SQLite checks the index, but cannot tell whether a serialized
        // reservation still names a key held by this wallet.
        const auto validPool = [&](const auto& keys, size_t count) {
            if (keys.size() != count) return false;
            for (const auto& entry : keys) {
                if (!walletInstance->HaveKey(entry.first)) return false;
                const auto metadata = walletInstance->mapKeyMetadata.find(entry.first);
                if (metadata != walletInstance->mapKeyMetadata.end() && !metadata->second.hd_seed_id.IsNull() &&
                    metadata->second.hd_seed_id != walletInstance->hdChain.seed_id) return false;
            }
            return true;
        };
        if (!validPool(walletInstance->m_pool_key_to_index, walletInstance->setExternalKeyPool.size() +
                       walletInstance->setInternalKeyPool.size()) ||
            !validPool(walletInstance->m_strict_pool_key_to_index, walletInstance->setStrictEcdsaExternalKeyPool.size() +
                       walletInstance->setStrictEcdsaInternalKeyPool.size())) {
            InitError("SQLite key pool does not match the wallet keys or HD chain. Restore a verified backup.");
            return nullptr;
        }
        if (nLoadWalletRet != DB_LOAD_OK || encryptedSQLite != walletInstance->IsCrypted() ||
            (encryptedSQLite && !walletInstance->IsBip44Enabled()) ||
            (!poolSQLite && !fFirstRun && !walletInstance->GetStoredAddressType()) ||
            (!fFirstRun && !encryptedSQLite && walletInstance->hdChain.IsBip44() && !SQLiteSeedMatches(*walletInstance)) ||
            fFirstRun != emptySQLite) {
            InitError("Refusing inconsistent or uninitialized SQLite wallet");
            return nullptr;
        }
        // A crash after COMMIT can leave plaintext in the old file or WAL.
        // Finish the rewrite before registering the wallet or serving RPCs.
        if (encryptedSQLite && !CWalletDB(handle).HasEncryptedRewrite() &&
            (!handle.Rewrite() || !CWalletDB(handle).WriteEncryptedRewrite() || !handle.sqlite->Flush(true))) {
            InitError("Could not complete the SQLite key rewrite");
            return nullptr;
        }
    }
#endif
    // Earlier builds could carry deleted unencrypted secrets into the unused
    // part of the pages they wrote when encrypting a wallet. Rewrite such a
    // wallet once, with a database that fills those pages, and record it.
    if (walletInstance->IsCrypted() && !CWalletDB(*walletInstance->dbw).HasEncryptedRewrite()) {
        LogPrintf("Rewriting encrypted wallet %s once to clear unused page space\n", walletFile);
        if (walletInstance->dbw->Rewrite())
            CWalletDB(*walletInstance->dbw).WriteEncryptedRewrite();
        else
            LogPrintf("Warning: could not rewrite encrypted wallet %s\n", walletFile);
    }

#ifdef ENABLE_WALLET_SQLITE
    // Keep creation atomic across the separate wallet batches used for HD
    // state, the address family, the first keys and the mnemonic records.
    std::unique_ptr<walletdb::sqlite::Batch> initializing;
    if (emptySQLite || resumeSQLiteScan) {
        initializing = std::make_unique<walletdb::sqlite::Batch>(*walletInstance->dbw->sqlite, true);
        if (emptySQLite) walletdb::sqlite::Require(initializing->BeginGroup());
    }
#endif
    if (gArgs.GetBoolArg("-upgradewallet", fFirstRun))
    {
        int nMaxVersion = gArgs.GetArg("-upgradewallet", 0);
        if (nMaxVersion == 0) // the -upgradewallet without argument case
        {
            LogPrintf("Performing wallet upgrade to %i\n", FEATURE_LATEST);
            nMaxVersion = CLIENT_VERSION;
            walletInstance->SetMinVersion(FEATURE_LATEST); // permanently upgrade the wallet immediately
        }
        else
            LogPrintf("Allowing wallet upgrade up to %i\n", nMaxVersion);
        if (nMaxVersion < walletInstance->GetVersion())
        {
            InitError(_("Cannot downgrade wallet"));
            return nullptr;
        }
        walletInstance->SetMaxVersion(nMaxVersion);
    }

    // Legacy inconsistent state: PQ flag persisted without a BIP44 seed. Such
    // a wallet may have generated shared/predictable PQ keys (see NIP revision
    // 007). IsPQEnabled() gates PQ generation off at runtime; warn loudly and
    // never rewrite the persisted flag.
    if (walletInstance->hdChain.IsPQEnabled() && !walletInstance->hdChain.IsBip44()) {
        InitWarning(strprintf(_("Wallet %s has PQ enabled without a BIP44 seed. Its PQ keys may be "
            "identical to those of other wallets and must be considered compromised: move any funds "
            "to fresh addresses. PQ key generation is disabled for this wallet."), walletFile));
    }

    // The address family is chosen when the wallet file is created
    // (-addresstype) and cannot change afterwards. The value was validated by
    // WalletParameterInteraction().
    const std::string strAddressType = gArgs.GetArg("-addresstype", "");
    WalletAddressType requestedAddressType = DEFAULT_WALLET_ADDRESS_TYPE;
    if (!strAddressType.empty()) {
        ParseWalletAddressType(strAddressType, requestedAddressType);
    }
    if (!fFirstRun) {
        const uint8_t nStored = walletInstance->GetStoredAddressType();
        if (nStored > static_cast<uint8_t>(WalletAddressType::ECDSA)) {
            InitError(strprintf(_("Error loading %s: unknown wallet address type %d (created by a newer version?)"), walletFile, (int)nStored));
            return nullptr;
        }
        if (nStored != 0 && (nStored == static_cast<uint8_t>(WalletAddressType::PQ)) != walletInstance->hdChain.IsPQEnabled()) {
            InitError(strprintf(_("Error loading %s: its address type record does not match its HD chain"), walletFile));
            return nullptr;
        }
        const WalletAddressType walletAddressType = walletInstance->GetAddressType();
        if (!strAddressType.empty() && requestedAddressType != walletAddressType) {
            InitError(strprintf(_("Wallet %s was created with -addresstype=%s and cannot be opened with -addresstype=%s. "
                "The address type is fixed when the wallet is created: remove the option or use a new wallet file."),
                walletFile, WalletAddressTypeName(walletAddressType), WalletAddressTypeName(requestedAddressType)));
            return nullptr;
        }
    }

    bool fRestoreMnemonic = false;
    if (fFirstRun)
    {
        // ensure this wallet.dat can only be opened by clients supporting HD with chain split and expects no default key
        if (!gArgs.GetBoolArg("-usehd", true)) {
            InitError(strprintf(_("Error creating %s: You can't create non-HD wallets with this version."), walletFile));
            return nullptr;
        }

        walletInstance->SetMinVersion(FEATURE_NO_DEFAULT_KEY);

        walletInstance->UseBip44(gArgs.GetBoolArg("-bip44", true));
        LogPrintf("parameter interaction: -bip44 wallet enabled: %s\n", gArgs.GetBoolArg("-bip44", true));

        if (requestedAddressType != WalletAddressType::LEGACY && !gArgs.GetBoolArg("-bip44", true)) {
            // PQ (m_pq) and strict ECDSA (m/84') keys derive from the BIP44
            // mnemonic seed: without BIP44 the seed would be empty and every
            // wallet would derive the same keys.
            InitError(strprintf(_("-addresstype=%s requires -bip44=1: its keys derive from the BIP44 mnemonic seed"),
                WalletAddressTypeName(requestedAddressType)));
            return nullptr;
        }

        if (!walletInstance->hdChain.IsBip44()) {
            CPubKey seed = walletInstance->GenerateNewSeed();
            if (!walletInstance->SetHDSeed(seed))
                throw std::runtime_error(std::string(__func__) + ": Storing HD seed failed");
        }

        // If this is the first run, show the bip44 gui to the user. The GUI
        // dialog also picks the address type, preset to -addresstype (it is
        // only shown for BIP44 wallets, which every type supports).
        WalletAddressType addressType = requestedAddressType;
        if (walletInstance->hdChain.IsBip44()){
            if (gArgs.GetArg("-mnemonic", "").empty() && gArgs.GetArg("-mnemonicpassphrase", "").empty()) {
                my_address_type.reset();
                uiInterface.ShowMnemonic(CClientUIInterface::MODAL);
                if (my_address_type) {
                    addressType = *my_address_type;
                }
                my_address_type.reset();
            }
        }

        // Words given by the user restore an existing wallet; generated
        // words start a new one.
        fRestoreMnemonic = !gArgs.GetArg("-mnemonic", "").empty() || my_mnemonic_restore;
        my_mnemonic_restore = false;

        // Decided before the seed is derived: the HD chain carries the PQ flag.
        if (addressType == WalletAddressType::PQ) {
            walletInstance->UsePQ(true);
        }
        if (!walletInstance->SetAddressType(addressType)) {
            InitError(strprintf(_("Error creating %s: writing the wallet address type failed"), walletFile));
            return nullptr;
        }
        LogPrintf("Wallet address type: %s\n", WalletAddressTypeName(addressType));

        // generate a new seed
        if (walletInstance->hdChain.IsBip44()) {
            try {
                walletInstance->GenerateNewSeed();
            } catch (const std::invalid_argument& e) {
                InitError(e.what());
                return nullptr;
            }
        }

        // Commit a usable identity before the potentially long initial refill.
        // On interruption the same seed and counters will be loaded on retry.
        unsigned int initialSize = 0;
#ifdef ENABLE_WALLET_SQLITE
        if (emptySQLite) initialSize = 1;
#endif
        if (!walletInstance->TopUpKeyPool(initialSize)) {
            InitError(_("Unable to generate initial keys") += "\n");
            return nullptr;
        }

    }
    else if (gArgs.IsArgSet("-usehd")) {
        bool useHD = gArgs.GetBoolArg("-usehd", true);
        if (walletInstance->IsHDEnabled() && !useHD) {
            InitError(strprintf(_("Error loading %s: You can't disable HD on an already existing HD wallet"), walletFile));
            return nullptr;
        }
        if (!walletInstance->IsHDEnabled() && useHD) {
            InitError(strprintf(_("Error loading %s: You can't enable HD on an already existing non-HD wallet"), walletFile));
            return nullptr;
        }
    }

    if (walletInstance->hdChain.IsBip44() && fFirstRun) {
        CWalletDB walletdb(walletInstance->GetDBHandle());

        std::string strWords(walletInstance->hdChain.vchMnemonic.begin(), walletInstance->hdChain.vchMnemonic.end());
        std::vector<unsigned char> vchWords(walletInstance->hdChain.vchMnemonic.begin(), walletInstance->hdChain.vchMnemonic.end());

        auto hash = Hash(strWords.begin(), strWords.end());
        if (!walletdb.WriteBip39Words(hash, vchWords, false)) {
            InitError(_("Error writing bip 39 words to database"));
            return nullptr;
        }

        walletInstance->LoadWords(hash, vchWords);

        std::vector<unsigned char> vchSeed(walletInstance->hdChain.vchSeed.begin(), walletInstance->hdChain.vchSeed.end());
        if (!walletdb.WriteBip39VchSeed(vchSeed, false)) {
            InitError(_("Error writing bip 39 vchseed to database"));
            return nullptr;
        }

        walletInstance->LoadVchSeed(vchSeed);

        if (!walletInstance->hdChain.vchMnemonicPassphrase.empty()) {
            std::vector<unsigned char> vchPassphrase(walletInstance->hdChain.vchMnemonicPassphrase.begin(), walletInstance->hdChain.vchMnemonicPassphrase.end());
            if (!walletdb.WriteBip39Passphrase(vchPassphrase, false)) {
                InitError(_("Error writing bip 39 passphrase to database"));
                return nullptr;
            }

            walletInstance->LoadPassphrase(vchPassphrase);
        }
    }

    CBlockIndex *pindexRescan = chainActive.Genesis();
    bool forceFullRescan = fFirstRun || !repair.empty();
#ifdef ENABLE_WALLET_SQLITE
    if (walletInstance->dbw->sqliteRecovery) forceFullRescan = true;
    if (initializing) {
        if (emptySQLite) {
            walletdb::sqlite::Require(initializing->Write(initRecord, uint8_t{walletdb::sqlite::REFILL_AND_SCAN}, true) &&
                                      initializing->TxnCommit(), "Could not commit the SQLite wallet identity");
            LogPrintf("SQLite wallet identity committed, filling initial key pool\n");
        }
        // Phase two survives a rollback of the bulk refill or a failed rescan.
        walletdb::sqlite::Require(initializing->BeginGroup() && walletInstance->TopUpKeyPool() &&
                                  initializing->TxnCommit(), "Could not fill the initial SQLite key pool");
        initializing.reset();
        forceFullRescan = true;
    } else
#endif
    {
        // No-op for locked wallets.
        walletInstance->TopUpKeyPool();
    }

    LogPrintf(" wallet      %15dms\n", GetTimeMillis() - nStart);
    if (!gArgs.GetBoolArg("-rescan", false)
#ifdef ENABLE_WALLET_SQLITE
        && !resumeSQLiteScan
#endif
    )
    {
        CWalletDB walletdb(*walletInstance->dbw);
        CBlockLocator locator;
#ifdef ENABLE_WALLET_SQLITE
        try {
#endif
            if (walletdb.ReadBestBlock(locator))
                pindexRescan = FindForkInGlobalIndex(chainActive, locator);
#ifdef ENABLE_WALLET_SQLITE
        } catch (const walletdb::sqlite::UnreadableValue&) {
            InitWarning("Unreadable SQLite wallet block locator. Rescanning from genesis.");
            forceFullRescan = true;
        }
#endif
    }
    bool needScan = chainActive.Tip() != pindexRescan;
#ifdef ENABLE_WALLET_SQLITE
    if (walletInstance->dbw->sqlite && forceFullRescan) needScan = true;
#endif
    if (chainActive.Tip() && needScan)
    {
        //We can't rescan beyond non-pruned blocks, stop and throw an error
        //this might happen if a user uses an old wallet within a pruned node
        // or if he ran -disablewallet for a longer time, then decided to re-enable
        if (fPruneMode)
        {
            CBlockIndex *block = chainActive.Tip();
            while (block && block->pprev && (block->pprev->nStatus & BLOCK_HAVE_DATA) && block->pprev->nTx > 0 && pindexRescan != block)
                block = block->pprev;

            if (pindexRescan != block) {
                InitError(_("Prune: last wallet synchronisation goes beyond pruned data. You need to -reindex (download the whole blockchain again in case of pruned node)"));
                return nullptr;
            }
        }

        uiInterface.InitMessage(_("Rescanning..."));
        LogPrintf("Rescanning last %i blocks (from block %i)...\n", chainActive.Height() - pindexRescan->nHeight, pindexRescan->nHeight);

        // On first run, force a full rescan. This is required for mnemonic
        // restores because the restored wallet's initial key metadata is
        // created "now", which would otherwise skip historical blocks.
        if (!forceFullRescan) {
            // No need to read and scan block if block was created before
            // our wallet birthday (as adjusted for block time variability)
            while (pindexRescan && walletInstance->nTimeFirstKey && (pindexRescan->GetBlockTime() < (walletInstance->nTimeFirstKey - TIMESTAMP_WINDOW))) {
                pindexRescan = chainActive.Next(pindexRescan);
            }
        }

        nStart = GetTimeMillis();
        CBlockIndex* failedScan = walletInstance->ScanForWalletTransactions(pindexRescan, nullptr, true, true);
#ifdef ENABLE_WALLET_SQLITE
        if (walletInstance->dbw->sqlite && (failedScan || walletInstance->IsAbortingRescan())) {
            // Committed groups stay in the file and the locator is unchanged.
            InitError(failedScan ?
                strprintf("Could not read block %d from disk while scanning for the SQLite wallet. "
                          "Repair the block data, for example with -reindex, and start again.", failedScan->nHeight) :
                std::string("The SQLite wallet scan was interrupted. Start again to repeat it."));
            return nullptr;
        }
#else
        (void)failedScan;
#endif
        LogPrintf(" rescan      %15dms\n", GetTimeMillis() - nStart);
        walletInstance->SetBestChain(chainActive.GetLocator());
        walletInstance->dbw->IncrementUpdateCounter();

        // Restore wallet transaction metadata after -zapwallettxes=1
        if (gArgs.GetBoolArg("-zapwallettxes", false) && gArgs.GetArg("-zapwallettxes", "1") != "2")
        {
            CWalletDB walletdb(*walletInstance->dbw);

            auto restoreMetadata = [&](const auto& wtxOld) {
                uint256 hash = wtxOld.GetHash();
                std::map<uint256, CWalletTx>::iterator mi = walletInstance->mapWallet.find(hash);
                if (mi != walletInstance->mapWallet.end())
                {
                    const auto* copyFrom = &wtxOld;
                    CWalletTx* copyTo = &mi->second;
                    copyTo->mapValue = copyFrom->mapValue;
                    copyTo->vOrderForm = copyFrom->vOrderForm;
                    copyTo->nTimeReceived = copyFrom->nTimeReceived;
                    copyTo->nTimeSmart = copyFrom->nTimeSmart;
                    copyTo->fFromMe = copyFrom->fFromMe;
                    copyTo->strFromAccount = copyFrom->strFromAccount;
                    copyTo->nOrderPos = copyFrom->nOrderPos;
                    walletdb.WriteTx(*copyTo);
                }
            };
#ifdef ENABLE_SELDON
            for (const auto& row : vWtx.full) restoreMetadata(row);
            for (const auto& row : vWtx.deposits) restoreMetadata(row);
#else
            for (const auto& row : vWtx) restoreMetadata(row);
#endif
        }
    }
    // A normal rescan requires every damaged transaction to be restored.
    // Only an explicitly requested recovery copy can omit unreadable rows.
    if (!repair.empty()) {
        CWalletDB walletdb(*walletInstance->dbw);
        size_t omitted = 0;
        for (const auto& hash : repair) {
            const CWalletTx* tx = walletInstance->GetWalletTx(hash);
#ifdef ENABLE_WALLET_SQLITE
            if (!tx && walletInstance->dbw->sqliteRecovery) {
                walletdb::sqlite::Require(walletdb.EraseTx(hash), "Could not omit damaged transaction from SQLite copy");
                LogPrintf("Omitted unreadable transaction %s from SQLite recovery copy\n", hash.ToString());
                ++omitted;
                continue;
            }
#endif
            if (!tx || !walletdb.WriteTx(*tx)) {
                InitError("Could not recover all SQLite wallet transactions from the chain. Restore a verified backup "
                          "or use -walletrecoverfrom with a new wallet to omit unrecovered payments.");
                return nullptr;
            }
        }
        if (omitted) {
            InitWarning(strprintf("SQLite recovery omitted %u payments missing from the local chain. "
                                  "Check debug.log and reconcile outstanding payments before spending.", omitted));
        } else {
            InitWarning("Recovered SQLite transactions from the chain. Check local transaction comments and labels.");
        }
    }

    // NIP-047: set the scan cursor of a new identity and catch up to the tip.
    walletInstance->InitSilentPayments(fFirstRun, fRestoreMnemonic);
#ifdef ENABLE_WALLET_SQLITE
    if (emptySQLite || resumeSQLiteScan || walletInstance->dbw->sqliteRecovery) {
        walletdb::sqlite::Batch init(*walletInstance->dbw->sqlite, true);
        walletdb::sqlite::Require(init.Erase(initRecord));
        walletInstance->dbw->sqliteRecovery = false;
    }
#endif

    walletInstance->SetBroadcastTransactions(gArgs.GetBoolArg("-walletbroadcast", DEFAULT_WALLETBROADCAST));

    {
        LOCK(walletInstance->cs_wallet);
        LogPrintf("setKeyPool.size() = %u\n",      walletInstance->GetKeyPoolSize());
        LogPrintf("mapWallet.size() = %u\n",       walletInstance->mapWallet.size());
        LogPrintf("mapAddressBook.size() = %u\n",  walletInstance->mapAddressBook.size());
    }

    // Wallet loading runs before block import. Do not retain a callback or
    // open database if a rescan or any other initialization step fails.
    RegisterValidationInterface(walletInstance);
    return pendingWallet.release();
}

std::atomic<bool> CWallet::fFlushScheduled(false);

void CWallet::postInitProcess(CScheduler& scheduler)
{
    // Add wallet transactions that aren't already in a block to mempool
    // Do this here as mempool requires genesis block to be loaded
    ReacceptWalletTransactions();

    // Run a thread to flush wallet periodically
    if (!CWallet::fFlushScheduled.exchange(true)) {
        scheduler.scheduleEvery(MaybeCompactWalletDB, 500);
    }

    // Long silent payment catch-ups run here, in chunks, from now on.
    silentPaymentScheduler = &scheduler;
}

bool CWallet::BackupWallet(const std::string& strDest)
{
    return dbw->Backup(strDest);
}

void CWallet::UpdateMyRestrictedAssets(std::string& address, std::string& asset_name, int type, uint32_t date)
{
    LOCK(cs_wallet);
    NotifyMyRestrictedAssetsChanged(this, address, asset_name, type, date);
}

CKeyPool::CKeyPool()
{
    nTime = GetTime();
    fInternal = false;
}

CKeyPool::CKeyPool(const CPubKey& vchPubKeyIn, bool internalIn)
{
    nTime = GetTime();
    vchPubKey = vchPubKeyIn;
    fInternal = internalIn;
}

CWalletKey::CWalletKey(int64_t nExpires)
{
    nTimeCreated = (nExpires ? GetTime() : 0);
    nTimeExpires = nExpires;
}

void CMerkleTx::SetMerkleBranch(const CBlockIndex* pindex, int posInBlock)
{
    // Update the tx's hashBlock
    hashBlock = pindex->GetBlockHash();

    // set the position of the transaction in the block
    nIndex = posInBlock;
}

int CMerkleTx::GetDepthInMainChain(const CBlockIndex* &pindexRet) const
{
    if (hashUnset())
        return 0;

    AssertLockHeld(cs_main);

    // Find the block it claims to be in
    BlockMap::iterator mi = mapBlockIndex.find(hashBlock);
    if (mi == mapBlockIndex.end())
        return 0;
    CBlockIndex* pindex = (*mi).second;
    if (!pindex || !chainActive.Contains(pindex))
        return 0;

    pindexRet = pindex;
    return ((nIndex == -1) ? (-1) : 1) * (chainActive.Height() - pindex->nHeight + 1);
}

int CMerkleTx::GetBlocksToMaturity() const
{
    if (!IsCoinBase())
        return 0;
    return std::max(0, (GetCoinbaseMaturity() + 1) - GetDepthInMainChain());
}


bool CMerkleTx::AcceptToMemoryPool(const CAmount& nAbsurdFee, CValidationState& state)
{
    return ::AcceptToMemoryPool(mempool, state, tx, nullptr /* pfMissingInputs */,
                                false /* bypass_limits */, nAbsurdFee);
}
