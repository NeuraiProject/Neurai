// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2016 The Bitcoin Core developers
// Copyright (c) 2017-2020 The Neurai developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "wallet/walletdb.h"

#include "base58.h"
#include "consensus/tx_verify.h"
#include "consensus/validation.h"
#include "fs.h"
#include "protocol.h"
#include "serialize.h"
#include "sync.h"
#include "ui_interface.h"
#include "util.h"
#include "utiltime.h"
#include "wallet/unicode_nfkd.h"
#include "wallet/wallet.h"

#include <atomic>
#include <limits>

#include <boost/thread.hpp>

//
// CWalletDB
//

bool CWalletDB::WriteName(const std::string& strAddress, const std::string& strName)
{
    return WriteIC(std::make_pair(std::string("name"), strAddress), strName);
}

bool CWalletDB::EraseName(const std::string& strAddress)
{
    // This should only be used for sending addresses, never for receiving addresses,
    // receiving addresses must always have an address book entry if they're not change return.
    return EraseIC(std::make_pair(std::string("name"), strAddress));
}

bool CWalletDB::WritePurpose(const std::string& strAddress, const std::string& strPurpose)
{
    return WriteIC(std::make_pair(std::string("purpose"), strAddress), strPurpose);
}

bool CWalletDB::ErasePurpose(const std::string& strAddress)
{
    return EraseIC(std::make_pair(std::string("purpose"), strAddress));
}

bool CWalletDB::WriteTx(const CWalletTx& wtx)
{
    return WriteIC(std::make_pair(std::string("tx"), wtx.GetHash()), wtx);
}

bool CWalletDB::EraseTx(uint256 hash)
{
    return EraseIC(std::make_pair(std::string("tx"), hash));
}

bool CWalletDB::WriteKey(const CPubKey& vchPubKey, const CPrivKey& vchPrivKey, const CKeyMetadata& keyMeta)
{
    if (!WriteIC(std::make_pair(std::string("keymeta"), vchPubKey), keyMeta, false)) {
        return false;
    }

    // hash pubkey/privkey to accelerate wallet load
    std::vector<unsigned char> vchKey;
    vchKey.reserve(vchPubKey.size() + vchPrivKey.size());
    vchKey.insert(vchKey.end(), vchPubKey.begin(), vchPubKey.end());
    vchKey.insert(vchKey.end(), vchPrivKey.begin(), vchPrivKey.end());

    return WriteIC(std::make_pair(std::string("key"), vchPubKey), std::make_pair(vchPrivKey, Hash(vchKey.begin(), vchKey.end())), false);
}

bool CWalletDB::WriteCryptedKey(const CPubKey& vchPubKey,
                                const std::vector<unsigned char>& vchCryptedSecret,
                                const CKeyMetadata &keyMeta)
{
    if (!WriteIC(std::make_pair(std::string("keymeta"), vchPubKey), keyMeta)) {
        return false;
    }

    if (!WriteIC(std::make_pair(std::string("ckey"), vchPubKey), vchCryptedSecret, false)) {
        return false;
    }
    EraseIC(std::make_pair(std::string("key"), vchPubKey));
    EraseIC(std::make_pair(std::string("wkey"), vchPubKey));
    return true;
}

bool CWalletDB::WriteMasterKey(unsigned int nID, const CMasterKey& kMasterKey)
{
    return WriteIC(std::make_pair(std::string("mkey"), nID), kMasterKey, true);
}

bool CWalletDB::WriteCScript(const uint160& hash, const CScript& redeemScript)
{
    return WriteIC(std::make_pair(std::string("cscript"), hash), redeemScript, false);
}

bool CWalletDB::WriteWatchOnly(const CScript &dest, const CKeyMetadata& keyMeta)
{
    if (!WriteIC(std::make_pair(std::string("watchmeta"), dest), keyMeta)) {
        return false;
    }
    return WriteIC(std::make_pair(std::string("watchs"), dest), '1');
}

bool CWalletDB::EraseWatchOnly(const CScript &dest)
{
    if (!EraseIC(std::make_pair(std::string("watchmeta"), dest))) {
        return false;
    }
    return EraseIC(std::make_pair(std::string("watchs"), dest));
}

bool CWalletDB::WriteAuthScriptSpendData(const uint256& commitment, const AuthScriptSpendData& spendData)
{
    return WriteIC(std::make_pair(std::string("authscript"), commitment), spendData);
}

bool CWalletDB::WriteAuthScriptSpendData(uint8_t witnessVersion, const uint256& commitment, const AuthScriptSpendData& spendData)
{
    if (witnessVersion == 1) {
        return WriteAuthScriptSpendData(commitment, spendData);
    }
    return WriteIC(std::make_pair(std::string("authscriptv"), std::make_pair(witnessVersion, commitment)), spendData);
}

namespace {
std::atomic<int> g_silent_payment_write_budget{-1};

bool SilentPaymentWriteAllowed()
{
    int budget = g_silent_payment_write_budget.load();
    while (budget >= 0) {
        if (budget == 0) return false;
        if (g_silent_payment_write_budget.compare_exchange_weak(budget, budget - 1)) return true;
    }
    return true;
}
} // namespace

void SetSilentPaymentWriteBudgetForTesting(int writes)
{
    g_silent_payment_write_budget = writes;
}

bool CWalletDB::WriteSilentPayment(const COutPoint& outpoint, const silentpayments::PaymentRecord& record)
{
    return SilentPaymentWriteAllowed() && WriteIC(std::make_pair(std::string("sppayment"), outpoint), record);
}

bool CWalletDB::WriteSilentPaymentCursor(int height, const uint256& blockHash)
{
    return SilentPaymentWriteAllowed() && WriteIC(std::string("spcursor"), std::make_pair(height, blockHash));
}

bool CWalletDB::WriteSilentPaymentCode(const CPubKey& scanKey, const CPubKey& spendKey)
{
    return SilentPaymentWriteAllowed() && WriteIC(std::string("spcode"), std::make_pair(scanKey, spendKey));
}

bool CWalletDB::WriteSilentPaymentViewKey(const std::vector<unsigned char>& scanSecret, const CPubKey& spendKey)
{
    return SilentPaymentWriteAllowed() && WriteIC(std::string("spviewkey"), std::make_pair(scanSecret, spendKey));
}

bool CWalletDB::WriteSilentPaymentIdentityFailure(const std::string& reason)
{
    return SilentPaymentWriteAllowed() && WriteIC(std::string("spidfail"), reason);
}

bool CWalletDB::EraseSilentPaymentIdentityFailure()
{
    return SilentPaymentWriteAllowed() && EraseIC(std::string("spidfail"));
}

bool CWalletDB::WriteSilentPaymentKey(const CPubKey& pubkey, const CPrivKey& privkey, const CKeyMetadata& keyMeta)
{
    if (!SilentPaymentWriteAllowed()) return false;
    // Same pubkey/privkey hash as the "key" record, checked when loading.
    std::vector<unsigned char> vchKey;
    vchKey.reserve(pubkey.size() + privkey.size());
    vchKey.insert(vchKey.end(), pubkey.begin(), pubkey.end());
    vchKey.insert(vchKey.end(), privkey.begin(), privkey.end());
    return WriteIC(std::make_pair(std::string("spkey"), pubkey),
                   std::make_pair(std::make_pair(privkey, Hash(vchKey.begin(), vchKey.end())), keyMeta), false);
}

bool CWalletDB::WriteSilentPaymentCryptedKey(const CPubKey& pubkey, const std::vector<unsigned char>& cryptedSecret, const CKeyMetadata& keyMeta)
{
    if (!SilentPaymentWriteAllowed() ||
        !WriteIC(std::make_pair(std::string("spckey"), pubkey), std::make_pair(cryptedSecret, keyMeta), false)) {
        return false;
    }
    EraseIC(std::make_pair(std::string("spkey"), pubkey));
    return true;
}

bool CWalletDB::WriteBestBlock(const CBlockLocator& locator)
{
    WriteIC(std::string("bestblock"), CBlockLocator()); // Write empty block locator so versions that require a merkle branch automatically rescan
    return WriteIC(std::string("bestblock_nomerkle"), locator);
}

bool CWalletDB::ReadBestBlock(CBlockLocator& locator)
{
    if (batch.Read(std::string("bestblock"), locator) && !locator.vHave.empty()) return true;
    return batch.Read(std::string("bestblock_nomerkle"), locator);
}

bool CWalletDB::WriteOrderPosNext(int64_t nOrderPosNext)
{
    return WriteIC(std::string("orderposnext"), nOrderPosNext);
}

bool CWalletDB::ReadPool(int64_t nPool, CKeyPool& keypool)
{
    return batch.Read(std::make_pair(std::string("pool"), nPool), keypool);
}

bool CWalletDB::WritePool(int64_t nPool, const CKeyPool& keypool)
{
    return WriteIC(std::make_pair(std::string("pool"), nPool), keypool);
}

bool CWalletDB::ErasePool(int64_t nPool)
{
    return EraseIC(std::make_pair(std::string("pool"), nPool));
}

bool CWalletDB::ReadStrictPool(int64_t nPool, CKeyPool& keypool)
{
    return batch.Read(std::make_pair(std::string("strictpool"), nPool), keypool);
}

bool CWalletDB::WriteStrictPool(int64_t nPool, const CKeyPool& keypool)
{
    return WriteIC(std::make_pair(std::string("strictpool"), nPool), keypool);
}

bool CWalletDB::EraseStrictPool(int64_t nPool)
{
    return EraseIC(std::make_pair(std::string("strictpool"), nPool));
}

bool CWalletDB::WriteMinVersion(int nVersion)
{
    return WriteIC(std::string("minversion"), nVersion);
}

bool CWalletDB::ReadAccount(const std::string& strAccount, CAccount& account)
{
    account.SetNull();
#ifdef ENABLE_WALLET_SQLITE
    try {
        return batch.Read(std::make_pair(std::string("acc"), strAccount), account);
    } catch (const walletdb::sqlite::UnreadableValue&) {
        // The record only names the current receiving key of the account.
        // As with a missing record, the caller assigns a new key and rewrites it.
        LogPrintf("Unreadable SQLite account record, assigning a new receiving address\n");
        account.SetNull();
        return false;
    }
#else
    return batch.Read(std::make_pair(std::string("acc"), strAccount), account);
#endif
}

bool CWalletDB::WriteAccount(const std::string& strAccount, const CAccount& account)
{
    return WriteIC(std::make_pair(std::string("acc"), strAccount), account);
}

bool CWalletDB::WriteAccountingEntry(const uint64_t nAccEntryNum, const CAccountingEntry& acentry)
{
    return WriteIC(std::make_pair(std::string("acentry"), std::make_pair(acentry.strAccount, nAccEntryNum)), acentry);
}

CAmount CWalletDB::GetAccountCreditDebit(const std::string& strAccount)
{
    std::list<CAccountingEntry> entries;
    ListAccountCreditDebit(strAccount, entries);

    CAmount nCreditDebit = 0;
    for (const CAccountingEntry& entry : entries)
        nCreditDebit += entry.nCreditDebit;

    return nCreditDebit;
}

void CWalletDB::ListAccountCreditDebit(const std::string& strAccount, std::list<CAccountingEntry>& entries)
{
    bool fAllAccounts = (strAccount == "*");

    auto pcursor = batch.GetCursor();
    if (!pcursor)
        throw std::runtime_error(std::string(__func__) + ": cannot create DB cursor");
    bool setRange = true;
    while (true)
    {
        // Read next record
        CDataStream ssKey(SER_DISK, CLIENT_VERSION);
        if (setRange)
            ssKey << std::make_pair(std::string("acentry"), std::make_pair((fAllAccounts ? std::string("") : strAccount), uint64_t(0)));
        CDataStream ssValue(SER_DISK, CLIENT_VERSION);
        int ret = batch.ReadAtCursor(pcursor, ssKey, ssValue, setRange);
        setRange = false;
        if (ret == DB_NOTFOUND)
            break;
        else if (ret != 0)
        {
            pcursor->close();
            throw std::runtime_error(std::string(__func__) + ": error scanning DB");
        }

        // Unserialize
        std::string strType;
        ssKey >> strType;
        if (strType != "acentry")
            break;
        CAccountingEntry acentry;
        ssKey >> acentry.strAccount;
        if (!fAllAccounts && acentry.strAccount != strAccount)
            break;

        ssValue >> acentry;
        ssKey >> acentry.nEntryNo;
        entries.push_back(acentry);
    }

    pcursor->close();
}

class CWalletScanState {
public:
    unsigned int nKeys;
    unsigned int nCKeys;
    unsigned int nWatchKeys;
    unsigned int nKeyMeta;
    bool fIsEncrypted;
    bool fAnyUnordered;
    int nFileVersion;
    std::vector<uint256> vWalletUpgrade;
#ifdef ENABLE_WALLET_SQLITE
    uint256 damagedTx;
    bool damagedMetadata{false};
#endif

    CWalletScanState() {
        nKeys = nCKeys = nWatchKeys = nKeyMeta = 0;
        fIsEncrypted = false;
        fAnyUnordered = false;
        nFileVersion = 0;
    }
};

bool ReadKeyValue(CWallet* pwallet, CDataStream& ssKey, CDataStream& ssValue,
             CWalletScanState &wss, std::string& strType, std::string& strErr)
{
    try {
        // Unserialize
        // Taking advantage of the fact that pair serialization
        // is just the two items serialized one after the other
        ssKey >> strType;
        // Only a decoding failure in a known auxiliary value can qualify.
        // Never skip a malformed key, an I/O failure or a failed wallet load.
        const auto readMetadata = [&](auto& value) {
#ifdef ENABLE_WALLET_SQLITE
            try {
                ssValue >> value;
            } catch (const std::ios_base::failure&) {
                wss.damagedMetadata = ssKey.empty();
                throw;
            }
#else
            ssValue >> value;
#endif
        };
        if (strType == "name")
        {
            std::string strAddress;
            ssKey >> strAddress;
            std::string name;
            readMetadata(name);
            // Loading metadata must not depend on the current activation tip.
            CStrictAuthScriptContext context(true);
            const auto dest = DecodeDestination(strAddress);
            if (IsValidDestination(dest)) pwallet->mapAddressBook[dest].name = name;
        }
        else if (strType == "purpose")
        {
            std::string strAddress;
            ssKey >> strAddress;
            std::string purpose;
            readMetadata(purpose);
            CStrictAuthScriptContext context(true);
            const auto dest = DecodeDestination(strAddress);
            if (IsValidDestination(dest)) pwallet->mapAddressBook[dest].purpose = purpose;
        }
        else if (strType == "tx")
        {
            uint256 hash;
            ssKey >> hash;
            CWalletTx wtx;
#ifdef ENABLE_WALLET_SQLITE
            // Only a complete transaction key with an unreadable value is
            // eligible for chain recovery. Never skip other malformed records.
            try {
                ssValue >> wtx;
            } catch (const std::ios_base::failure&) {
                if (ssKey.empty()) wss.damagedTx = hash;
                return false;
            }
            if (pwallet->GetDBHandle().sqlite && wtx.GetHash() != hash) {
                if (ssKey.empty()) wss.damagedTx = hash;
                return false;
            }
#else
            ssValue >> wtx;
#endif
            CValidationState state;
            // The local tip may be below activation while rebuilding a wallet
            // with newer transactions. Try the current asset rules first.
            CStrictAuthScriptContext context(true);
            bool valid = CheckTransaction(wtx, state) && state.IsValid();
            if (!valid && !wtx.hashUnset() && wtx.nIndex >= 0 &&
                state.GetRejectReason() == "bad-txns-op-xna-asset-not-in-right-script-location") {
                // 1.0.7 allowed other prefixes ahead of the asset marker.
                // Check the entire recorded transaction under those rules.
                // This only loads wallet history. Block validation is separate.
                CStrictAuthScriptContext legacy(false);
                CValidationState legacyState;
                valid = CheckTransaction(wtx, legacyState) && legacyState.IsValid();
            }
            if (!valid || wtx.GetHash() != hash) {
                // If a client has a wallet.dat that contains asset transactions, but we are syncing the chain.
                // we want to make sure that we don't fail to load this wallet transaction just because it is an asset transaction
                // before asset are active
                if (state.GetRejectReason() != "bad-txns-is-asset-and-asset-not-active" && state.GetRejectReason() != "bad-txns-transfer-asset-bad-deserialize") {
                    strErr = state.GetRejectReason();
                    return false;
                }
            }

            // Undo serialize changes in 31600
            if (31404 <= wtx.fTimeReceivedIsTxTime && wtx.fTimeReceivedIsTxTime <= 31703)
            {
                if (!ssValue.empty())
                {
                    char fTmp;
                    char fUnused;
                    ssValue >> fTmp >> fUnused >> wtx.strFromAccount;
                    strErr = strprintf("LoadWallet() upgrading tx ver=%d %d '%s' %s",
                                       wtx.fTimeReceivedIsTxTime, fTmp, wtx.strFromAccount, hash.ToString());
                    wtx.fTimeReceivedIsTxTime = fTmp;
                }
                else
                {
                    strErr = strprintf("LoadWallet() repairing tx ver=%d %s", wtx.fTimeReceivedIsTxTime, hash.ToString());
                    wtx.fTimeReceivedIsTxTime = 0;
                }
                wss.vWalletUpgrade.push_back(hash);
            }

            if (wtx.nOrderPos == -1)
                wss.fAnyUnordered = true;

            pwallet->LoadToWallet(wtx);
        }
        else if (strType == "acentry")
        {
            std::string strAccount;
            ssKey >> strAccount;
            uint64_t nNumber;
            ssKey >> nNumber;
            if (nNumber > pwallet->nAccountingEntryNumber) {
                pwallet->nAccountingEntryNumber = nNumber;
            }

            // SQLite must check every entry before the second accounting pass.
            if (!wss.fAnyUnordered
#ifdef ENABLE_WALLET_SQLITE
                || pwallet->GetDBHandle().sqlite
#endif
            ) {
                CAccountingEntry acentry;
                readMetadata(acentry);
                if (acentry.nOrderPos == -1)
                    wss.fAnyUnordered = true;
            }
        }
        else if (strType == "watchs")
        {
            wss.nWatchKeys++;
            CScript script;
            ssKey >> script;
            char fYes;
            ssValue >> fYes;
            if (fYes == '1')
                pwallet->LoadWatchOnly(script);
        }
        else if (strType == "authscript")
        {
            // Generic AuthScript v1 spend data from older wallets. v1 is a
            // contract family the wallet never manages, so the record is read
            // (to keep the database walk intact) and discarded.
            uint256 commitment;
            ssKey >> commitment;
            AuthScriptSpendData spendData;
            ssValue >> spendData;
        }
        else if (strType == "authscriptv")
        {
            uint8_t witnessVersion = 0;
            uint256 commitment;
            ssKey >> witnessVersion;
            ssKey >> commitment;
            AuthScriptSpendData spendData;
            ssValue >> spendData;
            if (witnessVersion == 1) {
                // Generic AuthScript v1: never managed by the wallet (see "authscript").
            } else if (!pwallet->LoadAuthScriptSpendData(witnessVersion, commitment, spendData))
            {
                strErr = "Error reading wallet database: LoadAuthScriptSpendData (versioned) failed";
                return false;
            }
        }
        else if (strType == "sppayment")
        {
            COutPoint outpoint;
            ssKey >> outpoint;
            silentpayments::PaymentRecord record;
            ssValue >> record;
            pwallet->LoadSilentPayment(outpoint, record);
        }
        else if (strType == "spcursor")
        {
            std::pair<int, uint256> cursor;
            ssValue >> cursor;
            pwallet->LoadSilentPaymentCursor(cursor.first, cursor.second);
        }
        else if (strType == "spcode")
        {
            std::pair<CPubKey, CPubKey> keys;
            ssValue >> keys;
            pwallet->LoadSilentPaymentCode(keys.first, keys.second);
        }
        else if (strType == "spidfail")
        {
            std::string reason;
            ssValue >> reason;
            pwallet->LoadSilentPaymentIdentityFailure(reason);
        }
        else if (strType == "spviewkey")
        {
            std::pair<std::vector<unsigned char>, CPubKey> view;
            ssValue >> view;
            if (!pwallet->LoadSilentPaymentViewKey(view.first, view.second)) {
                strErr = "Error reading wallet database: invalid silent payment view key";
                return false;
            }
        }
        else if (strType == "spkey")
        {
            CPubKey vchPubKey;
            ssKey >> vchPubKey;
            std::pair<std::pair<CPrivKey, uint256>, CKeyMetadata> value;
            ssValue >> value;
            CPrivKey& pkey = value.first.first;
            std::vector<unsigned char> vchKey;
            vchKey.reserve(vchPubKey.size() + pkey.size());
            vchKey.insert(vchKey.end(), vchPubKey.begin(), vchPubKey.end());
            vchKey.insert(vchKey.end(), pkey.begin(), pkey.end());
            CKey key;
            if (!vchPubKey.IsValid() || Hash(vchKey.begin(), vchKey.end()) != value.first.second || !key.Load(pkey, vchPubKey, true))
            {
                strErr = "Error reading wallet database: silent payment key corrupt";
                return false;
            }
            if (!pwallet->LoadSilentPaymentKey(key, vchPubKey, value.second))
            {
                strErr = "Error reading wallet database: LoadSilentPaymentKey failed";
                return false;
            }
        }
        else if (strType == "spckey")
        {
            CPubKey vchPubKey;
            ssKey >> vchPubKey;
            std::pair<std::vector<unsigned char>, CKeyMetadata> value;
            ssValue >> value;
            if (!vchPubKey.IsValid() || !pwallet->LoadSilentPaymentCryptedKey(vchPubKey, value.first, value.second))
            {
                strErr = "Error reading wallet database: LoadSilentPaymentCryptedKey failed";
                return false;
            }
            wss.fIsEncrypted = true;
        }
        else if (strType == "key" || strType == "wkey")
        {
            CPubKey vchPubKey;
            ssKey >> vchPubKey;
            if (!vchPubKey.IsValid())
            {
                strErr = "Error reading wallet database: CPubKey corrupt";
                return false;
            }
            CKey key;
            CPrivKey pkey;
            uint256 hash;

            if (strType == "key")
            {
                wss.nKeys++;
                ssValue >> pkey;
            } else {
                CWalletKey wkey;
                ssValue >> wkey;
                pkey = wkey.vchPrivKey;
            }

            // Old wallets store keys as "key" [pubkey] => [privkey]
            // ... which was slow for wallets with lots of keys, because the public key is re-derived from the private key
            // using EC operations as a checksum.
            // Newer wallets store keys as "key"[pubkey] => [privkey][hash(pubkey,privkey)], which is much faster while
            // remaining backwards-compatible.
            try
            {
                ssValue >> hash;
            }
            catch (...) {}

            bool fSkipCheck = false;

            if (!hash.IsNull())
            {
                // hash pubkey/privkey to accelerate wallet load
                std::vector<unsigned char> vchKey;
                vchKey.reserve(vchPubKey.size() + pkey.size());
                vchKey.insert(vchKey.end(), vchPubKey.begin(), vchPubKey.end());
                vchKey.insert(vchKey.end(), pkey.begin(), pkey.end());

                if (Hash(vchKey.begin(), vchKey.end()) != hash)
                {
                    strErr = "Error reading wallet database: CPubKey/CPrivKey corrupt";
                    return false;
                }

                fSkipCheck = true;
            }

            if (!key.Load(pkey, vchPubKey, fSkipCheck))
            {
                strErr = "Error reading wallet database: CPrivKey corrupt";
                return false;
            }
            if (!pwallet->LoadKey(key, vchPubKey))
            {
                strErr = "Error reading wallet database: LoadKey failed";
                return false;
            }
        }
        else if (strType == "mkey")
        {
            unsigned int nID;
            ssKey >> nID;
            CMasterKey kMasterKey;
            ssValue >> kMasterKey;
            if(pwallet->mapMasterKeys.count(nID) != 0)
            {
                strErr = strprintf("Error reading wallet database: duplicate CMasterKey id %u", nID);
                return false;
            }
            pwallet->mapMasterKeys[nID] = kMasterKey;
            if (pwallet->nMasterKeyMaxID < nID)
                pwallet->nMasterKeyMaxID = nID;
        }
        else if (strType == "ckey")
        {
            CPubKey vchPubKey;
            ssKey >> vchPubKey;
            if (!vchPubKey.IsValid())
            {
                strErr = "Error reading wallet database: CPubKey corrupt";
                return false;
            }
            std::vector<unsigned char> vchPrivKey;
            ssValue >> vchPrivKey;
            wss.nCKeys++;

            if (!pwallet->LoadCryptedKey(vchPubKey, vchPrivKey))
            {
                strErr = "Error reading wallet database: LoadCryptedKey failed";
                return false;
            }
            wss.fIsEncrypted = true;
        }
        else if (strType == "keymeta" || strType == "watchmeta")
        {
            CTxDestination keyID;
            if (strType == "keymeta")
            {
              CPubKey vchPubKey;
              ssKey >> vchPubKey;
              keyID = vchPubKey.GetID();
            }
            else if (strType == "watchmeta")
            {
              CScript script;
              ssKey >> script;
              keyID = CScriptID(script);
            }

            CKeyMetadata keyMeta;
            readMetadata(keyMeta);
            wss.nKeyMeta++;

            pwallet->LoadKeyMetadata(keyID, keyMeta);
        }
        else if (strType == "defaultkey")
        {
            // We don't want or need the default key, but if there is one set,
            // we want to make sure that it is valid so that we can detect corruption
            CPubKey vchPubKey;
            ssValue >> vchPubKey;
            if (!vchPubKey.IsValid()) {
                strErr = "Error reading wallet database: Default Key corrupt";
                return false;
            }
        }
        else if (strType == "pool")
        {
            int64_t nIndex;
            ssKey >> nIndex;
            CKeyPool keypool;
            readMetadata(keypool);

            pwallet->LoadKeyPool(nIndex, keypool);
        }
        else if (strType == "strictpool")
        {
            int64_t nIndex;
            ssKey >> nIndex;
            CKeyPool keypool;
            readMetadata(keypool);

            pwallet->LoadStrictEcdsaKeyPool(nIndex, keypool);
        }
        else if (strType == "version")
        {
            ssValue >> wss.nFileVersion;
            if (wss.nFileVersion == 10300)
                wss.nFileVersion = 300;
        }
        else if (strType == "cscript")
        {
            uint160 hash;
            ssKey >> hash;
            CScript script;
            ssValue >> script;
            if (!pwallet->LoadCScript(script))
            {
                strErr = "Error reading wallet database: LoadCScript failed";
                return false;
            }
        }
        else if (strType == "orderposnext")
        {
            readMetadata(pwallet->nOrderPosNext);
        }
        else if (strType == "destdata")
        {
            std::string strAddress, strKey, strValue;
            ssKey >> strAddress;
            ssKey >> strKey;
            ssValue >> strValue;
            CStrictAuthScriptContext context(true);
            const auto dest = DecodeDestination(strAddress);
            // Retired or malformed address strings are discarded, not migrated.
            if (!IsValidDestination(dest)) return true;
            if (!pwallet->LoadDestData(dest, strKey, strValue))
            {
                strErr = "Error reading wallet database: LoadDestData failed";
                return false;
            }
        }
        else if (strType == "hdchain")
        {
            CHDChain chain(pwallet);
            ssValue >> chain;
            if (!pwallet->SetHDChain(chain, true))
            {
                strErr = "Error reading wallet database: SetHDChain failed";
                return false;
            }
        }
        else if (strType == "addresstype")
        {
            uint8_t nType = 0;
            ssValue >> nType;
            pwallet->LoadAddressType(nType);
        }
        else if (strType == "cbip39words")
        {
            std::pair<uint256,std::vector<unsigned char> > valuePair;
            ssValue >> valuePair;

            if (!pwallet->LoadCryptedWords(valuePair.first, valuePair.second))
            {
                strErr = "Error reading wallet database: LoadCryptedWords failed";
                return false;
            }
        }
        else if (strType == "cbip39passphrase")
        {
            std::vector<unsigned char> vchPassphrase;
            ssValue >> vchPassphrase;

            if (!pwallet->LoadCryptedPassphrase(vchPassphrase))
            {
                strErr = "Error reading wallet database: LoadCryptedPassphrase failed";
                return false;
            }
        }
        else if (strType == "cbip39vchseed")
        {
            std::vector<unsigned char> vchSeed;
            ssValue >> vchSeed;

            if (!pwallet->LoadCryptedVchSeed(vchSeed))
            {
                strErr = "Error reading wallet database: LoadCryptedVchSeed failed";
                return false;
            }
        }
        else if (strType == "bip39words")
        {
            std::pair<uint256,std::vector<unsigned char> > valuePair;
            ssValue >> valuePair;

            if (!pwallet->LoadWords(valuePair.first, valuePair.second))
            {
                strErr = "Error reading wallet database: LoadWords failed";
                return false;
            }
        }
        else if (strType == "bip39passphrase")
        {
            std::vector<unsigned char> vchPassphrase;
            ssValue >> vchPassphrase;

            if (!pwallet->LoadPassphrase(vchPassphrase))
            {
                strErr = "Error reading wallet database: LoadPassphrase failed";
                return false;
            }
        }
        else if (strType == "bip39vchseed")
        {
            std::vector<unsigned char> vchSeed;
            ssValue >> vchSeed;

            if (!pwallet->LoadVchSeed(vchSeed))
            {
                strErr = "Error reading wallet database: LoadVchSeed failed";
                return false;
            }
        }
    } catch (...)
    {
        return false;
    }
    return true;
}

bool CWalletDB::IsKeyType(const std::string& strType)
{
    return (strType== "key" || strType == "wkey" ||
            strType == "mkey" || strType == "ckey" ||
            strType == "spkey" || strType == "spckey");
}

DBErrors CWalletDB::LoadWallet(CWallet* pwallet, std::vector<uint256>* repair)
{
    CWalletScanState wss;
#ifdef ENABLE_WALLET_SQLITE
    std::vector<CDataStream> discard;
    bool rebuildOrder = false;
#endif
    bool fNoncriticalErrors = false;
    DBErrors result = DB_LOAD_OK;

    LOCK(pwallet->cs_wallet);
    try {
        int nMinVersion = 0;
        if (batch.Read((std::string)"minversion", nMinVersion))
        {
            if (nMinVersion > CLIENT_VERSION)
                return DB_TOO_NEW;
            pwallet->LoadMinVersion(nMinVersion);
        }

        // Get cursor
        auto pcursor = batch.GetCursor();
        if (!pcursor)
        {
            LogPrintf("Error getting wallet database cursor\n");
            return DB_CORRUPT;
        }

        while (true)
        {
            // Read next record
            CDataStream ssKey(SER_DISK, CLIENT_VERSION);
            CDataStream ssValue(SER_DISK, CLIENT_VERSION);
            int ret = batch.ReadAtCursor(pcursor, ssKey, ssValue);
            if (ret == DB_NOTFOUND)
                break;
            else if (ret != 0)
            {
                LogPrintf("Error reading next record from wallet database\n");
                return DB_CORRUPT;
            }

            // Try to be tolerant of single corrupt records:
#ifdef ENABLE_WALLET_SQLITE
            wss.damagedTx.SetNull();
            wss.damagedMetadata = false;
            CDataStream originalKey(SER_DISK, CLIENT_VERSION);
            if (m_dbw.sqliteRecovery) originalKey = ssKey;
#endif
            std::string strType, strErr;
            if (!ReadKeyValue(pwallet, ssKey, ssValue, wss, strType, strErr))
            {
#ifdef ENABLE_WALLET_SQLITE
                if (m_dbw.sqlite && wss.damagedMetadata) {
                    LogPrintf("Unreadable SQLite wallet metadata of type %s\n", strType);
                    if (!m_dbw.sqliteRecovery) return DB_NEED_RECOVERY;
                    discard.emplace_back(std::move(originalKey));
                    if (strType == "orderposnext") rebuildOrder = true;
                    continue;
                }
                if (m_dbw.sqlite && repair && !wss.damagedTx.IsNull()) {
                    if (gArgs.GetBoolArg("-rescan", false)) {
                        repair->push_back(wss.damagedTx);
                        continue;
                    }
                    return DB_NEED_RESCAN;
                }
#endif
                // losing keys is considered a catastrophic error, anything else
                // we assume the user can live with:
                if (IsKeyType(strType) || strType == "defaultkey")
                    result = DB_CORRUPT;
                else
                {
                    LogPrintf("DB failed to Read Key Value. Type: %s, Error: %s\n", strType, strErr);
                    // Leave other errors alone, if we try to fix them we might make things worse.
                    fNoncriticalErrors = true; // ... but do warn the user there is something wrong.
                    if (strType == "tx") {
                        // Rescan if there is a bad transaction record:
                        gArgs.SoftSetBoolArg("-rescan", true);
                    }
                }
            }
            if (!strErr.empty())
                LogPrintf("%s\n", strErr);
        }
        pcursor->close();
    }
    catch (const boost::thread_interrupted&) {
        throw;
    }
    catch (...) {
        result = DB_CORRUPT;
    }

    if (fNoncriticalErrors && result == DB_LOAD_OK)
        result = DB_NONCRITICAL_ERROR;

    // Any wallet corruption at all: skip any rewriting or
    // upgrading, we don't want to make it worse.
    if (result != DB_LOAD_OK)
        return result;

#ifdef ENABLE_WALLET_SQLITE
    // The cursor is closed and all remaining rows parsed successfully.
    // The recovery marker prevents normal use of an interrupted copy.
    if (!discard.empty()) {
        if (!TxnBegin()) return DB_LOAD_FAIL;
        for (const auto& key : discard) {
            if (!EraseIC(key)) return DB_LOAD_FAIL;
        }
        if (!TxnCommit()) return DB_LOAD_FAIL;
        pwallet->UpdateTimeFirstKey(1);
        InitWarning(strprintf("SQLite recovery omitted %u unreadable local records in the copy. "
                              "Verify labels, key metadata and account balances.", discard.size()));
    }
#endif
    LogPrintf("nFileVersion = %d\n", wss.nFileVersion);

    LogPrintf("Keys: %u plaintext, %u encrypted, %u w/ metadata, %u total\n",
           wss.nKeys, wss.nCKeys, wss.nKeyMeta, wss.nKeys + wss.nCKeys);

    // nTimeFirstKey is only reliable if all keys have metadata
    if ((wss.nKeys + wss.nCKeys + wss.nWatchKeys) != wss.nKeyMeta)
        pwallet->UpdateTimeFirstKey(1);

    for (uint256 hash : wss.vWalletUpgrade)
        WriteTx(pwallet->mapWallet[hash]);

    // Rewrite encrypted wallets of versions 0.4.0 and 0.5.0rc:
    if (wss.fIsEncrypted && (wss.nFileVersion == 40000 || wss.nFileVersion == 50000))
        return DB_NEED_REWRITE;

    if (wss.nFileVersion < CLIENT_VERSION) // Update
        WriteVersion(CLIENT_VERSION);

    if (wss.fAnyUnordered)
        result = pwallet->ReorderTransactions();

    pwallet->laccentries.clear();
    ListAccountCreditDebit("*", pwallet->laccentries);
    for (CAccountingEntry& entry : pwallet->laccentries) {
        pwallet->wtxOrdered.insert(make_pair(entry.nOrderPos, CWallet::TxPair(nullptr, &entry)));
    }
#ifdef ENABLE_WALLET_SQLITE
    if (rebuildOrder) {
        const auto& ordered = pwallet->wtxOrdered;
        const int64_t last = ordered.empty() ? -1 : ordered.rbegin()->first;
        if (last == std::numeric_limits<int64_t>::max()) return DB_CORRUPT;
        pwallet->nOrderPosNext = std::max(pwallet->nOrderPosNext, last + 1);
        if (!WriteOrderPosNext(pwallet->nOrderPosNext)) return DB_LOAD_FAIL;
    }
#endif

    return result;
}

DBErrors CWalletDB::FindWalletTx(std::vector<uint256>& vTxHash, WalletRescanRows& vWtx)
{
    bool fNoncriticalErrors = false;
    DBErrors result = DB_LOAD_OK;

    try {
        int nMinVersion = 0;
        if (batch.Read((std::string)"minversion", nMinVersion))
        {
            if (nMinVersion > CLIENT_VERSION)
                return DB_TOO_NEW;
        }

        // Get cursor
        auto pcursor = batch.GetCursor();
        if (!pcursor)
        {
            LogPrintf("Error getting wallet database cursor\n");
            return DB_CORRUPT;
        }

        while (true)
        {
            // Read next record
            CDataStream ssKey(SER_DISK, CLIENT_VERSION);
            CDataStream ssValue(SER_DISK, CLIENT_VERSION);
            int ret = batch.ReadAtCursor(pcursor, ssKey, ssValue);
            if (ret == DB_NOTFOUND)
                break;
            else if (ret != 0)
            {
                LogPrintf("Error reading next record from wallet database\n");
                return DB_CORRUPT;
            }

            std::string strType;
            ssKey >> strType;
            if (strType == "tx") {
                uint256 hash;
                ssKey >> hash;

                CWalletTx wtx;
                ssValue >> wtx;

                vTxHash.push_back(hash);
                vWtx.push_back(wtx);
            }
        }
        pcursor->close();
    }
    catch (const boost::thread_interrupted&) {
        throw;
    }
    catch (...) {
        result = DB_CORRUPT;
    }

    if (fNoncriticalErrors && result == DB_LOAD_OK)
        result = DB_NONCRITICAL_ERROR;

    return result;
}

DBErrors CWalletDB::ZapSelectTx(std::vector<uint256>& vTxHashIn, std::vector<uint256>& vTxHashOut)
{
    // build list of wallet TXs and hashes
    std::vector<uint256> vTxHash;
    WalletRescanRows vWtx;
    DBErrors err = FindWalletTx(vTxHash, vWtx);
    if (err != DB_LOAD_OK) {
        return err;
    }

    std::sort(vTxHash.begin(), vTxHash.end());
    std::sort(vTxHashIn.begin(), vTxHashIn.end());

    // erase each matching wallet TX
    bool delerror = false;
    std::vector<uint256>::iterator it = vTxHashIn.begin();
    for (uint256 hash : vTxHash) {
        while (it < vTxHashIn.end() && (*it) < hash) {
            it++;
        }
        if (it == vTxHashIn.end()) {
            break;
        }
        else if ((*it) == hash) {
            if(!EraseTx(hash)) {
                LogPrint(BCLog::DB, "Transaction was found for deletion but returned database error: %s\n", hash.GetHex());
                delerror = true;
            }
            vTxHashOut.push_back(hash);
        }
    }

    if (delerror) {
        return DB_CORRUPT;
    }
    return DB_LOAD_OK;
}

DBErrors CWalletDB::ZapWalletTx(WalletRescanRows& vWtx)
{
    // build list of wallet TXs
    std::vector<uint256> vTxHash;
    DBErrors err = FindWalletTx(vTxHash, vWtx);
    if (err != DB_LOAD_OK)
        return err;

    // erase each wallet TX
    for (uint256& hash : vTxHash) {
        if (!EraseTx(hash))
            return DB_CORRUPT;
    }

    return DB_LOAD_OK;
}

void MaybeCompactWalletDB()
{
    static std::atomic<bool> fOneThread(false);
    if (fOneThread.exchange(true)) {
        return;
    }
    if (!gArgs.GetBoolArg("-flushwallet", DEFAULT_FLUSHWALLET)) {
        return;
    }

    for (CWalletRef pwallet : vpwallets) {
        CWalletDBWrapper& dbh = pwallet->GetDBHandle();

        unsigned int nUpdateCounter = dbh.nUpdateCounter;

        if (dbh.nLastSeen != nUpdateCounter) {
            dbh.nLastSeen = nUpdateCounter;
            dbh.nLastWalletUpdate = GetTime();
        }

        if (dbh.nLastFlushed != nUpdateCounter && GetTime() - dbh.nLastWalletUpdate >= 2) {
            if (CDB::PeriodicFlush(dbh)) {
                dbh.nLastFlushed = nUpdateCounter;
            }
        }
    }

    fOneThread = false;
}

//
// Try to (very carefully!) recover wallet file if there is a problem.
//
bool CWalletDB::Recover(const std::string& filename, void *callbackDataIn, bool (*recoverKVcallback)(void* callbackData, CDataStream ssKey, CDataStream ssValue), std::string& out_backup_filename)
{
    return CDB::Recover(filename, callbackDataIn, recoverKVcallback, out_backup_filename);
}

bool CWalletDB::Recover(const std::string& filename, std::string& out_backup_filename)
{
    // recover without a key filter callback
    // results in recovering all record types
    return CWalletDB::Recover(filename, nullptr, nullptr, out_backup_filename);
}

bool CWalletDB::RecoverKeysOnlyFilter(void *callbackData, CDataStream ssKey, CDataStream ssValue)
{
    CWallet *dummyWallet = reinterpret_cast<CWallet*>(callbackData);
    CWalletScanState dummyWss;
    std::string strType, strErr;
    bool fReadOK;
    {
        // Required in LoadKeyMetadata():
        LOCK(dummyWallet->cs_wallet);
        fReadOK = ReadKeyValue(dummyWallet, ssKey, ssValue,
                               dummyWss, strType, strErr);
    }
    // The address family decides which keys the wallet hands out: a salvaged
    // wallet must keep it.
    if (!IsKeyType(strType) && strType != "hdchain" && strType != "addresstype")
        return false;
    if (!fReadOK)
    {
        LogPrintf("WARNING: CWalletDB::Recover skipping %s: %s\n", strType, strErr);
        return false;
    }

    return true;
}

bool CWalletDB::VerifyEnvironment(const std::string& walletFile, const fs::path& dataDir, std::string& errorStr)
{
    return CDB::VerifyEnvironment(walletFile, dataDir, errorStr);
}

bool CWalletDB::VerifyDatabaseFile(const std::string& walletFile, const fs::path& dataDir, std::string& warningStr, std::string& errorStr)
{
    return CDB::VerifyDatabaseFile(walletFile, dataDir, warningStr, errorStr, CWalletDB::Recover);
}

bool CWalletDB::WriteDestData(const std::string &address, const std::string &key, const std::string &value)
{
    return WriteIC(std::make_pair(std::string("destdata"), std::make_pair(address, key)), value);
}

bool CWalletDB::WriteBip39Words(const uint256& hash, const std::vector<unsigned char>& vchWords, bool fEncrypted)
{
    std::string key = fEncrypted ? "c" : "";
    key.append("bip39words");
    return WriteIC(key, std::make_pair(hash,vchWords), true);
}

bool CWalletDB::WriteBip39Passphrase(const std::vector<unsigned char>& vchPassphrase,  bool fEncrypted)
{
    std::string key = fEncrypted ? "c" : "";
    key.append("bip39passphrase");
    return WriteIC(key, vchPassphrase, true);
}

bool CWalletDB::WriteBip39VchSeed(const std::vector<unsigned char>& vchSeed,  bool fEncrypted)
{
    std::string key = fEncrypted ? "c" : "";
    key.append("bip39vchseed");
    return WriteIC(key, vchSeed, true);
}

bool CWalletDB::ReadBip39Words(uint256& hash, std::vector<unsigned char>& vchWords,  bool fEncrypted)
{
    std::string key = fEncrypted ? "c" : "";
    key.append("bip39words");
    std::pair<uint256, std::vector<unsigned char>> valuePair;
    bool ret = batch.Read(key, valuePair);
    if (ret) {
        hash = valuePair.first;
        vchWords = valuePair.second;
    }
    return ret;
}

bool CWalletDB::ReadBip39Passphrase(std::vector<unsigned char>& vchPassphrase,  bool fEncrypted)
{
    std::string key = fEncrypted ? "c" : "";
    key.append("bip39passphrase");
    return batch.Read(key, vchPassphrase);
}

bool CWalletDB::ReadBip39VchSeed(std::vector<unsigned char>& vchSeed,  bool fEncrypted)
{
    std::string key = fEncrypted ? "c" : "";
    key.append("bip39vchseed");
    return batch.Read(key, vchSeed);
}

bool CWalletDB::EraseBip39Words(bool fEncrypted)
{
    std::string key = fEncrypted ? "c" : "";
    key.append("bip39words");
    return EraseIC(key);
}

bool CWalletDB::EraseBip39Passphrase(bool fEncrypted)
{
    std::string key = fEncrypted ? "c" : "";
    key.append("bip39passphrase");
    return EraseIC(key);
}

bool CWalletDB::EraseBip39VchSeed(bool fEncrypted)
{
    std::string key = fEncrypted ? "c" : "";
    key.append("bip39vchseed");
    return EraseIC(key);
}

bool CWalletDB::WriteEncryptedRewrite()
{
    return WriteIC(std::string("encryptedrewrite"), uint8_t{1});
}

bool CWalletDB::HasEncryptedRewrite()
{
    uint8_t nVersion = 0;
#ifdef ENABLE_WALLET_SQLITE
    try {
        return batch.Read(std::string("encryptedrewrite"), nVersion) && (!m_dbw.sqlite || nVersion == 1);
    } catch (const walletdb::sqlite::UnreadableValue&) {
        // Rewriting again is safe. Never treat a broken flag as success.
        return false;
    }
#else
    return batch.Read(std::string("encryptedrewrite"), nVersion);
#endif
}

bool CWalletDB::EraseDestData(const std::string &address, const std::string &key)
{
    return EraseIC(std::make_pair(std::string("destdata"), std::make_pair(address, key)));
}

bool CWalletDB::WriteHDChain(const CHDChain& chain)
{
    return WriteIC(std::string("hdchain"), chain);
}

bool CWalletDB::WriteAddressType(uint8_t nType)
{
    return WriteIC(std::string("addresstype"), nType);
}

bool CWalletDB::TxnBegin()
{
    return batch.TxnBegin();
}

bool CWalletDB::TxnCommit()
{
    return batch.TxnCommit();
}

bool CWalletDB::TxnAbort()
{
    return batch.TxnAbort();
}

bool CWalletDB::ReadVersion(int& nVersion)
{
    return batch.ReadVersion(nVersion);
}

bool CWalletDB::WriteVersion(int nVersion)
{
    return batch.WriteVersion(nVersion);
}

void CHDChain::SetSeedFromSeedId()
{
    // try to get the seed
	CKey seed;
	if (pwallet && !pwallet->IsLocked()) {
        if (!pwallet->GetKey(seed_id, seed)) {
            throw std::runtime_error(std::string(__func__) + ": seed not found");
        }
        vchSeed = SecureVector(seed.begin(), seed.end());
	}

	if (!pwallet)
        throw std::runtime_error(std::string(__func__) + ": wallet not found");
}

bool CHDChain::SetMnemonic(const SecureString& ssMnemonic, const SecureString& ssMnemonicPassphrase, SecureVector& vchSeed, bool legacyPassphrase)
{
    SecureString ssMnemonicTmp = CMnemonic::NormalizeWords(ssMnemonic);
    SecureString ssPassphrase = ssMnemonicPassphrase;
    if (!legacyPassphrase && !NormalizeNFKD(ssMnemonicPassphrase, ssPassphrase))
        throw std::invalid_argument(_("The passphrase of the recovery words is not valid UTF-8 text."));

    // can't (re)set mnemonic if seed was already set
    if (!IsNull())
        return false;

    // empty mnemonic i.e. "generate a new one"
    if (ssMnemonic.empty()) {
        // 24 words: 256 bits, enough for the PQ keys derived from the seed (FIPS 203/204 ask for 192)
        ssMnemonicTmp = CMnemonic::Generate(256);
    }
    // NOTE: default mnemonic passphrase is an empty string
    if (!CMnemonic::Check(ssMnemonicTmp)) {
        return false;
    }

    CMnemonic::ToSeed(ssMnemonicTmp, ssPassphrase, vchSeed);

    vchMnemonic = SecureVector(ssMnemonicTmp.begin(), ssMnemonicTmp.end());
    vchMnemonicPassphrase = SecureVector(ssPassphrase.begin(), ssPassphrase.end());

    return true;
}
