// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2016 The Bitcoin Core developers
// Copyright (c) 2017-2020 The Neurai developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef NEURAI_WALLET_WALLETDB_H
#define NEURAI_WALLET_WALLETDB_H

#include "amount.h"
#include "primitives/transaction.h"
#include "wallet/db.h"
#ifdef ENABLE_SELDON
#include "crypto/common.h"
#endif
#ifdef ENABLE_WALLET_SQLITE
#include <wallet/batch.h>
#endif
#include "key.h"
#include "keystore.h"
#include "wallet/bip39.h"
#include "silentpayments.h"

#include <list>
#include <stdint.h>
#include <string>
#include <utility>
#include <vector>

/**
 * Overview of wallet database classes:
 *
 * - CDBEnv is an environment in which the database exists (has no analog in dbwrapper.h)
 * - CWalletDBWrapper represents a wallet database (similar to CDBWrapper in dbwrapper.h)
 * - CDB is a low-level database transaction (similar to CDBBatch in dbwrapper.h)
 * - CWalletDB is a modifier object for the wallet, and encapsulates a database
 *   transaction as well as methods to act on the database (no analog in
 *   dbwrapper.h)
 *
 * The latter two are named confusingly, in contrast to what the names CDB
 * and CWalletDB suggest they are transient transaction objects and don't
 * represent the database itself.
 */

static const bool DEFAULT_FLUSHWALLET = true;

class CAccount;
class CAccountingEntry;
struct CBlockLocator;
class CKeyPool;
class CMasterKey;
class CScript;
class CWallet;
class CWalletTx;
#ifdef ENABLE_SELDON
namespace seldon_wallet { class RescanRows; }
using WalletRescanRows = seldon_wallet::RescanRows;
#else
using WalletRescanRows = std::vector<CWalletTx>;
#endif
class uint160;
class uint256;

/** Error statuses for the wallet database */
enum DBErrors
{
    DB_LOAD_OK,
    DB_CORRUPT,
    DB_NONCRITICAL_ERROR,
    DB_TOO_NEW,
    DB_LOAD_FAIL,
    DB_NEED_REWRITE,
    DB_NEED_RESCAN,
    DB_NEED_RECOVERY
};

/* simple HD chain data model */
class CHDChain
{
public:
    uint32_t nExternalChainCounter;
    uint32_t nInternalChainCounter;
    //! Strict ECDSA branch (witness v3): m/84'/coin'/0'/{0,1}/index counters.
    uint32_t nStrictEcdsaExternalCounter;
    uint32_t nStrictEcdsaInternalCounter;
    CKeyID seed_id; //!< seed hash160

    bool bUse_bip44;
    bool bUsePQ;     //!< true = post-quantum wallet (ML-DSA-44), false = legacy secp256k1
    SecureVector vchMnemonic;
    SecureVector vchMnemonicPassphrase;
    SecureVector vchSeed;

    static const int VERSION_HD_BASE        = 1;
    static const int VERSION_HD_CHAIN_SPLIT = 2;
    static const int VERSION_HD_BIP44_BIP39 = 3;
    static const int VERSION_HD_PQ          = 4; //!< added bUsePQ flag
    static const int VERSION_HD_STRICT_ECDSA = 5; //!< added strict ECDSA (witness v3) branch counters
    static const int CURRENT_VERSION        = VERSION_HD_STRICT_ECDSA;
    int nVersion;

    CWallet* pwallet;

    CHDChain(CWallet* pw): pwallet(pw) { SetNull(); }

    ADD_SERIALIZE_METHODS;
    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action)
    {
        READWRITE(this->nVersion);
        READWRITE(nExternalChainCounter);
        READWRITE(seed_id);
        if (this->nVersion >= VERSION_HD_CHAIN_SPLIT) {
            READWRITE(nInternalChainCounter);
        }
        if (this->nVersion >= VERSION_HD_BIP44_BIP39) {
            READWRITE(bUse_bip44);
        }
        if (this->nVersion >= VERSION_HD_PQ) {
            READWRITE(bUsePQ);
        }
        if (this->nVersion >= VERSION_HD_STRICT_ECDSA) {
            READWRITE(nStrictEcdsaExternalCounter);
            READWRITE(nStrictEcdsaInternalCounter);
        }
    }

    void SetSeedFromSeedId();

    //! Transient creation-time copies; these fields are not serialized.
    void ClearSensitiveData()
    {
        SecureVector().swap(vchMnemonic);
        SecureVector().swap(vchMnemonicPassphrase);
        SecureVector().swap(vchSeed);
    }

    void SetNull()
    {
        nVersion = CHDChain::CURRENT_VERSION;
        nExternalChainCounter = 0;
        nInternalChainCounter = 0;
        nStrictEcdsaExternalCounter = 0;
        nStrictEcdsaInternalCounter = 0;
        seed_id.SetNull();
        bUse_bip44 = false;
        bUsePQ = false;
    }

    bool IsNull() { return seed_id.IsNull();}

    void UseBip44(bool b = true)    { bUse_bip44 = b; }
    bool IsBip44() const            { return bUse_bip44; }

    void UsePQ(bool b = true)       { bUsePQ = b; }
    bool IsPQEnabled() const        { return bUsePQ; }


    //! The passphrase is used in NFKD form, as BIP39 asks; std::invalid_argument
    //! if it is not valid UTF-8. legacyPassphrase uses its bytes as given, like the
    //! versions that did not normalize it, to restore the wallets they created.
    bool SetMnemonic(const SecureString& ssMnemonic, const SecureString& ssMnemonicPassphrase, SecureVector& vchSeed, bool legacyPassphrase = false);
};

class CKeyMetadata
{
public:
    static const int VERSION_BASIC=1;
    static const int VERSION_WITH_HDDATA=10;
    static const int CURRENT_VERSION=VERSION_WITH_HDDATA;
    int nVersion;
    int64_t nCreateTime; // 0 means unknown
    std::string hdKeypath; //optional HD/bip32 keypath
    CKeyID hd_seed_id; //id of the HD seed used to derive this key

    CKeyMetadata()
    {
        SetNull();
    }
    explicit CKeyMetadata(int64_t nCreateTime_)
    {
        SetNull();
        nCreateTime = nCreateTime_;
    }

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(this->nVersion);
        READWRITE(nCreateTime);
        if (this->nVersion >= VERSION_WITH_HDDATA)
        {
            READWRITE(hdKeypath);
            READWRITE(hd_seed_id);
        }
    }

    void SetNull()
    {
        nVersion = CKeyMetadata::CURRENT_VERSION;
        nCreateTime = 0;
        hdKeypath.clear();
        hd_seed_id.SetNull();
    }
};

//! Testing only: let `writes` more silent payment records succeed, then fail
//! every following one (-1, the default, never fails).
void SetSilentPaymentWriteBudgetForTesting(int writes);

/** Access to the wallet database.
 * This should really be named CWalletDBBatch, as it represents a single transaction at the
 * database. It will be committed when the object goes out of scope.
 * Optionally (on by default) it will flush to disk as well.
 */
class CWalletDB
{
private:
    template <typename K, typename T>
    bool WriteIC(const K& key, const T& value, bool fOverwrite = true)
    {
        if (!batch.Write(key, value, fOverwrite)) {
            return false;
        }
        m_dbw.IncrementUpdateCounter();
        return true;
    }

    template <typename K>
    bool EraseIC(const K& key)
    {
        if (!batch.Erase(key)) {
            return false;
        }
        m_dbw.IncrementUpdateCounter();
        return true;
    }

public:
    explicit CWalletDB(CWalletDBWrapper& dbw, const char* pszMode = "r+", bool _fFlushOnClose = true) :
        batch(dbw, pszMode, _fFlushOnClose),
        m_dbw(dbw)
    {
    }
    CWalletDB(const CWalletDB&) = delete;
    CWalletDB& operator=(const CWalletDB&) = delete;

#ifdef ENABLE_SELDON
    // Issuance follows the address family. Journal and cursor keys still
    // use the complete genesis, activation and verifier scope.
    static std::pair<std::string, std::vector<unsigned char>> SeldonAddressKey(const std::vector<unsigned char>& scope)
    {
        if (scope.size() != 68) throw std::invalid_argument("Invalid Seldon v1 wallet scope");
        return {"seldon-v1-address", std::vector<unsigned char>(scope.begin(), scope.begin() + 32)};
    }

    // Called with cs_wallet held. If a read failed, a non-overwriting insert
    // must succeed before index zero can be handed out. A damaged counter
    // must never silently rewind the account sequence.
    bool ReserveSeldonAccount(const std::vector<unsigned char>& scope, uint32_t& index)
    {
        const auto key = SeldonAddressKey(scope);
        std::pair<uint64_t, uint64_t> record{};
        const bool present = batch.Read(key, record);
        if (present && (record.first == 0 || record.first >= 64 || record.second != ~record.first))
            return false;
        const uint64_t next = present ? record.first : 0;
        if (!WriteIC(key, std::make_pair(next + 1, ~(next + 1)), present)) return false;
        index = static_cast<uint32_t>(next);
        return true;
    }

    // Restoring a fresh BIP39 scope must never rewind an existing counter.
    bool RestoreSeldonAccounts(const std::vector<unsigned char>& scope, uint32_t count)
    {
        if (!count || count > 64) return false;
        const uint64_t value = count;
        return WriteIC(SeldonAddressKey(scope),
                       std::make_pair(value, ~value), false);
    }

    uint32_t SeldonAccounts(const std::vector<unsigned char>& scope)
    {
        std::pair<uint64_t, uint64_t> record{};
        if (!batch.Read(SeldonAddressKey(scope), record) ||
            record.first > 64 || record.second != ~record.first) return 0;
        return static_cast<uint32_t>(record.first);
    }

    using SeldonJournal = std::pair<std::pair<int, uint256>, std::pair<uint32_t, std::vector<unsigned char>>>;
    bool ReadSeldonJournal(const std::vector<unsigned char>& scope, SeldonJournal& view)
    {
        return batch.Read(std::make_pair(std::string("seldon-v1-view"), scope), view);
    }
    bool WriteSeldonJournal(const std::vector<unsigned char>& scope, const SeldonJournal& view, bool exists)
    {
        return WriteIC(std::make_pair(std::string("seldon-v1-view"), scope), view, exists);
    }
#ifdef ENABLE_SELDON
    using SeldonBytes = std::vector<unsigned char>;
    enum class SeldonRecord { Legacy, Manifest, Segment, Cursor, Receipts, ReceiptParity, SegmentParity, Discovery };
    static std::pair<std::string, SeldonBytes> SeldonKey(const SeldonBytes& scope, SeldonRecord kind, uint32_t index)
    {
        if (kind == SeldonRecord::Legacy) return {"seldon-v1-path", scope};
        if (kind == SeldonRecord::Manifest) return {"seldon-v1-manifest", scope};
        if (kind == SeldonRecord::Cursor) return {"seldon-v1-cursor", scope};
        SeldonBytes suffix(scope);
        for (int i = 0; i < 4; ++i) suffix.push_back(index >> (8 * i));
        if (kind == SeldonRecord::Discovery) return {"seldon-v1-scan", std::move(suffix)};
        if (kind == SeldonRecord::ReceiptParity) return {"seldon-v1-receipt-parity", std::move(suffix)};
        if (kind == SeldonRecord::SegmentParity) return {"seldon-v1-segment-parity", std::move(suffix)};
        return {kind == SeldonRecord::Receipts ? "seldon-v1-receipts" : "seldon-v1-segment", std::move(suffix)};
    }

    bool ReadSeldon(const SeldonBytes& scope, SeldonRecord kind, SeldonBytes& value, uint32_t index = 0)
    {
        try {
            return batch.Read(SeldonKey(scope, kind, index), value);
        } catch (const std::ios_base::failure&) {
            // Malformed serialized cache values are misses. Database errors propagate.
            return false;
        }
    }

    bool ReadSeldonBounded(const SeldonBytes& scope, SeldonRecord kind, uint32_t index, CDataStream& value, uint32_t limit)
    {
        try {
            if (!batch.ReadBounded(SeldonKey(scope, kind, index), value,
                                   limit + GetSizeOfCompactSize(limit))) return false;
            const auto length = ReadCompactSize(value);
            return length <= limit && length == value.size();
        } catch (const std::ios_base::failure&) {
            return false;
        }
    }

    bool ReadSeldonSegment(const SeldonBytes& scope, uint32_t index, CDataStream& value, uint32_t limit)
    {
        return ReadSeldonBounded(scope, SeldonRecord::Segment, index, value, limit);
    }

    template<typename Visit>
    bool ForEachSeldonDiscovery(Visit visit)
    {
        const CDataStream prefix(SER_DISK, CLIENT_VERSION, std::string("seldon-v1-scan"));
        return batch.ForEachKeySize(prefix, [&](CDataStream& key, uint32_t size) {
            const uint64_t bytes = key.size() + uint64_t(size);
            key.ignore(prefix.size());
            const auto length = ReadCompactSize(key);
            if (length != key.size() || length < 4) return false;
            const auto* data = reinterpret_cast<const unsigned char*>(key.data());
            const auto slot = ReadLE32(data + key.size() - 4);
            return visit(SeldonBytes(data, data + key.size() - 4), slot, bytes);
        });
    }

    bool WriteSeldon(const SeldonBytes& scope, SeldonRecord kind, const SeldonBytes& value, uint32_t index = 0)
    {
        return WriteIC(SeldonKey(scope, kind, index), value);
    }

    bool EraseSeldon(const SeldonBytes& scope, SeldonRecord kind, uint32_t index = 0)
    {
        return EraseIC(SeldonKey(scope, kind, index));
    }
#endif
#endif

    bool WriteName(const std::string& strAddress, const std::string& strName);
    bool EraseName(const std::string& strAddress);

    bool WritePurpose(const std::string& strAddress, const std::string& purpose);
    bool ErasePurpose(const std::string& strAddress);

    bool WriteTx(const CWalletTx& wtx);
    bool EraseTx(uint256 hash);

    bool WriteKey(const CPubKey& vchPubKey, const CPrivKey& vchPrivKey, const CKeyMetadata &keyMeta);
    bool WriteCryptedKey(const CPubKey& vchPubKey, const std::vector<unsigned char>& vchCryptedSecret, const CKeyMetadata &keyMeta);
    bool WriteMasterKey(unsigned int nID, const CMasterKey& kMasterKey);

    bool WriteCScript(const uint160& hash, const CScript& redeemScript);

    bool WriteWatchOnly(const CScript &script, const CKeyMetadata &keymeta);
    bool EraseWatchOnly(const CScript &script);
    bool WriteAuthScriptSpendData(const uint256& commitment, const AuthScriptSpendData& spendData);
    //! Version-aware record: version 1 goes to the historical "authscript" record,
    //! strict versions 2/3 go to "authscriptv" keyed by (version, commitment).
    bool WriteAuthScriptSpendData(uint8_t witnessVersion, const uint256& commitment, const AuthScriptSpendData& spendData);

    //! NIP-047 Silent Payments: received payments, scan cursor, cached public
    //! code and an imported view-only identity.
    bool WriteSilentPayment(const COutPoint& outpoint, const silentpayments::PaymentRecord& record);
    bool WriteSilentPaymentCursor(int height, const uint256& blockHash);
    bool WriteSilentPaymentCode(const CPubKey& scanKey, const CPubKey& spendKey);
    bool WriteSilentPaymentViewKey(const std::vector<unsigned char>& scanSecret, const CPubKey& spendKey);
    //! Identity failure (stored code does not match the seed); survives
    //! restarts until an explicit repair erases it.
    bool WriteSilentPaymentIdentityFailure(const std::string& reason);
    bool EraseSilentPaymentIdentityFailure();
    //! Key d_k of a received payment, plain ("spkey") or encrypted
    //! ("spckey", which replaces the plain record). Clients without NIP-047
    //! ignore these records instead of loading d_k as an ordinary key.
    bool WriteSilentPaymentKey(const CPubKey& pubkey, const CPrivKey& privkey, const CKeyMetadata& keyMeta);
    bool WriteSilentPaymentCryptedKey(const CPubKey& pubkey, const std::vector<unsigned char>& cryptedSecret, const CKeyMetadata& keyMeta);

    bool WriteBestBlock(const CBlockLocator& locator);
    bool ReadBestBlock(CBlockLocator& locator);

    bool WriteOrderPosNext(int64_t nOrderPosNext);

    bool ReadPool(int64_t nPool, CKeyPool& keypool);
    bool WritePool(int64_t nPool, const CKeyPool& keypool);
    bool ErasePool(int64_t nPool);

    //! Keypool of the strict ECDSA branch (witness v3, m/84'/...). Separate record
    //! type so the historical "pool" entries and their format stay untouched.
    bool ReadStrictPool(int64_t nPool, CKeyPool& keypool);
    bool WriteStrictPool(int64_t nPool, const CKeyPool& keypool);
    bool EraseStrictPool(int64_t nPool);

    bool WriteMinVersion(int nVersion);

    /// This writes directly to the database, and will not update the CWallet's cached accounting entries!
    /// Use wallet.AddAccountingEntry instead, to write *and* update its caches.
    bool WriteAccountingEntry(const uint64_t nAccEntryNum, const CAccountingEntry& acentry);
    bool ReadAccount(const std::string& strAccount, CAccount& account);
    bool WriteAccount(const std::string& strAccount, const CAccount& account);

    /// Write destination data key,value tuple to database
    bool WriteDestData(const std::string &address, const std::string &key, const std::string &value);
    /// Erase destination data tuple from wallet database
    bool EraseDestData(const std::string &address, const std::string &key);

    CAmount GetAccountCreditDebit(const std::string& strAccount);
    void ListAccountCreditDebit(const std::string& strAccount, std::list<CAccountingEntry>& acentries);

    DBErrors LoadWallet(CWallet* pwallet, std::vector<uint256>* repair = nullptr);
    DBErrors FindWalletTx(std::vector<uint256>& vTxHash, WalletRescanRows& vWtx);
    DBErrors ZapWalletTx(WalletRescanRows& vWtx);
    DBErrors ZapSelectTx(std::vector<uint256>& vHashIn, std::vector<uint256>& vHashOut);
    /* Try to (very carefully!) recover wallet database (with a possible key type filter) */
    static bool Recover(const std::string& filename, void *callbackDataIn, bool (*recoverKVcallback)(void* callbackData, CDataStream ssKey, CDataStream ssValue), std::string& out_backup_filename);
    /* Recover convenience-function to bypass the key filter callback, called when verify fails, recovers everything */
    static bool Recover(const std::string& filename, std::string& out_backup_filename);
    /* Recover filter (used as callback), will only let keys (cryptographical keys) as KV/key-type pass through */
    static bool RecoverKeysOnlyFilter(void *callbackData, CDataStream ssKey, CDataStream ssValue);
    /* Function to determine if a certain KV/key-type is a key (cryptographical key) type */
    static bool IsKeyType(const std::string& strType);
    /* verifies the database environment */
    static bool VerifyEnvironment(const std::string& walletFile, const fs::path& dataDir, std::string& errorStr);
    /* verifies the database file */
    static bool VerifyDatabaseFile(const std::string& walletFile, const fs::path& dataDir, std::string& warningStr, std::string& errorStr);

    //! write the hdchain model (external chain child index counter)
    bool WriteHDChain(const CHDChain& chain);

    //! write the wallet address family (WalletAddressType)
    bool WriteAddressType(uint8_t nType);

    //! Begin a new transaction
    bool TxnBegin();
    //! Commit current transaction
    bool TxnCommit();
    //! Abort current transaction
    bool TxnAbort();
    //! Read wallet version
    bool ReadVersion(int& nVersion);
    //! Write wallet version
    bool WriteVersion(int nVersion);

    bool WriteBip39Words(const uint256& hash, const std::vector<unsigned char>& vchWords, bool fEncrypted);
    bool WriteBip39Passphrase(const std::vector<unsigned char>& vchPassphrase, bool fEncrypted);
    bool WriteBip39VchSeed(const std::vector<unsigned char>& vchSeed,  bool fEncrypted);
    bool ReadBip39Words(uint256& hash, std::vector<unsigned char>& vchWords, bool fEncrypted);
    bool ReadBip39Passphrase(std::vector<unsigned char>& vchPassphrase, bool fEncrypted);
    bool ReadBip39VchSeed(std::vector<unsigned char>& vchSeed,  bool fEncrypted);
    bool EraseBip39Words(bool fEncrypted);
    bool EraseBip39Passphrase(bool fEncrypted);
    bool EraseBip39VchSeed(bool fEncrypted);

    //! Records that the file was rewritten after encryption by a build whose
    //! database fills the unused part of new pages, so no deleted
    //! unencrypted secret survives there.
    bool WriteEncryptedRewrite();
    bool HasEncryptedRewrite();
private:
#ifdef ENABLE_WALLET_SQLITE
    walletdb::WalletBatch batch;
#else
    CDB batch;
#endif
    CWalletDBWrapper& m_dbw;
};

//! Compacts BDB state so that wallet.dat is self-contained (if there are changes)
void MaybeCompactWalletDB();

#endif // NEURAI_WALLET_WALLETDB_H
