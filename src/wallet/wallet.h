// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2016 The Bitcoin Core developers
// Copyright (c) 2017-2021 The Neurai developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef NEURAI_WALLET_WALLET_H
#define NEURAI_WALLET_WALLET_H

#include "amount.h"
#include "policy/feerate.h"
#include "streams.h"
#include "tinyformat.h"
#include "ui_interface.h"
#include "utilstrencodings.h"
#include "validationinterface.h"
#include "script/ismine.h"
#include "script/sign.h"
#include "wallet/crypter.h"
#include "wallet/walletdb.h"
#ifdef ENABLE_SELDON
#include <wallet_history.h>
#endif
#include "wallet/rpcwallet.h"
#include "silentpayments.h"
#include "assets/assettypes.h"

#include <algorithm>
#include <atomic>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <stdexcept>
#include <stdint.h>
#include <string>
#include <utility>
#include <vector>


typedef CWallet* CWalletRef;
extern std::vector<CWalletRef> vpwallets;
#ifdef ENABLE_WALLET_SQLITE
/** Set when a SQLite wallet storage failure has requested the shutdown. */
extern std::atomic<bool> g_sqliteWalletFailStop;
#endif

/**
 * Settings
 */
extern CFeeRate payTxFee;
extern unsigned int nTxConfirmTarget;
extern bool bSpendZeroConfChange;

extern std::string my_words;
extern std::string my_passphrase;
//! Set by the first-run GUI dialog: restore with the passphrase as typed, like
//! the versions that did not normalize it (-mnemonicpassphraselegacy).
extern bool my_passphrase_legacy;

//! What to tell the owner of a wallet whose stored BIP39 passphrase is not
//! normalized, because the words alone do not restore it. Empty for the rest.
std::string LegacyPassphraseWarning(const SecureVector& passphrase);
//! Set by the first-run GUI dialog when the words restore an existing wallet
//! (Silent Payments then scan the chain from the start).
extern bool my_mnemonic_restore;

//! nLockTime for a new transaction: the current height, occasionally moved
//! back at random (anti-fee-sniping and privacy). Needs cs_main.
uint32_t GetAntiFeeSnipingLockTime();

static const unsigned int DEFAULT_KEYPOOL_SIZE = 1000;
//! -paytxfee default
static const CAmount DEFAULT_TRANSACTION_FEE = 0;
//! -fallbackfee default
static const CAmount DEFAULT_FALLBACK_FEE = 1025000;
//! -m_discard_rate default
static const CAmount DEFAULT_DISCARD_FEE = 25000;
//! -mintxfee default
static const CAmount DEFAULT_TRANSACTION_MINFEE = 1000000;
//! minimum recommended increment for BIP 125 replacement txs
static const CAmount WALLET_INCREMENTAL_RELAY_FEE = 5000;
//! target minimum change amount
static const CAmount MIN_CHANGE = CENT;
//! final minimum change amount after paying for fees
static const CAmount MIN_FINAL_CHANGE = MIN_CHANGE/2;
//! Default for -spendzeroconfchange
static const bool DEFAULT_SPEND_ZEROCONF_CHANGE = true;
//! Default for -walletrejectlongchains
static const bool DEFAULT_WALLET_REJECT_LONG_CHAINS = false;
//! Default for -mixsilentpayments
static const bool DEFAULT_MIX_SILENT_PAYMENTS = false;
//! -txconfirmtarget default
static const unsigned int DEFAULT_TX_CONFIRM_TARGET = 6;
static const bool DEFAULT_WALLETBROADCAST = true;
static const bool DEFAULT_DISABLE_WALLET = false;

extern const char * DEFAULT_WALLET_DAT;

/** Address family a wallet hands out by default (receive, change, mining).
 *  Chosen with -addresstype when the wallet file is created and stored in it;
 *  the numeric values are persisted. Generic AuthScript v1 is a contract
 *  family and never a wallet address type. */
enum class WalletAddressType : uint8_t {
    LEGACY = 1, //!< Base58 P2PKH, secp256k1 keys on the BIP44 branch
    PQ = 2,     //!< strict post-quantum (witness v2), ML-DSA-44 keys on the m_pq branch
    ECDSA = 3,  //!< strict ECDSA (witness v3), secp256k1 keys on the m/84' branch
};
static const WalletAddressType DEFAULT_WALLET_ADDRESS_TYPE = WalletAddressType::LEGACY;
//! Parses a -addresstype value ("legacy", "pq" or "ecdsa").
bool ParseWalletAddressType(const std::string& name, WalletAddressType& type);
//! The -addresstype / address_type name of a family.
std::string WalletAddressTypeName(WalletAddressType type);
//! Address type picked in the first-run GUI wallet dialog (preset to
//! -addresstype); unset when no dialog chose one.
extern std::optional<WalletAddressType> my_address_type;

static const int64_t TIMESTAMP_MIN = 0;

class CBlockIndex;
class CCoinControl;
class COutput;
class CReserveKey;
class CScript;
class CScheduler;
class CTxMemPool;
class CBlockPolicyEstimator;
class CWalletTx;
struct FeeCalculation;
enum class FeeEstimateMode;

/** (client) version numbers for particular wallet features */
enum WalletFeature
{
    FEATURE_BASE = 10500, // the earliest version new wallets supports (only useful for getinfo's clientversion output)

    FEATURE_WALLETCRYPT = 10000, // wallet encryption
    FEATURE_COMPRPUBKEY = 10000, // compressed public keys

    FEATURE_HD = 10000, // Hierarchical key derivation after BIP32 (HD Wallet)

    FEATURE_HD_SPLIT = 10000, // Wallet with HD chain split (change outputs will use m/0'/1'/k)

    FEATURE_NO_DEFAULT_KEY = 10000, // Wallet without a default key written

    FEATURE_LATEST = FEATURE_COMPRPUBKEY // HD is optional, use FEATURE_COMPRPUBKEY as latest version
};


/** A key pool entry */
class CKeyPool
{
public:
    int64_t nTime;
    CPubKey vchPubKey;
    bool fInternal; // for change outputs

    CKeyPool();
    CKeyPool(const CPubKey& vchPubKeyIn, bool internalIn);

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        int nVersion = s.GetVersion();
        if (!(s.GetType() & SER_GETHASH))
            READWRITE(nVersion);
        READWRITE(nTime);
        READWRITE(vchPubKey);
        if (ser_action.ForRead()) {
            try {
                READWRITE(fInternal);
            }
            catch (std::ios_base::failure&) {
                /* flag as external address if we can't read the internal boolean
                   (this will be the case for any wallet before the HD chain split version) */
                fInternal = false;
            }
        }
        else {
            READWRITE(fInternal);
        }
    }
};

/** Address book data */
class CAddressBookData
{
public:
    std::string name;
    std::string purpose;

    CAddressBookData() : purpose("unknown") {}

    typedef std::map<std::string, std::string> StringMap;
    StringMap destdata;
};

struct CRecipient
{
    CScript scriptPubKey;
    CAmount nAmount;
    bool fSubtractFeeFromAmount;
};

typedef std::map<std::string, std::string> mapValue_t;


static inline void ReadOrderPos(int64_t& nOrderPos, mapValue_t& mapValue)
{
    if (!mapValue.count("n"))
    {
        nOrderPos = -1; // TODO: calculate elsewhere
        return;
    }
    nOrderPos = atoi64(mapValue["n"].c_str());
}


static inline void WriteOrderPos(const int64_t& nOrderPos, mapValue_t& mapValue)
{
    if (nOrderPos == -1)
        return;
    mapValue["n"] = i64tostr(nOrderPos);
}

struct COutputEntry
{
    CTxDestination destination;
    CAmount amount;
    int vout;
};

/** A transaction with a merkle branch linking it to the block chain. */
class CMerkleTx
{
private:
  /** Constant used in hashBlock to indicate tx has been abandoned */
    static const uint256 ABANDON_HASH;

public:
#ifdef ENABLE_SELDON
    seldon_wallet::HistoryRef tx;
#else
    CTransactionRef tx;
#endif
    uint256 hashBlock;

    /* An nIndex == -1 means that hashBlock (in nonzero) refers to the earliest
     * block in the chain we know this or any in-wallet dependency conflicts
     * with. Older clients interpret nIndex == -1 as unconfirmed for backward
     * compatibility.
     */
    int nIndex;

    CMerkleTx()
    {
        SetTx(MakeTransactionRef());
        Init();
    }

    explicit CMerkleTx(CTransactionRef arg)
    {
        SetTx(std::move(arg));
        Init();
    }

    /** Helper conversion operator to allow passing CMerkleTx where CTransaction is expected.
     *  TODO: adapt callers and remove this operator. */
    operator const CTransaction&() const { return *tx; }

    void Init()
    {
        hashBlock = uint256();
        nIndex = -1;
    }

    void SetTx(CTransactionRef arg)
    {
        tx = std::move(arg);
    }

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        std::vector<uint256> vMerkleBranch; // For compatibility with older versions.
        READWRITE(tx);
        READWRITE(hashBlock);
        READWRITE(vMerkleBranch);
        READWRITE(nIndex);
    }

    void SetMerkleBranch(const CBlockIndex* pIndex, int posInBlock);

    /**
     * Return depth of transaction in blockchain:
     * <0  : conflicts with a transaction this deep in the blockchain
     *  0  : in memory pool, waiting to be included in a block
     * >=1 : this many blocks deep in the main chain
     */
    int GetDepthInMainChain(const CBlockIndex* &pindexRet) const;
    int GetDepthInMainChain() const { const CBlockIndex *pindexRet; return GetDepthInMainChain(pindexRet); }
    bool IsInMainChain() const { const CBlockIndex *pindexRet; return GetDepthInMainChain(pindexRet) > 0; }
    int GetBlocksToMaturity() const;
    /** Pass this transaction to the mempool. Fails if absolute fee exceeds absurd fee. */
    bool AcceptToMemoryPool(const CAmount& nAbsurdFee, CValidationState& state);
    bool hashUnset() const { return (hashBlock.IsNull() || hashBlock == ABANDON_HASH); }
    bool isAbandoned() const { return (hashBlock == ABANDON_HASH); }
    void setAbandoned() { hashBlock = ABANDON_HASH; }

#ifdef ENABLE_SELDON
    const uint256& GetHash() const { return tx.Hash(); }
    bool IsCoinBase() const { return !tx.Deferred() && tx->IsCoinBase(); }
#else
    const uint256& GetHash() const { return tx->GetHash(); }
    bool IsCoinBase() const { return tx->IsCoinBase(); }
#endif
};

/** 
 * A transaction with a bunch of additional info that only the owner cares about.
 * It includes any unrecorded transactions needed to link it back to the block chain.
 */
class CWalletTx : public CMerkleTx
{
private:
    const CWallet* pwallet;

public:
    /**
     * Key/value map with information about the transaction.
     *
     * The following keys can be read and written through the map and are
     * serialized in the wallet database:
     *
     *     "comment", "to"   - comment strings provided to sendtoaddress,
     *                         sendfrom, sendmany wallet RPCs
     *     "replaces_txid"   - txid (as HexStr) of transaction replaced by
     *                         bumpfee on transaction created by bumpfee
     *     "replaced_by_txid" - txid (as HexStr) of transaction created by
     *                         bumpfee on transaction replaced by bumpfee
     *     "from", "message" - obsolete fields that could be set in UI prior to
     *                         2011 (removed in commit 4d9b223)
     *
     * The following keys are serialized in the wallet database, but shouldn't
     * be read or written through the map (they will be temporarily added and
     * removed from the map during serialization):
     *
     *     "fromaccount"     - serialized strFromAccount value
     *     "n"               - serialized nOrderPos value
     *     "timesmart"       - serialized nTimeSmart value
     *     "spent"           - serialized vfSpent value that existed prior to
     *                         2014 (removed in commit 93a18a3)
     */
    mapValue_t mapValue;
    std::vector<std::pair<std::string, std::string> > vOrderForm;
    unsigned int fTimeReceivedIsTxTime;
    unsigned int nTimeReceived; //!< time received by this node
    /**
     * Stable timestamp that never changes, and reflects the order a transaction
     * was added to the wallet. Timestamp is based on the block time for a
     * transaction added as part of a block, or else the time when the
     * transaction was received if it wasn't part of a block, with the timestamp
     * adjusted in both cases so timestamp order matches the order transactions
     * were added to the wallet. More details can be found in
     * CWallet::ComputeTimeSmart().
     */
    unsigned int nTimeSmart;
    /**
     * From me flag is set to 1 for transactions that were created by the wallet
     * on this neurai node, and set to 0 for transactions that were created
     * externally and came in through the network or sendrawtransaction RPC.
     */
    bool fFromMe;
    std::string strFromAccount;
    int64_t nOrderPos; //!< position in ordered transaction list

    // memory only
    mutable bool fDebitCached;
    mutable bool fCreditCached;
    mutable bool fImmatureCreditCached;
    mutable bool fAvailableCreditCached;
    mutable bool fWatchDebitCached;
    mutable bool fWatchCreditCached;
    mutable bool fImmatureWatchCreditCached;
    mutable bool fAvailableWatchCreditCached;
    mutable bool fChangeCached;
    mutable CAmount nDebitCached;
    mutable CAmount nCreditCached;
    mutable CAmount nImmatureCreditCached;
    mutable CAmount nAvailableCreditCached;
    mutable CAmount nWatchDebitCached;
    mutable CAmount nWatchCreditCached;
    mutable CAmount nImmatureWatchCreditCached;
    mutable CAmount nAvailableWatchCreditCached;
    mutable CAmount nChangeCached;

    CWalletTx()
    {
        Init(nullptr);
    }

    CWalletTx(const CWallet* pwalletIn, CTransactionRef arg) : CMerkleTx(std::move(arg))
    {
        Init(pwalletIn);
    }

    void Init(const CWallet* pwalletIn)
    {
        pwallet = pwalletIn;
        mapValue.clear();
        vOrderForm.clear();
        fTimeReceivedIsTxTime = false;
        nTimeReceived = 0;
        nTimeSmart = 0;
        fFromMe = false;
        strFromAccount.clear();
        fDebitCached = false;
        fCreditCached = false;
        fImmatureCreditCached = false;
        fAvailableCreditCached = false;
        fWatchDebitCached = false;
        fWatchCreditCached = false;
        fImmatureWatchCreditCached = false;
        fAvailableWatchCreditCached = false;
        fChangeCached = false;
        nDebitCached = 0;
        nCreditCached = 0;
        nImmatureCreditCached = 0;
        nAvailableCreditCached = 0;
        nWatchDebitCached = 0;
        nWatchCreditCached = 0;
        nAvailableWatchCreditCached = 0;
        nImmatureWatchCreditCached = 0;
        nChangeCached = 0;
        nOrderPos = -1;
    }

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
#ifdef ENABLE_SELDON
        // Resolve first so a failed read cannot leave temporary serialization
        // fields in the wallet entry or emit a partial transaction.
        if (!ser_action.ForRead() && tx.Deferred()) {
            CWalletTx view(*this);
            view.SetTx(tx.Read());
            view.SerializationOp(s, ser_action);
            return;
        }
#endif
        if (ser_action.ForRead())
            Init(nullptr);
        bool fSpent = false;

        if (!ser_action.ForRead())
        {
            mapValue["fromaccount"] = strFromAccount;

            WriteOrderPos(nOrderPos, mapValue);

            if (nTimeSmart)
                mapValue["timesmart"] = strprintf("%u", nTimeSmart);
        }

        READWRITE(*(CMerkleTx*)this);
        std::vector<CMerkleTx> vUnused; //!< Used to be vtxPrev
        READWRITE(vUnused);
        READWRITE(mapValue);
        READWRITE(vOrderForm);
        READWRITE(fTimeReceivedIsTxTime);
        READWRITE(nTimeReceived);
        READWRITE(fFromMe);
        READWRITE(fSpent);

        if (ser_action.ForRead())
        {
            strFromAccount = mapValue["fromaccount"];

            ReadOrderPos(nOrderPos, mapValue);

            nTimeSmart = mapValue.count("timesmart") ? (unsigned int)atoi64(mapValue["timesmart"]) : 0;
        }

        mapValue.erase("fromaccount");
        mapValue.erase("spent");
        mapValue.erase("n");
        mapValue.erase("timesmart");
    }

    //! make sure balances are recalculated
    void MarkDirty()
    {
        fCreditCached = false;
        fAvailableCreditCached = false;
        fImmatureCreditCached = false;
        fWatchDebitCached = false;
        fWatchCreditCached = false;
        fAvailableWatchCreditCached = false;
        fImmatureWatchCreditCached = false;
        fDebitCached = false;
        fChangeCached = false;
    }

    void BindWallet(CWallet *pwalletIn)
    {
        pwallet = pwalletIn;
        MarkDirty();
    }

    //! filter decides which addresses will count towards the debit
    // Requires cs_main. Resolve the block on every read so reorgs are reflected.
    bool StrictAssetContext() const;
    CAmount GetDebit(const isminefilter& filter) const;
    CAmount GetCredit(const isminefilter& filter) const;
    CAmount GetImmatureCredit(bool fUseCache=true) const;
    CAmount GetAvailableCredit(bool fUseCache=true) const;
    CAmount GetImmatureWatchOnlyCredit(const bool& fUseCache=true) const;
    CAmount GetAvailableWatchOnlyCredit(const bool& fUseCache=true) const;
    CAmount GetChange() const;

    void GetAmounts(std::list<COutputEntry>& listReceived,
                    std::list<COutputEntry>& listSent, CAmount& nFee, std::string& strSentAccount, const isminefilter& filter) const;

    void GetAmounts(std::list<COutputEntry>& listReceived,
                    std::list<COutputEntry>& listSent, CAmount& nFee, std::string& strSentAccount, const isminefilter& filter, std::list<CAssetOutputEntry>& assetsReceived, std::list<CAssetOutputEntry>& assetsSent) const;

    bool IsFromMe(const isminefilter& filter) const
    {
        return (GetDebit(filter) > 0);
    }

    // True if only scriptSigs are different
    bool IsEquivalentTo(const CWalletTx& tx) const;

    bool InMempool() const;
    bool IsTrusted() const;

    int64_t GetTxTime() const;

    // RelayWalletTransaction may only be called if fBroadcastTransactions!
    bool RelayWalletTransaction(CConnman* connman);

    std::set<uint256> GetConflicts() const;
};


class CInputCoin {
public:
    CInputCoin(const CWalletTx* walletTx, unsigned int i)
    {
        if (!walletTx)
            throw std::invalid_argument("walletTx should not be null");
        if (i >= walletTx->tx->vout.size())
            throw std::out_of_range("The output index is out of range");

        outpoint = COutPoint(walletTx->GetHash(), i);
        txout = walletTx->tx->vout[i];
    }

    COutPoint outpoint;
    CTxOut txout;

    bool operator<(const CInputCoin& rhs) const {
        return outpoint < rhs.outpoint;
    }

    bool operator!=(const CInputCoin& rhs) const {
        return outpoint != rhs.outpoint;
    }

    bool operator==(const CInputCoin& rhs) const {
        return outpoint == rhs.outpoint;
    }
};

class COutput
{
public:
    const CWalletTx *tx;
    int i;
    int nDepth;

    /** Whether we have the private keys to spend this output */
    bool fSpendable;

    /** Whether we know how to spend this output, ignoring the lack of keys */
    bool fSolvable;

    /**
     * Whether this output is considered safe to spend. Unconfirmed transactions
     * from outside keys and unconfirmed replacement transactions are considered
     * unsafe and will not be used to fund new spending transactions.
     */
    bool fSafe;

    COutput(const CWalletTx *txIn, int iIn, int nDepthIn, bool fSpendableIn, bool fSolvableIn, bool fSafeIn)
    {
        tx = txIn; i = iIn; nDepth = nDepthIn; fSpendable = fSpendableIn; fSolvable = fSolvableIn; fSafe = fSafeIn;
    }

    std::string ToString() const;
};




/** Private key that includes an expiration date in case it never gets used. */
class CWalletKey
{
public:
    CPrivKey vchPrivKey;
    int64_t nTimeCreated;
    int64_t nTimeExpires;
    std::string strComment;
    //! todo: add something to note what created it (user, getnewaddress, change)
    //!   maybe should have a map<string, string> property map

    explicit CWalletKey(int64_t nExpires=0);

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        int nVersion = s.GetVersion();
        if (!(s.GetType() & SER_GETHASH))
            READWRITE(nVersion);
        READWRITE(vchPrivKey);
        READWRITE(nTimeCreated);
        READWRITE(nTimeExpires);
        READWRITE(LIMITED_STRING(strComment, 65536));
    }
};

/** Extended Public Key Set for ML-DSA-44 watch-only wallets (NIP-022 §4).
 *  Contains N pre-generated pubkeys with a Merkle root for integrity verification. */
struct CXpqpub {
    uint32_t version{1};
    uint8_t  depth{0};
    uint8_t  fingerprint[4]{};
    uint32_t chain{0};
    uint32_t offset{0};
    uint32_t count{0};
    uint256  merkle_root;
    std::vector<CPubKey> pubkeys;   // count × 1313 bytes each

    bool IsValid() const { return count > 0 && pubkeys.size() == count && !merkle_root.IsNull(); }

    /** Serialize to binary format: 53-byte header + count×1313 bytes pubkeys */
    std::vector<unsigned char> Serialize() const;

    /** Deserialize from binary format */
    bool Deserialize(const std::vector<unsigned char>& data);

    /** Verify that pubkey at position i belongs to this set */
    bool VerifyPubKey(uint32_t i, const CPubKey& pk) const;
};

/**
 * Internal transfers.
 * Database key is acentry<account><counter>.
 */
class CAccountingEntry
{
public:
    std::string strAccount;
    CAmount nCreditDebit;
    int64_t nTime;
    std::string strOtherAccount;
    std::string strComment;
    mapValue_t mapValue;
    int64_t nOrderPos; //!< position in ordered transaction list
    uint64_t nEntryNo;

    CAccountingEntry()
    {
        SetNull();
    }

    void SetNull()
    {
        nCreditDebit = 0;
        nTime = 0;
        strAccount.clear();
        strOtherAccount.clear();
        strComment.clear();
        nOrderPos = -1;
        nEntryNo = 0;
    }

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        int nVersion = s.GetVersion();
        if (!(s.GetType() & SER_GETHASH))
            READWRITE(nVersion);
        //! Note: strAccount is serialized as part of the key, not here.
        READWRITE(nCreditDebit);
        READWRITE(nTime);
        READWRITE(LIMITED_STRING(strOtherAccount, 65536));

        if (!ser_action.ForRead())
        {
            WriteOrderPos(nOrderPos, mapValue);

            if (!(mapValue.empty() && _ssExtra.empty()))
            {
                CDataStream ss(s.GetType(), s.GetVersion());
                ss.insert(ss.begin(), '\0');
                ss << mapValue;
                ss.insert(ss.end(), _ssExtra.begin(), _ssExtra.end());
                strComment.append(ss.str());
            }
        }

        READWRITE(LIMITED_STRING(strComment, 65536));

        size_t nSepPos = strComment.find("\0", 0, 1);
        if (ser_action.ForRead())
        {
            mapValue.clear();
            if (std::string::npos != nSepPos)
            {
                CDataStream ss(std::vector<char>(strComment.begin() + nSepPos + 1, strComment.end()), s.GetType(), s.GetVersion());
                ss >> mapValue;
                _ssExtra = std::vector<char>(ss.begin(), ss.end());
            }
            ReadOrderPos(nOrderPos, mapValue);
        }
        if (std::string::npos != nSepPos)
            strComment.erase(nSepPos);

        mapValue.erase("n");
    }

private:
    std::vector<char> _ssExtra;
};


/** 
 * A CWallet is an extension of a keystore, which also maintains a set of transactions and balances,
 * and provides the ability to create new transactions.
 */
class CWallet final : public CCryptoKeyStore, public CValidationInterface
{
private:
    static std::atomic<bool> fFlushScheduled;
    std::atomic<bool> fAbortRescan;
    std::atomic<bool> fScanningWallet;

    /**
     * Select a set of coins such that nValueRet >= nTargetValue and at least
     * all coins from coinControl are selected; Never select unconfirmed coins
     * if they are not ours. Received silent payments are not combined with
     * each other or with other coins automatically (see
     * SilentPaymentSelectionGroups); when only combining them would cover the
     * target, `fMixNeeded` is set.
     */
    bool SelectCoins(const std::vector<COutput>& vAvailableCoins, const CAmount& nTargetValue, std::set<CInputCoin>& setCoinsRet, CAmount& nValueRet, const CCoinControl *coinControl = nullptr, bool* fMixNeeded = nullptr) const;

    bool SelectAssets(const std::map<std::string, std::vector<COutput> >& mapAvailableAssets, const std::map<std::string, CAmount>& mapAssetTargetValue, std::set<CInputCoin>& setCoinsRet, std::map<std::string, CAmount>& nValueRet) const;

    CWalletDB *pwalletdbEncryption;

    //! the current wallet version: clients below this version are not able to load the wallet
    int nWalletVersion;

    //! the maximum wallet format version: memory-only variable that specifies to what version this wallet may be upgraded
    int nWalletMaxVersion;

    int64_t nNextResend;
    int64_t nLastResend;
    bool fBroadcastTransactions;

    /**
     * Used to keep track of spent outpoints, and
     * detect and report conflicts (double-spends or
     * mutated transactions where the mutant gets mined).
     */
    typedef std::multimap<COutPoint, uint256> TxSpends;
    TxSpends mapTxSpends;
    void AddToSpends(const COutPoint& outpoint, const uint256& wtxid);
    void AddToSpends(const uint256& wtxid);

    /* Mark a transaction (and its in-wallet descendants) as conflicting with a particular block. */
    void MarkConflicted(const uint256& hashBlock, const uint256& hashTx);

    void SyncMetaData(std::pair<TxSpends::iterator, TxSpends::iterator>);

#if defined(ENABLE_SELDON) && defined(ENABLE_WALLET_SQLITE)
    bool SyncSQLiteDeposits(const CBlock& block, const CBlockIndex* index);
#endif

    /* Used by TransactionAddedToMemorypool/BlockConnected/Disconnected.
     * Should be called with pindexBlock and posInBlock if this is for a transaction that is included in a block. */
    void SyncTransaction(const CTransactionRef& tx, const CBlockIndex *pindex = nullptr, int posInBlock = 0);

    /* The work of BlockConnected and BlockDisconnected. */
    void SyncBlockConnected(const std::shared_ptr<const CBlock>& pblock, const CBlockIndex *pindex, const std::vector<CTransactionRef>& vtxConflicted);
    void SyncBlockDisconnected(const std::shared_ptr<const CBlock>& pblock);

    /* the HD chain data model (external chain counters) */
    CHDChain hdChain;

    /* Persisted "addresstype" record; 0 when absent (wallet files created
     * before the record existed: legacy or PQ, told apart by the HD chain). */
    uint8_t nStoredAddressType = 0;

    /* HD derive new child key (on internal or external chain) */
    void DeriveNewChildKey(CWalletDB &walletdb, CKeyMetadata& metadata, CKey& secret, bool internal = false);

    std::set<int64_t> setInternalKeyPool;
    std::set<int64_t> setExternalKeyPool;
    int64_t m_max_keypool_index;
    std::map<CKeyID, int64_t> m_pool_key_to_index;

    //! Keypool of the strict ECDSA branch (witness v3). Same semantics as the
    //! main keypool: keys are pre-derived while the wallet is unlocked so a
    //! locked wallet can still hand out receive and change addresses.
    std::set<int64_t> setStrictEcdsaInternalKeyPool;
    std::set<int64_t> setStrictEcdsaExternalKeyPool;
    int64_t m_max_strict_keypool_index;
    std::map<CKeyID, int64_t> m_strict_pool_key_to_index;

    //! NIP-047 Silent Payments state. The cursor is the last block whose
    //! eligible transactions were scanned (-1: nothing scanned yet). It only
    //! advances after the payments of that block are stored.
    int nSilentPaymentHeight = -1;
    uint256 hashSilentPaymentBlock;
    bool fSilentPaymentCursorLoaded = false;
    //! Public code cached while the seed was available, so a locked wallet
    //! can still show it.
    CPubKey silentPaymentScanPub;
    CPubKey silentPaymentSpendPub;
    //! Imported view-only identity (b_scan, B_spend); detects payments only.
    CKey silentPaymentViewScan;
    CPubKey silentPaymentViewSpend;
    //! Scripts of the received payments: never treated as change.
    std::set<CScript> setSilentPaymentScripts;
    //! Keys d_k of the received payments. They are stored in their own
    //! records ("spkey"/"spckey"), which clients without NIP-047 do not load,
    //! so those clients can neither show nor export them.
    std::set<CKeyID> setSilentPaymentKeys;
    //! Last scan failure (missing block or undo data); cleared on success.
    std::string strSilentPaymentError;
    //! Identity failure: the stored code does not match the seed (persisted,
    //! cleared only by an explicit repair) or the stored view key is invalid.
    //! While set, the code is never shown and nothing is scanned.
    std::string strSilentPaymentIdentityError;
    bool fSilentPaymentViewKeyCorrupt = false;
    //! The public code was checked against the seed in this session.
    bool fSilentPaymentCodeVerified = false;
    //! Account keys of the own identity while the wallet is unlocked (always
    //! for an unencrypted wallet, whose seed stays in memory anyway); cleared
    //! by Lock(). Secure memory only.
    std::unique_ptr<silentpayments::AccountKeys> silentPaymentKeyCache;
    //! Background catch-up queued on the scheduler (one at a time).
    std::atomic<bool> fSilentPaymentCatchUpQueued{false};
    CScheduler* silentPaymentScheduler = nullptr;

    bool GetSilentPaymentAccountKeys(silentpayments::AccountKeys& keys, std::string& error);
    bool DeriveSilentPaymentAccountKeys(silentpayments::AccountKeys& keys, std::string& error);
    bool SetSilentPaymentIdentityFailure(const std::string& reason);
    bool ScanSilentPaymentBlock(CWalletDB& walletdb, const CBlock& block, const CBlockIndex* pindex,
                                const silentpayments::AccountKeys& keys, const std::vector<unsigned char>& context,
                                bool addTransactions, bool addAll, int& found, bool& matched, std::string& error);
    bool RegisterSilentPayment(CWalletDB& walletdb, const COutPoint& outpoint, silentpayments::Match& match,
                               const silentpayments::AccountKeys& keys, const CBlockIndex* pindex, bool& isNew);
    bool WriteSilentPaymentCursor(CWalletDB& walletdb, const CBlockIndex* pindex);
    bool UnconfirmSilentPayments(CWalletDB& walletdb, int aboveHeight, const uint256* blockHash, std::string& error);
    void ScanSilentPaymentsInMempoolTx(const CTransactionRef& ptx);
    void SilentPaymentsBlockDisconnected(const uint256& blockHash);

    int64_t nTimeFirstKey;

    /**
     * Private version of AddWatchOnly method which does not accept a
     * timestamp, and which will reset the wallet's nTimeFirstKey value to 1 if
     * the watch key did not previously have a timestamp associated with it.
     * Because this is an inherited virtual method, it is accessible despite
     * being marked private, but it is marked private anyway to encourage use
     * of the other AddWatchOnly which accepts a timestamp and sets
     * nTimeFirstKey more intelligently for more efficient rescans.
     */
    bool AddWatchOnly(const CScript& dest) override;

#ifdef ENABLE_SELDON
    std::shared_ptr<CWalletDBWrapper> dbw;
#else
    std::unique_ptr<CWalletDBWrapper> dbw;
#endif

public:
    /*
     * Main wallet lock.
     * This lock protects all the fields added by CWallet.
     */
    mutable CCriticalSection cs_wallet;

#ifdef ENABLE_SELDON
    // On first reuse check every saved receipt page. Subsequent scans
    // rotate through the directory. Protected by cs_wallet.
    uint32_t seldonNextReceipt{UINT32_MAX};
#endif
    /** Get database handle used by this wallet. Ideally this function would
     * not be necessary.
     */
    CWalletDBWrapper& GetDBHandle()
    {
        return *dbw;
    }

    /** Get a name for this wallet for logging/debugging purposes.
     */
    std::string GetName() const
    {
        if (dbw) {
            return dbw->GetName();
        } else {
            return "dummy";
        }
    }

    void LoadKeyPool(int64_t nIndex, const CKeyPool &keypool);
    void LoadStrictEcdsaKeyPool(int64_t nIndex, const CKeyPool &keypool);

    // Map from Key ID (for regular keys) or Script ID (for watch-only keys) to
    // key metadata.
    std::map<CTxDestination, CKeyMetadata> mapKeyMetadata;

    typedef std::map<unsigned int, CMasterKey> MasterKeyMap;
    MasterKeyMap mapMasterKeys;
    unsigned int nMasterKeyMaxID;

    // Create wallet with dummy database handle
    CWallet(): hdChain(this), dbw(new CWalletDBWrapper())
    {
        SetNull();
    }

    // Create wallet with passed-in database handle
    explicit CWallet(std::unique_ptr<CWalletDBWrapper> dbw_in) : hdChain(this), dbw(std::move(dbw_in))
    {
        SetNull();
    }

    ~CWallet()
    {
        delete pwalletdbEncryption;
        pwalletdbEncryption = nullptr;
    }

    void SetNull()
    {
        nWalletVersion = FEATURE_BASE;
        nWalletMaxVersion = FEATURE_BASE;
        nMasterKeyMaxID = 0;
        pwalletdbEncryption = nullptr;
        nOrderPosNext = 0;
        nAccountingEntryNumber = 0;
        nNextResend = 0;
        nLastResend = 0;
        m_max_keypool_index = 0;
        m_max_strict_keypool_index = 0;
        nTimeFirstKey = 0;
        fBroadcastTransactions = false;
        nRelockTime = 0;
        fAbortRescan = false;
        fScanningWallet = false;
    }

    std::map<uint256, CWalletTx> mapWallet;
    std::list<CAccountingEntry> laccentries;

    typedef std::pair<CWalletTx*, CAccountingEntry*> TxPair;
    typedef std::multimap<int64_t, TxPair > TxItems;
    TxItems wtxOrdered;

    int64_t nOrderPosNext;
    uint64_t nAccountingEntryNumber;

    std::map<CTxDestination, CAddressBookData> mapAddressBook;

    std::set<COutPoint> setLockedCoins;

    const CWalletTx* GetWalletTx(const uint256& hash) const;

    //! check whether we are allowed to upgrade (or already support) to the named feature
    bool CanSupportFeature(enum WalletFeature wf) const { AssertLockHeld(cs_wallet); return nWalletMaxVersion >= wf; }

    /**
     * populate vCoins with vector of available COutputs, and populates vAssetCoins in fWithAssets is set to true.
     */
    void AvailableCoinsAll(std::vector<COutput>& vCoins, std::map<std::string, std::vector<COutput> >& mapAssetCoins,
                            bool fGetXNA = true, bool fOnlyAssets = false,
                            bool fOnlySafe = true, const CCoinControl *coinControl = nullptr,
                            const CAmount& nMinimumAmount = 1, const CAmount& nMaximumAmount = MAX_MONEY,
                            const CAmount& nMinimumSumAmount = MAX_MONEY, const uint64_t& nMaximumCount = 0,
                            const int& nMinDepth = 0, const int& nMaxDepth = 9999999) const;

    /**
     * Helper function that calls AvailableCoinsAll, used for transfering assets
     */
    void AvailableAssets(std::map<std::string, std::vector<COutput> > &mapAssetCoins, bool fOnlySafe = true,
                         const CCoinControl *coinControl = nullptr, const CAmount &nMinimumAmount = 1,
                         const CAmount &nMaximumAmount = MAX_MONEY, const CAmount &nMinimumSumAmount = MAX_MONEY,
                         const uint64_t &nMaximumCount = 0, const int &nMinDepth = 0, const int &nMaxDepth = 9999999) const;

    /**
     * Helper function that calls AvailableCoinsAll, used to receive all coins, Assets and XNA
     */
    void AvailableCoinsWithAssets(std::vector<COutput> &vCoins, std::map<std::string, std::vector<COutput> > &mapAssetCoins,
                                  bool fOnlySafe = true, const CCoinControl *coinControl = nullptr, const CAmount &nMinimumAmount = 1,
                                  const CAmount &nMaximumAmount = MAX_MONEY, const CAmount &nMinimumSumAmount = MAX_MONEY,
                                  const uint64_t &nMaximumCount = 0, const int &nMinDepth = 0, const int &nMaxDepth = 9999999) const;
    /**
     * populate vCoins with vector of available COutputs.
     */
    void AvailableCoins(std::vector<COutput>& vCoins, bool fOnlySafe=true, const CCoinControl *coinControl = nullptr,
                        const CAmount& nMinimumAmount = 1, const CAmount& nMaximumAmount = MAX_MONEY,
                        const CAmount& nMinimumSumAmount = MAX_MONEY, const uint64_t& nMaximumCount = 0,
                        const int& nMinDepth = 0, const int& nMaxDepth = 9999999) const;

    /**
     * Return list of available coins and locked coins grouped by non-change output address.
     */
    std::map<CTxDestination, std::vector<COutput>> ListCoins() const;

    /**
     * Return list of available assets and locked assets grouped by non-change output address.
     */
    std::map<CTxDestination, std::vector<COutput>> ListAssets() const;


    /**
     * Find non-change parent output.
     */
    const CTxOut& FindNonChangeParentOutput(const CTransaction& tx, int output) const;

    /**
     * Shuffle and select coins until nTargetValue is reached while avoiding
     * small change; This method is stochastic for some inputs and upon
     * completion the coin set and corresponding actual target value is
     * assembled
     */
    bool SelectCoinsMinConf(const CAmount& nTargetValue, int nConfMine, int nConfTheirs, uint64_t nMaxAncestors, std::vector<COutput> vCoins, std::set<CInputCoin>& setCoinsRet, CAmount& nValueRet) const;
    bool SelectAssetsMinConf(const CAmount& nTargetValue, const int nConfMine, const int nConfTheirs, const uint64_t nMaxAncestors, const std::string& strAssetName, std::vector<COutput> vCoins, std::set<CInputCoin>& setCoinsRet, CAmount& nValueRet) const;

    bool IsSpent(const uint256& hash, unsigned int n) const;

    bool IsLockedCoin(uint256 hash, unsigned int n) const;
    void LockCoin(const COutPoint& output);
    void UnlockCoin(const COutPoint& output);
    void UnlockAllCoins();
    void ListLockedCoins(std::vector<COutPoint>& vOutpts) const;

    /*
     * Rescan abort properties
     */
    void AbortRescan() { fAbortRescan = true; }
    bool IsAbortingRescan() { return fAbortRescan; }
    bool IsScanning() { return fScanningWallet; }

    /**
     * keystore implementation
     * Generate a new key
     */
    CPubKey GenerateNewKey(CWalletDB& walletdb, bool internal = false);

    //! Generate a new ML-DSA-44 post-quantum key and add it to the wallet.
    CPubKey GenerateNewKeyPQ(CWalletDB& walletdb, bool internal);

    //! Return the master CExtKeyPQ derived from the current HD seed (NIP-022).
    CExtKeyPQ GetMasterExtKeyPQ() const;

    //! Generate a CXpqpub batch of N pubkeys from account key at the given chain/offset.
    CXpqpub GenerateXpqpub(uint32_t chain, uint32_t count, uint32_t offset = 0);
    //! Adds a key to the store, and saves it to disk.
    bool AddKeyPubKey(const CKey& key, const CPubKey &pubkey) override;
    bool AddKeyPubKeyWithDB(CWalletDB &walletdb,const CKey& key, const CPubKey &pubkey);
    //! Adds a key to the store, without saving it to disk (used by LoadWallet)
    bool LoadKey(const CKey& key, const CPubKey &pubkey) { return CCryptoKeyStore::AddKeyPubKey(key, pubkey); }
    //! Load metadata (used by LoadWallet)
    bool LoadKeyMetadata(const CTxDestination& pubKey, const CKeyMetadata &metadata);

    bool LoadMinVersion(int nVersion) { AssertLockHeld(cs_wallet); nWalletVersion = nVersion; nWalletMaxVersion = std::max(nWalletMaxVersion, nVersion); return true; }
    void UpdateTimeFirstKey(int64_t nCreateTime);

    //! Adds an encrypted key to the store, and saves it to disk.
    bool AddCryptedKey(const CPubKey &vchPubKey, const std::vector<unsigned char> &vchCryptedSecret) override;
    //! Adds an encrypted key to the store, without saving it to disk (used by LoadWallet)
    bool LoadCryptedKey(const CPubKey &vchPubKey, const std::vector<unsigned char> &vchCryptedSecret);
    bool LoadCryptedWords(const uint256& hash, const std::vector<unsigned char> &vchCryptedWords);
    bool LoadCryptedPassphrase(const std::vector<unsigned char> &vchCryptedPassphrase);
    bool LoadCryptedVchSeed(const std::vector<unsigned char> &vchCryptedVchSeed);
    bool LoadWords(const uint256& hash, const std::vector<unsigned char> &vchWords);
    void GetBip39Data(uint256& hash, SecureVector& vchWords, SecureVector& vchPassphrase, SecureVector& vchSeed);
    bool LoadPassphrase(const std::vector<unsigned char> &vchPassphrase);
    bool LoadVchSeed(const std::vector<unsigned char> &vchSeed);
    bool AddCScript(const CScript& redeemScript) override;
    bool LoadCScript(const CScript& redeemScript);
    bool AddAuthScriptSpendData(const uint256& commitment, const AuthScriptSpendData& spendData) override;
    bool LoadAuthScriptSpendData(const uint256& commitment, const AuthScriptSpendData& spendData);
    bool AddAuthScriptSpendData(uint8_t witnessVersion, const uint256& commitment, const AuthScriptSpendData& spendData) override;
    bool LoadAuthScriptSpendData(uint8_t witnessVersion, const uint256& commitment, const AuthScriptSpendData& spendData);

    //! Adds a destination data tuple to the store, and saves it to disk
    bool AddDestData(const CTxDestination &dest, const std::string &key, const std::string &value);
    //! Erases a destination data tuple in the store and on disk
    bool EraseDestData(const CTxDestination &dest, const std::string &key);
    //! Adds a destination data tuple to the store, without saving it to disk
    bool LoadDestData(const CTxDestination &dest, const std::string &key, const std::string &value);
    //! Look up a destination data tuple in the store, return true if found false otherwise
    bool GetDestData(const CTxDestination &dest, const std::string &key, std::string *value) const;
    //! Get all destination values matching a prefix.
    std::vector<std::string> GetDestValues(const std::string& prefix) const;

    //! Adds a watch-only address to the store, and saves it to disk.
    bool AddWatchOnly(const CScript& dest, int64_t nCreateTime);
    bool RemoveWatchOnly(const CScript &dest) override;
    //! Adds a watch-only address to the store, without saving it to disk (used by LoadWallet)
    bool LoadWatchOnly(const CScript &dest);

    //! Holds a timestamp at which point the wallet is scheduled (externally) to be relocked. Caller must arrange for actual relocking to occur via Lock().
    int64_t nRelockTime;

    bool Lock() override;
    bool Unlock(const SecureString& strWalletPassphrase);
    bool ChangeWalletPassphrase(const SecureString& strOldWalletPassphrase, const SecureString& strNewWalletPassphrase);
    bool EncryptWallet(const SecureString& strWalletPassphrase);

    void GetKeyBirthTimes(std::map<CTxDestination, int64_t> &mapKeyBirth) const;
    unsigned int ComputeTimeSmart(const CWalletTx& wtx) const;

    /** 
     * Increment the next transaction order id
     * @return next transaction order id
     */
    int64_t IncOrderPosNext(CWalletDB *pwalletdb = nullptr);
    DBErrors ReorderTransactions();
    bool AccountMove(std::string strFrom, std::string strTo, CAmount nAmount, std::string strComment = "");
    bool GetAccountPubkey(CPubKey &pubKey, std::string strAccount, bool bForceNew = false);

    void MarkDirty();
    bool AddToWallet(const CWalletTx& wtxIn, bool fFlushOnClose=true);
    bool LoadToWallet(const CWalletTx& wtxIn);
    void TransactionAddedToMempool(const CTransactionRef& tx) override;
    void BlockConnected(const std::shared_ptr<const CBlock>& pblock, const CBlockIndex *pindex, const std::vector<CTransactionRef>& vtxConflicted) override;
    void BlockDisconnected(const std::shared_ptr<const CBlock>& pblock) override;
    bool AddToWalletIfInvolvingMe(const CTransactionRef& tx, const CBlockIndex* pIndex, int posInBlock, bool fUpdate);
    int64_t RescanFromTime(int64_t startTime, bool update);
    CBlockIndex* ScanForWalletTransactions(CBlockIndex* pindexStart, CBlockIndex* pindexStop, bool fUpdate = false, bool startup = false);
    void ReacceptWalletTransactions();
    void ResendWalletTransactions(int64_t nBestBlockTime, CConnman* connman) override;
    // ResendWalletTransactionsBefore may only be called if fBroadcastTransactions!
    std::vector<uint256> ResendWalletTransactionsBefore(int64_t nTime, CConnman* connman);
    CAmount GetBalance() const;
    CAmount GetUnconfirmedBalance() const;
    CAmount GetImmatureBalance() const;
#ifdef ENABLE_SELDON
    bool UnwatchedDeposit(const seldon_wallet::HistoryRef& ref) const;
#endif
    CAmount GetWatchOnlyBalance() const;
    CAmount GetUnconfirmedWatchOnlyBalance() const;
    CAmount GetImmatureWatchOnlyBalance() const;
    CAmount GetLegacyBalance(const isminefilter& filter, int minDepth, const std::string* account) const;
    CAmount GetAvailableBalance(const CCoinControl* coinControl = nullptr) const;

    /**
     * Insert additional inputs into the transaction by
     * calling CreateTransaction();
     */
    bool FundTransaction(CMutableTransaction& tx, CAmount& nFeeRet, int& nChangePosInOut, std::string& strFailReason, bool lockUnspents, const std::set<int>& setSubtractFeeFromOutputs, CCoinControl);
    bool SignTransaction(CMutableTransaction& tx);

    /** XNA START */
    // NIP-040: every asset-constructing path receives the AssetMarker resolved
    // ONCE by the top-level caller (assets.cpp helpers), so a block arriving
    // mid-construction can never mix rvn*/xna* outputs in one transaction.
    bool CreateTransactionWithAssets(const std::vector<CRecipient>& vecSend, CWalletTx& wtxNew, CReserveKey& reservekey, CAmount& nFeeRet, int& nChangePosInOut,
                                   std::string& strFailReason, const CCoinControl& coin_control, const std::vector<CNewAsset> assets, const CTxDestination destination, const AssetType& assetType, AssetMarker assetMarker, bool sign = true);

    bool CreateTransactionWithTransferAsset(const std::vector<CRecipient>& vecSend, CWalletTx& wtxNew, CReserveKey& reservekey, CAmount& nFeeRet, int& nChangePosInOut,
                                                     std::string& strFailReason, const CCoinControl& coin_control, AssetMarker assetMarker, bool sign = true);

    bool CreateTransactionWithReissueAsset(const std::vector<CRecipient>& vecSend, CWalletTx& wtxNew, CReserveKey& reservekey, CAmount& nFeeRet, int& nChangePosInOut,
                                                    std::string& strFailReason, const CCoinControl& coin_control, const CReissueAsset& reissueAsset, const CTxDestination destination, AssetMarker assetMarker, bool sign = true);

    bool CreateTransaction(const std::vector<CRecipient>& vecSend, CWalletTx& wtxNew, CReserveKey& reservekey, CAmount& nFeeRet, int& nChangePosInOut,
                           std::string& strFailReason, const CCoinControl& coin_control, bool sign = true);

    /**
     * Create a new transaction paying the recipients with a set of coins
     * selected by SelectCoins(); Also create the change output, when needed
     * @note passing nChangePosInOut as -1 will result in setting a random position
     */
    bool CreateTransactionAll(const std::vector<CRecipient>& vecSend, CWalletTx& wtxNew, CReserveKey& reservekey, CAmount& nFeeRet, int& nChangePosInOut,
                           std::string& strFailReason, const CCoinControl& coin_control, bool fNewAsset, const CNewAsset& asset, const CTxDestination dest, bool fTransferAsset, bool fReissueAsset, const CReissueAsset& reissueAsset, const AssetType& assetType, AssetMarker assetMarker, bool sign = true);

    bool CreateTransactionAll(const std::vector<CRecipient>& vecSend, CWalletTx& wtxNew, CReserveKey& reservekey, CAmount& nFeeRet,
                              int& nChangePosInOut, std::string& strFailReason, const CCoinControl& coin_control, bool fNewAsset, const std::vector<CNewAsset> assets, const CTxDestination destination, bool fTransferAsset, bool fReissueAsset, const CReissueAsset& reissueAsset, const AssetType& assetType, AssetMarker assetMarker, bool sign);

    bool CreateNewChangeAddress(CReserveKey& reservekey, CTxDestination& dest, std::string& strFailReason);
    /** Strict AuthScript destination: witness v2 for a PQ key, witness v3 for a
     *  compressed secp256k1 key. Persists the (version, commitment) spend data. */
    bool GetStrictAuthScriptDestination(const CPubKey& pubKey, CTxDestination& dest, bool persist = true);
    /** Make the wallet recognise (and able to spend) the strict destination of
     *  a key it holds: witness v2 for a PQ key, v3 for a compressed secp256k1
     *  key. No-op when the strict families are not active on this chain or the
     *  destination is already registered. Holding a key is not enough: IsMine
     *  needs the versioned spend data. */
    bool RegisterStrictAuthScriptForKey(const CPubKey& pubKey);
    /** Register the strict v2 destination of every PQ key already in the wallet. */
    void BackfillStrictAuthScriptSpendData();
    /** Derive a new compressed secp256k1 key on the strict ECDSA branch
     *  m/84'/coin_type'/0'/{0,1}/index (own counters, independent of the
     *  legacy BIP44 branch) and register its witness v3 destination. */
    CPubKey GenerateNewStrictEcdsaKey(CWalletDB& walletdb, bool internal);
    /** Address type selector: "legacy", "pq" (strict witness v2) or "ecdsa"
     *  (strict witness v3). Returns false and fills error when the wallet
     *  cannot produce that family. */
    bool GetNewDestinationOfType(const std::string& addressType, bool internal, CTxDestination& dest, std::string& error, CPubKey* pPubKey = nullptr);
    /** New destination of the wallet's own family (GetAddressType()). */
    bool GetNewDestination(bool internal, CTxDestination& dest, std::string& error);
    /** Whether outputs of that family may be created for the next block
     *  (change, mining, immediate asset destinations; the strict families
     *  need AuthScript and strict activation); fills error otherwise. Legacy
     *  is always active. Handing out addresses does not depend on it. */
    static bool IsAddressTypeActive(const std::string& addressType, std::string& error);
    /** The receive destination a key of this wallet stands for: strict v2 for
     *  a PQ key, strict v3 in a strict ECDSA wallet, Legacy otherwise. */
    bool GetDestinationForOwnKey(const CPubKey& pubKey, CTxDestination& dest);
    /** Change script for an input family (see ChangeFamily in wallet.cpp):
     *  legacy, generic AuthScript v1, strict PQ (witness v2) or strict ECDSA
     *  (witness v3). Change always returns to the family it was spent from;
     *  a family this wallet cannot produce falls back to the wallet default. */
    bool GetChangeScriptForFamily(int family, CReserveKey& reservekey, CScript& scriptRet, std::string& strFailReason);

    /** NIP-047 Silent Payments (see wallet/silentpayments.h). A strict ECDSA
     *  BIP44 wallet owns one identity derived from its seed; any other
     *  unencrypted wallet may import a view-only identity instead. */
    std::map<COutPoint, silentpayments::PaymentRecord> mapSilentPayments;
    void LoadSilentPayment(const COutPoint& outpoint, const silentpayments::PaymentRecord& record);
    void LoadSilentPaymentCursor(int height, const uint256& blockHash);
    void LoadSilentPaymentCode(const CPubKey& scanKey, const CPubKey& spendKey);
    bool LoadSilentPaymentViewKey(const std::vector<unsigned char>& scanSecret, const CPubKey& spendKey);
    void LoadSilentPaymentIdentityFailure(const std::string& reason) { strSilentPaymentIdentityError = reason; }
    bool LoadSilentPaymentKey(const CKey& key, const CPubKey& pubkey, const CKeyMetadata& meta);
    bool LoadSilentPaymentCryptedKey(const CPubKey& pubkey, const std::vector<unsigned char>& cryptedSecret, const CKeyMetadata& meta);
    bool IsSilentPaymentKey(const CKeyID& keyID) const;
    bool IsSilentPaymentCoin(const COutPoint& outpoint) const;
    //! Unspent received payments, split as GetBalance (trusted) and
    //! GetUnconfirmedBalance (in the mempool) split them, and how many they
    //! are (`unspent`, one coin each); they are watch-only in a view-only
    //! wallet (`watchOnly`). False if the wallet has no records.
    bool GetSilentPaymentBalance(CAmount& available, CAmount& pending, bool& watchOnly, int* unspent = nullptr) const;
    //! Groups (indexes into `coins`) that automatic coin selection tries one
    //! after another. Spending coins together links them on chain, so other
    //! coins form one group and each received silent payment a group of its
    //! own (smallest first). A preset payment is not completed with anything
    //! and preset ordinary coins only with ordinary ones. -mixsilentpayments
    //! adds all coins together as a last group.
    std::vector<std::vector<size_t>> SilentPaymentSelectionGroups(const std::vector<COutPoint>& coins,
                                                                  const std::vector<COutPoint>& preset) const;
    //! Error shown when only combining both kinds of coins covers an amount.
    static std::string SilentPaymentMixRefusal();
    bool HasSilentPaymentIdentity() const;
    bool IsSilentPaymentViewOnly() const { return silentPaymentViewSpend.IsValid() || fSilentPaymentViewKeyCorrupt; }
    bool HasSilentPaymentViewKey() const { return IsSilentPaymentViewOnly(); }
    bool IsSilentPaymentScript(const CScript& script) const;
    //! Public payment code; derived (and cached) while the seed is available.
    //! Fails while the identity is in error, and until the code was checked
    //! against the seed in this session: an encrypted wallet needs one unlock
    //! first (047c D8). `verified` is then always true.
    bool GetSilentPaymentCode(silentpayments::PaymentCode& code, std::string& error, bool* verified = nullptr);
    std::string GetSilentPaymentIdentityError() const;
    //! Explicit repair after an identity failure: the seed is authoritative;
    //! rewrites the code from it. Needs the unlocked own identity.
    bool RepairSilentPaymentIdentity(silentpayments::PaymentCode& previous, silentpayments::PaymentCode& code, std::string& error);
    //! Whether scanning waits for an unlock (own identity of a locked wallet).
    bool SilentPaymentsPaused() const;
    int GetSilentPaymentCursor(uint256* blockHash = nullptr) const;
    std::string GetSilentPaymentError() const { return strSilentPaymentError; }
    //! State of a received payment: pending, unconfirmed, confirmed, spent,
    //! conflicted, abandoned, other_chain (its block is not known here) or
    //! unknown (its transaction is not in the wallet).
    std::string GetSilentPaymentStatus(const COutPoint& outpoint, const silentpayments::PaymentRecord& record, int& depth) const;
    //! Startup: set the cursor of a new wallet (restores scan from the start)
    //! and catch up to the tip when the keys are available.
    void InitSilentPayments(bool fFirstRun, bool fRestore);
    //! Scan forward from the cursor to `target` along its branch, rewinding
    //! first when the cursor left that branch. `block` may hold the target
    //! block (live notification). Stops without advancing past a block whose
    //! data or undo data cannot be read.
    bool SyncSilentPayments(const CBlockIndex* target, const CBlock* block = nullptr, int* found = nullptr);
    //! Live notification: scans a short gap inline; a long one is left to
    //! the background catch-up so validation is not held up.
    void SyncSilentPaymentsOnBlock(const CBlockIndex* pindex, const CBlock* block);
    //! Catch up to the active tip in chunks of `chunkBlocks`, taking and
    //! releasing cs_main/cs_wallet per chunk, then scan the mempool. Call it
    //! without those locks held so the node keeps working meanwhile.
    bool ResumeSilentPayments(int* found = nullptr, int chunkBlocks = 500);
    //! Queue ResumeSilentPayments on the scheduler (GUI unlock, long gaps);
    //! false when no scheduler is available yet.
    bool ScheduleSilentPaymentsResume();
    //! Move the cursor back to start_height - 1 and scan again to the tip.
    //! Same locking rule as ResumeSilentPayments.
    bool RescanSilentPayments(int startHeight, int& found, std::string& error, int chunkBlocks = 500);
    bool ImportSilentPaymentViewKey(const CKey& scanKey, const CPubKey& spendKey, std::string& error);
    bool GetSilentPaymentViewKey(CKey& scanKey, CPubKey& spendKey, std::string& error);
    //! Pay payment codes from strict v3 inputs only, change to the internal
    //! strict ECDSA branch; the caller commits the result.
    //! paymentPositions[i] is the output index paying recipients[i].
    bool CreateSilentPaymentTransaction(const std::vector<silentpayments::Recipient>& recipients, CWalletTx& wtxNew,
                                        CReserveKey& reservekey, CAmount& nFeeRet, std::vector<unsigned int>& paymentPositions,
                                        std::string& error, const CCoinControl& coin_control);

    /** XNA END */

    bool CommitTransaction(CWalletTx& wtxNew, CReserveKey& reservekey, CConnman* connman, CValidationState& state);

    void ListAccountCreditDebit(const std::string& strAccount, std::list<CAccountingEntry>& entries);
    bool AddAccountingEntry(const CAccountingEntry&);
    bool AddAccountingEntry(const CAccountingEntry&, CWalletDB *pwalletdb);
    template <typename ContainerType>
    bool DummySignTx(CMutableTransaction &txNew, const ContainerType &coins) const;

    static CFeeRate minTxFee;
    static CFeeRate fallbackFee;
    static CFeeRate m_discard_rate;

    bool NewKeyPool();
    size_t KeypoolCountExternalKeys();
    bool TopUpKeyPool(unsigned int kpSize = 0);
    void ReserveKeyFromKeyPool(int64_t& nIndex, CKeyPool& keypool, bool fRequestedInternal);
    void KeepKey(int64_t nIndex);
    void ReturnKey(int64_t nIndex, bool fInternal, const CPubKey& pubkey);
    bool GetKeyFromPool(CPubKey &key, bool internal = false);
    int64_t GetOldestKeyPoolTime();
    /**
     * Marks all keys in the keypool up to and including reserve_key as used.
     */
    void MarkReserveKeysAsUsed(int64_t keypool_id);

    /** Strict ECDSA (witness v3) keypool, mirroring the main keypool API. */
    bool TopUpStrictEcdsaKeyPool(unsigned int kpSize = 0);
    void ReserveStrictEcdsaKeyFromKeyPool(int64_t& nIndex, CKeyPool& keypool, bool fRequestedInternal);
    void KeepStrictEcdsaKey(int64_t nIndex);
    void ReturnStrictEcdsaKey(int64_t nIndex, bool fInternal, const CPubKey& pubkey);
    bool GetStrictEcdsaKeyFromPool(CPubKey& result, bool internal = false);
    void MarkStrictEcdsaReserveKeysAsUsed(int64_t keypool_id);
    size_t GetStrictEcdsaKeyPoolSize(bool internal);
    const std::map<CKeyID, int64_t>& GetAllReserveKeys() const { return m_pool_key_to_index; }
    //! Unused keys of the strict ECDSA (witness v3) keypool.
    const std::map<CKeyID, int64_t>& GetAllStrictReserveKeys() const { return m_strict_pool_key_to_index; }

    std::set< std::set<CTxDestination> > GetAddressGroupings();
    std::map<CTxDestination, CAmount> GetAddressBalances();

    std::set<CTxDestination> GetAccountAddresses(const std::string& strAccount) const;

    isminetype IsMine(const CTxIn& txin) const;
    /**
     * Returns amount of debit if the input matches the
     * filter, otherwise returns 0
     */
    // When requesting asset data, the caller holds cs_main for the creation height.
    CAmount GetDebit(const CTxIn& txin, const isminefilter& filter, CAssetOutputEntry* assetData = nullptr) const;
    isminetype IsMine(const CTxOut& txout) const;
    CAmount GetCredit(const CTxOut& txout, const isminefilter& filter) const;
    bool IsChange(const CTxOut& txout) const;
    CAmount GetChange(const CTxOut& txout) const;
    bool IsMine(const CTransaction& tx) const;
    /** should probably be renamed to IsRelevantToMe */
    bool IsFromMe(const CTransaction& tx) const;
    CAmount GetDebit(const CTransaction& tx, const isminefilter& filter) const;
    CAmount HasMyAssets(const CTransaction& tx) const;
    /** Returns whether all of the inputs match the filter */
    bool IsAllFromMe(const CTransaction& tx, const isminefilter& filter) const;
    CAmount GetCredit(const CTransaction& tx, const isminefilter& filter) const;
    CAmount GetChange(const CTransaction& tx) const;
    void SetBestChain(const CBlockLocator& loc) override;

    bool IsFirstRun();

    DBErrors LoadWallet(bool& fFirstRunRet, std::vector<uint256>* repair = nullptr);
    DBErrors ZapWalletTx(WalletRescanRows& vWtx);
    DBErrors ZapSelectTx(std::vector<uint256>& vHashIn, std::vector<uint256>& vHashOut);

    bool SetAddressBook(const CTxDestination& address, const std::string& strName, const std::string& purpose);

    bool DelAddressBook(const CTxDestination& address);

    const std::string& GetAccountName(const CScript& scriptPubKey) const;

    void GetScriptForMining(std::shared_ptr<CReserveScript> &script); // override;
    
    unsigned int GetKeyPoolSize()
    {
        AssertLockHeld(cs_wallet); // set{Ex,In}ternalKeyPool
        return setInternalKeyPool.size() + setExternalKeyPool.size();
    }

    //! signify that a particular wallet feature is now used. this may change nWalletVersion and nWalletMaxVersion if those are lower
    bool SetMinVersion(enum WalletFeature, CWalletDB* pwalletdbIn = nullptr, bool fExplicit = false);

    //! change which version we're allowed to upgrade to (note that this does not immediately imply upgrading to that format)
    bool SetMaxVersion(int nVersion);

    //! get the current wallet format (the oldest client version guaranteed to understand this wallet)
    int GetVersion() { LOCK(cs_wallet); return nWalletVersion; }

    //! Get wallet transactions that conflict with given transaction (spend same outputs)
    std::set<uint256> GetConflicts(const uint256& txid) const;

    //! Check if a given transaction has any of its outputs spent by another transaction in the wallet
    bool HasWalletSpend(const uint256& txid) const;

    //! Flush wallet (bitdb flush)
    void Flush(bool shutdown=false);

    void UpdateMyRestrictedAssets(std::string& address, std::string& asset_name,
                                  int type, uint32_t date);

    /** 
     * Address book entry changed.
     * @note called with lock cs_wallet held.
     */
    boost::signals2::signal<void (CWallet *wallet, const CTxDestination
            &address, const std::string &label, bool isMine,
            const std::string &purpose,
            ChangeType status)> NotifyAddressBookChanged;

    /** 
     * Wallet transaction added, removed or updated.
     * @note called with lock cs_wallet held.
     */
    boost::signals2::signal<void (CWallet *wallet, const uint256 &hashTx,
            ChangeType status)> NotifyTransactionChanged;

    /**
     * Wallets Restricted Asset Address data added or updated.
     * @note called with lock cs_wallet held.
     */
    boost::signals2::signal<void (CWallet *wallet, std::string& address, std::string& asset_name,
                                  int type, uint32_t date)> NotifyMyRestrictedAssetsChanged;

    /** Show progress e.g. for rescan */
    boost::signals2::signal<void (const std::string &title, int nProgress)> ShowProgress;

    /** Watch-only address added */
    boost::signals2::signal<void (bool fHaveWatchOnly)> NotifyWatchonlyChanged;

    /** Inquire whether this wallet broadcasts transactions. */
    bool GetBroadcastTransactions() const { return fBroadcastTransactions; }
    /** Set whether this wallet broadcasts transactions. */
    void SetBroadcastTransactions(bool broadcast) { fBroadcastTransactions = broadcast; }

    /** Return whether transaction can be abandoned */
    bool TransactionCanBeAbandoned(const uint256& hashTx) const;

    /* Mark a transaction (and it in-wallet descendants) as abandoned so its inputs may be respent. */
    bool AbandonTransaction(const uint256& hashTx);

    /** Mark a transaction as replaced by another transaction (e.g., BIP 125). */
    bool MarkReplaced(const uint256& originalHash, const uint256& newHash);

    /* Initializes the wallet, returns a new CWallet instance or a null pointer in case of an error */
    static CWallet* CreateWalletFromFile(const std::string walletFile);

    /**
     * Wallet post-init setup
     * Gives the wallet a chance to register repetitive tasks and complete post-init tasks
     */
    void postInitProcess(CScheduler& scheduler);

    bool BackupWallet(const std::string& strDest);

    /* Set the HD chain model (chain child index counters) */
    bool SetHDChain(const CHDChain& chain, bool memonly);
    const CHDChain& GetHDChain() const { return hdChain; }

    void UseBip44( bool b = true)    { hdChain.UseBip44(b);}

    /* Returns true if HD is enabled */
    bool IsHDEnabled() const;

    /* Returns true if HD is enabled with Bip44 */
    bool IsBip44Enabled() const;

    /* Returns true if this is a post-quantum (ML-DSA-44) wallet */
    bool IsPQEnabled() const;

    /* Enable/disable PQ mode on the HD chain */
    void UsePQ(bool b = true) { hdChain.UsePQ(b); }

    /* Address family of this wallet (see WalletAddressType). */
    WalletAddressType GetAddressType() const;
    /* Raw persisted "addresstype" value (0 when the record is absent). */
    uint8_t GetStoredAddressType() const { return nStoredAddressType; }
    void LoadAddressType(uint8_t nType) { nStoredAddressType = nType; }
    /* Persist the address family; only when the wallet file is created. */
    bool SetAddressType(WalletAddressType type);


    /* Generates a new HD seed (will not be activated) */
    CPubKey GenerateNewSeed();
    
    /* Derives a new HD seed (will not be activated) */
    CPubKey DeriveNewSeed(const CKey& key);
    
    /* Set the current HD seed (will reset the chain child index counters)
       Sets the seed's version based on the current wallet version (so the
       caller must ensure the current wallet version is correct before calling
       this function). */
    bool SetHDSeed(const CPubKey& key);
};

/** A key allocated from the key pool. */
class CReserveKey final : public CReserveScript
{
protected:
    CWallet* pwallet;
    int64_t nIndex;
    CPubKey vchPubKey;
    bool fInternal;
    //! Optional second reservation from the strict ECDSA (witness v3) keypool,
    //! used when the change must return to that family.
    int64_t nStrictIndex = -1;
    CPubKey vchStrictPubKey;
    bool fStrictInternal = false;
public:
    explicit CReserveKey(CWallet* pwalletIn)
    {
        nIndex = -1;
        pwallet = pwalletIn;
        fInternal = false;
        nStrictIndex = -1;
        fStrictInternal = false;
    }

    CReserveKey() = default;
    CReserveKey(const CReserveKey&) = delete;
    CReserveKey& operator=(const CReserveKey&) = delete;

    ~CReserveKey()
    {
        ReturnKey();
    }

    void ReturnKey();
    bool GetReservedKey(CPubKey &pubkey, bool internal = false);
    void KeepKey();
    bool GetReservedStrictEcdsaKey(CPubKey &pubkey, bool internal = false);
    //! Give back only one of the two reservations (the one the final change did not use).
    void ReturnDefaultKey();
    void ReturnStrictEcdsaKey();
    void KeepScript() override { KeepKey(); }
};


/** 
 * Account information.
 * Stored in wallet with key "acc"+string account name.
 */
class CAccount
{
public:
    CPubKey vchPubKey;

    CAccount()
    {
        SetNull();
    }

    void SetNull()
    {
        vchPubKey = CPubKey();
    }

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        int nVersion = s.GetVersion();
        if (!(s.GetType() & SER_GETHASH))
            READWRITE(nVersion);
        READWRITE(vchPubKey);
    }
};

// Helper for producing a bunch of max-sized signatures for fee estimation.
// ContainerType is meant to hold pair<CWalletTx *, int>, and be iterable
// so that each entry corresponds to each vIn, in order.
// Returns true if all inputs could be signed normally, false if any were padded out for sizing purposes.
template <typename ContainerType>
bool CWallet::DummySignTx(CMutableTransaction &txNew, const ContainerType &coins) const
{
    bool allSigned = true;

    // pad past max expected sig length (256)
    const std::string zeros = "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";
    const unsigned char* cstrZeros = (unsigned char*)zeros.c_str();

    // Fill in dummy signatures for fee calculation.
    int nIn = 0;
    for (const auto& coin : coins)
    {
        const CScript& scriptPubKey = coin.txout.scriptPubKey;
        SignatureData sigdata;

        if (!ProduceSignature(DummySignatureCreator(this), scriptPubKey, sigdata))
        {
            // just add dummy 256 bytes as sigdata if this fails (can't necessarily sign for all inputs)
            CScript dummyScript = CScript(cstrZeros, cstrZeros + 256);
            SignatureData dummyData = SignatureData(dummyScript);
            UpdateTransaction(txNew, nIn, dummyData);
            allSigned = false;
        } else {
            UpdateTransaction(txNew, nIn, sigdata);
        }

        nIn++;
    }
    return allSigned;
}

#endif // NEURAI_WALLET_WALLET_H
