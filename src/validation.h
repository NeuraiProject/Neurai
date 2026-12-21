// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2016 The Bitcoin Core developers
// Copyright (c) 2017-2021 The Neurai developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef NEURAI_VALIDATION_H
#define NEURAI_VALIDATION_H

#if defined(HAVE_CONFIG_H)
#include "config/neurai-config.h"
#endif

#include "amount.h"
#include <crypto/ethash/include/ethash/ethash.hpp>
#include "coins.h"
#include "fs.h"
#include "protocol.h" // For CMessageHeader::MessageStartChars
#include "policy/feerate.h"
#include "script/interpreter.h" // ChainContext (NIP-026)
#include "script/script_error.h"
#include "script/execution_status.h"
#include "script/verify_flags.h"
#include "sync.h"
#include "versionbits.h"
#include "spentindex.h"
#include "addressindex.h"
#include "timestampindex.h"

#include <algorithm>
#include <deque>
#include <exception>
#include <map>
#include <memory>
#include <set>
#include <stdint.h>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include <atomic>
#include <functional>
#include <assets/assets.h>
#include <assets/assetdb.h>
#include <assets/messages.h>
#include <assets/myassetsdb.h>
#include <assets/restricteddb.h>
#include <assets/assetsnapshotdb.h>
#include <assets/snapshotrequestdb.h>

class CBlockIndex;
class CBlockTreeDB;
class CChainParams;
class CCoinsViewDB;
class CInv;
class CConnman;
class CScriptCheck;
class CBlockPolicyEstimator;
class CTxMemPool;
class CValidationState;
class CTxUndo;
class CBlockUndo;
struct ChainTxData;

class CAssetsDB;
class CAssets;
class CSnapshotRequestDB;

struct PrecomputedTransactionData;
struct LockPoints;

/** Default for -whitelistrelay. */
static const bool DEFAULT_WHITELISTRELAY = true;
/** Default for -whitelistforcerelay. */
static const bool DEFAULT_WHITELISTFORCERELAY = true;
/** Default for -minrelaytxfee, minimum relay fee for transactions */
static const unsigned int DEFAULT_MIN_RELAY_TX_FEE = 1000000;
//! -maxtxfee default
static const CAmount DEFAULT_TRANSACTION_MAXFEE = 1000 * COIN;
//! Discourage users to set fees higher than this amount (in satoshis) per kB
static const CAmount HIGH_TX_FEE_PER_KB = 0.1 * COIN;
//! -maxtxfee will warn if called with a higher fee than this amount (in satoshis)
static const CAmount HIGH_MAX_TX_FEE = 100 * HIGH_TX_FEE_PER_KB;
/** Default for -limitancestorcount, max number of in-mempool ancestors */
static const unsigned int DEFAULT_ANCESTOR_LIMIT = 500;
/** Default for -limitancestorsize, maximum kilobytes of tx + all in-mempool ancestors */
static const unsigned int DEFAULT_ANCESTOR_SIZE_LIMIT = 750;
/** Default for -limitdescendantcount, max number of in-mempool descendants */
static const unsigned int DEFAULT_DESCENDANT_LIMIT = 500;
/** Default for -limitdescendantsize, maximum kilobytes of in-mempool descendants */
static const unsigned int DEFAULT_DESCENDANT_SIZE_LIMIT = 750;
/** Default for -mempoolexpiry, expiration time for mempool transactions in hours */
static const unsigned int DEFAULT_MEMPOOL_EXPIRY = 336;
/** Maximum kilobytes for transactions to store for processing during reorg */
static const unsigned int MAX_DISCONNECTED_TX_POOL_SIZE = 20000;
/** The maximum size of a blk?????.dat file (since 0.8) */
static const unsigned int MAX_BLOCKFILE_SIZE = 0x8000000; // 128 MiB
/** The pre-allocation chunk size for blk?????.dat files (since 0.8) */
static const unsigned int BLOCKFILE_CHUNK_SIZE = 0x1000000; // 16 MiB
/** The pre-allocation chunk size for rev?????.dat files (since 0.8) */
static const unsigned int UNDOFILE_CHUNK_SIZE = 0x100000; // 1 MiB

/** Maximum number of script-checking threads allowed */
static const int MAX_SCRIPTCHECK_THREADS = 16;
/** -par default (number of script-checking threads, 0 = auto) */
static const int DEFAULT_SCRIPTCHECK_THREADS = 0;
/** Number of blocks that can be requested at any given time from a single peer. */
static const int MAX_BLOCKS_IN_TRANSIT_PER_PEER = 16;
/** Timeout in seconds during which a peer must stall block download progress before being disconnected. */
static const unsigned int BLOCK_STALLING_TIMEOUT = 2;
/** Number of headers sent in one getheaders result. We rely on the assumption that if a peer sends
 *  less than this number, we reached its tip. Changing this value is a protocol upgrade. */
static const unsigned int MAX_HEADERS_RESULTS = 2000;
/** Maximum depth of blocks we're willing to serve as compact blocks to peers
 *  when requested. For older blocks, a regular BLOCK response will be sent. */
static const int MAX_CMPCTBLOCK_DEPTH = 5;
/** Maximum depth of blocks we're willing to respond to GETBLOCKTXN requests for. */
static const int MAX_BLOCKTXN_DEPTH = 10;
/** Blocks on each side of a unified fork activation height in which a
 *  transaction refused by the mempool does not punish its peer. */
static const int FORK_ACTIVATION_GRACE_BLOCKS = 10;
/** Size of the "block download window": how far ahead of our current height do we fetch?
 *  Larger windows tolerate larger download speed differences between peer, but increase the potential
 *  degree of disordering of blocks on disk (which make reindexing and pruning harder). We'll probably
 *  want to make this a per-peer adaptive value at some point. */
static const unsigned int BLOCK_DOWNLOAD_WINDOW = 1024;
/** Time to wait (in seconds) between writing blocks/block index to disk. */
static const unsigned int DATABASE_WRITE_INTERVAL = 60 * 60;
/** Time to wait (in seconds) between flushing chainstate to disk. */
static const unsigned int DATABASE_FLUSH_INTERVAL = 24 * 60 * 60;
/** Time to wait (in seconds) between flushing to database if in speedy sync interval */
static const unsigned int DATABASE_FLUSH_INTERVAL_SPEEDY = 60 * 10;
/** Maximum length of reject messages. */
static const unsigned int MAX_REJECT_MESSAGE_LENGTH = 111;
/** Average delay between local address broadcasts in seconds. */
static const unsigned int AVG_LOCAL_ADDRESS_BROADCAST_INTERVAL = 24 * 60 * 60;
/** Average delay between peer address broadcasts in seconds. */
static const unsigned int AVG_ADDRESS_BROADCAST_INTERVAL = 30;
/** Average delay between trickled inventory transmissions in seconds.
 *  Blocks and whitelisted receivers bypass this, outbound peers get half this delay. */
static const unsigned int INVENTORY_BROADCAST_INTERVAL = 5;
/** Maximum number of inventory items to send per transmission.
 *  Limits the impact of low-fee transaction floods. */
static const unsigned int INVENTORY_BROADCAST_MAX = 7 * INVENTORY_BROADCAST_INTERVAL;
/** Average delay between feefilter broadcasts in seconds. */
static const unsigned int AVG_FEEFILTER_BROADCAST_INTERVAL = 10 * 60;
/** Maximum feefilter broadcast delay after significant change. */
static const unsigned int MAX_FEEFILTER_CHANGE_DELAY = 5 * 60;
/** Block download timeout base, expressed in millionths of the block interval (i.e. 10 min) */ // TODO Should we change this for neurai, with 1 minutes block intervals?
static const int64_t BLOCK_DOWNLOAD_TIMEOUT_BASE = 1000000;
/** Additional block download timeout per parallel downloading peer (i.e. 5 min) */
static const int64_t BLOCK_DOWNLOAD_TIMEOUT_PER_PEER = 500000;

static const int64_t DEFAULT_MAX_TIP_AGE = 24 * 60 * 60;
/** Maximum age of our tip in seconds for us to be considered current for fee estimation */
static const int64_t MAX_FEE_ESTIMATION_TIP_AGE = 3 * 60 * 60;

/** Default for -permitbaremultisig */
static const bool DEFAULT_PERMIT_BAREMULTISIG = true;
static const bool DEFAULT_CHECKPOINTS_ENABLED = true;
static const bool DEFAULT_TXINDEX = false;
static const bool DEFAULT_ASSETINDEX = false;
static const bool DEFAULT_ADDRESSINDEX = false;
static const bool DEFAULT_TIMESTAMPINDEX = false;
static const bool DEFAULT_SPENTINDEX = false;
static const bool DEFAULT_PUBKEYINDEX = false;
static const bool DEFAULT_REWARDS_ENABLED = false;
/** Default for -dbmaxfilesize , in MB */
static const int64_t DEFAULT_DB_MAX_FILE_SIZE = 2;

static const unsigned int DEFAULT_BANSCORE_THRESHOLD = 100;
/** Default for -persistmempool */
static const bool DEFAULT_PERSIST_MEMPOOL = true;
/** Default for using fee filter */
static const bool DEFAULT_FEEFILTER = true;

/** Maximum number of headers to announce when relaying blocks with headers message.*/
static const unsigned int MAX_BLOCKS_TO_ANNOUNCE = 8;

/** Maximum number of unconnecting headers announcements before DoS score */
static const int MAX_UNCONNECTING_HEADERS = 10;

static const bool DEFAULT_PEERBLOOMFILTERS = true;

/** Default for -stopatheight */
static const int DEFAULT_STOPATHEIGHT = 0;

struct BlockHasher
{
    size_t operator()(const uint256& hash) const { return hash.GetCheapHash(); }
};

extern CScript COINBASE_FLAGS;
extern CCriticalSection cs_main;
extern CBlockPolicyEstimator feeEstimator;
extern CTxMemPool mempool;
typedef std::unordered_map<uint256, CBlockIndex*, BlockHasher> BlockMap;
extern BlockMap mapBlockIndex;
extern uint64_t nLastBlockTx;
extern uint64_t nLastBlockWeight;
extern const std::string strMessageMagic;
extern CWaitableCriticalSection csBestBlock;
extern CConditionVariable cvBlockChange;
extern std::atomic_bool fImporting;
extern std::atomic_bool fReindex;
extern bool fMessaging;
extern int nScriptCheckThreads;
extern bool fTxIndex;
extern bool fAssetIndex;
extern bool fAddressIndex;
extern bool fSpentIndex;
extern bool fTimestampIndex;
extern bool fPubKeyIndex;
extern bool fIsBareMultisigStd;
extern bool fRequireStandard;
extern bool fCheckBlockIndex;
extern bool fCheckpointsEnabled;
extern size_t nCoinCacheUsage;
/** A fee rate smaller than this is considered zero fee (for relaying, mining and transaction creation) */
extern CFeeRate minRelayTxFee;
/** Absolute maximum transaction fee (in satoshis) used by wallet and mempool (rejects high fee in sendrawtransaction) */
extern CAmount maxTxFee;

extern bool fUnitTest;


/** If the tip is older than this (in seconds), the node is considered to be in initial block download. */
extern int64_t nMaxTipAge;

/** Block hash whose ancestors we will assume to have valid scripts without checking them. */
extern uint256 hashAssumeValid;

/** Minimum work we will assume exists on some valid chain. */
extern arith_uint256 nMinimumChainWork;

/** Best header we've seen so far (used for getheaders queries' starting points). */
extern CBlockIndex *pindexBestHeader;

/** Minimum disk space required - used in CheckDiskSpace() */
static const uint64_t nMinDiskSpace = 52428800;

/** Pruning-related variables and constants */
/** True if any block files have ever been pruned. */
extern bool fHavePruned;
/** True if we're running in -prune mode. */
extern bool fPruneMode;
/** Number of MiB of block files that we're trying to stay below. */
extern uint64_t nPruneTarget;
/** Block files containing a block-height within MIN_BLOCKS_TO_KEEP of chainActive.Tip() will not be pruned. */
static const unsigned int MIN_BLOCKS_TO_KEEP = 288;

static const signed int DEFAULT_CHECKBLOCKS = 6;
static const unsigned int DEFAULT_CHECKLEVEL = 3;

// Require that user allocate at least 550MB for block & undo files (blk???.dat and rev???.dat)
// At 1MB per block, 288 blocks = 288MB.
// Add 15% for Undo data = 331MB
// Add 20% for Orphan block rate = 397MB
// We want the low water mark after pruning to be at least 397 MB and since we prune in
// full block file chunks, we need the high water mark which triggers the prune to be
// one 128MB block file + added 15% undo data = 147MB greater for a total of 545MB
// Setting the target to > than 550MB will make it likely we can respect the target.
static const uint64_t MIN_DISK_SPACE_FOR_BLOCK_FILES = 550 * 1024 * 1024;

/** 
 * Process an incoming block. This only returns after the best known valid
 * block is made active. Note that it does not, however, guarantee that the
 * specific block passed to it has been checked for validity!
 *
 * If you want to *possibly* get feedback on whether pblock is valid, you must
 * install a CValidationInterface (see validationinterface.h) - this will have
 * its BlockChecked method called whenever *any* block completes validation.
 *
 * Note that we guarantee that either the proof-of-work is valid on pblock, or
 * (and possibly also) BlockChecked will have been called.
 * 
 * Call without cs_main held.
 *
 * @param[in]   pblock  The block we want to process.
 * @param[in]   fForceProcessing Process this block even if unrequested; used for non-network block sources and whitelisted peers.
 * @param[out]  fNewBlock A boolean which is set to indicate if the block was first received via this call
 * @return True if state.IsValid()
 */
bool ProcessNewBlock(const CChainParams& chainparams, const std::shared_ptr<const CBlock> pblock, bool fForceProcessing, bool* fNewBlock);

/**
 * Process incoming block headers.
 *
 * Call without cs_main held.
 *
 * @param[in]  block The block headers themselves
 * @param[out] state This may be set to an Error state if any error occurred processing them
 * @param[in]  chainparams The params for the chain we want to connect to
 * @param[out] ppindex If set, the pointer will be set to point to the last new block index object for the given headers
 * @param[out] first_invalid First header that fails validation, if one exists
 * @param[in] pow_checked Per-header results from trusted anchors or full PoW
 * already verified in this call. A null or wrong-sized vector skips no checks.
 */
bool ProcessNewBlockHeaders(const std::vector<CBlockHeader>& block, CValidationState& state, const CChainParams& chainparams, const CBlockIndex** ppindex=nullptr, CBlockHeader *first_invalid=nullptr, const std::vector<uint8_t>* pow_checked=nullptr);

/** Internal acceptance step: requires cs_main and emits no tip notification.
 * The caller finishes through ProcessNewBlockHeaders after releasing cs_main. */
bool AcceptBlockHeaders(const std::vector<CBlockHeader>& headers, CValidationState& state,
    const CChainParams& chainparams, const CBlockIndex** ppindex,
    CBlockHeader* first_invalid, const std::vector<uint8_t>* pow_checked);

/** Whether the current checkpoint state requires full KAWPOW; requires cs_main.
 * False does not mean verified: the existing SHA256d/legacy/shortcut check remains.
 */
bool NeedsFullKAWPOWCheck(const CBlockHeader& header);
/** Diagnostic count of full checks (including speculative/repeated work). */
uint64_t GetFullKawpowCheckCount();
/** Full KAWPOW and mix check with a retained context of the header's epoch. */
bool CheckBlockHeaderPoWFull(const CBlockHeader& header, CValidationState& state,
                           const Consensus::Params& params, const ethash::epoch_context& context);
/** Serial wrapper: obtains the context and reports construction failures as local errors. */
bool CheckBlockHeaderPoWFull(const CBlockHeader& header, CValidationState& state,
                           const Consensus::Params& params);

/** Check whether enough disk space is available for an incoming block */
bool CheckDiskSpace(uint64_t nAdditionalBytes = 0);
/** Open a block file (blk?????.dat) */
FILE* OpenBlockFile(const CDiskBlockPos &pos, bool fReadOnly = false);
/** Translation to a filesystem path */
fs::path GetBlockPosFilename(const CDiskBlockPos &pos, const char *prefix);
/** Import blocks from an external file */
bool LoadExternalBlockFile(const CChainParams& chainparams, FILE* fileIn, CDiskBlockPos *dbp = nullptr);
/** Ensures we have a genesis block in the block tree, possibly writing one to disk. */
bool LoadGenesisBlock(const CChainParams& chainparams);
/** Load the block tree and coins database from disk,
 * initializing state if we're running with -reindex. */
bool LoadBlockIndex(const CChainParams& chainparams, std::string* powError = nullptr);
/** Apply the load-time PoW audit after LoadChainTip, before RewindBlockIndex.
 * Missing rewind data is a recoverable startup error and leaves failure flags alone. */
bool RecoverBlockIndexPoW(const CChainParams& chainparams, CValidationState& state);
/** Update the chain tip based on database information. */
bool LoadChainTip(const CChainParams& chainparams);
/** Unload database information */
void UnloadBlockIndex();
/** Run an instance of the script checking thread */
void ThreadScriptCheck();
/** Check whether we are doing an initial block download (synchronizing from disk or network) */
bool IsInitialBlockDownload();
bool IsInitialSyncSpeedUp();
/** Retrieve a transaction (from memory pool, or from disk, if possible) */
bool GetTransaction(const uint256 &hash, CTransactionRef &tx, const Consensus::Params& params, uint256 &hashBlock, bool fAllowSlow = false);
/** Find the best known block, and make it the tip of the block chain */
bool ActivateBestChain(CValidationState& state, const CChainParams& chainparams, std::shared_ptr<const CBlock> pblock = std::shared_ptr<const CBlock>());
CAmount GetBlockSubsidy(int nHeight, const Consensus::Params& consensusParams);

/** Whether a unified fork activation height falls within
 *  FORK_ACTIVATION_GRACE_BLOCKS of nHeight, in [nHeight - K + 1, nHeight + K].
 *  There a peer one block ahead or behind validates the next block against
 *  other rules, so a transaction the mempool refuses is not a reason to ban
 *  it. */
bool IsNearForkActivation(const Consensus::Params& params, int nHeight);

/**
 * Bring the asset state databases to the block of the chain state.
 *
 * Each database records the block whose state it holds. After an unclean
 * shutdown a database can be at another block than the coins database; its
 * state is then undone back to the common ancestor and applied forward to the
 * chain tip, one block at a time, from the blocks and undo data on disk. A
 * database without that record (written by an earlier version) is taken to be
 * at the chain state. Call after LoadChainTip().
 * Returns false with strError set when a block that is needed is not available.
 */
bool RecoverAssetStateDatabases(const CChainParams& params, std::string& strError);

/** Whether an asset state database records the block its state belongs to. */
bool AssetStateDatabasesHoldState();

/** The asset state databases were just opened and may be at another block than
 *  the coins database. Until RecoverAssetStateDatabases() succeeds no flush
 *  records them as being at the chain state. */
void SetAssetStateRecoveryPending();

/** Regression test hook (-assetflushcrashpoint, regtest only): end the process
 *  at the given point of writing or recovering the asset state. */
void AssetFlushCrashPoint(int nPoint);

/** Guess verification progress (as a fraction between 0.0=genesis and 1.0=current tip). */
double GuessVerificationProgress(const ChainTxData& data, CBlockIndex* pindex);

/** Calculate the amount of disk space the block & undo files currently use */
uint64_t CalculateCurrentUsage();

/**
 *  Mark one block file as pruned.
 */
void PruneOneBlockFile(const int fileNumber);

/**
 *  Actually unlink the specified files
 */
void UnlinkPrunedFiles(const std::set<int>& setFilesToPrune);

/** Create a new block index entry for a given block hash */
CBlockIndex * InsertBlockIndex(uint256 hash);
/** Flush all state, indexes and buffers to disk. */
void FlushStateToDisk();
/**
 * Make the coins, asset and restricted-asset databases current before reading
 * them directly (gettxoutsetinfo, listassets, listaddressesbyasset, the
 * restriction lookups...). What they hold only reaches disk with a full flush,
 * but one flush per chain state is enough: until a block connects or
 * disconnects, the databases already hold every change. Flushes, as
 * FlushStateToDisk() does, only when no full flush has completed since the
 * chainstate moved, and returns whether it flushed. Takes cs_main; open the
 * database iterator before releasing it, so that no flush can come in between
 * (the iterator then reads a fixed snapshot).
 */
bool FlushStateForDatabaseReads();
/** Full flushes of the chainstate completed so far; lets tests count them. */
extern std::atomic<uint64_t> nFullStateFlushes;
/**
 * Run `scan` without cs_main, then `finish` under cs_main, both describing one
 * chainstate. `scan` reads the asset or restricted-asset databases through
 * their readers, which take cs_main only to flush and open an iterator;
 * `finish` reads what needs the lock, such as the in-memory asset cache. When
 * any block connects or disconnects in between -- even a reorg that comes
 * back to the same tip -- `scan` runs again (it must reset what it fills);
 * after two such retries, `scan` runs with cs_main held too. This shortens how
 * long block validation waits rather than removing the wait: cs_main is still
 * held for `finish`, and for the whole read on that last attempt.
 */
void ReadAtOneChainstate(const std::function<void()>& scan, const std::function<void()>& finish);
/** Prune block files and flush state to disk. */
void PruneAndFlush();
/** Prune block files up to a given height */
void PruneBlockFilesManual(int nManualPruneHeight);

/** (try to) add transaction to memory pool. A transaction that conflicts with
 * one already in the pool is rejected (transaction replacement was removed).
 * pnVSize, if given, receives the final virtual size once it is known, with
 * the weight of the script work from the NIP-028 height on: from that height,
 * only after the scripts ran (-1 otherwise). With test_accept the fees are
 * then checked after the scripts, so that a short fee reports that size. */
bool AcceptToMemoryPool(CTxMemPool& pool, CValidationState &state, const CTransactionRef &tx,
                        bool* pfMissingInputs,
                        bool bypass_limits, const CAmount nAbsurdFee, bool test_accept=false,
                        int64_t* pnVSize=nullptr);

/** Convert CValidationState to a human-readable message for logging */
std::string FormatStateMessage(const CValidationState &state);

/** Get the BIP9 state for a given deployment at the current tip. */
ThresholdState VersionBitsTipState(const Consensus::Params& params, Consensus::DeploymentPos pos);

/** Get the numerical statistics for the BIP9 state for a given deployment at the current tip. */
BIP9Stats VersionBitsTipStatistics(const Consensus::Params& params, Consensus::DeploymentPos pos);

/** Get the block height at which the BIP9 deployment switched into the state for the block building on the current tip. */
int VersionBitsTipStateSinceHeight(const Consensus::Params& params, Consensus::DeploymentPos pos);


/** Apply the effects of this transaction on the UTXO set represented by view */
void UpdateCoins(const CTransaction& tx, CCoinsViewCache& inputs, int nHeight);

void UpdateCoins(const CTransaction& tx, CCoinsViewCache& inputs, CTxUndo& txundo, int nHeight, uint256 blockHash, CAssetsCache* assetCache = nullptr, std::pair<std::string, CBlockAssetUndo>* undoAssetData = nullptr);

/** Transaction validation functions */

/**
 * Check if transaction will be final in the next block to be created.
 *
 * Calls IsFinalTx() with current block height and appropriate block time.
 *
 * See consensus/consensus.h for flag definitions.
 */
bool CheckFinalTx(const CTransaction &tx, int flags = -1);

/**
 * Test whether the LockPoints height and time are still valid on the current chain
 */
bool TestLockPointValidity(const LockPoints* lp);

/**
 * Check if transaction will be BIP 68 final in the next block to be created.
 *
 * Simulates calling SequenceLocks() with data from the tip of the current active chain.
 * Optionally stores in LockPoints the resulting height and time calculated and the hash
 * of the block needed for calculation or skips the calculation and uses the LockPoints
 * passed in for evaluation.
 * The LockPoints should not be considered valid if CheckSequenceLocks returns false.
 *
 * See consensus/consensus.h for flag definitions.
 */
bool CheckSequenceLocks(const CTransaction &tx, int flags, LockPoints* lp = nullptr, bool useExistingLockPoints = false);

/**
 * Closure representing one script verification
 * Note that this stores references to the spending transaction 
 */
class CScriptCheck
{
private:
    CTxOut m_tx_out;
    const CTransaction *ptxTo;
    unsigned int nIn;
    script_verify_flags nFlags;
    bool cacheStore;
    ScriptError error;
    PrecomputedTransactionData *txdata;
    // Transports the prevouts vector from CheckInputs() to the signature
    // checker. Built when any consuming flag is active (OP_INPUTASSETFIELD /
    // OP_INPUTVALUE — see the guard in CheckInputs); a new opcode reading
    // m_allPrevouts must extend that guard (NIP revision 008).
    std::shared_ptr<std::vector<CTxOut>> m_allPrevouts;
    std::shared_ptr<const ReferencedOutputs> m_refOutputs;   // NIP-014
    std::shared_ptr<PoseidonWorkBudget> m_poseidonWork;
    std::shared_ptr<ScriptExecutionStatus> m_executionStatus;
    std::shared_ptr<AssetAuthWorkBudget> m_assetAuthWork;  // NIP-054
    ChainContext m_chainContext{};                       // NIP-026

public:
    // NIP-026: Mirrors BaseSignatureChecker::fChainContextObserved.
    // `operator()` copies the checker's flag back into this field after
    // VerifyScript returns, so callers can inspect it without having
    // to hold the checker reference.
    bool fChainContextObserved{false};

    CScriptCheck(): ptxTo(nullptr), nIn(0), nFlags(SCRIPT_VERIFY_NONE), cacheStore(false), error(SCRIPT_ERR_UNKNOWN_ERROR), txdata(nullptr) {}
    CScriptCheck(const CTxOut& outIn, const CTransaction& txToIn, unsigned int nInIn, script_verify_flags nFlagsIn, bool cacheIn, PrecomputedTransactionData* txdataIn, std::shared_ptr<std::vector<CTxOut>> allPrevoutsIn = nullptr, std::shared_ptr<const ReferencedOutputs> refOutputsIn = nullptr, ChainContext chainCtxIn = {}, std::shared_ptr<PoseidonWorkBudget> poseidonWork = nullptr, std::shared_ptr<ScriptExecutionStatus> executionStatus = nullptr, std::shared_ptr<AssetAuthWorkBudget> assetAuthWork = nullptr) :
        m_tx_out(outIn), ptxTo(&txToIn), nIn(nInIn), nFlags(nFlagsIn), cacheStore(cacheIn), error(SCRIPT_ERR_UNKNOWN_ERROR), txdata(txdataIn), m_allPrevouts(std::move(allPrevoutsIn)), m_refOutputs(std::move(refOutputsIn)), m_poseidonWork(std::move(poseidonWork)), m_executionStatus(std::move(executionStatus)), m_assetAuthWork(std::move(assetAuthWork)), m_chainContext(chainCtxIn) { }

    bool operator()();
    // Execute through the same validation/error path with a supplied checker.
    bool CheckWith(const BaseSignatureChecker& checker);

    void swap(CScriptCheck &check) {
        std::swap(ptxTo, check.ptxTo);
        std::swap(m_tx_out, check.m_tx_out);
        std::swap(nIn, check.nIn);
        std::swap(nFlags, check.nFlags);
        std::swap(cacheStore, check.cacheStore);
        std::swap(error, check.error);
        std::swap(txdata, check.txdata);
        std::swap(m_allPrevouts, check.m_allPrevouts);
        std::swap(m_refOutputs, check.m_refOutputs);
        std::swap(m_chainContext, check.m_chainContext);
        std::swap(m_poseidonWork, check.m_poseidonWork);
        std::swap(m_executionStatus, check.m_executionStatus);
        std::swap(m_assetAuthWork, check.m_assetAuthWork);
        std::swap(fChainContextObserved, check.fChainContextObserved);
    }

    ScriptError GetScriptError() const { return error; }
};

/** Work that the scripts of a transaction were measured to charge (NIP-036
 * Poseidon permutations, NIP-054 OP_CHECKASSETAUTH units), as the mempool
 * recorded it. */
struct MeteredWork {
    uint64_t poseidon{0};
    uint64_t assetAuth{0};
};

/** CheckInputs, told the work an earlier execution of these scripts measured.
 * A metered result stored under the same flags and that same work lets the
 * scripts be skipped; the work is then charged to the budgets in full. */
bool CheckInputs(const CTransaction& tx, CValidationState& state, const CCoinsViewCache& inputs, bool fScriptChecks,
                 script_verify_flags flags, bool cacheSigStore, bool cacheFullScriptStore, PrecomputedTransactionData& txdata,
                 std::vector<CScriptCheck>* pvChecks, std::shared_ptr<const ReferencedOutputs> pRefOutputs, ChainContext chainCtx,
                 bool* pfUsesChainContext, std::shared_ptr<PoseidonWorkBudget> poseidonWork,
                 std::shared_ptr<ScriptExecutionStatus> executionStatus, bool fBlockValidation,
                 std::shared_ptr<AssetAuthWorkBudget> assetAuthWork, const MeteredWork* pRecordedWork);

/** Initializes the script-execution cache */
void InitScriptExecutionCache();

bool GetTimestampIndex(const unsigned int &high, const unsigned int &low, const bool fActiveOnly, std::vector<std::pair<uint256, unsigned int> > &hashes);
bool GetSpentIndex(CSpentIndexKey &key, CSpentIndexValue &value);
bool HashOnchainActive(const uint256 &hash);
bool GetAddressIndex(const CDestinationIndexData& addressData, std::string assetName,
                     std::vector<std::pair<CAddressIndexKey, CAmount> > &addressIndex,
                     int start = 0, int end = 0);
bool GetAddressIndex(const CDestinationIndexData& addressData,
                     std::vector<std::pair<CAddressIndexKey, CAmount> > &addressIndex,
                     int start = 0, int end = 0);
bool GetAddressUnspent(const CDestinationIndexData& addressData, std::string assetName,
                       std::vector<std::pair<CAddressUnspentKey, CAddressUnspentValue> > &unspentOutputs);
bool GetAddressUnspent(const CDestinationIndexData& addressData,
                       std::vector<std::pair<CAddressUnspentKey, CAddressUnspentValue> > &unspentOutputs);

/** Functions for disk access for blocks */
bool ReadBlockFromDisk(CBlock& block, const CDiskBlockPos& pos, const Consensus::Params& consensusParams);
bool ReadBlockFromDisk(CBlock& block, const CBlockIndex* pindex, const Consensus::Params& consensusParams);
/** Read the undo data (spent coins) of a block; hashBlock is the hash of its parent. */
bool UndoReadFromDisk(CBlockUndo& blockundo, const CDiskBlockPos& pos, const uint256& hashBlock);

/** Functions for validating blocks and updating the block tree */

/** Context-independent validity checks */
/** Strict AuthScript (witness v2/v3) activation for a block whose parent is
 *  hashPrevBlock: the height-based rule when the parent is known, otherwise the
 *  current activation context. For context-free block checks (CheckBlock) that
 *  still need to parse asset scripts with the right rule set. */
bool IsStrictAuthScriptActiveForChildOf(const uint256& hashPrevBlock);

bool CheckBlock(const CBlock& block, CValidationState& state, const Consensus::Params& consensusParams, bool fCheckPOW = true, bool fCheckMerkleRoot = true, bool fDBCheck = false);

/** Consensus rule: once nKAWPOWHeaderHeightCheckActivation is reached, a KAWPOW
 *  header's declared nHeight must equal the contextual chain height. Returns true
 *  when the header satisfies the rule or the rule is not in force for it (below the
 *  activation height, or a pre-KAWPOW header). Exposed for unit testing. */
bool CheckKAWPOWHeaderHeight(const CBlockHeader& block, int nHeight, const Consensus::Params& consensusParams);

/** Bound external KAWPOW heights before allocating an epoch context.
 * Unknown-parent resource rejection is local/retryable, never cached as invalid. */
bool CheckKAWPOWHeaderAdmission(const CBlockHeader& block, CValidationState& state, const Consensus::Params& consensusParams);

/** Remove block index entries left unusable after loading: placeholder entries
 *  (nBits == 0, created for a parent that was never loaded) and every entry that
 *  descends from one. Unlinks and frees them; returns the number removed. Exposed
 *  for unit testing. */
size_t PruneBrokenBlockIndex(BlockMap& blockIndex);

/** Check a block is completely valid from start to finish (only works on top of our current best block, with cs_main held) */
bool TestBlockValidity(CValidationState& state, const CChainParams& chainparams, const CBlock& block, CBlockIndex* pindexPrev, bool fCheckPOW = true, bool fCheckMerkleRoot = true);

/** Check whether witness commitments are required for block. */
bool IsWitnessEnabled(const CBlockIndex* pindexPrev, const Consensus::Params& params);

/** When there are blocks in the active chain with missing data, rewind the chainstate and remove them from the block index */
bool RewindBlockIndex(const CChainParams& params);

/** Check once, at startup, the active chain blocks that were connected without
 *  the no-RBF sequence rule (by older builds, or with a higher regtest
 *  -rbfbanheight): they never go through ConnectBlock again on their own.
 *  Records the activation height the chainstate is checked with. Returns false
 *  with strError set when one of them breaks the rule or cannot be read. */
bool CheckNoRbfChainstate(const CChainParams& params, std::string& strError);

/** Update uncommitted block structures (currently: only the witness nonce). This is safe for submitted blocks. */
void UpdateUncommittedBlockStructures(CBlock& block, const CBlockIndex* pindexPrev, const Consensus::Params& consensusParams);

/** Produce the necessary coinbase commitment for a block (modifies the hash, don't call for mined blocks). */
std::vector<unsigned char> GenerateCoinbaseCommitment(CBlock& block, const CBlockIndex* pindexPrev, const Consensus::Params& consensusParams);

/** RAII wrapper for VerifyDB: Verify consistency of the block and coin databases */
class CVerifyDB {
public:
    CVerifyDB();
    ~CVerifyDB();
    bool VerifyDB(const CChainParams& chainparams, CCoinsView *coinsview, int nCheckLevel, int nCheckDepth, bool startup = false);
};

/** Replay blocks that aren't fully applied to the database. */
bool ReplayBlocks(const CChainParams& params, CCoinsView* view);

/** Find the last common block between the parameter chain and a locator. */
CBlockIndex* FindForkInGlobalIndex(const CChain& chain, const CBlockLocator& locator);

/** Mark a block as precious and reorganize. */
bool PreciousBlock(CValidationState& state, const CChainParams& params, CBlockIndex *pindex);

/** Mark a block as invalid. */
bool InvalidateBlock(CValidationState& state, const CChainParams& chainparams, CBlockIndex *pindex);

/** Remove invalidity status from a block and its descendants. */
bool ResetBlockFailureFlags(CBlockIndex *pindex);

/** The currently-connected chain of blocks (protected by cs_main). */
extern CChain chainActive;

/** Global variable that points to the coins database (protected by cs_main) */
extern CCoinsViewDB *pcoinsdbview;

/** Global variable that points to the active CCoinsView (protected by cs_main) */
extern CCoinsViewCache *pcoinsTip;

/** Global variable that points to the active block tree (protected by cs_main) */
extern CBlockTreeDB *pblocktree;

/** XNA START */

/** Global variable that point to the active assets database (protected by cs_main) */
extern CAssetsDB *passetsdb;

/** Global variable that point to the active assets (protected by cs_main) */
extern CAssetsCache *passets;

/** Global variable that point to the assets metadata LRU Cache (protected by cs_main) */
extern CLRUCache<std::string, CDatabasedAssetData> *passetsCache;

/** Global variable that points to the subscribed channel LRU Cache (protected by cs_main) */
extern CLRUCache<std::string, CMessage> *pMessagesCache;

/** Global variable that points to the subscribed channel LRU Cache (protected by cs_main) */
extern CLRUCache<std::string, int> *pMessageSubscribedChannelsCache;

/** Global variable that points to the address seen LRU Cache (protected by cs_main) */
extern CLRUCache<std::string, int> *pMessagesSeenAddressCache;

/** Global variable that points to the messages database (protected by cs_main) */
extern CMessageDB *pmessagedb;

/** Global variable that points to the message channel database (protected by cs_main) */
extern CMessageChannelDB *pmessagechanneldb;

/** Global variable that points to my wallets restricted database (protected by cs_main) */
extern CMyRestrictedDB *pmyrestricteddb;

/** Global variable that points to the active restricted asset database (protected by cs_main) */
extern CRestrictedDB *prestricteddb;

/** Global variable that points to the asset verifier LRU Cache (protected by cs_main) */
extern CLRUCache<std::string, CNullAssetTxVerifierString> *passetsVerifierCache;

/** Global variable that points to the asset address qualifier LRU Cache (protected by cs_main) */
extern CLRUCache<std::string, int8_t> *passetsQualifierCache; // hash(address,qualifier_name) ->int8_t

/** Global variable that points to the asset address restriction LRU Cache (protected by cs_main) */
extern CLRUCache<std::string, int8_t> *passetsRestrictionCache; // hash(address,qualifier_name) ->int8_t

/** Global variable that points to the DEPIN self-revocation LRU Cache (protected by cs_main).
 *  Kept apart from passetsRestrictionCache: both key on hash(asset,address). */
extern CLRUCache<std::string, int8_t> *passetsSelfRestrictionCache;

/** Global variable that points to the global asset restriction LRU Cache (protected by cs_main) */
extern CLRUCache<std::string, int8_t> *passetsGlobalRestrictionCache;

/** Global variable that points to the DEPIN transfer state LRU Cache (protected by cs_main).
 *  asset_name -> DepinTransferState as int8_t; absent means CLOSED. */
extern CLRUCache<std::string, int8_t> *passetsDepinTransferStateCache;

/** Global variable that point to the active Snapshot Request database (protected by cs_main) */
extern CSnapshotRequestDB *pSnapshotRequestDb;

/** Global variable that point to the active asset snapshot database (protected by cs_main) */
extern CAssetSnapshotDB *pAssetSnapshotDb;

extern CDistributeSnapshotRequestDB *pDistributeSnapshotDb;

/** NIP-048 A2: RPC errors when a legacy asset module has no open stores */
static const char* const MESSAGING_INACTIVE_ERROR = "Messaging is disabled. To enable it, start the node with -assetmessages=1 and without -disablemessaging";
static const char* const REWARDS_INACTIVE_ERROR = "Reward stores are not open. Start the node with -assetrewards=1 (the default with -assetindex)";

/** XNA END */

/**
 * Return the spend height, which is one more than the inputs.GetBestBlock().
 * While checking, GetBestBlock() refers to the parent block. (protected by cs_main)
 * This is also true for mempool checks.
 */
int GetSpendHeight(const CCoinsViewCache& inputs);

extern VersionBitsCache versionbitscache;

/**
 * Determine what nVersion a new block should use.
 */
int32_t ComputeBlockVersion(const CBlockIndex* pindexPrev, const Consensus::Params& params);

/** Reject codes greater or equal to this can be returned by AcceptToMemPool
 * for transactions, to signal internal conditions. They cannot and should not
 * be sent over the P2P network.
 */
static const unsigned int REJECT_INTERNAL = 0x100;
/** Too high fee. Can not be triggered by P2P transactions */
static const unsigned int REJECT_HIGHFEE = 0x100;

/** Get block file info entry for one block file */
CBlockFileInfo* GetBlockFileInfo(size_t n);

/** Dump the mempool to disk. */
bool DumpMempool();

/** Load the mempool from disk. */
bool LoadMempool();

/** XNA START */
/**
 * Policy helper. On a network that schedules AuthScript, witness v1 and the
 * strict v2/v3 families are unknown witness versions to consensus until they
 * apply, so an output created for them before that height is not protected.
 * Returns true when `scriptPubKey` is such an output for a block at `nHeight`.
 */
bool IsInactiveAuthScriptOutput(const CScript& scriptPubKey, const Consensus::Params& consensus, int nHeight);

bool AreAssetsDeployed();

bool AreMessagesDeployed();

bool AreRestrictedAssetsDeployed();

bool AreEnforcedValuesDeployed();

bool AreCoinbaseCheckAssetsDeployed();

// Only used by test framework
void SetEnforcedValues(bool value);
void SetEnforcedCoinbase(bool value);

bool IsRip5Active();


bool AreTransferScriptsSizeDeployed();

bool IsDGWActive(unsigned int nBlockNumber);
bool IsMessagingActive(unsigned int nBlockNumber);
bool IsRestrictedActive(unsigned int nBlockNumber);

/** NIP-028: returns true iff nHeight is at or past the testnet
 *  block-time-reduction activation. Always false on chains that did
 *  not opt in (mainnet, regtest by default). */
bool IsBlockTimeReductionActive(int nHeight, const Consensus::Params& params);

/** Check the network-specific peer upgrade boundary at the active tip.
 *  Takes cs_main. Used at handshake and by SendMessages. */
bool IsForkPeerFloorActive();

/** NIP-028: effective PoW target spacing at nHeight on the given
 *  chain. Returns nPowTargetSpacingPost at and after activation,
 *  otherwise the legacy nPowTargetSpacing. */
int64_t GetEffectivePowTargetSpacing(int nHeight, const Consensus::Params& params);

/** NIP-028: effective PoW target spacing at the current chainActive tip.
 *  Takes cs_main. For estimates shown to the user (GUI). */
int64_t GetEffectivePowTargetSpacingOnTip();

/** NIP-028: effective PoW target timespan at nHeight on the given
 *  chain. */
int64_t GetEffectivePowTargetTimespan(int nHeight, const Consensus::Params& params);

CAssetsCache* GetCurrentAssetCache();
/** XNA END */

#endif // NEURAI_VALIDATION_H
