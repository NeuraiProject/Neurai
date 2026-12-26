// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2016 The Bitcoin Core developers
// Copyright (c) 2017-2021 The Neurai developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "validation.h"
#include <header_anchors.h>
#include "crypto/backend_error.h"
#include <crypto/epoch_context_cache.h>

#include "arith_uint256.h"
#include "chain.h"
#include "chainparams.h"
#include "checkpoints.h"
#include "checkqueue.h"
#include "consensus/consensus.h"
#include "consensus/merkle.h"
#include "consensus/tx_verify.h"
#include "consensus/validation.h"
#include "cuckoocache.h"
#include "depinmembership.h"
#include "fs.h"
#include "crypto/common.h"
#include "hash.h"
#include "init.h"
#include "policy/fees.h"
#include "policy/policy.h"
#include "pow.h"
#include "primitives/block.h"
#include "primitives/transaction.h"
#include "random.h"
#include "reverse_iterator.h"
#include "script/script.h"
#include "script/sigcache.h"
#include "script/standard.h"
#include "silentpaymentindex.h"
#include "channelmessageindex.h"
#include "depinkemindex.h"
#include "depinpoolkey.h"
#include "timedata.h"
#include "tinyformat.h"
#include "txdb.h"
#include "txmempool.h"
#include "ui_interface.h"
#include "undo.h"
#include "util.h"
#include "utilmoneystr.h"
#include "utilstrencodings.h"
#include "validationinterface.h"
#include "versionbits.h"
#include "warnings.h"
#include "net.h"
#ifdef ENABLE_SELDON
#include <history.h>
#endif

#include <crypto/ethash/include/ethash/ethash.hpp>
#include <new>
#include <atomic>
#include <deque>
#include <optional>
#include <sstream>

#include <boost/algorithm/string/replace.hpp>
#include <boost/algorithm/string/join.hpp>
#include <boost/thread.hpp>
#include <script/ismine.h>
#include <wallet/wallet.h>

#include "assets/assets.h"
#include "assets/assetdb.h"
#include "base58.h"

#include "assets/snapshotrequestdb.h"
#include "assets/assetsnapshotdb.h"

// Fixing Boost 1.73 compile errors
#include <boost/bind/bind.hpp>
using namespace boost::placeholders;

#if defined(NDEBUG)
# error "Neurai cannot be compiled without assertions."
#endif

#define MICRO 0.000001
#define MILLI 0.001

#define CHECK_DUPLICATE_TRANSACTION_TRUE true
#define CHECK_DUPLICATE_TRANSACTION_FALSE false
#define CHECK_MEMPOOL_TRANSACTION_TRUE true
#define CHECK_MEMPOOL_TRANSACTION_FALSE false
#define CHECK_BLOCK_TRANSACTION_TRUE true
#define CHECK_BLOCK_TRANSACTION_FALSE false

/**
 * Global state
 */


CCriticalSection cs_main;

BlockMap mapBlockIndex;
CChain chainActive;
CBlockIndex *pindexBestHeader = nullptr;
CWaitableCriticalSection csBestBlock;
CConditionVariable cvBlockChange;
int nScriptCheckThreads = 0;
std::atomic_bool fImporting(false);
std::atomic_bool fReindex(false);
bool fMessaging = true;
bool fTxIndex = false;
bool fAssetIndex = false;
bool fAddressIndex = false;
bool fTimestampIndex = false;
bool fSpentIndex = false;
bool fPubKeyIndex = false;
bool fHavePruned = false;
bool fPruneMode = false;
bool fIsBareMultisigStd = DEFAULT_PERMIT_BAREMULTISIG;
bool fRequireStandard = true;
bool fCheckBlockIndex = false;
bool fCheckpointsEnabled = DEFAULT_CHECKPOINTS_ENABLED;
size_t nCoinCacheUsage = 5000 * 300;
uint64_t nPruneTarget = 0;
int64_t nMaxTipAge = DEFAULT_MAX_TIP_AGE;

bool fUnitTest = false;

uint256 hashAssumeValid;
arith_uint256 nMinimumChainWork;

CFeeRate minRelayTxFee = CFeeRate(DEFAULT_MIN_RELAY_TX_FEE);
CAmount maxTxFee = DEFAULT_TRANSACTION_MAXFEE;

namespace {

bool ExtractIndexedPubKeyFromInput(const CTxIn& input, const std::vector<unsigned char>& expectedHash, int addressType, CPubKey& pubkey)
{
    // Strict AuthScript families (witness v2/v3): stack = [auth_type, sig, pubkey, OP_TRUE]
    if (addressType == DEST_INDEX_WITNESS_V2_STRICT_PQ || addressType == DEST_INDEX_WITNESS_V3_STRICT_ECDSA) {
        const auto& stack = input.scriptWitness.stack;
        if (stack.size() == 4 && stack[0].size() == 1) {
            const uint8_t authType = stack[0][0];
            const int version = (addressType == DEST_INDEX_WITNESS_V2_STRICT_PQ) ? STRICT_AUTHSCRIPT_WITNESS_V2_PQ : STRICT_AUTHSCRIPT_WITNESS_V3_ECDSA;
            if (authType == StrictAuthScriptAuthType(version)) {
                CPubKey candidate(stack[2]);
                if (candidate.IsValid()) {
                    pubkey = candidate;
                    return true;
                }
            }
        }
        return false;
    }

    // For AuthScript witness v1: stack = [auth_type, sig, pubkey, ...args, witnessScript]
    if (addressType == DEST_INDEX_WITNESS_V1_AUTHSCRIPT) {
        const auto& stack = input.scriptWitness.stack;
        if (stack.size() >= 4 && stack[0].size() == 1) {
            uint8_t authType = stack[0][0];
            size_t treeOffset = 0;
            const bool treeGlobal = (authType == 0x11 || authType == 0x12) &&
                ParseAuthScriptTreeWitness(input.scriptWitness, treeOffset);
            if (authType == 0x01 || authType == 0x02 || treeGlobal) {
                // MAST 0x10 has no global key; its arguments must not be indexed.
                // Validated 0x11/0x12 use the same pubkey header position.
                // stack[2] is the pubkey
                CPubKey candidate(stack[2]);
                if (candidate.IsValid()) {
                    pubkey = candidate;
                    return true;
                }
            }
        }
        return false;
    }

    // Legacy P2PKH: scriptSig = [sig, pubkey]
    const CScript& scriptSig = input.scriptSig;
    if (!scriptSig.empty()) {
        CScript::const_iterator pc = scriptSig.begin();
        opcodetype opcode;
        std::vector<unsigned char> vchSig;
        std::vector<unsigned char> vchPubKey;
        if (scriptSig.GetOp(pc, opcode, vchSig) && scriptSig.GetOp(pc, opcode, vchPubKey)) {
            CPubKey candidate(vchPubKey);
            if (candidate.IsValid()) {
                const auto candidateHash = Hash160(vchPubKey.begin(), vchPubKey.end());
                if (std::vector<unsigned char>(candidateHash.begin(), candidateHash.end()) == expectedHash) {
                    pubkey = candidate;
                    return true;
                }
            }
        }
    }

    // Legacy witness (segwit v0): stack = [..., pubkey]
    if (input.scriptWitness.stack.size() >= 2) {
        const std::vector<unsigned char>& vchPubKey = input.scriptWitness.stack.back();
        CPubKey candidate(vchPubKey);
        if (candidate.IsValid()) {
            const auto candidateHash = Hash160(vchPubKey.begin(), vchPubKey.end());
            if (std::vector<unsigned char>(candidateHash.begin(), candidateHash.end()) == expectedHash) {
                pubkey = candidate;
                return true;
            }
        }
    }

    return false;
}

} // namespace

CBlockPolicyEstimator feeEstimator;
CTxMemPool mempool(&feeEstimator);

static void CheckBlockIndex(const Consensus::Params& consensusParams);

/** Constant stuff for coinbase transactions we create: */
CScript COINBASE_FLAGS;

const std::string strMessageMagic = "Neurai Signed Message:\n";

// Internal stuff
namespace {

    struct CBlockIndexWorkComparator
    {
        bool operator()(const CBlockIndex *pa, const CBlockIndex *pb) const {
            // First sort by most total work, ...
            if (pa->nChainWork > pb->nChainWork) return false;
            if (pa->nChainWork < pb->nChainWork) return true;

            // ... then by earliest time received, ...
            if (pa->nSequenceId < pb->nSequenceId) return false;
            if (pa->nSequenceId > pb->nSequenceId) return true;

            // Use pointer address as tie breaker (should only happen with blocks
            // loaded from disk, as those all have id 0).
            if (pa < pb) return false;
            if (pa > pb) return true;

            // Identical blocks.
            return false;
        }
    };

    CBlockIndex *pindexBestInvalid;

    /**
     * The set of all CBlockIndex entries with BLOCK_VALID_TRANSACTIONS (for itself and all ancestors) and
     * as good as our current tip or better. Entries may be failed, though, and pruning nodes may be
     * missing the data for the block.
     */
    std::set<CBlockIndex*, CBlockIndexWorkComparator> setBlockIndexCandidates;
    /** All pairs A->B, where A (or one of its ancestors) misses transactions, but B has transactions.
     * Pruned nodes may have entries where B is missing data.
     */
    std::multimap<CBlockIndex*, CBlockIndex*> mapBlocksUnlinked;

    CCriticalSection cs_LastBlockFile;
    std::vector<CBlockFileInfo> vinfoBlockFile;
    int nLastBlockFile = 0;
    /** Global flag to indicate we should check to see if there are
     *  block/undo files that should be deleted.  Set on startup
     *  or if we allocate more file space when we're in prune mode
     */
    bool fCheckForPruning = false;

    /**
     * Every received block is assigned a unique and increasing identifier, so we
     * know which one to give priority in case of a fork.
     */
    CCriticalSection cs_nBlockSequenceId;
    /** Blocks loaded from disk are assigned id 0, so start the counter at 1. */
    int32_t nBlockSequenceId = 1;
    /** Decreasing counter (used by subsequent preciousblock calls). */
    int32_t nBlockReverseSequenceId = -1;
    /** chainwork for the last block that preciousblock has been applied to. */
    arith_uint256 nLastPreciousChainwork = 0;

    /** In order to efficiently track invalidity of headers, we keep the set of
      * blocks which we tried to connect and found to be invalid here (ie which
      * were set to BLOCK_FAILED_VALID since the last restart). We can then
      * walk this set and check if a new header is a descendant of something in
      * this set, preventing us from having to walk mapBlockIndex when we try
      * to connect a bad block and fail.
      *
      * While this is more complicated than marking everything which descends
      * from an invalid block as invalid at the time we discover it to be
      * invalid, doing so would require walking all of mapBlockIndex to find all
      * descendants. Since this case should be very rare, keeping track of all
      * BLOCK_FAILED_VALID blocks in a set should be just fine and work just as
      * well.
      *
      * Because we alreardy walk mapBlockIndex in height-order at startup, we go
      * ahead and mark descendants of invalid blocks as FAILED_CHILD at that time,
      * instead of putting things in this set.
      */
    std::set<CBlockIndex*> g_failed_blocks;

    /** Dirty block index entries. */
    std::set<CBlockIndex*> setDirtyBlockIndex;

    /** Dirty block file entries. */
    std::set<int> setDirtyFileInfo;
} // anon namespace

CBlockIndex* FindForkInGlobalIndex(const CChain& chain, const CBlockLocator& locator)
{
    // Find the first block the caller has in the main chain
    for (const uint256& hash : locator.vHave) {
        BlockMap::iterator mi = mapBlockIndex.find(hash);
        if (mi != mapBlockIndex.end())
        {
            CBlockIndex* pindex = (*mi).second;
            if (chain.Contains(pindex))
                return pindex;
            if (pindex->GetAncestor(chain.Height()) == chain.Tip()) {
                return chain.Tip();
            }
        }
    }
    return chain.Genesis();
}

CCoinsViewDB *pcoinsdbview = nullptr;
CCoinsViewCache *pcoinsTip = nullptr;
CBlockTreeDB *pblocktree = nullptr;

CAssetsDB *passetsdb = nullptr;
CAssetsCache *passets = nullptr;
CLRUCache<std::string, CDatabasedAssetData> *passetsCache = nullptr;
CLRUCache<std::string, CMessage> *pMessagesCache = nullptr;
CLRUCache<std::string, int> *pMessageSubscribedChannelsCache = nullptr;
CLRUCache<std::string, int> *pMessagesSeenAddressCache = nullptr;
CMessageDB *pmessagedb = nullptr;
CMessageChannelDB *pmessagechanneldb = nullptr;
CMyRestrictedDB *pmyrestricteddb = nullptr;
CSnapshotRequestDB *pSnapshotRequestDb = nullptr;
CAssetSnapshotDB *pAssetSnapshotDb = nullptr;
CDistributeSnapshotRequestDB *pDistributeSnapshotDb = nullptr;

CLRUCache<std::string, CNullAssetTxVerifierString> *passetsVerifierCache = nullptr;
CLRUCache<std::string, int8_t> *passetsQualifierCache = nullptr;
CLRUCache<std::string, int8_t> *passetsRestrictionCache = nullptr;
CLRUCache<std::string, int8_t> *passetsSelfRestrictionCache = nullptr;
CLRUCache<std::string, int8_t> *passetsGlobalRestrictionCache = nullptr;
CLRUCache<std::string, int8_t> *passetsDepinTransferStateCache = nullptr;
CRestrictedDB *prestricteddb = nullptr;

enum FlushStateMode {
    FLUSH_STATE_NONE,
    FLUSH_STATE_IF_NEEDED,
    FLUSH_STATE_PERIODIC,
    FLUSH_STATE_ALWAYS
};

// See definition for documentation
static bool FlushStateToDisk(const CChainParams& chainParams, CValidationState &state, FlushStateMode mode, int nManualPruneHeight=0);
static void FindFilesToPruneManual(std::set<int>& setFilesToPrune, int nManualPruneHeight);
static void FindFilesToPrune(std::set<int>& setFilesToPrune, uint64_t nPruneAfterHeight);
bool CheckInputs(const CTransaction& tx, CValidationState &state, const CCoinsViewCache &inputs, bool fScriptChecks, script_verify_flags flags, bool cacheSigStore, bool cacheFullScriptStore, PrecomputedTransactionData& txdata, std::vector<CScriptCheck> *pvChecks = nullptr, std::shared_ptr<const ReferencedOutputs> pRefOutputs = nullptr, ChainContext chainCtx = {}, bool* pfUsesChainContext = nullptr, std::shared_ptr<PoseidonWorkBudget> poseidonWork = nullptr, std::shared_ptr<ScriptExecutionStatus> executionStatus = nullptr, bool fBlockValidation = false, std::shared_ptr<AssetAuthWorkBudget> assetAuthWork = nullptr);
static FILE* OpenUndoFile(const CDiskBlockPos &pos, bool fReadOnly = false);

bool CheckFinalTx(const CTransaction &tx, int flags)
{
    AssertLockHeld(cs_main);

    // By convention a negative value for flags indicates that the
    // current network-enforced consensus rules should be used. In
    // a future soft-fork scenario that would mean checking which
    // rules would be enforced for the next block and setting the
    // appropriate flags. At the present time no soft-forks are
    // scheduled, so no flags are set.
    flags = std::max(flags, 0);

    // CheckFinalTx() uses chainActive.Height()+1 to evaluate
    // nLockTime because when IsFinalTx() is called within
    // CBlock::AcceptBlock(), the height of the block *being*
    // evaluated is what is used. Thus if we want to know if a
    // transaction can be part of the *next* block, we need to call
    // IsFinalTx() with one more than chainActive.Height().
    const int nBlockHeight = chainActive.Height() + 1;

    // BIP113 requires that time-locked transactions have nLockTime set to
    // less than the median time of the previous block they're contained in.
    // When the next block is created its previous block will be the current
    // chain tip, so we use that to calculate the median time passed to
    // IsFinalTx() if LOCKTIME_MEDIAN_TIME_PAST is set.
    const int64_t nBlockTime = ((flags & LOCKTIME_MEDIAN_TIME_PAST) && chainActive.Tip())
                               ? chainActive.Tip()->GetMedianTimePast()
                               : GetAdjustedTime();

    return IsFinalTx(tx, nBlockHeight, nBlockTime);
}

bool TestLockPointValidity(const LockPoints* lp)
{
    AssertLockHeld(cs_main);
    assert(lp);
    // If there are relative lock times then the maxInputBlock will be set
    // If there are no relative lock times, the LockPoints don't depend on the chain
    if (lp->maxInputBlock) {
        // Check whether chainActive is an extension of the block at which the LockPoints
        // calculation was valid.  If not LockPoints are no longer valid
        if (!chainActive.Contains(lp->maxInputBlock)) {
            return false;
        }
    }

    // LockPoints still valid
    return true;
}

bool CheckSequenceLocks(const CTransaction &tx, int flags, LockPoints* lp, bool useExistingLockPoints)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(mempool.cs);

    CBlockIndex* tip = chainActive.Tip();
    assert(tip != nullptr);

    CBlockIndex index;
    index.pprev = tip;
    // CheckSequenceLocks() uses chainActive.Height()+1 to evaluate
    // height based locks because when SequenceLocks() is called within
    // ConnectBlock(), the height of the block *being*
    // evaluated is what is used.
    // Thus if we want to know if a transaction can be part of the
    // *next* block, we need to use one more than chainActive.Height()
    index.nHeight = tip->nHeight + 1;

    std::pair<int, int64_t> lockPair;
    if (useExistingLockPoints) {
        assert(lp);
        lockPair.first = lp->height;
        lockPair.second = lp->time;
    }
    else {
        // pcoinsTip contains the UTXO set for chainActive.Tip()
        CCoinsViewMemPool viewMemPool(pcoinsTip, mempool);
        std::vector<int> prevheights;
        prevheights.resize(tx.vin.size());
        for (size_t txinIndex = 0; txinIndex < tx.vin.size(); txinIndex++) {
            const CTxIn& txin = tx.vin[txinIndex];
            Coin coin;
            if (!viewMemPool.GetCoin(txin.prevout, coin)) {
                return error("%s: Missing input", __func__);
            }
            if (coin.nHeight == MEMPOOL_HEIGHT) {
                // Assume all mempool transaction confirm in the next block
                prevheights[txinIndex] = tip->nHeight + 1;
            } else {
                prevheights[txinIndex] = coin.nHeight;
            }
        }
        lockPair = CalculateSequenceLocks(tx, flags, &prevheights, index);
        if (lp) {
            lp->height = lockPair.first;
            lp->time = lockPair.second;
            // Also store the hash of the block with the highest height of
            // all the blocks which have sequence locked prevouts.
            // This hash needs to still be on the chain
            // for these LockPoint calculations to be valid
            // Note: It is impossible to correctly calculate a maxInputBlock
            // if any of the sequence locked inputs depend on unconfirmed txs,
            // except in the special case where the relative lock time/height
            // is 0, which is equivalent to no sequence lock. Since we assume
            // input height of tip+1 for mempool txs and test the resulting
            // lockPair from CalculateSequenceLocks against tip+1.  We know
            // EvaluateSequenceLocks will fail if there was a non-zero sequence
            // lock on a mempool input, so we can use the return value of
            // CheckSequenceLocks to indicate the LockPoints validity
            int maxInputHeight = 0;
            for (int height : prevheights) {
                // Can ignore mempool inputs since we'll fail if they had non-zero locks
                if (height != tip->nHeight+1) {
                    maxInputHeight = std::max(maxInputHeight, height);
                }
            }
            lp->maxInputBlock = tip->GetAncestor(maxInputHeight);
        }
    }
    return EvaluateSequenceLocks(index, lockPair);
}

// Returns the script flags which should be checked for a given block
static script_verify_flags GetBlockScriptFlags(const CBlockIndex* pindex, const Consensus::Params& chainparams);

static void LimitMempoolSize(CTxMemPool& pool, size_t limit, unsigned long age) {
    int expired = pool.Expire(GetTime() - age);
    if (expired != 0) {
        LogPrint(BCLog::MEMPOOL, "Expired %i transactions from the memory pool\n", expired);
    }

    std::vector<COutPoint> vNoSpendsRemaining;
    pool.TrimToSize(limit, &vNoSpendsRemaining);
    for (const COutPoint& removed : vNoSpendsRemaining)
        pcoinsTip->Uncache(removed);
}

/** Convert CValidationState to a human-readable message for logging */
std::string FormatStateMessage(const CValidationState &state)
{
    return strprintf("%s%s (code %i)",
        state.GetRejectReason(),
        state.GetDebugMessage().empty() ? "" : ", "+state.GetDebugMessage(),
        state.GetRejectCode());
}

static bool IsCurrentForFeeEstimation()
{
    AssertLockHeld(cs_main);
    if (IsInitialBlockDownload())
        return false;
    if (chainActive.Tip()->GetBlockTime() < (GetTime() - MAX_FEE_ESTIMATION_TIP_AGE))
        return false;
    if (chainActive.Height() < pindexBestHeader->nHeight - 1)
        return false;
    return true;
}

/* Make mempool consistent after a reorg, by re-adding or recursively erasing
 * disconnected block transactions from the mempool, and also removing any
 * other transactions from the mempool that are no longer valid given the new
 * tip/height.
 *
 * Note: we assume that disconnectpool only contains transactions that are NOT
 * confirmed in the current chain nor already in the mempool (otherwise,
 * in-mempool descendants of such transactions would be removed).
 *
 * Passing fAddToMempool=false will skip trying to add the transactions back,
 * and instead just erase from the mempool as needed.
 */

static void MempoolEvictScriptRuleEntries(CTxMemPool& pool);
// Set (under cs_main) when a tip change flipped the strict AuthScript activation
// of the mempool's candidate height; consumed by UpdateMempoolForReorg.
static bool g_fScriptRuleTransitionPending = false;

void UpdateMempoolForReorg(DisconnectedBlockTransactions &disconnectpool, bool fAddToMempool)
{
    AssertLockHeld(cs_main);
    std::vector<uint256> vHashUpdate;
    // disconnectpool's insertion_order index sorts the entries from
    // oldest to newest, but the oldest entry will be the last tx from the
    // latest mined block that was disconnected.
    // Iterate disconnectpool in reverse, so that we add transactions
    // back to the mempool starting with the earliest transaction that had
    // been previously seen in a block.
    auto it = disconnectpool.queuedTx.get<insertion_order>().rbegin();
    while (it != disconnectpool.queuedTx.get<insertion_order>().rend()) {
        // ignore validation errors in resurrected transactions
        CValidationState stateDummy;
        if (!fAddToMempool || (*it)->IsCoinBase() ||
            !AcceptToMemoryPool(mempool, stateDummy, *it, nullptr /* pfMissingInputs */,
                                true /* bypass_limits */, 0 /* nAbsurdFee */)) {
            // If the transaction doesn't make it in to the mempool, remove any
            // transactions that depend on it (which would now be orphans).
            mempool.removeRecursive(**it, MemPoolRemovalReason::REORG);
        } else if (mempool.exists((*it)->GetHash())) {
            vHashUpdate.push_back((*it)->GetHash());
        }
        ++it;
    }
    disconnectpool.queuedTx.clear();
    // AcceptToMemoryPool/addUnchecked all assume that new mempool entries have
    // no in-mempool children, which is generally not true when adding
    // previously-confirmed transactions back to the mempool.
    // UpdateTransactionsFromBlock finds descendants of any transactions in
    // the disconnectpool that were added back and cleans up the mempool state.
    mempool.UpdateTransactionsFromBlock(vHashUpdate);

    // We also need to remove any now-immature transactions
    mempool.removeForReorg(pcoinsTip, chainActive.Tip()->nHeight + 1, STANDARD_LOCKTIME_VERIFY_FLAGS);
    // Height-activated script rules: the per-tip transition sweep in DisconnectTip cannot see
    // a pending spend whose parent was confirmed in a block that is ALSO being
    // disconnected (the coin is then neither in the chain nor yet back in the
    // mempool). Now that disconnected transactions have been re-admitted, sweep
    // once more - but only if this reorg actually crossed the activation height.
    // An ordinary reorg entirely below (or above) it never pays for this; on a
    // chain with no scheduled activation that is every reorg.
    if (g_fScriptRuleTransitionPending) {
        g_fScriptRuleTransitionPending = false;
        MempoolEvictScriptRuleEntries(mempool);
        // Disconnected parents are available again only after re-admission.
        mempool.refreshDestinationIndexes(*pcoinsTip, chainActive.Height() + 1);
    }
    // DEPIN: a disconnected OPEN turns pending holder transfers unminable and
    // a disconnected state operation can turn a pending one into an invalid
    // transition; re-judge both against the new tip
    mempool.removeForDepinStateTip(passets, chainActive.Tip()->nHeight + 1);
    // Re-limit mempool size, in case we added any transactions
    LimitMempoolSize(mempool, gArgs.GetArg("-maxmempool", DEFAULT_MAX_MEMPOOL_SIZE) * 1000000, gArgs.GetArg("-mempoolexpiry", DEFAULT_MEMPOOL_EXPIRY) * 60 * 60);
}

// Used to avoid mempool polluting consensus critical paths if CCoinsViewMempool
// were somehow broken and returning the wrong scriptPubKeys
static bool CheckInputsFromMempoolAndCache(const CTransaction& tx, CValidationState &state, const CCoinsViewCache &view, CTxMemPool& pool,
                 script_verify_flags flags, bool cacheSigStore, PrecomputedTransactionData& txdata,
                 const std::shared_ptr<const ReferencedOutputs>& pRefOutputs, ChainContext chainCtx = {}, std::shared_ptr<PoseidonWorkBudget> poseidonWork = nullptr, bool* pfUsesChainContext = nullptr, std::shared_ptr<AssetAuthWorkBudget> assetAuthWork = nullptr) {
    AssertLockHeld(cs_main);

    // pool.cs should be locked already, but go ahead and re-take the lock here
    // to enforce that mempool doesn't change between when we check the view
    // and when we actually call through to CheckInputs
    LOCK(pool.cs);

    assert(!tx.IsCoinBase());
    for (const CTxIn& txin : tx.vin) {
        const Coin& coin = view.AccessCoin(txin.prevout);

        // At this point we haven't actually checked if the coins are all
        // available (or shouldn't assume we have, since CheckInputs does).
        // So we just return failure if the inputs are not available here,
        // and then only have to check equivalence for available inputs.
        if (coin.IsSpent()) return false;

        const CTransactionRef& txFrom = pool.get(txin.prevout.hash);
        if (txFrom) {
            assert(txFrom->GetHash() == txin.prevout.hash);
            assert(txFrom->vout.size() > txin.prevout.n);
            assert(txFrom->vout[txin.prevout.n] == coin.out);
        } else {
            const Coin& coinFromDisk = pcoinsTip->AccessCoin(txin.prevout);
            assert(!coinFromDisk.IsSpent());
            assert(coinFromDisk.out == coin.out);
        }
    }

    // Reference outputs were resolved from pcoinsTip under cs_main before the
    // first script check. Keep the same confirmed context for the consensus/cache
    // check: reference introspection also needs it on a script-cache miss.
    return CheckInputs(tx, state, view, true, flags, cacheSigStore, true, txdata, nullptr, pRefOutputs, chainCtx, pfUsesChainContext, poseidonWork, nullptr, false, assetAuthWork);
}

bool IsInactiveAuthScriptOutput(const CScript& scriptPubKey, const Consensus::Params& consensus, int nHeight)
{
    // Before a family activates, consensus leaves its OP_1/OP_2/OP_3 <32>
    // outputs spendable by anyone. Never relay them below their height.
    const bool fV1Active = consensus.IsPQWitnessActive(nHeight);
    const bool fStrictActive = fV1Active && consensus.IsStrictAuthScriptActive(nHeight);
    if (fStrictActive)
        return false;
    int version = -1;
    std::vector<unsigned char> program;
    if (!scriptPubKey.IsWitnessProgram(version, program) &&
        !GetAssetScriptWitnessProgram(scriptPubKey, version, program, nullptr, /*fStrictActive=*/true))
        return false;
    if (version == 1)
        return !fV1Active;
    return (version == 2 || version == 3);
}

static bool CreatesInactiveAuthScriptOutput(const CTransaction& tx, const Consensus::Params& consensus, int nHeight)
{
    for (const CTxOut& out : tx.vout) {
        if (IsInactiveAuthScriptOutput(out.scriptPubKey, consensus, nHeight))
            return true;
    }
    return false;
}

// Use the same candidate flags for initial admission and a reorg across H.
static bool LargeWitnessItemsActive(script_verify_flags flags)
{
    return bool(flags & (SCRIPT_VERIFY_MERKLE_INCLUSION | SCRIPT_VERIFY_CHECKSIGFROMSTACK |
                    SCRIPT_VERIFY_ED25519 | SCRIPT_VERIFY_CHECKSIGADD | SCRIPT_VERIFY_P256));
}

static bool AcceptToMemoryPoolWorker(const CChainParams& chainparams, CTxMemPool& pool, CValidationState& state, const CTransactionRef& ptx,
                              bool* pfMissingInputs, int64_t nAcceptTime,
                              bool bypass_limits, const CAmount& nAbsurdFee, std::vector<COutPoint>& coins_to_uncache, bool test_accept,
                              int64_t* pnVSize)
{
    const CTransaction& tx = *ptx;
    const uint256 hash = tx.GetHash();
    if (pnVSize) *pnVSize = -1;

    // Mempool transactions are validated as candidates for the next block:
    // that is the strict AuthScript activation context for every asset parser
    // reached from here (initial acceptance and re-admission after a reorg).
    const bool fStrictAuthScriptActive = chainparams.GetConsensus().IsStrictAuthScriptActive(chainActive.Height() + 1);
    CStrictAuthScriptContext strictAuthScriptContext(fStrictAuthScriptActive);

    /** XNA START */
    std::vector<std::pair<std::string, uint256>> vReissueAssets;
    AssertLockHeld(cs_main);
    if (pfMissingInputs)
        *pfMissingInputs = false;

    bool fCheckDuplicates = true;
    bool fCheckMempool = true;
    if (!CheckTransaction(tx, state, fCheckDuplicates, fCheckMempool))
        return false; // state filled in by CheckTransaction

    // Height-dependent half of the OP_XNA_ASSET placement rule, for the next
    // block. No peer penalty: a peer one block behind may still relay a
    // transaction that was valid for its own next block.
    if (chainparams.GetConsensus().IsXnaAssetStrictActive(chainActive.Height() + 1)) {
        CValidationState placementState;
        if (!Consensus::CheckXnaAssetStrictPlacement(tx, placementState))
            return state.DoS(0, false, REJECT_INVALID, placementState.GetRejectReason());
    }

    // No-RBF sequence rule for the next block, with no peer penalty for the
    // same reason. It does not depend on fRequireStandard: testnet and regtest
    // accept non-standard transactions, and a template must never contain a
    // transaction the next block rejects.
    if (chainparams.GetConsensus().IsNoRbfActive(chainActive.Height() + 1)) {
        CValidationState sequenceState;
        if (!Consensus::CheckNoRbfSequences(tx, sequenceState))
            return state.DoS(0, false, REJECT_INVALID, sequenceState.GetRejectReason(), false,
                             sequenceState.GetDebugMessage());
    }

    // Coinbase is only valid in a block, not as a loose transaction
    if (tx.IsCoinBase())
        return state.DoS(100, false, REJECT_INVALID, "coinbase");

    // Reject transactions with witness before segregated witness activates (override with -prematurewitness)
    bool witnessEnabled = IsWitnessEnabled(chainActive.Tip(), chainparams.GetConsensus());
    if (!gArgs.GetBoolArg("-prematurewitness", false) && tx.HasWitness() && !witnessEnabled) {
        return state.DoS(0, false, REJECT_NONSTANDARD, "no-witness-yet", true);
    }

    // Rather not work on nonstandard transactions (unless -testnet/-regtest)
    std::string reason;
    if (fRequireStandard && !IsStandardTx(tx, reason, witnessEnabled))
        return state.DoS(0, false, REJECT_NONSTANDARD, reason);

    // Consensus cleanup (BIP-54): refused on every network and before the
    // activation height too, so no block template can carry one.
    if (::GetSerializeSize(tx, SER_NETWORK, PROTOCOL_VERSION | SERIALIZE_TRANSACTION_NO_WITNESS) == 64)
        return state.DoS(0, false, REJECT_NONSTANDARD, "bad-txns-64-byte");

    // NIP-014: reference inputs are valid from their activation height
    // (evaluated for the next block). Below it a version 3 transaction without
    // them is an ordinary one, valid as in 1.0.7, which does not relay it.
    if (!chainparams.GetConsensus().IsRefInputsActive(chainActive.Height() + 1)) {
        if (!tx.vrefin.empty()) {
            return state.DoS(0, false, REJECT_INVALID, "bad-txns-vrefin-not-active");
        }
        if (fRequireStandard && tx.nVersion == 3) {
            return state.DoS(0, false, REJECT_NONSTANDARD, "version-v3-not-active");
        }
    }

    // Policy only: do not relay outputs to AuthScript families that do not
    // apply yet to the next block, so funds are not sent there by accident.
    if (CreatesInactiveAuthScriptOutput(tx, chainparams.GetConsensus(), chainActive.Height() + 1)) {
        return state.DoS(0, false, REJECT_NONSTANDARD, "authscript-output-not-active");
    }

    // Only accept nLockTime-using transactions that can be mined in the next
    // block; we don't want our mempool filled up with transactions that can't
    // be mined yet.
    if (!CheckFinalTx(tx, STANDARD_LOCKTIME_VERIFY_FLAGS))
        return state.DoS(0, false, REJECT_NONSTANDARD, "non-final");

    // is it already in the memory pool?
    if (pool.exists(hash)) {
        return state.Invalid(false, REJECT_DUPLICATE, "txn-already-in-mempool");
    }

    // Check for conflicts with in-memory transactions. Transaction replacement
    // was removed: the first transaction seen keeps its inputs, whatever fee or
    // sequence the newcomer uses.
    {
    LOCK(pool.cs); // protect pool.mapNextTx
    for (const CTxIn &txin : tx.vin)
    {
        if (pool.mapNextTx.count(txin.prevout)) {
            return state.Invalid(false, REJECT_DUPLICATE, "txn-mempool-conflict");
        }
    }
    }

    {
        CCoinsView dummy;
        CCoinsViewCache view(&dummy);

        LockPoints lp;
        {
        LOCK(pool.cs);
        CCoinsViewMemPool viewMemPool(pcoinsTip, pool);
        view.SetBackend(viewMemPool);

        // do all inputs exist?
        for (const CTxIn txin : tx.vin) {
            if (!pcoinsTip->HaveCoinInCache(txin.prevout)) {
                coins_to_uncache.push_back(txin.prevout);
            }
            if (!view.HaveCoin(txin.prevout)) {
                // Are inputs missing because we already have the tx?
                for (size_t out = 0; out < tx.vout.size(); out++) {
                    // Optimistically just do efficient check of cache for outputs
                    if (pcoinsTip->HaveCoinInCache(COutPoint(hash, out))) {
                        return state.Invalid(false, REJECT_DUPLICATE, "txn-already-known");
                    }
                }
                // Otherwise assume this might be an orphan tx for which we just haven't seen parents yet
                if (pfMissingInputs) {
                    *pfMissingInputs = true;
                }
                return false; // fMissingInputs and !state.IsInvalid() is used to detect this condition, don't set state.Invalid()
            }
        }

        // NIP-014: reference inputs must be confirmed and uncontested
        if (tx.nVersion == 3 && !tx.vrefin.empty()) {
            for (const auto& refout : tx.vrefin) {
                // Check 1: must exist in chain UTXO set (NOT mempool overlay)
                if (!pcoinsTip->HaveCoin(refout)) {
                    return state.DoS(0, false, REJECT_NONSTANDARD, "refinput-not-confirmed");
                }
                // Check 2: must not be spent by a mempool transaction
                if (pool.mapNextTx.count(refout)) {
                    return state.DoS(0, false, REJECT_NONSTANDARD, "refinput-spent-in-mempool");
                }
            }
        }

        // Bring the best block into scope
        view.GetBestBlock();

        // we have all inputs cached now, so switch back to dummy, so we don't need to keep lock on mempool
        view.SetBackend(dummy);

        // Only accept BIP68 sequence locked transactions that can be mined in the next
        // block; we don't want our mempool filled up with transactions that can't
        // be mined yet.
        // Must keep pool.cs for this unless we change CheckSequenceLocks to take a
        // CoinsViewCache instead of create its own
        if (!CheckSequenceLocks(tx, STANDARD_LOCKTIME_VERIFY_FLAGS, &lp))
            return state.DoS(0, false, REJECT_NONSTANDARD, "non-BIP68-final");

        } // end LOCK(pool.cs)

        CAmount nFees = 0;
        const int nSpendHeight = GetSpendHeight(view);
        if (!Consensus::CheckTxInputs(tx, state, view, nSpendHeight, nFees)) {
            return error("%s: Consensus::CheckTxInputs: %s, %s", __func__, tx.GetHash().ToString(), FormatStateMessage(state));
        }
#ifdef ENABLE_SELDON
        if (!seldon::CheckPending(state, chainActive.Tip(), pool, tx, nFees)) return false;
#endif

        /** XNA START */
        if (!AreAssetsDeployed()) {
            for (auto out : tx.vout) {
                if (out.scriptPubKey.IsAssetScript())
                    return state.DoS(100, false, REJECT_INVALID, "bad-txns-contained-asset-when-not-active");
            }
        }

        // DEPIN: what this transaction does with each DEPIN asset, computed
        // on the mempool view (so inputs that come from mempool ancestors are
        // seen), and the assets whose transfer state it changes. Consumed
        // below under pool.cs, before and after insertion.
        std::map<std::string, DepinTxContext> mapDepinCtx;
        std::set<std::string> setDepinStateOps;
        std::set<std::pair<std::string, std::string>> setDepinOwnerOps;
        if (AreAssetsDeployed()) {
            if (!Consensus::CheckTxAssets(tx, state, view, GetCurrentAssetCache(), nSpendHeight, true, vReissueAssets))
                return error("%s: Consensus::CheckTxAssets: %s, %s", __func__, tx.GetHash().ToString(),
                             FormatStateMessage(state));

            if (passets && !HasOnlyExactQualifierRemovals(tx, *passets, nSpendHeight))
                return state.Invalid(false, REJECT_NONSTANDARD, "nonstandard-inherited-qualifier-removal");

            BuildDepinTxContext(tx, view, GetCurrentAssetCache(), mapDepinCtx);
            GetDepinStateOperations(tx, setDepinStateOps);
            GetDepinOwnerAddressOperations(tx, setDepinOwnerOps);
        }
        /** XNA END */

        // Check for non-standard pay-to-script-hash in inputs
        const int nNextHeight = chainActive.Height() + 1;
        const auto& consensus = chainparams.GetConsensus();
        const script_verify_flags sigOpFlags =
            ApplyConsensusOptIns(STANDARD_SCRIPT_VERIFY_FLAGS, consensus, fStrictAuthScriptActive, nNextHeight);
        if (fRequireStandard && !AreInputsStandard(tx, view, GetOptionalSigOpCosts(sigOpFlags)))
            return state.Invalid(false, REJECT_NONSTANDARD, "bad-txns-nonstandard-inputs");

        if (tx.HasWitness() && fRequireStandard &&
            !IsWitnessStandard(tx, view, LargeWitnessItemsActive(sigOpFlags), sigOpFlags))
            return state.DoS(0, false, REJECT_NONSTANDARD, "bad-witness-nonstandard", true);

        int64_t nSigOpsCost = GetTransactionSigOpCost(tx, view, sigOpFlags);

        // From the NIP-028 height on, a standard transaction runs a bounded
        // number of signature checks in witness scripts: admission pays each
        // of them, under cs_main (CPU review, 16-11-2026).
        if (fRequireStandard) {
            const int64_t nWitnessSigOps = GetTransactionWitnessSigOpCost(tx, view, sigOpFlags);
            if (nWitnessSigOps > GetMaxStandardTxWitnessSigOps(chainActive.Height() + 1, consensus))
                return state.DoS(0, false, REJECT_NONSTANDARD, "bad-txns-too-many-witness-sigops", false,
                    strprintf("%d", nWitnessSigOps));
        }

        // nModifiedFees includes any fee deltas from PrioritiseTransaction
        CAmount nModifiedFees = nFees;
        pool.ApplyDelta(hash, nModifiedFees);

        // Keep track of transactions that spend a coinbase, which we re-scan
        // during reorgs to ensure COINBASE_MATURITY is still met.
        bool fSpendsCoinbase = false;
        for (const CTxIn &txin : tx.vin) {
            const Coin &coin = view.AccessCoin(txin.prevout);
            if (coin.IsCoinBase()) {
                fSpendsCoinbase = true;
                break;
            }
        }

        CTxMemPoolEntry entry(ptx, nFees, nAcceptTime, chainActive.Height(),
                              fSpendsCoinbase, nSigOpsCost, lp);
        // NIP-026: `fUsesChainContext` is finalised after CheckInputs
        // below populates `fUsesChainContext_local`; SetUsesChainContext
        // is called between CheckInputs and pool.addUnchecked.
        unsigned int nSize = entry.GetTxSize();
        // From the NIP-028 height on the size counts the script work, only
        // known once the scripts ran (A1). Before that height it is final now.
        const bool fWorkWeight = IsWorkWeightActive(chainActive.Height() + 1, consensus);
        if (pnVSize && !fWorkWeight) *pnVSize = nSize;
        // A test of acceptance prices a transaction: when the work counts, it
        // checks the fees once the size is final, so that a short fee reports
        // that size. Admission checks them here too, before running scripts.
        const bool fFeesAfterScripts = test_accept && fWorkWeight;

        // Check that the transaction doesn't have an excessive number of
        // sigops, making it impossible to mine. Since the coinbase transaction
        // itself can contain sigops MAX_STANDARD_TX_SIGOPS is less than
        // MAX_BLOCK_SIGOPS; we still consider this an invalid rather than
        // merely non-standard transaction.
        if (nSigOpsCost > MAX_STANDARD_TX_SIGOPS_COST)
            return state.DoS(0, false, REJECT_NONSTANDARD, "bad-txns-too-many-sigops", false,
                strprintf("%d", nSigOpsCost));

        // Consensus cleanup (BIP-54): refused on every network and before the
        // activation height too, so no block template can carry a transaction
        // that the rule rejects once it is active.
        const unsigned int nLegacySigOps = GetLegacyExecutedSigOpCount(tx, view, sigOpFlags);
        if (nLegacySigOps > MAX_TX_LEGACY_SIGOPS)
            return state.DoS(0, false, REJECT_NONSTANDARD, "bad-txns-legacy-sigops", false,
                strprintf("%u", nLegacySigOps));

        CAmount mempoolRejectFee = pool.GetMinFee(gArgs.GetArg("-maxmempool", DEFAULT_MAX_MEMPOOL_SIZE) * 1000000).GetFee(nSize);
        if (!bypass_limits && !fFeesAfterScripts && mempoolRejectFee > 0 && nModifiedFees < mempoolRejectFee) {
            return state.DoS(0, false, REJECT_INSUFFICIENTFEE, "mempool min fee not met", false, strprintf("%d < %d", nFees, mempoolRejectFee));
        }

        // No transactions are allowed below minRelayTxFee except from disconnected blocks
        if (!bypass_limits && !fFeesAfterScripts && nModifiedFees < ::minRelayTxFee.GetFee(nSize)) {
            LogPrintf("Modifed fees: %u, minrelayfee: %u\n", nModifiedFees, ::minRelayTxFee.GetFee(nSize));
            return state.DoS(0, false, REJECT_INSUFFICIENTFEE, "min relay fee not met");
        }

        if (nAbsurdFee && nFees > nAbsurdFee)
            return state.Invalid(false,
                REJECT_HIGHFEE, "absurdly-high-fee",
                strprintf("%d > %d", nFees, nAbsurdFee));

        // Calculate in-mempool ancestors, up to a limit.
        CTxMemPool::setEntries setAncestors;
        size_t nLimitAncestors = gArgs.GetArg("-limitancestorcount", DEFAULT_ANCESTOR_LIMIT);
        size_t nLimitAncestorSize = gArgs.GetArg("-limitancestorsize", DEFAULT_ANCESTOR_SIZE_LIMIT)*1000;
        size_t nLimitDescendants = gArgs.GetArg("-limitdescendantcount", DEFAULT_DESCENDANT_LIMIT);
        size_t nLimitDescendantSize = gArgs.GetArg("-limitdescendantsize", DEFAULT_DESCENDANT_SIZE_LIMIT)*1000;
        std::string errString;
        if (!pool.CalculateMemPoolAncestors(entry, setAncestors, nLimitAncestors, nLimitAncestorSize, nLimitDescendants, nLimitDescendantSize, errString)) {
            LogPrintf("%s - %s\n", __func__, errString);
            return state.DoS(0, false, REJECT_NONSTANDARD, "too-long-mempool-chain", false, errString);
        }

        // Hold pool.cs from here to the insertion, so that the checks below
        // and addUnchecked() see a consistent mempool.
        LOCK(pool.cs);

        script_verify_flags scriptVerifyFlags = STANDARD_SCRIPT_VERIFY_FLAGS;
        if (!chainparams.RequireStandard()) {
            scriptVerifyFlags = script_verify_flags::from_int(
                gArgs.GetArg("-promiscuousmempoolflags", scriptVerifyFlags.as_int()));
        }
        scriptVerifyFlags = ApplyConsensusOptIns(scriptVerifyFlags, chainparams.GetConsensus(), fStrictAuthScriptActive, chainActive.Height() + 1);

        // Check against previous transactions
        // This is done last to help prevent CPU exhaustion denial-of-service attacks.
        PrecomputedTransactionData txdata(tx);

        // NIP-014: resolve reference inputs for mempool script checks
        std::shared_ptr<ReferencedOutputs> pRefOutputs;
        if (tx.nVersion == 3 && !tx.vrefin.empty()) {
            pRefOutputs = std::make_shared<ReferencedOutputs>();
            pRefOutputs->reserve(tx.vrefin.size());
            for (const auto& refout : tx.vrefin) {
                const Coin& coin = pcoinsTip->AccessCoin(refout);
                assert(!coin.IsSpent()); // already verified in confirmed-and-uncontested check above
                pRefOutputs->push_back(coin.out);
            }
        }

        // NIP-026: chain context for mempool. HEIGHT is Tip + 1 (the block
        // this tx would be confirmed at, matching the CLTV/CheckFinalTx
        // convention). MTP is the median-time-past of the current tip.
        // fUsesChainContext_local is ORed by CheckInputs and later
        // recorded on the mempool entry for tip-change re-validation.
        ChainContext chainCtx{
            chainActive.Tip()->nHeight + 1,
            chainActive.Tip()->GetMedianTimePast(),
            GetChainIdForParams(chainparams),
            true
        };
        bool fUsesChainContext_local = false;
        const bool poseidonWorkActive = consensus.IsPoseidonWorkActive(chainActive.Height() + 1);
        std::shared_ptr<PoseidonWorkBudget> txPoseidonWork;
        if (scriptVerifyFlags & (SCRIPT_VERIFY_POSEIDON | SCRIPT_VERIFY_MERKLE_POSEIDON | SCRIPT_VERIFY_POSEIDON_WORK))
            txPoseidonWork = std::make_shared<PoseidonWorkBudget>(poseidonWorkActive ?
                GetMaxStandardTxPoseidonWork(chainActive.Height() + 1, consensus) : std::numeric_limits<uint64_t>::max());

        // NIP-054: the relay limit of OP_CHECKASSETAUTH work per transaction.
        const bool assetAuthActive = consensus.IsAssetAuthActive(chainActive.Height() + 1);
        std::shared_ptr<AssetAuthWorkBudget> txAssetAuthWork;
        if (scriptVerifyFlags & SCRIPT_VERIFY_ASSETAUTH)
            txAssetAuthWork = std::make_shared<AssetAuthWorkBudget>(assetAuthActive ?
                GetMaxStandardTxAssetAuthWork(chainActive.Height() + 1, consensus) : std::numeric_limits<uint64_t>::max());

        if (!CheckInputs(tx, state, view, true, scriptVerifyFlags, true, false, txdata, nullptr, pRefOutputs, chainCtx, &fUsesChainContext_local, txPoseidonWork, nullptr, false, txAssetAuthWork)) {
            if (state.IsError()) return false;
            if (txPoseidonWork && txPoseidonWork->Exceeded())
                return state.Invalid(false, REJECT_NONSTANDARD, "bad-txns-poseidon-work");
            if (txAssetAuthWork && txAssetAuthWork->Exceeded())
                return state.Invalid(false, REJECT_NONSTANDARD, "bad-txns-assetauth-work");
            // SCRIPT_VERIFY_CLEANSTACK requires SCRIPT_VERIFY_WITNESS, so we
            // need to turn both off, and compare against just turning off CLEANSTACK
            // to see if the failure is specifically due to witness validation.
            CValidationState stateDummy; // Want reported failures to be from first CheckInputs
            if (!tx.HasWitness() && CheckInputs(tx, stateDummy, view, true, scriptVerifyFlags & ~(SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_CLEANSTACK), true, false, txdata, nullptr, pRefOutputs, chainCtx, &fUsesChainContext_local) &&
                !CheckInputs(tx, stateDummy, view, true, scriptVerifyFlags & ~SCRIPT_VERIFY_CLEANSTACK, true, false, txdata, nullptr, pRefOutputs, chainCtx, &fUsesChainContext_local)) {
                // Only the witness is missing, so the transaction itself may be
                // fine: a third party may have stripped it. Witness failures
                // are mandatory, so drop the DoS score they carry.
                state.SetCorruptionPossible();
                state.ClearDoS();
            }
            if (stateDummy.IsError()) { state = stateDummy; return false; }
            return false; // state filled in by CheckInputs
        }

        // Check again against the current block tip's script verification
        // flags to cache our script execution flags. This is, of course,
        // useless if the next block has different script flags from the
        // previous one, but because the cache tracks script flags for us it
        // will auto-invalidate and we'll just have a few blocks of extra
        // misses on soft-fork activation.
        //
        // This is also useful in case of bugs in the standard flags that cause
        // transactions to pass as valid when they're actually invalid. For
        // instance the STRICTENC flag was incorrectly allowing certain
        // CHECKSIG NOT scripts to pass, even though they were invalid.
        //
        // There is a similar check in CreateNewBlock() to prevent creating
        // invalid blocks (using TestBlockValidity), however allowing such
        // transactions into the mempool can be exploited as a DoS attack.
        script_verify_flags currentBlockScriptVerifyFlags = GetBlockScriptFlags(chainActive.Tip(), GetParams().GetConsensus());
        // The transaction is a candidate for the NEXT block. Every flag that
        // depends on the network and the height (all consensus opt-ins: strict
        // AuthScript families, NIP-041, the opt-in switches and the per-feature
        // heights) takes that block's state, otherwise a spend valid from the
        // first active block would be refused while the tip is still the last
        // inactive one, and vice versa after a reorg below an activation.
        currentBlockScriptVerifyFlags &= ~CONSENSUS_OPT_IN_FLAGS;
        currentBlockScriptVerifyFlags |= ApplyConsensusOptIns(SCRIPT_VERIFY_NONE, chainparams.GetConsensus(),
            fStrictAuthScriptActive, chainActive.Height() + 1);
        // Mine using consensus cost, never the potentially weaker flags from
        // -promiscuousmempoolflags (which can skip witness execution entirely).
        std::shared_ptr<PoseidonWorkBudget> consensusPoseidonWork;
        if (currentBlockScriptVerifyFlags & (SCRIPT_VERIFY_POSEIDON | SCRIPT_VERIFY_MERKLE_POSEIDON | SCRIPT_VERIFY_POSEIDON_WORK))
            consensusPoseidonWork = std::make_shared<PoseidonWorkBudget>(poseidonWorkActive ?
                GetMaxStandardTxPoseidonWork(chainActive.Height() + 1, consensus) : std::numeric_limits<uint64_t>::max());
        // NIP-054: the work recorded on the entry is the consensus cost that
        // block assembly adds up against the block budget (GetMaxBlockAssetAuthWork).
        std::shared_ptr<AssetAuthWorkBudget> consensusAssetAuthWork;
        if (currentBlockScriptVerifyFlags & SCRIPT_VERIFY_ASSETAUTH)
            consensusAssetAuthWork = std::make_shared<AssetAuthWorkBudget>(assetAuthActive ?
                GetMaxStandardTxAssetAuthWork(chainActive.Height() + 1, consensus) : std::numeric_limits<uint64_t>::max());
        if (!CheckInputsFromMempoolAndCache(tx, state, view, pool, currentBlockScriptVerifyFlags, true, txdata, pRefOutputs, chainCtx, consensusPoseidonWork, &fUsesChainContext_local, consensusAssetAuthWork))
        {
            if (state.IsError()) return false;
            if (consensusPoseidonWork && consensusPoseidonWork->Exceeded())
                return state.Invalid(false, REJECT_NONSTANDARD, "bad-txns-poseidon-work");
            if (consensusAssetAuthWork && consensusAssetAuthWork->Exceeded())
                return state.Invalid(false, REJECT_NONSTANDARD, "bad-txns-assetauth-work");
            // If we're using promiscuousmempoolflags, we may hit this normally
            // Check if current block has some flags that scriptVerifyFlags
            // does not before printing an ominous warning
            if (!(~scriptVerifyFlags & currentBlockScriptVerifyFlags)) {
                return error("%s: BUG! PLEASE REPORT THIS! ConnectInputs failed against latest-block but not STANDARD flags %s, %s",
                    __func__, hash.ToString(), FormatStateMessage(state));
            } else {
                if (!CheckInputs(tx, state, view, true, MANDATORY_SCRIPT_VERIFY_FLAGS, true, false, txdata, nullptr, pRefOutputs, chainCtx)) {
                    return error("%s: ConnectInputs failed against MANDATORY but not STANDARD flags due to promiscuous mempool %s, %s",
                        __func__, hash.ToString(), FormatStateMessage(state));
                } else {
                    LogPrintf("Warning: -promiscuousmempool flags set to not include currently enforced soft forks, this may break mining or otherwise cause instability!\n");
                }
            }
        }

        entry.SetPoseidonWork(consensusPoseidonWork ? consensusPoseidonWork->Used() : 0);
        entry.SetAssetAuthWork(consensusAssetAuthWork ? consensusAssetAuthWork->Used() : 0);

        // From the NIP-028 height on, the script work counts in the virtual
        // size (A1, CPU review 16-11-2026). It is only known now that the
        // scripts ran: the fees and the package limits checked above with
        // the weight alone are checked again with the final size (the fees
        // of a test of acceptance, only here).
        entry.SetWorkWeight(GetTransactionWorkWeight(entry.GetPoseidonWork(), entry.GetAssetAuthWork(),
                                                     chainActive.Height() + 1, consensus));
        const unsigned int nWeightSize = nSize;
        nSize = entry.GetTxSize();
        if (pnVSize) *pnVSize = nSize;
        if (fFeesAfterScripts || nSize != nWeightSize) {
            mempoolRejectFee = pool.GetMinFee(gArgs.GetArg("-maxmempool", DEFAULT_MAX_MEMPOOL_SIZE) * 1000000).GetFee(nSize);
            if (!bypass_limits && mempoolRejectFee > 0 && nModifiedFees < mempoolRejectFee) {
                return state.DoS(0, false, REJECT_INSUFFICIENTFEE, "mempool min fee not met", false,
                    strprintf("%d < %d with the script work", nFees, mempoolRejectFee));
            }
            if (!bypass_limits && nModifiedFees < ::minRelayTxFee.GetFee(nSize)) {
                return state.DoS(0, false, REJECT_INSUFFICIENTFEE, "min relay fee not met", false,
                    strprintf("%d < %d with the script work", nModifiedFees, ::minRelayTxFee.GetFee(nSize)));
            }
        }
        if (nSize != nWeightSize) {
            setAncestors.clear();
            if (!pool.CalculateMemPoolAncestors(entry, setAncestors, nLimitAncestors, nLimitAncestorSize, nLimitDescendants, nLimitDescendantSize, errString)) {
                LogPrintf("%s - %s\n", __func__, errString);
                return state.DoS(0, false, REJECT_NONSTANDARD, "too-long-mempool-chain", false, errString);
            }
        }

        // NIP-026: every entry that exercised OP_CHAINCONTEXT runs its scripts
        // again at each tip change, on one thread and under cs_main. Bound the
        // weight of those entries so that this work stays bounded too.
        if (fUsesChainContext_local) {
            const int64_t nMaxChainContextWeight = gArgs.GetArg("-maxmempoolchaincontext", DEFAULT_MAX_MEMPOOL_CHAINCONTEXT_WEIGHT);
            if ((int64_t)(pool.GetChainContextWeight() + entry.GetTxWeight()) > nMaxChainContextWeight)
                return state.DoS(0, false, REJECT_NONSTANDARD, "chaincontext-mempool-full");
        }

        // DEPIN: at most one pending transfer state operation per asset in
        // the mempool. Checked here, under pool.cs, before anything is
        // inserted: a second operation is rejected without mutating the pool
        // (so it never sits in the mempool, and test_accept never inserts).
        for (const auto& depinAsset : setDepinStateOps) {
            auto pendingIt = pool.mapDepinStateChanges.find(depinAsset);
            if (pendingIt == pool.mapDepinStateChanges.end())
                continue;
            for (const uint256& pendingHash : pendingIt->second) {
                // A pending operation that spends an output of THIS
                // transaction is its own descendant, met out of order while
                // a reorg resurrects the disconnected parent. It is not a
                // competitor: its transition was built on the state the
                // parent produces, so removeForDepinStateTip drops it right
                // after the resurrection. Rejecting the parent here would
                // instead orphan both.
                bool fDescendant = false;
                CTxMemPool::txiter pendingTxIt = pool.mapTx.find(pendingHash);
                if (pendingTxIt != pool.mapTx.end()) {
                    for (const CTxIn& pendingIn : pendingTxIt->GetTx().vin) {
                        if (pendingIn.prevout.hash == hash) {
                            fDescendant = true;
                            break;
                        }
                    }
                }
                if (fDescendant)
                    continue;

                return state.DoS(0, false, REJECT_INVALID, "bad-txns-depin-state-change-already-in-mempool");
            }
        }

        // DEPIN: at most one pending owner operation per (asset, address).
        // Both were judged against the same tip, so once one confirms the
        // other is a freeze of a frozen address or an unfreeze of an active
        // one. Policy only: removeForBlock and removeForDepinStateTip re-judge
        // whatever is pending when the tip changes. A pending operation that
        // descends from this transaction is met out of order during a reorg,
        // as above.
        for (const auto& ownerOp : setDepinOwnerOps) {
            auto pendingIt = pool.mapDepinOwnerAddressOps.find(ownerOp);
            if (pendingIt == pool.mapDepinOwnerAddressOps.end())
                continue;
            for (const uint256& pendingHash : pendingIt->second) {
                bool fDescendant = false;
                CTxMemPool::txiter pendingTxIt = pool.mapTx.find(pendingHash);
                if (pendingTxIt != pool.mapTx.end()) {
                    for (const CTxIn& pendingIn : pendingTxIt->GetTx().vin) {
                        if (pendingIn.prevout.hash == hash) {
                            fDescendant = true;
                            break;
                        }
                    }
                }
                if (fDescendant)
                    continue;

                return state.DoS(0, false, REJECT_INVALID, "bad-txns-depin-owner-change-already-in-mempool");
            }
        }

        // One pending change per tag and address, and one pending freeze and
        // unfreeze per restricted asset. A transaction that repeats one is
        // refused here, before it is stored: the bookkeeping below only
        // records the ones that were accepted.
        if (AreAssetsDeployed()) {
            std::set<std::pair<std::string, std::string> > setTagsAdded, setTagsRemoved;
            std::set<std::string> setGlobalFreezes, setGlobalUnfreezes;
            for (const auto& out : tx.vout) {
                if (out.scriptPubKey.IsNullGlobalRestrictionAssetTxDataScript()) {
                    CNullAssetTxData globalNullData;
                    // DEPIN state operations are tracked in mapDepinStateChanges above
                    if (!GlobalAssetNullDataFromScript(out.scriptPubKey, globalNullData) || IsAssetNameADEPIN(globalNullData.asset_name))
                        continue;
                    if (globalNullData.flag == 1) {
                        if (pool.mapGlobalFreezingAssetTransactions.count(globalNullData.asset_name) || !setGlobalFreezes.insert(globalNullData.asset_name).second)
                            return state.DoS(0, false, REJECT_INVALID, "bad-txns-global-freeze-already-in-mempool");
                    } else if (globalNullData.flag == 0) {
                        if (pool.mapGlobalUnFreezingAssetTransactions.count(globalNullData.asset_name) || !setGlobalUnfreezes.insert(globalNullData.asset_name).second)
                            return state.DoS(0, false, REJECT_INVALID, "bad-txns-global-unfreeze-already-in-mempool");
                    }
                } else if (out.scriptPubKey.IsNullAssetTxDataScript()) {
                    CNullAssetTxData addressNullData;
                    std::string address;
                    if (!AssetNullDataFromScript(out.scriptPubKey, addressNullData, address) || !IsAssetNameAQualifier(addressNullData.asset_name))
                        continue;
                    const auto tag = std::make_pair(address, addressNullData.asset_name);
                    if (addressNullData.flag == (int) QualifierType::ADD_QUALIFIER) {
                        if (pool.mapAddressAddedTag.count(tag) || !setTagsAdded.insert(tag).second)
                            return state.DoS(0, false, REJECT_INVALID, "bad-txns-adding-tag-already-in-mempool");
                    } else {
                        if (pool.mapAddressRemoveTag.count(tag) || !setTagsRemoved.insert(tag).second)
                            return state.DoS(0, false, REJECT_INVALID, "bad-txns-remove-tag-already-in-mempool");
                    }
                }
            }
        }

        if (test_accept) {
            // Tx was accepted, but not added
            return true;
        }

        // This transaction should only count for fee estimation if:
        // - it's not being readded during a reorg which bypasses typical mempool fee limits
        // - the node is not behind
        // - the transaction is not dependent on any other transactions in the mempool
        bool validForFeeEstimation = !bypass_limits && IsCurrentForFeeEstimation() && pool.HasNoInputsOf(tx);

        // NIP-026: record whether any script in this tx exercised
        // OP_CHAINCONTEXT. Drives re-validation in removeForNewTip.
        entry.SetUsesChainContext(fUsesChainContext_local);

        // Store transaction in memory
        pool.addUnchecked(hash, entry, setAncestors, validForFeeEstimation);

        // DEPIN bookkeeping, right after insertion so that any later removal
        // (LimitMempoolSize included) goes through removeUnchecked and cleans
        // it up: pending state operations, and holder transfers -- transfers
        // of &X without the owner escort, the only ones a CLOSE / SEAL
        // invalidates.
        for (const auto& depinAsset : setDepinStateOps) {
            pool.mapDepinStateChanges[depinAsset].insert(hash);
            pool.mapHashDepinStateChanges[hash].insert(depinAsset);
        }
        for (const auto& depinItem : mapDepinCtx) {
            if (depinItem.second.transfersAsset && !depinItem.second.Escorted()) {
                pool.mapDepinHolderTransfers[depinItem.first].insert(hash);
                pool.mapHashDepinHolderTransfers[hash].insert(depinItem.first);
            }
        }
        for (const auto& ownerOp : setDepinOwnerOps) {
            pool.mapDepinOwnerAddressOps[ownerOp].insert(hash);
            pool.mapHashDepinOwnerAddressOps[hash].insert(ownerOp);
        }

        // Add memory address index
        if (fAddressIndex) {
            pool.addAddressIndex(entry, view, chainActive.Height() + 1);
        }

        // Add memory spent index
        if (fSpentIndex) {
            pool.addSpentIndex(entry, view, chainActive.Height() + 1);
        }

        // trim mempool and check if tx was trimmed
        if (!bypass_limits) {
            LimitMempoolSize(pool, gArgs.GetArg("-maxmempool", DEFAULT_MAX_MEMPOOL_SIZE) * 1000000, gArgs.GetArg("-mempoolexpiry", DEFAULT_MEMPOOL_EXPIRY) * 60 * 60);
            if (!pool.exists(hash))
                return state.DoS(0, false, REJECT_INSUFFICIENTFEE, "mempool full");
        }

        for (auto out : vReissueAssets) {
            mapReissuedAssets.insert(out);
            mapReissuedTx.insert(std::make_pair(out.second, out.first));
        }

        if (AreAssetsDeployed()) {
            for (auto out : tx.vout) {
                if (out.scriptPubKey.IsAssetScript()) {
                    CAssetOutputEntry data;
                    if (!GetAssetData(out.scriptPubKey, data))
                        continue;
                    if (data.type == TX_NEW_ASSET && !IsAssetNameAnOwner(data.assetName)) {
                        pool.mapAssetToHash[data.assetName] = hash;
                        pool.mapHashToAsset[hash] = data.assetName;
                    }

                    // Keep track of all restricted assets tx that can become invalid if qualifier or verifiers are changed
                    if (AreRestrictedAssetsDeployed()) {
                        if (IsAssetNameAnRestricted(data.assetName)) {
                            std::string address = EncodeDestination(data.destination);
                            pool.mapAddressesQualifiersChanged[address].insert(hash);
                            pool.mapHashQualifiersChanged[hash].insert(address);

                            pool.mapAssetVerifierChanged[data.assetName].insert(hash);
                            pool.mapHashVerifierChanged[hash].insert(data.assetName);
                        }
                    }
                } else if (out.scriptPubKey.IsNullGlobalRestrictionAssetTxDataScript()) {
                    CNullAssetTxData globalNullData;
                    // DEPIN state operations are tracked in mapDepinStateChanges above
                    if (GlobalAssetNullDataFromScript(out.scriptPubKey, globalNullData) && !IsAssetNameADEPIN(globalNullData.asset_name)) {
                        // A repeated one was refused before the transaction was stored
                        if (globalNullData.flag == 1) {
                            pool.mapGlobalFreezingAssetTransactions[globalNullData.asset_name].insert(tx.GetHash());
                            pool.mapHashGlobalFreezingAssetTransactions[tx.GetHash()].insert(globalNullData.asset_name);
                        } else if (globalNullData.flag == 0) {
                            pool.mapGlobalUnFreezingAssetTransactions[globalNullData.asset_name].insert(tx.GetHash());
                            pool.mapHashGlobalUnFreezingAssetTransactions[tx.GetHash()].insert(globalNullData.asset_name);
                        }
                    }
                } else if (out.scriptPubKey.IsNullAssetTxDataScript()) {
                    // We need to track all tags that are being adding to address, that live in the mempool
                    // This will allow us to keep the mempool clean, and only allow one tag per address at a time into the mempool
                    // (a repeated one was refused before the transaction was stored)
                    CNullAssetTxData addressNullData;
                    std::string address;
                    if (AssetNullDataFromScript(out.scriptPubKey, addressNullData, address)) {
                        if (IsAssetNameAQualifier(addressNullData.asset_name)) {
                            if (addressNullData.flag == (int) QualifierType::ADD_QUALIFIER) {
                                // Adding a qualifier to an address
                                pool.mapAddressAddedTag[std::make_pair(address, addressNullData.asset_name)].insert(tx.GetHash());
                                pool.mapHashToAddressAddedTag[tx.GetHash()].insert(std::make_pair(address, addressNullData.asset_name));
                            } else {
                                pool.mapAddressRemoveTag[std::make_pair(address, addressNullData.asset_name)].insert(tx.GetHash());
                                pool.mapHashToAddressRemoveTag[tx.GetHash()].insert(std::make_pair(address, addressNullData.asset_name));
                            }
                        }
                    }
                }
            }
        }

        // Keep track of all restricted assets tx that can become invalid if address or assets are marked as frozen
        if (AreRestrictedAssetsDeployed()) {
            for (auto in : tx.vin) {
                const Coin coin = pcoinsTip->AccessCoin(in.prevout);

                const CStrictAuthScriptContext inputContext(coin.StrictAssetContext());
                if (!coin.IsAsset())
                    continue;

                CAssetOutputEntry data;
                if (GetAssetData(coin.out.scriptPubKey, data)) {

                    if (IsAssetNameAnRestricted(data.assetName)) {
                        pool.mapAssetMarkedGlobalFrozen[data.assetName].insert(hash);
                        pool.mapHashMarkedGlobalFrozen[hash].insert(data.assetName);

                        auto pair = std::make_pair(EncodeDestination(data.destination), data.assetName);
                        pool.mapAddressesMarkedFrozen[pair].insert(hash);
                        pool.mapHashToAddressMarkedFrozen[hash].insert(pair);
                    }
                }
            }
        }
    }

    GetMainSignals().TransactionAddedToMempool(ptx);

    return true;
}

/** (try to) add transaction to memory pool with a specified acceptance time **/
static bool AcceptToMemoryPoolWithTime(const CChainParams& chainparams, CTxMemPool& pool, CValidationState &state, const CTransactionRef &tx,
                        bool* pfMissingInputs, int64_t nAcceptTime,
                        bool bypass_limits, const CAmount nAbsurdFee, bool test_accept, int64_t* pnVSize = nullptr)
{
    std::vector<COutPoint> coins_to_uncache;
    bool res = AcceptToMemoryPoolWorker(chainparams, pool, state, tx, pfMissingInputs, nAcceptTime, bypass_limits, nAbsurdFee, coins_to_uncache, test_accept, pnVSize);
    if (!res) {
        for (const COutPoint& hashTx : coins_to_uncache)
            pcoinsTip->Uncache(hashTx);
        // Near a unified fork activation height a peer one block ahead or
        // behind validates the next block against other rules (new opcodes,
        // DEPIN, long asset names...): a refused transaction does not punish
        // it, or the network would split between upgraded nodes at the fork.
        if (state.IsInvalid() && IsNearForkActivation(chainparams.GetConsensus(), chainActive.Height() + 1))
            state.ClearDoS();
    }
    // After we've (potentially) uncached entries, ensure our coins cache is still within its size limits
    CValidationState stateDummy;
    FlushStateToDisk(chainparams, stateDummy, FLUSH_STATE_PERIODIC);
    return res;
}

bool AcceptToMemoryPool(CTxMemPool& pool, CValidationState &state, const CTransactionRef &tx,
                        bool* pfMissingInputs,
                        bool bypass_limits, const CAmount nAbsurdFee, bool test_accept, int64_t* pnVSize)
{
    const CChainParams& chainparams = GetParams();
    return AcceptToMemoryPoolWithTime(chainparams, pool, state, tx, pfMissingInputs, GetTime(), bypass_limits, nAbsurdFee, test_accept, pnVSize);
}

bool GetTimestampIndex(const unsigned int &high, const unsigned int &low, const bool fActiveOnly, std::vector<std::pair<uint256, unsigned int> > &hashes)
{
    if (!fTimestampIndex)
        return error("Timestamp index not enabled");

    if (!pblocktree->ReadTimestampIndex(high, low, fActiveOnly, hashes))
        return error("Unable to get hashes for timestamps");

    return true;
}

bool GetSpentIndex(CSpentIndexKey &key, CSpentIndexValue &value)
{
    if (!fSpentIndex)
        return false;

    if (mempool.getSpentIndex(key, value))
        return true;

    if (!pblocktree->ReadSpentIndex(key, value))
        return false;

    return true;
}

bool HashOnchainActive(const uint256 &hash)
{
    CBlockIndex* pblockindex = mapBlockIndex[hash];

    if (!chainActive.Contains(pblockindex)) {
        return false;
    }

    return true;
}

bool GetAddressIndex(const CDestinationIndexData& addressData, std::string assetName,
                     std::vector<std::pair<CAddressIndexKey, CAmount> > &addressIndex, int start, int end)
{
    if (!fAddressIndex)
        return error("address index not enabled");

    if (!pblocktree->ReadAddressIndex(addressData, assetName, addressIndex, start, end))
        return error("unable to get txids for address");

    return true;
}

bool GetAddressIndex(const CDestinationIndexData& addressData,
                     std::vector<std::pair<CAddressIndexKey, CAmount> > &addressIndex, int start, int end)
{
    if (!fAddressIndex)
        return error("address index not enabled");

    if (!pblocktree->ReadAddressIndex(addressData, addressIndex, start, end))
        return error("unable to get txids for address");

    return true;
}

bool GetAddressUnspent(const CDestinationIndexData& addressData, std::string assetName,
                       std::vector<std::pair<CAddressUnspentKey, CAddressUnspentValue> > &unspentOutputs)
{
    if (!fAddressIndex)
        return error("address index not enabled");

    if (!pblocktree->ReadAddressUnspentIndex(addressData, assetName, unspentOutputs))
        return error("unable to get txids for address");

    return true;
}

bool GetAddressUnspent(const CDestinationIndexData& addressData,
                       std::vector<std::pair<CAddressUnspentKey, CAddressUnspentValue> > &unspentOutputs)
{
    if (!fAddressIndex)
        return error("address index not enabled");

    if (!pblocktree->ReadAddressUnspentIndex(addressData, unspentOutputs))
        return error("unable to get txids for address");

    return true;
}

/** Return transaction in txOut, and if it was found inside a block, its hash is placed in hashBlock */
bool GetTransaction(const uint256 &hash, CTransactionRef &txOut, const Consensus::Params& consensusParams, uint256 &hashBlock, bool fAllowSlow)
{
    CBlockIndex *pindexSlow = nullptr;

    LOCK(cs_main);

    CTransactionRef ptx = mempool.get(hash);
    if (ptx)
    {
        txOut = ptx;
        return true;
    }

    if (fTxIndex) {
        CDiskTxPos postx;
        if (pblocktree->ReadTxIndex(hash, postx)) {
            CAutoFile file(OpenBlockFile(postx, true), SER_DISK, CLIENT_VERSION);
            if (file.IsNull())
                return error("%s: OpenBlockFile failed", __func__);
            CBlockHeader header;
            try {
                file >> header;
                fseek(file.Get(), postx.nTxOffset, SEEK_CUR);
                file >> txOut;
            } catch (const std::exception& e) {
                return error("%s: Deserialize or I/O error - %s", __func__, e.what());
            }
            hashBlock = header.GetHash();
            if (txOut->GetHash() != hash)
                return error("%s: txid mismatch", __func__);
            return true;
        }

        // transaction not found in index, nothing more can be done
        return false;
    }

    if (fAllowSlow) { // use coin database to locate block that contains transaction, and scan it
        const Coin& coin = AccessByTxid(*pcoinsTip, hash);
        if (!coin.IsSpent()) pindexSlow = chainActive[coin.nHeight];
    }

    if (pindexSlow) {
        CBlock block;
        if (ReadBlockFromDisk(block, pindexSlow, consensusParams)) {
            for (const auto& tx : block.vtx) {
                if (tx->GetHash() == hash) {
                    txOut = tx;
                    hashBlock = pindexSlow->GetBlockHash();
                    return true;
                }
            }
        }
    }

    return false;
}






//////////////////////////////////////////////////////////////////////////////
//
// CBlock and CBlockIndex
//

static bool WriteBlockToDisk(const CBlock& block, CDiskBlockPos& pos, const CMessageHeader::MessageStartChars& messageStart)
{
    // Open history file to append
    CAutoFile fileout(OpenBlockFile(pos), SER_DISK, CLIENT_VERSION);
    if (fileout.IsNull())
        return error("WriteBlockToDisk: OpenBlockFile failed");

    // Write index header
    unsigned int nSize = GetSerializeSize(fileout, block);
    fileout << FLATDATA(messageStart) << nSize;

    // Write block
    long fileOutPos = ftell(fileout.Get());
    if (fileOutPos < 0)
        return error("WriteBlockToDisk: ftell failed");
    pos.nPos = (unsigned int)fileOutPos;
    fileout << block;

    return true;
}

bool ReadBlockFromDisk(CBlock& block, const CDiskBlockPos& pos, const Consensus::Params& consensusParams)
{
    block.SetNull();

    // Open history file to read
    CAutoFile filein(OpenBlockFile(pos, true), SER_DISK, CLIENT_VERSION);
    if (filein.IsNull())
        return error("ReadBlockFromDisk: OpenBlockFile failed for %s", pos.ToString());

    // Read block
    try {
        filein >> block;
    }
    catch (const std::exception& e) {
        return error("%s: Deserialize or I/O error - %s at %s", __func__, e.what(), pos.ToString());
    }

    // Check the header
    if (!CheckProofOfWork(block.GetHash(), block.nBits, consensusParams))
        return error("ReadBlockFromDisk: Errors in block header at %s", pos.ToString());

    return true;
}

bool ReadBlockFromDisk(CBlock& block, const CBlockIndex* pindex, const Consensus::Params& consensusParams)
{
    if (!ReadBlockFromDisk(block, pindex->GetBlockPos(), consensusParams))
        return false;
    if (block.GetHash() != pindex->GetBlockHash())
        return error("ReadBlockFromDisk(CBlock&, CBlockIndex*): GetHash() doesn't match index for %s at %s",
                pindex->ToString(), pindex->GetBlockPos().ToString());
    return true;
}

CAmount GetBlockSubsidy(int nHeight, const Consensus::Params& consensusParams)
{
    // NIP-028: at and after the block-time-reduction activation height
    // (reset testnet: block 10), freeze the legacy halving index at the boundary
    // and add post-activation halvings on top, then halve the result, or
    // lower it a tranche from the 3000 XNA tranche on.
    // Pre-activation behaviour is byte-identical to the legacy curve.
    const bool fPostReduction =
        IsBlockTimeReductionActive(nHeight, consensusParams);

    int halvings;
    if (fPostReduction) {
        const int activation         = consensusParams.nBlockTimeReductionHeight;
        const int legacyAtActivation = activation
                                       / consensusParams.nSubsidyHalvingInterval;
        const int postHalvings       = (nHeight - activation)
                                       / consensusParams.nSubsidyHalvingIntervalPost;
        halvings = legacyAtActivation + postHalvings;
    } else {
        halvings = nHeight / consensusParams.nSubsidyHalvingInterval;
    }

    auto half = [fPostReduction](CAmount v) -> CAmount {
        return fPostReduction ? (v >> 1) : v;
    };

    // The tranches that mainnet reaches after the fork pay, from the fork
    // on, half the reward of the tranche below them: 3000 -> 1000,
    // 2000 -> 500, 1000 -> 250 and 500 -> 125 XNA per 30 s block. The
    // earlier tranches only follow the fork on testnet and regtest, and keep
    // the halved reward.
    auto lower = [fPostReduction](CAmount v, CAmount vPost) -> CAmount {
        return fPostReduction ? vPost : v;
    };

    // Go zero after 383 micro-halvings (10 years) Mined 21106329307 XNA
    // (legacy mainnet figures; the fork lowers them, and testnet emission
    // diverges from block 10 per NIP-028)

    if (halvings >= 383)
        return 0;

    // Force block reward to 500 after 216 micro-halvings. Mined 19903929307 XNA
    if (halvings >= 216)
        return lower(500 * COIN, 125 * COIN);

    // Force block reward to 1000 after 180 micro-halvings. Mined 19385529307 XNA
    if (halvings >= 180)
        return lower(1000 * COIN, 250 * COIN);

    // Force block reward to 2000 after 144 micro-halvings. Mined 18348729307 XNA
    if (halvings >= 144)
        return lower(2000 * COIN, 500 * COIN);

    // Force block reward to 3000 after 108 micro-halvings. Mined 16793529307 XNA
    if (halvings >= 108)
        return lower(3000 * COIN, 1000 * COIN);

    // Force block reward to 4000 after 72 micro-halvings. Mined 14719929307 XNA
    if (halvings >= 72)
        return half(4000 * COIN);

    // Force block reward to 5000 after 36 micro-halvings. Mined 12127929307 XNA
    if (halvings >= 36)
        return half(5000 * COIN);


    // Subsidy is cut 5% every nSubsidyHalvingInterval blocks. Wall-clock
    // cadence is preserved at ~10 days both pre-NIP-028 (14,400 × 60s)
    // and post-NIP-028 (28,800 × 30s).

    CAmount nSubsidy = 50000 * COIN;
    nSubsidy = nSubsidy * pow(0.95, halvings);
    return half(nSubsidy);
}

bool IsInitialBlockDownload()
{
    // Once this function has returned false, it must remain false.
    static std::atomic<bool> latchToFalse{false};
    // Optimization: pre-test latch before taking the lock.
    if (latchToFalse.load(std::memory_order_relaxed))
        return false;

    LOCK(cs_main);
    if (latchToFalse.load(std::memory_order_relaxed))
        return false;
    if (fImporting || fReindex)
    {
//        LogPrintf("IsInitialBlockDownload (importing or reindex)\n");
        return true;
    }
    if (chainActive.Tip() == nullptr)
    {
//        LogPrintf("IsInitialBlockDownload (tip is null)");
        return true;
    }
    if (chainActive.Tip()->nChainWork < nMinimumChainWork)
    {
//    		LogPrintf("IsInitialBlockDownload (min chain work)");
//    		LogPrintf("Work found: %s", chainActive.Tip()->nChainWork.GetHex());
//    		LogPrintf("Work needed: %s", nMinimumChainWork.GetHex());
        return true;
    }
    if (chainActive.Tip()->GetBlockTime() < (GetTime() - nMaxTipAge))
    {
//        LogPrintf("%s: (tip age): %d\n", __func__, nMaxTipAge);
        return true;
    }
//    LogPrintf("Leaving InitialBlockDownload (latching to false)\n");
    latchToFalse.store(true, std::memory_order_relaxed);
    return false;
}

bool IsInitialSyncSpeedUp()
{
    // Once this function has returned false, it must remain false.
    static std::atomic<bool> syncLatchToFalse{false};
    // Optimization: pre-test latch before taking the lock.
    if (syncLatchToFalse.load(std::memory_order_relaxed))
        return false;

    LOCK(cs_main);
    if (syncLatchToFalse.load(std::memory_order_relaxed))
        return false;
    if (fImporting || fReindex)
    {
//        LogPrintf("IsInitialBlockDownload (importing or reindex)\n");
        return true;
    }
    if (chainActive.Tip() == nullptr)
    {
//        LogPrintf("IsInitialBlockDownload (tip is null)");
        return true;
    }
    if (chainActive.Tip()->nChainWork < nMinimumChainWork)
    {
//    		LogPrintf("IsInitialBlockDownload (min chain work)");
//    		LogPrintf("Work found: %s", chainActive.Tip()->nChainWork.GetHex());
//    		LogPrintf("Work needed: %s", nMinimumChainWork.GetHex());
        return true;
    }
    if (chainActive.Tip()->GetBlockTime() < (GetTime() - (60 * 60 * 72))) // 3 Days
    {
//        LogPrintf("%s: (tip age): %d\n", __func__, nMaxTipAge);
        return true;
    }
//    LogPrintf("Leaving InitialBlockDownload (latching to false)\n");
    syncLatchToFalse.store(true, std::memory_order_relaxed);
    return false;
}

CBlockIndex *pindexBestForkTip = nullptr, *pindexBestForkBase = nullptr;

static void AlertNotify(const std::string& strMessage)
{
    uiInterface.NotifyAlertChanged();
    std::string strCmd = gArgs.GetArg("-alertnotify", "");
    if (strCmd.empty()) return;

    // Alert text should be plain ascii coming from a trusted source, but to
    // be safe we first strip anything not in safeChars, then add single quotes around
    // the whole string before passing it to the shell:
    std::string singleQuote("'");
    std::string safeStatus = SanitizeString(strMessage);
    safeStatus = singleQuote+safeStatus+singleQuote;
    boost::replace_all(strCmd, "%s", safeStatus);

    boost::thread t(runCommand, strCmd); // thread runs free
}

static void CheckForkWarningConditions()
{
    AssertLockHeld(cs_main);
    // Before we get past initial download, we cannot reliably alert about forks
    // (we assume we don't get stuck on a fork before finishing our initial sync)
    if (IsInitialBlockDownload())
        return;

    // If our best fork is no longer within 72 blocks (+/- 12 hours if no one mines it)
    // of our head, drop it
    if (pindexBestForkTip && chainActive.Height() - pindexBestForkTip->nHeight >= 72)
        pindexBestForkTip = nullptr;

    if (pindexBestForkTip || (pindexBestInvalid && pindexBestInvalid->nChainWork > chainActive.Tip()->nChainWork + (GetBlockProof(*chainActive.Tip()) * 6)))
    {
        if (!GetfLargeWorkForkFound() && pindexBestForkBase)
        {
            std::string warning = std::string("'Warning: Large-work fork detected, forking after block ") +
                pindexBestForkBase->phashBlock->ToString() + std::string("'");
            AlertNotify(warning);
        }
        if (pindexBestForkTip && pindexBestForkBase)
        {
            LogPrintf("%s: Warning: Large valid fork found\n  forking the chain at height %d (%s)\n  lasting to height %d (%s).\nChain state database corruption likely.\n", __func__,
                   pindexBestForkBase->nHeight, pindexBestForkBase->phashBlock->ToString(),
                   pindexBestForkTip->nHeight, pindexBestForkTip->phashBlock->ToString());
            SetfLargeWorkForkFound(true);
        }
        else
        {
            LogPrintf("%s: Warning: Found invalid chain at least ~6 blocks longer than our best chain.\nChain state database corruption likely.\n", __func__);
            SetfLargeWorkInvalidChainFound(true);
        }
    }
    else
    {
        SetfLargeWorkForkFound(false);
        SetfLargeWorkInvalidChainFound(false);
    }
}

static void CheckForkWarningConditionsOnNewFork(CBlockIndex* pindexNewForkTip)
{
    AssertLockHeld(cs_main);
    // If we are on a fork that is sufficiently large, set a warning flag
    CBlockIndex* pfork = pindexNewForkTip;
    CBlockIndex* plonger = chainActive.Tip();
    while (pfork && pfork != plonger)
    {
        while (plonger && plonger->nHeight > pfork->nHeight)
            plonger = plonger->pprev;
        if (pfork == plonger)
            break;
        pfork = pfork->pprev;
    }

    // We define a condition where we should warn the user about as a fork of at least 7 blocks
    // with a tip within 72 blocks (+/- 12 hours if no one mines it) of ours
    // We use 7 blocks rather arbitrarily as it represents just under 10% of sustained network
    // hash rate operating on the fork.
    // or a chain that is entirely longer than ours and invalid (note that this should be detected by both)
    // We define it this way because it allows us to only store the highest fork tip (+ base) which meets
    // the 7-block condition and from this always have the most-likely-to-cause-warning fork
    if (pfork && (!pindexBestForkTip || pindexNewForkTip->nHeight > pindexBestForkTip->nHeight) &&
            pindexNewForkTip->nChainWork - pfork->nChainWork > (GetBlockProof(*pfork) * 7) &&
            chainActive.Height() - pindexNewForkTip->nHeight < 72)
    {
        pindexBestForkTip = pindexNewForkTip;
        pindexBestForkBase = pfork;
    }

    CheckForkWarningConditions();
}

void static InvalidChainFound(CBlockIndex* pindexNew)
{
    if (!pindexBestInvalid || pindexNew->nChainWork > pindexBestInvalid->nChainWork)
        pindexBestInvalid = pindexNew;

    LogPrintf("%s: invalid block=%s  height=%d  log2_work=%.8g  date=%s\n", __func__,
      pindexNew->GetBlockHash().ToString(), pindexNew->nHeight,
      log(pindexNew->nChainWork.getdouble())/log(2.0), DateTimeStrFormat("%Y-%m-%d %H:%M:%S",
      pindexNew->GetBlockTime()));
    CBlockIndex *tip = chainActive.Tip();
    assert (tip);
    LogPrintf("%s:  current best=%s  height=%d  log2_work=%.8g  date=%s\n", __func__,
      tip->GetBlockHash().ToString(), chainActive.Height(), log(tip->nChainWork.getdouble())/log(2.0),
      DateTimeStrFormat("%Y-%m-%d %H:%M:%S", tip->GetBlockTime()));
    CheckForkWarningConditions();
}

void static InvalidBlockFound(CBlockIndex *pindex, const CValidationState &state) {
    if (!state.CorruptionPossible()) {
        pindex->nStatus |= BLOCK_FAILED_VALID;
        g_failed_blocks.insert(pindex);
        setDirtyBlockIndex.insert(pindex);
        setBlockIndexCandidates.erase(pindex);
        InvalidChainFound(pindex);
    }
}

void UpdateCoins(const CTransaction& tx, CCoinsViewCache& inputs, CTxUndo &txundo, int nHeight, uint256 blockHash, CAssetsCache* assetCache, std::pair<std::string, CBlockAssetUndo>* undoAssetData)
{
    // mark inputs spent
    if (!tx.IsCoinBase()) {
        txundo.vprevout.reserve(tx.vin.size());
        for (const CTxIn &txin : tx.vin) {
            txundo.vprevout.emplace_back();
            bool is_spent = inputs.SpendCoin(txin.prevout, &txundo.vprevout.back(), assetCache); /** XNA START */ /* Pass assetCache into function */ /** XNA END */
            assert(is_spent);
        }
    }
    // add outputs
    AddCoins(inputs, tx, nHeight, blockHash, false, assetCache, undoAssetData); /** XNA START */ /* Pass assetCache into function */ /** XNA END */
}

void UpdateCoins(const CTransaction& tx, CCoinsViewCache& inputs, int nHeight)
{
    CTxUndo txundo;
    UpdateCoins(tx, inputs, txundo, nHeight, uint256());
}

bool CScriptCheck::operator()() {
    CachingTransactionSignatureChecker checker(ptxTo, nIn, m_tx_out.nValue, cacheStore, *txdata, m_tx_out.scriptPubKey, m_allPrevouts.get(), m_refOutputs.get(), m_chainContext);
    checker.poseidonWorkBudget = m_poseidonWork.get();
    checker.assetAuthWorkBudget = m_assetAuthWork.get();
    return CheckWith(checker);
}

bool CScriptCheck::CheckWith(const BaseSignatureChecker& checker) {
    const CScript &scriptSig = ptxTo->vin[nIn].scriptSig;
    const CScriptWitness *witness = &ptxTo->vin[nIn].scriptWitness;
    bool ok = false;
    try {
        ok = VerifyScript(scriptSig, m_tx_out.scriptPubKey, witness, nFlags, checker, &error);
    } catch (const CryptoBackendError&) {
        // Also cover authentication checks outside EvalScript.
        error = SCRIPT_ERR_BACKEND_FAILURE;
    }
    // NIP-026: surface whether the script exercised OP_CHAINCONTEXT.
    // Read regardless of success — a failed script may have still touched
    // the opcode before failing, and the mempool wants an honest record.
    fChainContextObserved = checker.fChainContextObserved;
    if (error == SCRIPT_ERR_BACKEND_FAILURE && m_executionStatus)
        m_executionStatus->SetLocalFailure();
    return ok;
}

int GetSpendHeight(const CCoinsViewCache& inputs)
{
    LOCK(cs_main);
    CBlockIndex* pindexPrev = mapBlockIndex.find(inputs.GetBestBlock())->second;
    return pindexPrev->nHeight + 1;
}


static CuckooCache::cache<uint256, SignatureCacheHasher> scriptExecutionCache;
static uint256 scriptExecutionCacheNonce(GetRandHash());

void InitScriptExecutionCache() {
    // nMaxCacheSize is unsigned. If -maxsigcachesize is set to zero,
    // setup_bytes creates the minimum possible cache (2 elements).
    size_t nMaxCacheSize = std::min(std::max((int64_t)0, gArgs.GetArg("-maxsigcachesize", DEFAULT_MAX_SIG_CACHE_SIZE) / 2), MAX_MAX_SIG_CACHE_SIZE) * ((size_t) 1 << 20);
    size_t nElems = scriptExecutionCache.setup_bytes(nMaxCacheSize);
    LogPrintf("Using %zu MiB out of %zu/2 requested for script execution cache, able to store %zu elements\n",
            (nElems*sizeof(uint256)) >>20, (nMaxCacheSize*2)>>20, nElems);
}

// NIP-026: the script-execution cache is not flushed on tip changes. A result
// that read the chain position (OP_CHAINCONTEXT, or OP_CHECKASSETAUTH using
// the height) is never stored there (see CheckInputs), so every cached entry
// stays valid at any tip, and transactions already checked in the mempool are
// not executed again by every block template and block.

// NIP-026: drive mempool eviction of OP_CHAINCONTEXT-using entries that
// no longer validate against the new tip. Called from ConnectTip /
// DisconnectTip under cs_main.
static void MempoolRemoveForNewTip(CTxMemPool& pool,
                                   const CBlockIndex& tipNew,
                                   const CChainParams& chainparams)
{
    AssertLockHeld(cs_main);
    const ChainContext newCtx{
        tipNew.nHeight + 1,
        tipNew.GetMedianTimePast(),
        GetChainIdForParams(chainparams),
        true
    };
    const bool fStrictAuthScriptActive = chainparams.GetConsensus().IsStrictAuthScriptActive(tipNew.nHeight + 1);
    CStrictAuthScriptContext strictAuthScriptContext(fStrictAuthScriptActive);
    const script_verify_flags flags =
        ApplyConsensusOptIns(STANDARD_SCRIPT_VERIFY_FLAGS, chainparams.GetConsensus(), fStrictAuthScriptActive, tipNew.nHeight + 1);

    CCoinsViewMemPool viewMempool(pcoinsTip, pool);
    pool.removeForNewTip([&](const CTxMemPoolEntry& entry) -> bool {
        const CTransaction& tx = entry.GetTx();
        CCoinsViewCache view(&viewMempool);
        // A tagged contract may spend an unconfirmed parent. Never assert on
        // a chain-only view or retain an unverified cost when reorgs temporarily
        // remove that parent: evict it and its descendants for resubmission.
        if (!view.HaveInputs(tx)) return true;
        CValidationState stateDummy;
        PrecomputedTransactionData txdata(tx);
        std::shared_ptr<ReferencedOutputs> pRefOutputs;
        if (tx.nVersion == 3 && !tx.vrefin.empty()) {
            pRefOutputs = std::make_shared<ReferencedOutputs>();
            pRefOutputs->reserve(tx.vrefin.size());
            for (const auto& refout : tx.vrefin) {
                const Coin& coin = pcoinsTip->AccessCoin(refout);
                if (coin.IsSpent()) return true; // ref-input vanished → evict
                pRefOutputs->push_back(coin.out);
            }
        }
        // Re-validate against the new chain-position context. A false
        // return here means the tx's scripts no longer pass — most
        // commonly, a deadline-based covenant whose HEIGHT / MTP
        // constraint flipped when the tip advanced.
        auto work = std::make_shared<PoseidonWorkBudget>((flags & SCRIPT_VERIFY_POSEIDON_WORK) ?
            GetMaxStandardTxPoseidonWork(tipNew.nHeight + 1, chainparams.GetConsensus()) : std::numeric_limits<uint64_t>::max());
        auto assetAuthWork = std::make_shared<AssetAuthWorkBudget>((flags & SCRIPT_VERIFY_ASSETAUTH) ?
            GetMaxStandardTxAssetAuthWork(tipNew.nHeight + 1, chainparams.GetConsensus()) : std::numeric_limits<uint64_t>::max());
        const bool valid = CheckInputs(tx, stateDummy, view, true, flags,
                            /*cacheSigStore=*/true,
                            /*cacheFullScriptStore=*/false,
                            txdata, nullptr, pRefOutputs, newCtx, nullptr, work,
                            nullptr, false, assetAuthWork);
        if (stateDummy.IsError()) {
            LogPrintf("Mempool script revalidation failed locally; retaining transaction\n");
            return false;
        }
        // NIP-054: a cost that changed with the tip (branches on the chain
        // context) no longer matches what block assembly would add up.
        return !valid || work->Used() != entry.GetPoseidonWork() ||
               assetAuthWork->Used() != entry.GetAssetAuthWork();
    });
}

// Strict AuthScript (witness v2/v3): run on every tip change, in both
// directions, independent of the NIP-026 machinery (which only visits entries
// tagged with OP_CHAINCONTEXT). When the activation state of the mempool's
// candidate height flips, entries already pending were admitted under the
// other rule set:
//  - spends of a witness v2/v3 output (native, asset-wrapped or P2SH-wrapped): below
//    activation they are discouraged upgradable-witness spends, above it they
//    must satisfy the strict template;
//  - outputs carrying an asset under a v2/v3 prefix (or strict null-asset
//    data): not valid asset scripts below activation.
// They are evicted with their descendants; still-valid ones can be resubmitted
// and are re-checked by AcceptToMemoryPool under the new context.
static bool IsStrictAuthScriptProgram(const CScript& scriptPubKey)
{
    int version = 0;
    std::vector<unsigned char> program;
    if (scriptPubKey.IsWitnessProgram(version, program)) {
        return IsStrictAuthScriptWitnessVersion(version) && program.size() == 32;
    }
    if (GetAssetScriptWitnessProgram(scriptPubKey, version, program, nullptr, /*fStrictActive=*/true)) {
        return IsStrictAuthScriptWitnessVersion(version);
    }
    return false;
}

// Same question for a spend: the strict program may be the spent scriptPubKey
// itself (native, or with an asset wrapper) or, for a P2SH coin, the
// redeemScript revealed as the last push of the scriptSig. VerifyScript and
// IsWitnessStandard both honour that P2SH-wrapped form, so the sweep must too.
static bool SpendsStrictAuthScriptProgram(const CTxIn& txin, const CScript& spentScriptPubKey)
{
    if (IsStrictAuthScriptProgram(spentScriptPubKey)) {
        return true;
    }
    if (!spentScriptPubKey.IsPayToScriptHash()) {
        return false;
    }
    // Casual extraction, like IsWitnessStandard: take the last pushed element.
    // Hash and push-only rules were enforced when the spend was admitted.
    CScript::const_iterator pc = txin.scriptSig.begin();
    std::vector<unsigned char> data;
    std::vector<unsigned char> last;
    opcodetype opcode;
    while (pc < txin.scriptSig.end()) {
        if (!txin.scriptSig.GetOp(pc, opcode, data)) {
            return false;
        }
        last = data;
    }
    if (last.empty()) {
        return false;
    }
    return IsStrictAuthScriptProgram(CScript(last.begin(), last.end()));
}

static void MempoolCheckScriptRuleTransition(CTxMemPool& pool,
                                                   int nOldCandidateHeight,
                                                   int nNewCandidateHeight,
                                                   const Consensus::Params& params)
{
    AssertLockHeld(cs_main);
    if (params.IsStrictAuthScriptActive(nOldCandidateHeight) == params.IsStrictAuthScriptActive(nNewCandidateHeight) &&
        params.IsSignatureOpcodesActive(nOldCandidateHeight) == params.IsSignatureOpcodesActive(nNewCandidateHeight) &&
        params.IsAssetMessageActive(nOldCandidateHeight) == params.IsAssetMessageActive(nNewCandidateHeight) &&
        params.IsInputFieldActive(nOldCandidateHeight) == params.IsInputFieldActive(nNewCandidateHeight) &&
        params.IsAuthScriptTreeActive(nOldCandidateHeight) == params.IsAuthScriptTreeActive(nNewCandidateHeight) &&
        params.IsMerklePoseidonActive(nOldCandidateHeight) == params.IsMerklePoseidonActive(nNewCandidateHeight) &&
        params.IsAssetAuthActive(nOldCandidateHeight) == params.IsAssetAuthActive(nNewCandidateHeight) &&
        params.IsZKVerifyActive(nOldCandidateHeight) == params.IsZKVerifyActive(nNewCandidateHeight) &&
        params.IsZKPublicTreeActive(nOldCandidateHeight) == params.IsZKPublicTreeActive(nNewCandidateHeight) &&
        params.IsZKPortableTreeActive(nOldCandidateHeight) == params.IsZKPortableTreeActive(nNewCandidateHeight) &&
        params.IsPoseidonWorkActive(nOldCandidateHeight) == params.IsPoseidonWorkActive(nNewCandidateHeight) &&
        params.IsAuthScriptBudgetActive(nOldCandidateHeight) == params.IsAuthScriptBudgetActive(nNewCandidateHeight) &&
        params.IsTxHashActive(nOldCandidateHeight) == params.IsTxHashActive(nNewCandidateHeight) &&
        // NIP-028: the relay limits per transaction (A2) and the weight of
        // the script work in the virtual size (A1).
        IsWorkWeightActive(nOldCandidateHeight, params) == IsWorkWeightActive(nNewCandidateHeight, params) &&
        // Every opt-in switch (AuthScript, opcodes, tx v3, strict OP_XNA_ASSET
        // placement) shares nOptInFeaturesHeight.
        params.IsOptInHeightActive(nOldCandidateHeight) == params.IsOptInHeightActive(nNewCandidateHeight))
        return;
    // Only a disconnect can leave parents momentarily unavailable, and only a
    // disconnect is always followed by UpdateMempoolForReorg. When connecting,
    // every coin is present, so the sweep right here is complete.
    if (nNewCandidateHeight < nOldCandidateHeight) {
        g_fScriptRuleTransitionPending = true;
    }
    MempoolEvictScriptRuleEntries(pool);
    if (nNewCandidateHeight > nOldCandidateHeight &&
        params.IsStrictAuthScriptActive(nOldCandidateHeight) != params.IsStrictAuthScriptActive(nNewCandidateHeight))
        pool.refreshDestinationIndexes(*pcoinsTip, nNewCandidateHeight);
}

static void MempoolEvictScriptRuleEntries(CTxMemPool& pool)
{
    AssertLockHeld(cs_main);
    LOCK(pool.cs);
    CCoinsViewMemPool viewMempool(pcoinsTip, pool);

    // Rules of the mempool's candidate block under the NEW tip. Looking for
    // v2/v3 programs is not enough: NIP-041 shares this activation height and
    // changes the validity of ANY script that executes OP_OUTPUTAUTHDEST or
    // selector 0x04 (a generic v1 contract, for instance). So every entry whose
    // inputs are available is re-validated under the candidate flags. This also
    // handles signature-opcode activation and changes to cached sigop costs; the
    // structural checks below only add the cases input scripts cannot reveal.
    const CBlockIndex* pindexTip = chainActive.Tip();
    const int nCandidateHeight = pindexTip ? pindexTip->nHeight + 1 : 0;
    const CChainParams& chainparams = GetParams();
    const bool fStrictAuthScriptActive = chainparams.GetConsensus().IsStrictAuthScriptActive(nCandidateHeight);
    CStrictAuthScriptContext strictAuthScriptContext(fStrictAuthScriptActive);
    const script_verify_flags flags =
        ApplyConsensusOptIns(STANDARD_SCRIPT_VERIFY_FLAGS, chainparams.GetConsensus(), fStrictAuthScriptActive, nCandidateHeight);
    const ChainContext candidateCtx{
        nCandidateHeight,
        pindexTip ? pindexTip->GetMedianTimePast() : 0,
        GetChainIdForParams(chainparams),
        true
    };

    const Consensus::Params& consensus = chainparams.GetConsensus();
    pool.removeForStrictAuthScriptTransition([&](const CTxMemPoolEntry& entry) -> bool {
        const CTransaction& tx = entry.GetTx();
        // NIP-028 (A1): the size of an entry counts the weight of its work
        // at the candidate height; one sized under the other rule would be
        // priced, limited and mined with a stale size.
        if (GetTransactionWorkWeight(entry.GetPoseidonWork(), entry.GetAssetAuthWork(), nCandidateHeight, consensus) !=
            entry.GetWorkWeight()) {
            return true;
        }
        // Structural rules that CheckInputs cannot see: reference inputs with
        // no special opcode, and the strict OP_XNA_ASSET output placement.
        if (!consensus.IsRefInputsActive(nCandidateHeight) &&
            (!tx.vrefin.empty() || (fRequireStandard && tx.nVersion == 3))) {
            return true;
        }
        // A reorg can lower the data-carrier limits even for legacy outputs.
        // UpdateTip has already selected the new candidate height.
        std::string reason;
        if (fRequireStandard && !IsStandardTx(tx, reason, IsWitnessEnabled(pindexTip, consensus)))
            return true;
        // Policy: outputs to AuthScript families that no longer apply to the
        // candidate block would be unprotected if mined there.
        if (CreatesInactiveAuthScriptOutput(tx, consensus, nCandidateHeight)) {
            return true;
        }
        if (consensus.IsXnaAssetStrictActive(nCandidateHeight)) {
            CValidationState placementState;
            if (!Consensus::CheckXnaAssetStrictPlacement(tx, placementState)) {
                return true;
            }
        }
        for (const CTxIn& txin : tx.vin) {
            Coin coin;
            if (viewMempool.GetCoin(txin.prevout, coin) && SpendsStrictAuthScriptProgram(txin, coin.out.scriptPubKey)) {
                return true;
            }
        }
        for (const CTxOut& txout : tx.vout) {
            int nType = 0, nStartingIndex = 0;
            bool fIsOwner = false;
            AssetMarker marker;
            const bool fAssetWhenActive = txout.scriptPubKey.IsAssetScript(nType, fIsOwner, nStartingIndex, marker, true);
            const bool fAssetWhenInactive = txout.scriptPubKey.IsAssetScript(nType, fIsOwner, nStartingIndex, marker, false);
            if (fAssetWhenActive != fAssetWhenInactive) {
                return true;
            }
            if (txout.scriptPubKey.IsNullAssetTxDataScript(true) != txout.scriptPubKey.IsNullAssetTxDataScript(false)) {
                return true;
            }
            // Below the fork the destination is read as 1.0.7 reads it, from
            // any asset data push too: the burn of an issuance may stop being one.
            CTxDestination destActive, destInactive;
            bool fDestActive, fDestInactive;
            {
                CStrictAuthScriptContext active(true);
                fDestActive = ExtractDestination(txout.scriptPubKey, destActive);
            }
            {
                CStrictAuthScriptContext inactive(false);
                fDestInactive = ExtractDestination(txout.scriptPubKey, destInactive);
            }
            if (fDestActive != fDestInactive || !(destActive == destInactive)) {
                return true;
            }
        }

        // Script re-validation under the candidate rules. An entry whose parent
        // is momentarily unavailable (confirmed in a block that is also being
        // disconnected, and not yet re-admitted) cannot be judged here; the
        // pass at the end of UpdateMempoolForReorg handles it.
        CCoinsViewCache view(&viewMempool);
        if (!view.HaveInputs(tx)) {
            return false;
        }
        if (fRequireStandard && (!AreInputsStandard(tx, view, GetOptionalSigOpCosts(flags)) ||
            (tx.HasWitness() && !IsWitnessStandard(tx, view, LargeWitnessItemsActive(flags), flags))))
            return true;
        // Evict affected entries and descendants so stored sigop costs and
        // ancestor/package sizes cannot survive an activation boundary stale.
        if (GetTransactionSigOpCost(tx, view, flags) != entry.GetSigOpCost()) return true;
        // NIP-028 (A2): the witness sigops admission allows per transaction.
        if (fRequireStandard &&
            GetTransactionWitnessSigOpCost(tx, view, flags) > GetMaxStandardTxWitnessSigOps(nCandidateHeight, consensus))
            return true;
        std::shared_ptr<ReferencedOutputs> pRefOutputs;
        if (tx.nVersion == 3 && !tx.vrefin.empty()) {
            pRefOutputs = std::make_shared<ReferencedOutputs>();
            pRefOutputs->reserve(tx.vrefin.size());
            for (const auto& refout : tx.vrefin) {
                const Coin& coin = pcoinsTip->AccessCoin(refout);
                if (coin.IsSpent()) return true; // reference input vanished
                pRefOutputs->push_back(coin.out);
            }
        }
        CValidationState stateDummy;
        PrecomputedTransactionData txdata(tx);
        auto work = std::make_shared<PoseidonWorkBudget>((flags & SCRIPT_VERIFY_POSEIDON_WORK) ?
            GetMaxStandardTxPoseidonWork(nCandidateHeight, consensus) : std::numeric_limits<uint64_t>::max());
        auto assetAuthWork = std::make_shared<AssetAuthWorkBudget>((flags & SCRIPT_VERIFY_ASSETAUTH) ?
            GetMaxStandardTxAssetAuthWork(nCandidateHeight, consensus) : std::numeric_limits<uint64_t>::max());
        const bool valid = CheckInputs(tx, stateDummy, view, true, flags,
                            /*cacheSigStore=*/true, /*cacheFullScriptStore=*/false,
                            txdata, nullptr, pRefOutputs, candidateCtx, nullptr, work,
                            nullptr, false, assetAuthWork);
        if (stateDummy.IsError()) {
            LogPrintf("Mempool script revalidation failed locally; retaining transaction\n");
            return false;
        }
        return !valid || work->Used() != entry.GetPoseidonWork() ||
               assetAuthWork->Used() != entry.GetAssetAuthWork();
    });
}

// NIP-040: run on every tip change, in both directions, independent of the
// NIP-026 chain-context machinery (that helper only visits tagged entries
// and is gated on a scheduled nCHAINCONTEXTEnabled). Only walks the mempool when the
// marker activation state of the mempool's target height actually flips:
// connecting H-1 turns the "rvn" outputs unminable, disconnecting back to
// H-2 turns the "xna" outputs unminable.
static void MempoolCheckAssetMarkerTransition(CTxMemPool& pool,
                                              int nOldCandidateHeight,
                                              int nNewCandidateHeight,
                                              const Consensus::Params& params)
{
    AssertLockHeld(cs_main);
    const bool fWasActive = IsAssetMarkerNip040Active(nOldCandidateHeight, params);
    const bool fIsActive = IsAssetMarkerNip040Active(nNewCandidateHeight, params);
    if (fWasActive == fIsActive)
        return;
    pool.removeForAssetMarkerTransition(fIsActive);
}

// No-RBF sequence rule: connecting block H-1 makes the mempool's candidate
// block enforce the rule, so entries admitted earlier with a replaceability
// signal become unminable (and would make CreateNewBlock fail
// TestBlockValidity). Moving the candidate height back below H only relaxes
// the rule, and re-added block transactions go through AcceptToMemoryPool.
static void MempoolCheckNoRbfTransition(CTxMemPool& pool,
                                        int nOldCandidateHeight,
                                        int nNewCandidateHeight,
                                        const Consensus::Params& params)
{
    AssertLockHeld(cs_main);
    if (params.IsNoRbfActive(nOldCandidateHeight) || !params.IsNoRbfActive(nNewCandidateHeight))
        return;
    pool.removeForNoRbfTransition();
}

/** NIP-054: whether the transaction can execute OP_CHECKASSETAUTH. The opcode
 *  only runs inside AuthScript, whose script travels in the witness, so a
 *  transaction without the byte 0xdf in any witness item cannot charge
 *  asset-auth work and may keep using the script execution cache. False
 *  positives (the byte inside a signature) only cost a cache miss. */
static bool TxMayExecuteAssetAuth(const CTransaction& tx)
{
    for (const CTxIn& txin : tx.vin) {
        for (const std::vector<unsigned char>& item : txin.scriptWitness.stack) {
            if (std::find(item.begin(), item.end(), static_cast<unsigned char>(OP_CHECKASSETAUTH)) != item.end())
                return true;
        }
    }
    return false;
}

/**
 * Check whether all inputs of this transaction are valid (no double spends, scripts & sigs, amounts)
 * This does not modify the UTXO set.
 *
 * If pvChecks is not nullptr, script checks are pushed onto it instead of being performed inline. Any
 * script checks which are not necessary (eg due to script execution cache hits) are, obviously,
 * not pushed onto pvChecks/run.
 *
 * Setting cacheSigStore/cacheFullScriptStore to false will remove elements from the corresponding cache
 * which are matched. This is useful for checking blocks where we will likely never need the cache
 * entry again.
 *
 * Block callers pass fBlockValidation=true: every supplied flag is a consensus
 * rule for that block's height. Only policy callers may retry without standard
 * flags to classify a rejection as non-standard rather than invalid.
 *
 * Non-static (and re-declared) in src/test/txvalidationcache_tests.cpp
 */
bool CheckInputs(const CTransaction& tx, CValidationState &state, const CCoinsViewCache &inputs, bool fScriptChecks, script_verify_flags flags, bool cacheSigStore, bool cacheFullScriptStore, PrecomputedTransactionData& txdata, std::vector<CScriptCheck> *pvChecks, std::shared_ptr<const ReferencedOutputs> pRefOutputs, ChainContext chainCtx, bool* pfUsesChainContext, std::shared_ptr<PoseidonWorkBudget> poseidonWork, std::shared_ptr<ScriptExecutionStatus> executionStatus, bool fBlockValidation, std::shared_ptr<AssetAuthWorkBudget> assetAuthWork)
{
    return CheckInputs(tx, state, inputs, fScriptChecks, flags, cacheSigStore, cacheFullScriptStore, txdata, pvChecks,
                       pRefOutputs, chainCtx, pfUsesChainContext, poseidonWork, executionStatus, fBlockValidation,
                       assetAuthWork, nullptr);
}

bool CheckInputs(const CTransaction& tx, CValidationState &state, const CCoinsViewCache &inputs, bool fScriptChecks, script_verify_flags flags, bool cacheSigStore, bool cacheFullScriptStore, PrecomputedTransactionData& txdata, std::vector<CScriptCheck> *pvChecks, std::shared_ptr<const ReferencedOutputs> pRefOutputs, ChainContext chainCtx, bool* pfUsesChainContext, std::shared_ptr<PoseidonWorkBudget> poseidonWork, std::shared_ptr<ScriptExecutionStatus> executionStatus, bool fBlockValidation, std::shared_ptr<AssetAuthWorkBudget> assetAuthWork, const MeteredWork* pRecordedWork)
{
    if (!executionStatus) executionStatus = std::make_shared<ScriptExecutionStatus>();
    if (!executionStatus->Apply(state)) return false;
    if (!poseidonWork && (flags & SCRIPT_VERIFY_POSEIDON_WORK))
        poseidonWork = std::make_shared<PoseidonWorkBudget>(MAX_BLOCK_POSEIDON_WORK);
    // NIP-054: every OP_CHECKASSETAUTH execution is metered; a caller without
    // its own budget still gets the per-block cap.
    if (!assetAuthWork && (flags & SCRIPT_VERIFY_ASSETAUTH))
        assetAuthWork = std::make_shared<AssetAuthWorkBudget>(MAX_BLOCK_ASSETAUTH_WORK);
    if (!tx.IsCoinBase())
    {
        if (pvChecks)
            pvChecks->reserve(tx.vin.size());

        // The first loop above does all the inexpensive checks.
        // Only if ALL inputs pass do we perform expensive ECDSA signature checks.
        // Helps prevent CPU exhaustion attacks.

        // Skip script verification when connecting blocks under the
        // assumevalid block. Assuming the assumevalid block is valid this
        // is safe because block merkle hashes are still computed and checked,
        // Of course, if an assumed valid block is invalid due to false scriptSigs
        // this optimization would allow an invalid chain to be accepted.
        if (fScriptChecks) {
            // First check if script executions have been cached with the same
            // flags. Note that this assumes that the inputs provided are
            // correct (ie that the transaction hash which is in tx's prevouts
            // properly commits to the scriptPubKey in the inputs view of that
            // transaction).
            uint256 hashCacheEntry;
            auto flagsInt = flags.as_int();
            // We only use the first 15 bytes of nonce to avoid a second SHA
            // round - giving us 15 + 32 + 8 = 55 bytes (+ 8 + 1 = 64)
            static_assert(55 - sizeof(flagsInt) - 32 >= 120/8, "Want at least 120 bits of nonce for script execution cache");
            CSHA256().Write(scriptExecutionCacheNonce.begin(), 55 - sizeof(flagsInt) - 32).Write(tx.GetWitnessHash().begin(), 32).Write((unsigned char*)&flagsInt, sizeof(flagsInt)).Finalize(hashCacheEntry.begin());
            AssertLockHeld(cs_main); //TODO: Remove this requirement by making CuckooCache not require external locks
            // A metered execution (Poseidon work, NIP-054 OP_CHECKASSETAUTH
            // work) adds to the budgets of its block, so its result is stored
            // under a key that also names the meters present and the work
            // each one measured: a zero measured by one meter says nothing
            // about a meter that was absent. Skipping the scripts on a hit
            // then charges exactly what running them would. The caller looks
            // the result up by the work it expects (block validation takes it
            // from the mempool entry); without one, only a zero-work result
            // can match. Without this, every block template and every block
            // ran again all the metered scripts the mempool had already run.
            const bool fMeteredAssetAuth = assetAuthWork && TxMayExecuteAssetAuth(tx);
            const bool fMetered = poseidonWork || fMeteredAssetAuth;
            const auto meteredEntry = [&](uint64_t nPoseidon, uint64_t nAssetAuth) {
                static const unsigned char METERED_WORK_TAG[] = "metered-work";
                const unsigned char meters = (poseidonWork ? 1 : 0) | (assetAuthWork ? 2 : 0);
                unsigned char amounts[16];
                WriteLE64(amounts, poseidonWork ? nPoseidon : 0);
                WriteLE64(amounts + 8, assetAuthWork ? nAssetAuth : 0);
                uint256 entry;
                CSHA256().Write(hashCacheEntry.begin(), 32).Write(METERED_WORK_TAG, sizeof(METERED_WORK_TAG) - 1)
                    .Write(&meters, 1).Write(amounts, sizeof(amounts)).Finalize(entry.begin());
                return entry;
            };
            if (fMetered) {
                const uint64_t nPoseidon = (pRecordedWork && poseidonWork) ? pRecordedWork->poseidon : 0;
                const uint64_t nAssetAuth = (pRecordedWork && assetAuthWork) ? pRecordedWork->assetAuth : 0;
                if (scriptExecutionCache.contains(meteredEntry(nPoseidon, nAssetAuth), !cacheFullScriptStore)) {
                    if (nPoseidon && !poseidonWork->Charge(nPoseidon))
                        return state.Invalid(false, REJECT_INVALID, "bad-txns-poseidon-work");
                    if (nAssetAuth && !assetAuthWork->Charge(nAssetAuth))
                        return state.Invalid(false, REJECT_INVALID, "bad-txns-assetauth-work");
                    return true;
                }
            } else if (scriptExecutionCache.contains(hashCacheEntry, !cacheFullScriptStore)) {
                return true;
            }
            const uint64_t nPoseidonUsedBefore = poseidonWork ? poseidonWork->Used() : 0;
            const uint64_t nAssetAuthUsedBefore = assetAuthWork ? assetAuthWork->Used() : 0;
            bool fObservedChainContext = false;

            std::shared_ptr<std::vector<CTxOut>> pAllPrevouts;
            // Prevouts feed every opcode that reads sibling inputs:
            // OP_INPUTASSETFIELD (NIP-022) and OP_INPUTVALUE (NIP-024). Build
            // them if EITHER flag is on — gating on a single flag made
            // OP_INPUTVALUE fail closed on any network enabling NIP-024
            // without NIP-022. If a future opcode consumes m_allPrevouts, its
            // flag MUST be added here. NIP-054: OP_CHECKASSETAUTH reads them too.
            if (flags & (SCRIPT_VERIFY_INPUTASSETFIELD | SCRIPT_VERIFY_INPUTVALUE | SCRIPT_VERIFY_ASSETAUTH)) {
                pAllPrevouts = std::make_shared<std::vector<CTxOut>>();
                pAllPrevouts->reserve(tx.vin.size());
                for (const CTxIn& txin : tx.vin) {
                    const Coin& prevCoin = inputs.AccessCoin(txin.prevout);
                    assert(!prevCoin.IsSpent());
                    pAllPrevouts->push_back(prevCoin.out);
                }
            }

            for (unsigned int i = 0; i < tx.vin.size(); i++) {
                const COutPoint &prevout = tx.vin[i].prevout;
                const Coin& coin = inputs.AccessCoin(prevout);
                assert(!coin.IsSpent());

                // We very carefully only pass in things to CScriptCheck which
                // are clearly committed to by tx' witness hash. This provides
                // a sanity check that our caching is not introducing consensus
                // failures through additional data in, eg, the coins being
                // spent being checked as a part of CScriptCheck.

                // Verify signature
                CScriptCheck check(coin.out, tx, i, flags, cacheSigStore, &txdata, pAllPrevouts, pRefOutputs, chainCtx, poseidonWork, executionStatus, assetAuthWork);
                if (pvChecks) {
                    pvChecks->push_back(CScriptCheck());
                    check.swap(pvChecks->back());
                } else if (!check()) {
                    // NIP-026: record observation even on failure — the
                    // script may have pushed the selector and failed a
                    // later op; the mempool still wants to re-validate
                    // this entry on tip changes.
                    if (pfUsesChainContext) *pfUsesChainContext |= check.fChainContextObserved;
                    if (!executionStatus->Apply(state)) return false;
                    if (check.GetScriptError() == SCRIPT_ERR_POSEIDON_WORK_BUDGET)
                        return state.Invalid(false, REJECT_INVALID, "bad-txns-poseidon-work");
                    if (check.GetScriptError() == SCRIPT_ERR_ASSETAUTH_BUDGET)
                        return state.Invalid(false, REJECT_INVALID, "bad-txns-assetauth-work");
                    if (!fBlockValidation && (flags & STANDARD_NOT_MANDATORY_VERIFY_FLAGS)) {
                        // Check whether the failure was caused by a
                        // non-mandatory script verification check, such as
                        // non-standard DER encodings or non-null dummy
                        // arguments; if so, don't trigger DoS protection to
                        // avoid splitting the network between upgraded and
                        // non-upgraded nodes. The mandatory flags and the
                        // opt-ins kept in `flags` are the consensus rules of
                        // the next block, witness programs included.
                        CScriptCheck check2(coin.out, tx, i,
                                flags & ~STANDARD_NOT_MANDATORY_VERIFY_FLAGS, cacheSigStore, &txdata, pAllPrevouts, pRefOutputs, chainCtx, nullptr, executionStatus);
                        if (check2())
                            return state.Invalid(false, REJECT_NONSTANDARD, strprintf("non-mandatory-script-verify-flag (%s)", ScriptErrorString(check.GetScriptError())));
                    }
                    if (!executionStatus->Apply(state)) return false;
                    // Failures of other flags indicate a transaction that is
                    // invalid in new blocks, e.g. an invalid P2SH. We DoS ban
                    // such nodes as they are not following the protocol,
                    // except near a unified fork activation height, where
                    // AcceptToMemoryPool forgives the peer.

                    return state.DoS(100,false, REJECT_INVALID, strprintf("mandatory-script-verify-flag-failed (%s)", ScriptErrorString(check.GetScriptError())));
                } else {
                    // Success path — record observation for the mempool.
                    fObservedChainContext |= check.fChainContextObserved;
                    if (pfUsesChainContext) *pfUsesChainContext |= check.fChainContextObserved;
                }
            }

            // We executed all of the provided scripts, and were told to cache
            // the result. A result that depends on the chain position
            // (OP_CHAINCONTEXT, or OP_CHECKASSETAUTH reading the height) is
            // not a property of the transaction and is never stored. Scripts
            // ran inline here, so the budgets' growth is this transaction's.
            if (cacheFullScriptStore && !pvChecks && !fObservedChainContext) {
                if (!fMetered) {
                    scriptExecutionCache.insert(hashCacheEntry);
                } else {
                    scriptExecutionCache.insert(meteredEntry(
                        poseidonWork ? poseidonWork->Used() - nPoseidonUsedBefore : 0,
                        assetAuthWork ? assetAuthWork->Used() - nAssetAuthUsedBefore : 0));
                }
            }
        }
    }

    return true;
}

namespace {

bool UndoWriteToDisk(const CBlockUndo& blockundo, CDiskBlockPos& pos, const uint256& hashBlock, const CMessageHeader::MessageStartChars& messageStart)
{
    // Open history file to append
    CAutoFile fileout(OpenUndoFile(pos), SER_DISK, CLIENT_VERSION);
    if (fileout.IsNull())
        return error("%s: OpenUndoFile failed", __func__);

    // Write index header
    unsigned int nSize = GetSerializeSize(fileout, blockundo);
    fileout << FLATDATA(messageStart) << nSize;

    // Write undo data
    long fileOutPos = ftell(fileout.Get());
    if (fileOutPos < 0)
        return error("%s: ftell failed", __func__);
    pos.nPos = (unsigned int)fileOutPos;
    fileout << blockundo;

    // calculate & write checksum
    CHashWriter hasher(SER_GETHASH, PROTOCOL_VERSION);
    hasher << hashBlock;
    hasher << blockundo;
    fileout << hasher.GetHash();

    return true;
}

} // namespace

// Also used by getblock verbosity 3 and the wallet's silent payment scanner.
bool UndoReadFromDisk(CBlockUndo& blockundo, const CDiskBlockPos& pos, const uint256& hashBlock)
{
    // Open history file to read
    CAutoFile filein(OpenUndoFile(pos, true), SER_DISK, CLIENT_VERSION);
    if (filein.IsNull())
        return error("%s: OpenUndoFile failed", __func__);

    // Read block
    uint256 hashChecksum;
    CHashVerifier<CAutoFile> verifier(&filein); // We need a CHashVerifier as reserializing may lose data
    try {
        verifier << hashBlock;
        verifier >> blockundo;
        filein >> hashChecksum;
    }
    catch (const std::exception& e) {
        return error("%s: Deserialize or I/O error - %s", __func__, e.what());
    }

    // Verify checksum
    if (hashChecksum != verifier.GetHash())
        return error("%s: Checksum mismatch", __func__);

    return true;
}

namespace {

/** Abort with a message */
bool AbortNode(const std::string& strMessage, const std::string& userMessage="")
{
    SetMiscWarning(strMessage);
    LogPrintf("*** %s\n", strMessage);
    uiInterface.ThreadSafeMessageBox(
        userMessage.empty() ? _("Error: A fatal internal error occurred, see debug.log for details") : userMessage,
        "", CClientUIInterface::MSG_ERROR);

    StartShutdown();
    return false;
}

bool AbortNode(CValidationState& state, const std::string& strMessage, const std::string& userMessage="")
{
    AbortNode(strMessage, userMessage);
    return state.Error(strMessage);
}

} // namespace

enum DisconnectResult
{
    DISCONNECT_OK,      // All good.
    DISCONNECT_UNCLEAN, // Rolled back, but UTXO set was inconsistent with block.
    DISCONNECT_LEGACY_AMBIGUOUS, // No saved exact tag bit. Nothing was changed.
    DISCONNECT_FAILED   // Something else went wrong.
};

/**
 * Restore the UTXO in a Coin at a given COutPoint
 * @param undo The Coin to be restored.
 * @param view The coins view to which to apply the changes.
 * @param out The out point that corresponds to the tx input.
 * @return A DisconnectResult as an int
 */
int ApplyTxInUndo(Coin&& undo, CCoinsViewCache& view, const COutPoint& out, CAssetsCache* assetCache = nullptr)
{
    bool fClean = true;

    if (view.HaveCoin(out)) fClean = false; // overwriting transaction output

    if (undo.nHeight == 0) {
        // Missing undo metadata (height and coinbase). Older versions included this
        // information only in undo records for the last spend of a transactions'
        // outputs. This implies that it must be present for some other output of the same tx.
        const Coin& alternate = AccessByTxid(view, out.hash);
        if (!alternate.IsSpent()) {
            undo.nHeight = alternate.nHeight;
            undo.fCoinBase = alternate.fCoinBase;
        } else {
            return DISCONNECT_FAILED; // adding output for transaction without known metadata
        }
    }
    // The potential_overwrite parameter to AddCoin is only allowed to be false if we know for
    // sure that the coin did not already exist in the cache. As we have queried for that above
    // using HaveCoin, we don't need to guess. When fClean is false, a coin already existed and
    // it is an overwrite.
    // Recovered metadata is needed for the original asset interpretation.
    if (assetCache && AreAssetsDeployed() && undo.IsAsset() && !assetCache->UndoAssetCoin(undo, out))
        fClean = false;
    view.AddCoin(out, std::move(undo), !fClean);

    return fClean ? DISCONNECT_OK : DISCONNECT_UNCLEAN;
}

// Below the cutoff a root removal may have been authorized by a child
// alone. Only those commands need an explicit prior bit for disconnection.
static std::set<QualifierPair> LegacyRootRemovals(const CBlock& block, int height)
{
    std::set<QualifierPair> pairs;
    if (!GetParams().GetConsensus().IsQualifierRemoveExactActive(height)) {
        for (const auto& tx : block.vtx) {
            for (const auto& out : tx->vout) {
                if (!out.scriptPubKey.IsNullAssetTxDataScript())
                    continue;
                CNullAssetTxData data;
                std::string address;
                if (AssetNullDataFromScript(out.scriptPubKey, data, address) && !data.flag &&
                    IsAssetNameAQualifier(data.asset_name, true))
                    pairs.emplace(data.asset_name, address);
            }
        }
    }
    return pairs;
}

/** The (DEPIN asset, address) pairs whose restriction state a transaction
 *  changes: owner freezes and unfreezes, and holder self-revocations. */
static void GetDepinRestrictionPairs(const CTransaction& tx, std::set<std::pair<std::string, std::string>>& setPairs)
{
    for (const CTxOut& out : tx.vout) {
        if (!out.scriptPubKey.IsNullAssetTxDataScript())
            continue;
        CNullAssetTxData data;
        std::string address;
        if (!AssetNullDataFromScript(out.scriptPubKey, data, address))
            continue;
        AssetType type;
        if (IsAssetNameValid(data.asset_name, type) && type == AssetType::DEPIN)
            setPairs.emplace(data.asset_name, address);
    }
}

// Index-only compatibility with the destination rules of 1.0.7. Keep this
// selection independent of the block that later spends or restores the coin.
static bool LegacyIndexAsset(const CScript& script, std::string& name, CAmount& amount)
{
    CStrictAuthScriptContext legacy(false);
    int type = 0;
    bool owner = false;
    if (!script.IsAssetScript(type, owner)) return false;

    std::string ignored;
    if (type == TX_NEW_ASSET) {
        if (owner) {
            if (!OwnerAssetFromScript(script, name, ignored)) return false;
            amount = OWNER_ASSET_AMOUNT;
        } else {
            CNewAsset asset;
            if (!AssetFromScript(script, asset, ignored)) return false;
            name = asset.strName;
            amount = asset.nAmount;
        }
    } else if (type == TX_TRANSFER_ASSET) {
        CAssetTransfer transfer;
        if (!TransferAssetFromScript(script, transfer, ignored)) return false;
        name = transfer.strName;
        amount = transfer.nAmount;
    } else if (type == TX_REISSUE_ASSET) {
        CReissueAsset reissue;
        if (!ReissueAssetFromScript(script, reissue, ignored)) return false;
        name = reissue.strName;
        amount = reissue.nAmount;
    } else {
        return false;
    }
    return true;
}

static CDestinationIndexData LegacyIndexDestination(const CScript& script, bool assets,
                                                    std::string& name, CAmount& amount)
{
    if (script.IsPayToScriptHash())
        return {DEST_INDEX_SCRIPT, {script.begin() + 2, script.begin() + 22}};
    if (script.IsPayToPublicKeyHash())
        return {DEST_INDEX_KEY, {script.begin() + 3, script.begin() + 23}};
    if (script.IsPayToPublicKey()) {
        const auto id = Hash160(script.begin() + 1, script.end() - 1);
        return {DEST_INDEX_KEY, {id.begin(), id.end()}};
    }
    // Historical asset outputs used fixed offsets even for non-P2PKH prefixes.
    if (assets && script.size() >= 23 && LegacyIndexAsset(script, name, amount))
        return {DEST_INDEX_KEY, {script.begin() + 3, script.begin() + 23}};
    return {};
}

CIndexedOutput::CIndexedOutput(const CTxOut& out, int creationHeight) : amount(out.nValue)
{
    const CScript& script = out.scriptPubKey;
    std::string name;
    CAmount quantity = 0;
    const bool assets = AreAssetsDeployed();
    if (!GetParams().GetConsensus().IsStrictAuthScriptActive(creationHeight)) {
        destination = LegacyIndexDestination(script, assets, name, quantity);
        if (destination.IsNull() || name.empty()) return;
    } else {
        CStrictAuthScriptContext strict(true);
        if (!GetScriptDestinationIndexData(script, destination)) {
            CTxDestination dest;
            if (!assets || !ExtractAssetDestination(script, dest) || !GetDestinationIndexData(dest, destination))
                return;
        }
        uint160 unused;
        if (!assets || !ParseAssetScript(script, unused, name, quantity)) return;
    }
    asset = std::move(name);
    amount = quantity;
}

/** Undo the effects of this block (with given index) on the UTXO set represented by coins.
 *  When FAILED is returned, view is left in an indeterminate state.
 *  updateSpentIndex erases the block's spent index entries. Only DisconnectTip sets it:
 *  VerifyDB works on a scratch view, and ReplayBlocks must not erase entries that the
 *  new branch already rewrote before the interrupted flush. */
static DisconnectResult DisconnectBlock(const CBlock& block, const CBlockIndex* pindex, CCoinsViewCache& view, CAssetsCache* assetsCache = nullptr, bool ignoreAddressIndex = false, bool databaseMessaging = true, bool updateSpentIndex = false)
{
    // Undo the block under the activation context it was connected with, so
    // asset parsing and indexes read its scripts the same way both times.
    CStrictAuthScriptContext strictAuthScriptContext(GetParams().GetConsensus().IsStrictAuthScriptActive(pindex->nHeight));

    bool fClean = true;

    CBlockUndo blockUndo;
    CDiskBlockPos pos = pindex->GetUndoPos();
    if (pos.IsNull()) {
        error("DisconnectBlock(): no undo data available");
        return DISCONNECT_FAILED;
    }
    if (!UndoReadFromDisk(blockUndo, pos, pindex->pprev->GetBlockHash())) {
        error("DisconnectBlock(): failure reading undo data");
        return DISCONNECT_FAILED;
    }

    if (blockUndo.vtxundo.size() + 1 != block.vtx.size()) {
        error("DisconnectBlock(): block and undo data inconsistent");
        return DISCONNECT_FAILED;
    }

    std::vector<std::pair<std::string, CBlockAssetUndo> > vUndoData;
    if (!passetsdb->ReadBlockUndoAssetData(block.GetHash(), vUndoData)) {
        error("DisconnectBlock(): block asset undo data inconsistent");
        return DISCONNECT_FAILED;
    }

    /** XNA START */
    std::set<QualifierPair> legacyRemovals;
    QualifierUndo qualifierUndo;
    bool haveQualifierUndo = false;
    const auto qualifierFailure = [&](const std::string& reason) {
        error("DisconnectBlock(): %s for block %s. Rebuild with %s", reason,
              block.GetHash().ToString(), fPruneMode ? "-reindex" : "-reindex-chainstate");
        return DISCONNECT_FAILED;
    };
    if (assetsCache && (assetsCache->nStateDatabases & ASSET_STATE_DB_RESTRICTED)) {
        legacyRemovals = LegacyRootRemovals(block, pindex->nHeight);
        if (!legacyRemovals.empty()) {
            try {
                if (!passetsdb || !passetsdb->ReadQualifierUndo(block.GetHash(), legacyRemovals, qualifierUndo, haveQualifierUndo))
                    return qualifierFailure("Invalid qualifier undo record");
            } catch (const dbwrapper_error& e) {
                return qualifierFailure(e.what());
            }
        }
    }

    // DEPIN: the restriction state each changed (asset, address) had before the
    // block, checked before anything is undone. Without a record that lists
    // exactly the block's pairs the state cannot be rebuilt: fail rather than
    // guess.
    std::vector<CDepinRestrictionUndo> vDepinUndo;
    if (assetsCache) {
        std::set<std::pair<std::string, std::string>> setDepinPairs;
        for (const auto& ptx : block.vtx)
            GetDepinRestrictionPairs(*ptx, setDepinPairs);
        if (!setDepinPairs.empty()) {
            if (!passetsdb->ReadBlockUndoDepinRestrictions(block.GetHash(), vDepinUndo)) {
                error("DisconnectBlock(): DEPIN restriction undo data missing or unreadable for block %s, rebuild it with %s",
                      block.GetHash().ToString(), fPruneMode ? "-reindex" : "-reindex-chainstate");
                return DISCONNECT_FAILED;
            }
            std::set<std::pair<std::string, std::string>> setUndoPairs;
            for (const auto& undo : vDepinUndo) {
                if (!setUndoPairs.emplace(undo.assetName, undo.address).second) {
                    error("DisconnectBlock(): DEPIN restriction undo data of block %s lists %s %s twice",
                          block.GetHash().ToString(), undo.assetName, undo.address);
                    return DISCONNECT_FAILED;
                }
            }
            if (setUndoPairs != setDepinPairs) {
                error("DisconnectBlock(): DEPIN restriction undo data of block %s does not match its transactions",
                      block.GetHash().ToString());
                return DISCONNECT_FAILED;
            }
        }
    }
    /** XNA END */
    
    std::vector<std::pair<CAddressIndexKey, CAmount> > addressIndex;
    std::vector<std::pair<CAddressUnspentKey, CAddressUnspentValue> > addressUnspentIndex;
    std::vector<std::pair<CSpentIndexKey, CSpentIndexValue> > spentIndex;

    // Reuse the scratch cache for the only legacy case that needs inference.
    // Reverse the block's child changes here, before touching coins, indexes
    // or wallet messages. A child in the parent makes the exact bit unknowable.
    CAssetsCache tempCache(*assetsCache);
    if (!haveQualifierUndo && !legacyRemovals.empty()) {
        if (!prestricteddb || !passets)
            return qualifierFailure("Missing parent qualifier view");
        try {
            for (auto tx = block.vtx.rbegin(); tx != block.vtx.rend(); ++tx) {
                for (const auto& out : (*tx)->vout) {
                    if (!out.scriptPubKey.IsNullAssetTxDataScript())
                        continue;
                    CNullAssetTxData data;
                    std::string address;
                    if (!AssetNullDataFromScript(out.scriptPubKey, data, address))
                        return qualifierFailure("Unreadable qualifier command");
                    if (IsAssetNameASubQualifier(data.asset_name) &&
                        !tempCache.RemoveQualifierAddress(data.asset_name, address,
                            data.flag ? QualifierType::ADD_QUALIFIER : QualifierType::REMOVE_QUALIFIER))
                        return qualifierFailure("Cannot restore parent subqualifiers");
                }
            }
            for (const auto& pair : legacyRemovals) {
                if (tempCache.HasQualifierChild(pair.first, pair.second, pindex->nHeight)) {
                    LogPrintf("Ambiguous legacy qualifier removal for block %s at height %d. "
                              "Rebuild with %s before disconnecting this block.\n",
                              block.GetHash().ToString(), pindex->nHeight,
                              fPruneMode ? "-reindex" : "-reindex-chainstate");
                    return DISCONNECT_LEGACY_AMBIGUOUS;
                }
                qualifierUndo.emplace_back(pair, 1);
            }
        } catch (const dbwrapper_error& e) {
            return qualifierFailure(e.what());
        }
    }

    // Undo transactions in reverse order.
    for (int i = block.vtx.size() - 1; i >= 0; i--) {
        const CTransaction &tx = *(block.vtx[i]);
        uint256 hash = tx.GetHash();
        bool is_coinbase = tx.IsCoinBase();

        std::vector<int> vAssetTxIndex;
        std::vector<int> vNullAssetTxIndex;
        if (fAddressIndex) {
            for (unsigned int k = tx.vout.size(); k-- > 0;) {
                const CTxOut &out = tx.vout[k];
                const CIndexedOutput indexed(out, pindex->nHeight);
                if (indexed.destination.IsNull()) continue;
                addressIndex.emplace_back(CAddressIndexKey(indexed.destination, indexed.asset, pindex->nHeight, i, hash, k, false),
                                          indexed.amount);
                addressUnspentIndex.emplace_back(CAddressUnspentKey(indexed.destination, indexed.asset, hash, k),
                                                 CAddressUnspentValue());
            }
        }

        // Check that all outputs are available and match the outputs in the block itself
        // exactly.
        int indexOfRestrictedAssetVerifierString = -1;
        for (size_t o = 0; o < tx.vout.size(); o++) {
            if (!tx.vout[o].scriptPubKey.IsUnspendable()) {
                COutPoint out(hash, o);
                Coin coin;
                bool is_spent = view.SpendCoin(out, &coin, &tempCache); /** XNA START */ /* Pass assetsCache into the SpendCoin function */ /** XNA END */
                if (!is_spent || tx.vout[o] != coin.out || pindex->nHeight != coin.nHeight || is_coinbase != coin.fCoinBase) {
                    fClean = false; // transaction output mismatch
                }

                /** XNA START */
                if (AreAssetsDeployed()) {
                    if (assetsCache) {
                        if (IsScriptTransferAsset(tx.vout[o].scriptPubKey))
                            vAssetTxIndex.emplace_back(o);
                    }
                }
                /** XNA START */
            } else {
                if(AreRestrictedAssetsDeployed()) {
                    if (assetsCache) {
                        if (tx.vout[o].scriptPubKey.IsNullAsset()) {
                            if (tx.vout[o].scriptPubKey.IsNullAssetVerifierTxDataScript()) {
                                indexOfRestrictedAssetVerifierString = o;
                            } else {
                                vNullAssetTxIndex.emplace_back(o);
                            }
                        }
                    }
                }
            }
        }

        /** XNA START */
        if (AreAssetsDeployed()) {
            if (assetsCache) {
                if (tx.IsNewAsset()) {
                    // Remove the newly created asset
                    CNewAsset asset;
                    std::string strAddress;
                    if (!AssetFromTransaction(tx, asset, strAddress)) {
                        error("%s : Failed to get asset from transaction. TXID : %s", __func__, tx.GetHash().GetHex());
                        return DISCONNECT_FAILED;
                    }
                    if (assetsCache->ContainsAsset(asset)) {
                        if (!assetsCache->RemoveNewAsset(asset, strAddress)) {
                            error("%s : Failed to Remove Asset. Asset Name : %s", __func__, asset.strName);
                            return DISCONNECT_FAILED;
                        }
                    }

                    // Get the owner from the transaction and remove it
                    std::string ownerName;
                    std::string ownerAddress;
                    if (!OwnerFromTransaction(tx, ownerName, ownerAddress)) {
                        error("%s : Failed to get owner from transaction. TXID : %s", __func__, tx.GetHash().GetHex());
                        return DISCONNECT_FAILED;
                    }

                    if (!assetsCache->RemoveOwnerAsset(ownerName, ownerAddress)) {
                        error("%s : Failed to Remove Owner from transaction. TXID : %s", __func__, tx.GetHash().GetHex());
                        return DISCONNECT_FAILED;
                    }
                } else if (tx.IsReissueAsset()) {
                    CReissueAsset reissue;
                    std::string strAddress;

                    if (!ReissueAssetFromTransaction(tx, reissue, strAddress)) {
                        error("%s : Failed to get reissue asset from transaction. TXID : %s", __func__,
                              tx.GetHash().GetHex());
                        return DISCONNECT_FAILED;
                    }

                    // The verifier string comes from the undo data alone. It is
                    // not tied to the lookup below, which reads the asset
                    // database: the two databases can be undone separately.
                    if (!assetsCache->RemoveReissueVerifier(reissue.strName, vUndoData)) {
                        error("%s : Failed to Undo the Verifier of a Reissue. Asset Name : %s", __func__, reissue.strName);
                        return DISCONNECT_FAILED;
                    }

                    if (assetsCache->ContainsAsset(reissue.strName)) {
                        if (!assetsCache->RemoveReissueAsset(reissue, strAddress,
                                                             COutPoint(tx.GetHash(), tx.vout.size() - 1),
                                                             vUndoData)) {
                            error("%s : Failed to Undo Reissue Asset. Asset Name : %s", __func__, reissue.strName);
                            return DISCONNECT_FAILED;
                        }
                    }
                } else if (tx.IsNewUniqueAsset()) {
                    for (int n = 0; n < (int)tx.vout.size(); n++) {
                        auto out = tx.vout[n];
                        CNewAsset asset;
                        std::string strAddress;

                        if (IsScriptNewUniqueAsset(out.scriptPubKey)) {
                            if (!AssetFromScript(out.scriptPubKey, asset, strAddress)) {
                                error("%s : Failed to get unique asset from transaction. TXID : %s, vout: %s", __func__,
                                      tx.GetHash().GetHex(), n);
                                return DISCONNECT_FAILED;
                            }

                            if (assetsCache->ContainsAsset(asset.strName)) {
                                if (!assetsCache->RemoveNewAsset(asset, strAddress)) {
                                    error("%s : Failed to Undo Unique Asset. Asset Name : %s", __func__, asset.strName);
                                    return DISCONNECT_FAILED;
                                }
                            }
                        }
                    }
                } else if (tx.IsNewMsgChannelAsset()) {
                    CNewAsset asset;
                    std::string strAddress;

                    if (!MsgChannelAssetFromTransaction(tx, asset, strAddress)) {
                        error("%s : Failed to get msgchannel asset from transaction. TXID : %s", __func__,
                              tx.GetHash().GetHex());
                        return DISCONNECT_FAILED;
                    }

                    if (assetsCache->ContainsAsset(asset.strName)) {
                        if (!assetsCache->RemoveNewAsset(asset, strAddress)) {
                            error("%s : Failed to Undo Msg Channel Asset. Asset Name : %s", __func__, asset.strName);
                            return DISCONNECT_FAILED;
                        }
                    }
                } else if (tx.IsNewQualifierAsset()) {
                    CNewAsset asset;
                    std::string strAddress;

                    if (!QualifierAssetFromTransaction(tx, asset, strAddress)) {
                        error("%s : Failed to get qualifier asset from transaction. TXID : %s", __func__,
                              tx.GetHash().GetHex());
                        return DISCONNECT_FAILED;
                    }

                    if (assetsCache->ContainsAsset(asset.strName)) {
                        if (!assetsCache->RemoveNewAsset(asset, strAddress)) {
                            error("%s : Failed to Undo Qualifier Asset. Asset Name : %s", __func__, asset.strName);
                            return DISCONNECT_FAILED;
                        }
                    }
                } else if (tx.IsNewRestrictedAsset()) {
                    CNewAsset asset;
                    std::string strAddress;

                    if (!RestrictedAssetFromTransaction(tx, asset, strAddress)) {
                        error("%s : Failed to get restricted asset from transaction. TXID : %s", __func__,
                              tx.GetHash().GetHex());
                        return DISCONNECT_FAILED;
                    }

                    if (assetsCache->ContainsAsset(asset.strName)) {
                        if (!assetsCache->RemoveNewAsset(asset, strAddress)) {
                            error("%s : Failed to Undo Restricted Asset. Asset Name : %s", __func__, asset.strName);
                            return DISCONNECT_FAILED;
                        }
                    }

                    if (indexOfRestrictedAssetVerifierString < 0) {
                        error("%s : Failed to find the restricted asset verifier string index from trasaction. TxID : %s", __func__, tx.GetHash().GetHex());
                        return DISCONNECT_FAILED;
                    }

                    CNullAssetTxVerifierString verifier;
                    if (!AssetNullVerifierDataFromScript(tx.vout[indexOfRestrictedAssetVerifierString].scriptPubKey, verifier)) {
                        error("%s : Failed to get the restricted asset verifier string from trasaction. TxID : %s", __func__, tx.GetHash().GetHex());
                        return DISCONNECT_FAILED;
                    }

                    if (!assetsCache->RemoveRestrictedVerifier(asset.strName, verifier.verifier_string)){
                        error("%s : Failed to Remove Restricted Verifier from transaction. TXID : %s", __func__, tx.GetHash().GetHex());
                        return DISCONNECT_FAILED;
                    }
                }

                for (auto index : vAssetTxIndex) {
                    CAssetTransfer transfer;
                    std::string strAddress;
                    if (!TransferAssetFromScript(tx.vout[index].scriptPubKey, transfer, strAddress)) {
                        error("%s : Failed to get transfer asset from transaction. CTxOut : %s", __func__,
                              tx.vout[index].ToString());
                        return DISCONNECT_FAILED;
                    }

                    COutPoint out(hash, index);
                    if (!assetsCache->RemoveTransfer(transfer, strAddress, out)) {
                        error("%s : Failed to Remove the transfer of an asset. Asset Name : %s, COutPoint : %s",
                              __func__,
                              transfer.strName, out.ToString());
                        return DISCONNECT_FAILED;
                    }

                    // Undo messages
                    if (AreMessagesDeployed() && fMessaging && databaseMessaging && !transfer.message.empty() &&
                        (IsAssetNameAnOwner(transfer.strName) || IsAssetNameAnMsgChannel(transfer.strName))) {

                        LOCK(cs_messaging);
                        if (IsChannelSubscribed(transfer.strName)) {
                            OrphanMessage(COutPoint(hash, index));
                        }
                    }
                }

                if (AreRestrictedAssetsDeployed()) {
                    // Because of the strict rules for allowing the null asset tx types into a transaction.
                    // We know that if these are in a transaction, that they are valid null asset tx, and can be reversed
                    for (auto index: vNullAssetTxIndex) {
                        CScript script = tx.vout[index].scriptPubKey;

                        if (script.IsNullAssetTxDataScript()) {
                            CNullAssetTxData data;
                            std::string address;
                            if (!AssetNullDataFromScript(script, data, address)) {
                                error("%s : Failed to get null asset data from transaction. CTxOut : %s", __func__,
                                      tx.vout[index].ToString());
                                return DISCONNECT_FAILED;
                            }

                            AssetType type;
                            IsAssetNameValid(data.asset_name, type);

                            // Handle adding qualifiers to addresses
                            if (type == AssetType::QUALIFIER || type == AssetType::SUB_QUALIFIER) {
                                if (!data.flag && legacyRemovals.count({data.asset_name, address}))
                                    continue; // Restore this pair once after reversing all child changes.
                                if (!assetsCache->RemoveQualifierAddress(data.asset_name, address, data.flag ? QualifierType::ADD_QUALIFIER : QualifierType::REMOVE_QUALIFIER)) {
                                    error("%s : Failed to remove qualifier from address, Qualifier : %s, Flag Removing : %d, Address : %s",
                                          __func__, data.asset_name, data.flag, address);
                                    return DISCONNECT_FAILED;
                                }
                            // Handle adding restrictions to addresses
                            } else if (type == AssetType::RESTRICTED) {
                                if (!assetsCache->RemoveRestrictedAddress(data.asset_name, address, data.flag ? RestrictedType::FREEZE_ADDRESS : RestrictedType::UNFREEZE_ADDRESS)) {
                                    error("%s : Failed to remove restriction from address, Restriction : %s, Flag Removing : %d, Address : %s",
                                          __func__, data.asset_name, data.flag, address);
                                    return DISCONNECT_FAILED;
                                }
                            }
                            // DEPIN owner freezes, unfreezes and self-revocations are not
                            // reversed one by one: the block's recorded prior state is
                            // restored once, after this loop.
                        } else if (script.IsNullGlobalRestrictionAssetTxDataScript()) {
                            CNullAssetTxData data;
                            std::string address;
                            if (!GlobalAssetNullDataFromScript(script, data)) {
                                error("%s : Failed to get global null asset data from transaction. CTxOut : %s", __func__,
                                      tx.vout[index].ToString());
                                return DISCONNECT_FAILED;
                            }

                            if (IsAssetNameADEPIN(data.asset_name)) {
                                if (!assetsCache->RemoveDepinTransferState(data.asset_name, static_cast<DepinTransferState>(data.flag))) {
                                    error("%s : Failed to undo DEPIN transfer state change from cache. Asset Name: %s, Flag Removing %d", __func__, data.asset_name, data.flag);
                                    return DISCONNECT_FAILED;
                                }
                            } else if (!assetsCache->RemoveGlobalRestricted(data.asset_name, data.flag ? RestrictedType::GLOBAL_FREEZE : RestrictedType::GLOBAL_UNFREEZE)) {
                                error("%s : Failed to remove global restriction from cache. Asset Name: %s, Flag Removing %d", __func__, data.asset_name, data.flag);
                                return DISCONNECT_FAILED;
                            }
                        } else if (script.IsNullAssetVerifierTxDataScript()) {
                            // These are handled in the undo restricted asset issuance, and restricted asset reissuance
                            continue;
                        }
                    }
                }
            }
        }
        /** XNA END */

        // restore inputs
        if (i > 0) { // not coinbases
            CTxUndo &txundo = blockUndo.vtxundo[i-1];
            if (txundo.vprevout.size() != tx.vin.size()) {
                error("DisconnectBlock(): transaction and undo data inconsistent");
                return DISCONNECT_FAILED;
            }
            for (unsigned int j = tx.vin.size(); j-- > 0;) {
                const COutPoint &out = tx.vin[j].prevout;
                Coin &undo = txundo.vprevout[j];
                int res = ApplyTxInUndo(std::move(undo), view, out, assetsCache); /** XNA START */ /* Pass assetsCache into ApplyTxInUndo function */ /** XNA END */
                if (res == DISCONNECT_FAILED) return DISCONNECT_FAILED;
                fClean = fClean && res != DISCONNECT_UNCLEAN;

                const CTxIn input = tx.vin[j];

                if (fSpentIndex) {
                    // undo and delete the spent index
                    spentIndex.push_back(std::make_pair(CSpentIndexKey(input.prevout.hash, input.prevout.n), CSpentIndexValue()));
                }

                if (fAddressIndex) {
                    // ApplyTxInUndo can recover a missing creation height. Use the restored coin.
                    const Coin& restored = view.AccessCoin(out);
                    const CIndexedOutput indexed(restored.out, restored.nHeight);
                    if (indexed.destination.IsNull()) continue;
                    addressIndex.emplace_back(CAddressIndexKey(indexed.destination, indexed.asset, pindex->nHeight, i, hash, j, true),
                                              -indexed.amount);
                    addressUnspentIndex.emplace_back(CAddressUnspentKey(indexed.destination, indexed.asset, out.hash, out.n),
                                                     CAddressUnspentValue(indexed.amount, restored.out.scriptPubKey, restored.nHeight));
                }
            }
            // At this point, all of txundo.vprevout should have been moved out.
        }
    }


    /** XNA START */
    for (const auto& row : qualifierUndo) {
        if (!assetsCache->RemoveQualifierAddress(row.first.first, row.first.second,
                row.second ? QualifierType::REMOVE_QUALIFIER : QualifierType::ADD_QUALIFIER))
            return qualifierFailure("Cannot restore qualifier assignment");
    }

    // DEPIN: restore the recorded state. Reversing each operation instead would
    // bring back restrictions the pair never had, since an owner unfreeze
    // clears both kinds.
    for (const auto& undo : vDepinUndo) {
        // An undone UNFREEZE leaves the owner freeze in place, an undone FREEZE removes it
        assetsCache->RemoveRestrictedAddress(undo.assetName, undo.address,
                                             undo.fOwnerFrozen ? RestrictedType::UNFREEZE_ADDRESS : RestrictedType::FREEZE_ADDRESS);
        // An undone un-revoke leaves the self-revocation in place, an undone self-revoke removes it
        assetsCache->RemoveSelfRestriction(undo.assetName, undo.address, !undo.fSelfRevoked);
    }
    /** XNA END */

    // move best block pointer to prevout block
    view.SetBestBlock(pindex->pprev->GetBlockHash());

    if (!ignoreAddressIndex && fAddressIndex) {
        if (!pblocktree->EraseAddressIndex(addressIndex)) {
            error("Failed to delete address index");
            return DISCONNECT_FAILED;
        }
        if (!pblocktree->UpdateAddressUnspentIndex(addressUnspentIndex)) {
            error("Failed to write address unspent index");
            return DISCONNECT_FAILED;
        }
    }

    if (updateSpentIndex && !ignoreAddressIndex && fSpentIndex) {
        if (!pblocktree->UpdateSpentIndex(spentIndex)) {
            error("Failed to delete spent index");
            return DISCONNECT_FAILED;
        }
    }

    return fClean ? DISCONNECT_OK : DISCONNECT_UNCLEAN;
}

void static FlushBlockFile(bool fFinalize = false)
{
    LOCK(cs_LastBlockFile);

    CDiskBlockPos posOld(nLastBlockFile, 0);

    FILE *fileOld = OpenBlockFile(posOld);
    if (fileOld) {
        if (fFinalize)
            TruncateFile(fileOld, vinfoBlockFile[nLastBlockFile].nSize);
        FileCommit(fileOld);
        fclose(fileOld);
    }

    fileOld = OpenUndoFile(posOld);
    if (fileOld) {
        if (fFinalize)
            TruncateFile(fileOld, vinfoBlockFile[nLastBlockFile].nUndoSize);
        FileCommit(fileOld);
        fclose(fileOld);
    }
}

static bool FindUndoPos(CValidationState &state, int nFile, CDiskBlockPos &pos, unsigned int nAddSize);

static CCheckQueue<CScriptCheck> scriptcheckqueue(128);

void ThreadScriptCheck() {
    RenameThread("neurai-scriptch");
    scriptcheckqueue.Thread();
}

// Protected by cs_main
VersionBitsCache versionbitscache;

/** Set while the asset state databases may be at another block than the coins
 *  database (see SetAssetStateRecoveryPending). Guarded by cs_main. */
static bool g_fAssetStateRecoveryPending = false;

void SetAssetStateRecoveryPending()
{
    LOCK(cs_main);
    g_fAssetStateRecoveryPending = true;
}

int32_t ComputeBlockVersion(const CBlockIndex* pindexPrev, const Consensus::Params& params)
{
    LOCK(cs_main);
    int32_t nVersion = VERSIONBITS_TOP_BITS;

    /** If the assets are deployed now. We need to use the correct block version */
    if (AreAssetsDeployed())
        nVersion = VERSIONBITS_TOP_BITS_ASSETS;

    // NIP-028: signal the block-time-reduction flag at every height at or
    // past activation. Composes with VERSIONBITS_TOP_BITS_ASSETS via OR.
    // On chains that did not opt in (mainnet, regtest by default)
    // nBlockTimeReductionHeight is INT_MAX, so this branch never runs and
    // ComputeBlockVersion returns the legacy value.
    const int nNextHeight = pindexPrev ? pindexPrev->nHeight + 1 : 0;
    if (IsBlockTimeReductionActive(nNextHeight, params))
        nVersion |= VERSIONBITS_FLAG_NIP028;

    for (int i = 0; i < (int)Consensus::MAX_VERSION_BITS_DEPLOYMENTS; i++) {
        ThresholdState state = VersionBitsState(pindexPrev, params, (Consensus::DeploymentPos)i, versionbitscache);
        if (state == THRESHOLD_LOCKED_IN || state == THRESHOLD_STARTED) {
            nVersion |= VersionBitsMask(params, (Consensus::DeploymentPos)i);
        }
    }

    return nVersion;
}

/**
 * Threshold condition checker that triggers when unknown versionbits are seen on the network.
 */
class WarningBitsConditionChecker : public AbstractThresholdConditionChecker
{
private:
    int bit;

public:
    explicit WarningBitsConditionChecker(int bitIn) : bit(bitIn) {}

    int64_t BeginTime(const Consensus::Params& params) const override { return 0; }
    int64_t EndTime(const Consensus::Params& params) const override { return std::numeric_limits<int64_t>::max(); }
    int Period(const Consensus::Params& params) const override { return params.nMinerConfirmationWindow; }
    int Threshold(const Consensus::Params& params) const override { return params.nRuleChangeActivationThreshold; }

    bool Condition(const CBlockIndex* pindex, const Consensus::Params& params) const override
    {
        return ((pindex->nVersion & VERSIONBITS_TOP_MASK) == VERSIONBITS_TOP_BITS) &&
               ((pindex->nVersion >> bit) & 1) != 0 &&
               ((ComputeBlockVersion(pindex->pprev, params) >> bit) & 1) == 0;
    }
};

// Protected by cs_main
static ThresholdConditionCache warningcache[VERSIONBITS_NUM_BITS];

static script_verify_flags GetBlockScriptFlags(const CBlockIndex* pindex, const Consensus::Params& consensusparams) {
    AssertLockHeld(cs_main);

    // BIP16 didn't become active until Apr 1 2012
    int64_t nBIP16SwitchTime = 1333238400;
    bool fStrictPayToScriptHash = (pindex->GetBlockTime() >= nBIP16SwitchTime);

    script_verify_flags flags = fStrictPayToScriptHash ? SCRIPT_VERIFY_P2SH : SCRIPT_VERIFY_NONE;

    if(consensusparams.nBIP66Enabled) {
    // Start enforcing the DERSIG (BIP66) rule
    		flags |= SCRIPT_VERIFY_DERSIG;
    }

    if(consensusparams.nBIP65Enabled) {
    // Start enforcing CHECKLOCKTIMEVERIFY (BIP65) rule
    		flags |= SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY;
    }

    if(consensusparams.nCSVEnabled) {
    		// Start enforcing BIP68 (sequence locks) and BIP112 (CHECKSEQUENCEVERIFY) using versionbits logic.
    		flags |= SCRIPT_VERIFY_CHECKSEQUENCEVERIFY;
    }

    // Start enforcing WITNESS rules using versionbits logic.
    if (IsWitnessEnabled(pindex->pprev, consensusparams)) {
    		flags |= SCRIPT_VERIFY_WITNESS;
    		flags |= SCRIPT_VERIFY_NULLDUMMY;
    }

    // Strict AuthScript families activate by height: the flag belongs to the
    // block being validated, not to the chain tip or the network.
    return ApplyConsensusOptIns(flags, consensusparams, consensusparams.IsStrictAuthScriptActive(pindex->nHeight), pindex->nHeight);
}

bool IsNearForkActivation(const Consensus::Params& params, int nHeight)
{
    const auto near = [nHeight](int64_t activation) {
        return activation != Consensus::NO_ACTIVATION_HEIGHT &&
            activation > int64_t{nHeight} - FORK_ACTIVATION_GRACE_BLOCKS &&
            activation <= int64_t{nHeight} + FORK_ACTIVATION_GRACE_BLOCKS;
    };
    for (const auto& rule : Consensus::POSITRONIC_RULES)
        if (near(params.*rule.height)) return true;
    return near(params.nSeldonHeight);
}



static int64_t nTimeCheck = 0;
static int64_t nTimeForks = 0;
static int64_t nTimeVerify = 0;
static int64_t nTimeConnect = 0;
static int64_t nTimeIndex = 0;
static int64_t nTimeCallbacks = 0;
static int64_t nTimeTotal = 0;
static int64_t nBlocksTotal = 0;

/** Height-dependent transaction rules that the context-free CheckTransaction
 *  cannot apply: strict OP_XNA_ASSET placement (NIP revision 010) and the
 *  no-RBF sequence rule. ContextualCheckBlock runs them before a block is
 *  stored and ConnectBlock again on every connection, because a stored block
 *  that a reindex, reconsiderblock or VerifyDB reconnects never goes back
 *  through AcceptBlock. */
static bool CheckBlockHeightTxRules(const CBlock& block, CValidationState& state, const Consensus::Params& consensusParams, int nHeight)
{
    if (consensusParams.IsXnaAssetStrictActive(nHeight)) {
        for (const auto& tx : block.vtx) {
            if (!Consensus::CheckXnaAssetStrictPlacement(*tx, state))
                return false;
        }
    }

    // No transaction may carry a sequence that only signals BIP 125
    // replaceability.
    if (consensusParams.IsNoRbfActive(nHeight)) {
        for (const auto& tx : block.vtx) {
            if (!Consensus::CheckNoRbfSequences(*tx, state))
                return false;
        }
    }
    return true;
}

/** Take one snapshot before acquiring the script queue. Template construction
 * may already hold mempool.cs when entering ConnectBlock. Never take that lock
 * from inside the queue. Copy only exact matches, including the witness.
 * The work is a cache hint. CheckInputs still requires an exact cache hit. */
static std::vector<std::optional<MeteredWork>> GetMempoolRecordedWork(const CBlock& block)
{
    AssertLockHeld(cs_main);
    std::vector<std::optional<MeteredWork>> work;
    if (block.vtx.size() <= 1) return work;
    LOCK(mempool.cs);
    if (mempool.mapTx.empty()) return work;
    work.resize(block.vtx.size());
    for (size_t i = 1; i < block.vtx.size(); ++i) {
        const auto& tx = *block.vtx[i];
        const auto it = mempool.mapTx.find(tx.GetHash());
        if (it != mempool.mapTx.end() && it->GetTx().GetWitnessHash() == tx.GetWitnessHash()) {
            work[i] = MeteredWork{it->GetPoseidonWork(), it->GetAssetAuthWork()};
        }
    }
    return work;
}

/** Apply the effects of this block (with given index) on the UTXO set represented by coins.
 *  Validity checks that depend on the UTXO set are also done; ConnectBlock()
 *  can fail if those validity checks fail (among other reasons). */
static bool ConnectBlock(const CBlock& block, CValidationState& state, CBlockIndex* pindex,
                  CCoinsViewCache& view, const CChainParams& chainparams, CAssetsCache* assetsCache = nullptr, bool fJustCheck = false, bool ignoreAddressIndex = false,
                  std::set<std::string>* depinRevealedKeys = nullptr)
{

    AssertLockHeld(cs_main);
    assert(pindex);
    // Candidate rules govern new outputs and spending. Asset input readers
    // nest the original coin's context for classification and decoding.
    CStrictAuthScriptContext strictAuthScriptContext(chainparams.GetConsensus().IsStrictAuthScriptActive(pindex->nHeight));
    // pindex->phashBlock can be null if called by CreateNewBlock/TestBlockValidity
    assert((pindex->phashBlock == nullptr) ||
           (*pindex->phashBlock == block.GetHash()));
    int64_t nTimeStart = GetTimeMicros();

    // Check it again in case a previous version let a bad block in
    if (!CheckBlock(block, state, chainparams.GetConsensus(), !fJustCheck, !fJustCheck)) // Force the check of asset duplicates when connecting the block
        return error("%s: Consensus::CheckBlock: %s", __func__, FormatStateMessage(state));

    // verify that the view's current state corresponds to the previous block
    uint256 hashPrevBlock = pindex->pprev == nullptr ? uint256() : pindex->pprev->GetBlockHash();
    assert(hashPrevBlock == view.GetBestBlock());

    // Special case for the genesis block, skipping connection of its transactions
    // (its coinbase is unspendable)
    if (block.GetHash() == chainparams.GetConsensus().hashGenesisBlock) {
        if (!fJustCheck)
            view.SetBestBlock(pindex->GetBlockHash());
        return true;
    }

#ifdef ENABLE_SELDON
    seldon::Update privacyUpdate;
    if (!seldon::CheckBlock(state, pindex, block, view, privacyUpdate)) return false;
#endif
    nBlocksTotal++;

    bool fScriptChecks = true;
    if (!hashAssumeValid.IsNull()) {
        // We've been configured with the hash of a block which has been externally verified to have a valid history.
        // A suitable default value is included with the software and updated from time to time.  Because validity
        //  relative to a piece of software is an objective fact these defaults can be easily reviewed.
        // This setting doesn't force the selection of any particular chain but makes validating some faster by
        //  effectively caching the result of part of the verification.
        BlockMap::const_iterator  it = mapBlockIndex.find(hashAssumeValid);
        if (it != mapBlockIndex.end()) {
            if (it->second->GetAncestor(pindex->nHeight) == pindex &&
                pindexBestHeader->GetAncestor(pindex->nHeight) == pindex &&
                pindexBestHeader->nChainWork >= nMinimumChainWork) {
                // This block is a member of the assumed verified chain and an ancestor of the best header.
                // The equivalent time check discourages hash power from extorting the network via DOS attack
                //  into accepting an invalid block through telling users they must manually set assumevalid.
                //  Requiring a software change or burying the invalid block, regardless of the setting, makes
                //  it hard to hide the implication of the demand.  This also avoids having release candidates
                //  that are hardly doing any signature verification at all in testing without having to
                //  artificially set the default assumed verified block further back.
                // The test against nMinimumChainWork prevents the skipping when denied access to any chain at
                //  least as good as the expected chain.
                fScriptChecks = (GetBlockProofEquivalentTime(*pindexBestHeader, *pindex, *pindexBestHeader, chainparams.GetConsensus()) <= 60 * 60 * 24 * 7 * 2);
            }
        }
    }

    int64_t nTime1 = GetTimeMicros(); nTimeCheck += nTime1 - nTimeStart;
    LogPrint(BCLog::BENCH, "    - Sanity checks: %.2fms [%.2fs (%.2fms/blk)]\n", MILLI * (nTime1 - nTimeStart), nTimeCheck * MICRO, nTimeCheck * MILLI / nBlocksTotal);

    // Do not allow blocks that contain transactions which 'overwrite' older transactions,
    // unless those are already completely spent.
    // If such overwrites are allowed, coinbases and transactions depending upon those
    // can be duplicated to remove the ability to spend the first instance -- even after
    // being sent to another address.
    // See BIP30 and http://r6.ca/blog/20120206T005236Z.html for more information.
    // This logic is not necessary for memory pool transactions, as AcceptToMemoryPool
    // already refuses previously-known transaction ids entirely.
    // This rule was originally applied to all blocks with a timestamp after March 15, 2012, 0:00 UTC.
    // Now that the whole chain is irreversibly beyond that time it is applied to all blocks except the
    // two in the chain that violate it. This prevents exploiting the issue against nodes during their
    // initial block download.
    // bool fEnforceBIP30 = (!pindex->phashBlock) || // Enforce on CreateNewBlock invocations which don't have a hash.
    //                       !((pindex->nHeight==91842 && pindex->GetBlockHash() == uint256S("0x00000000000a4d0a398161ffc163c503763b1f4360639393e0e4c8e300e0caec")) ||
    //                        (pindex->nHeight==91880 && pindex->GetBlockHash() == uint256S("0x00000000000743f190a18c5577a3c2d2a1f610ae9601ac046a38084ccb7cd721")));

    // Once BIP34 activated it was not possible to create new duplicate coinbases and thus other than starting
    // with the 2 existing duplicate coinbase pairs, not possible to create overwriting txs.  But by the
    // time BIP34 activated, in each of the existing pairs the duplicate coinbase had overwritten the first
    // before the first had been spent.  Since those coinbases are sufficiently buried its no longer possible to create further
    // duplicate transactions descending from the known pairs either.
    // If we're on the known chain at height greater than where BIP34 activated, we can save the db accesses needed for the BIP30 check.
    // assert(pindex->pprev);
    // CBlockIndex *pindexBIP34height = pindex->pprev->GetAncestor(chainparams.GetConsensus().BIP34Height);
    // //Only continue to enforce if we're below BIP34 activation height or the block hash at that height doesn't correspond.
    // fEnforceBIP30 = fEnforceBIP30 && (!pindexBIP34height || !(pindexBIP34height->GetBlockHash() == chainparams.GetConsensus().BIP34Hash));

    // if (fEnforceBIP30) {
    //     for (const auto& tx : block.vtx) {
    //         for (size_t o = 0; o < tx->vout.size(); o++) {
    //             if (view.HaveCoin(COutPoint(tx->GetHash(), o))) {
    //                 return state.DoS(100, error("ConnectBlock(): tried to overwrite transaction"),
    //                                  REJECT_INVALID, "bad-txns-BIP30");
    //             }
    //         }
    //     }
    // }

    // Start enforcing BIP68 (sequence locks) and BIP112 (CHECKSEQUENCEVERIFY) using versionbits logic.
    int nLockTimeFlags = 0;
    if(chainparams.CSVEnabled()) {
    		nLockTimeFlags |= LOCKTIME_VERIFY_SEQUENCE;
    }

    // Get the script flags for this block
    script_verify_flags flags = GetBlockScriptFlags(pindex, chainparams.GetConsensus());
    std::shared_ptr<PoseidonWorkBudget> blockPoseidonWork;
    // The work budgets bound what executing this block's scripts may cost.
    // They are part of script validity, so below assumevalid, where scripts
    // are not executed and their validity is assumed, they have nothing to
    // account and do not force execution.
    if (flags & SCRIPT_VERIFY_POSEIDON_WORK) {
        blockPoseidonWork = std::make_shared<PoseidonWorkBudget>(GetMaxBlockPoseidonWork(pindex->nHeight, chainparams.GetConsensus()));
    }
    // NIP-054: one OP_CHECKASSETAUTH budget shared by every script of the block.
    std::shared_ptr<AssetAuthWorkBudget> blockAssetAuthWork;
    if (flags & SCRIPT_VERIFY_ASSETAUTH) {
        blockAssetAuthWork = std::make_shared<AssetAuthWorkBudget>(GetMaxBlockAssetAuthWork(pindex->nHeight, chainparams.GetConsensus()));
    }

    // NIP-014: reference inputs are valid from their activation height. Below
    // it a version 3 transaction without them is valid, as in 1.0.7.
    if (!chainparams.GetConsensus().IsRefInputsActive(pindex->nHeight)) {
        for (const auto& tx : block.vtx) {
            if (!tx->vrefin.empty()) {
                return state.DoS(100, false, REJECT_INVALID, "bad-txns-vrefin-not-active");
            }
        }
    }

    if (!CheckBlockHeightTxRules(block, state, chainparams.GetConsensus(), pindex->nHeight))
        return error("%s: %s", __func__, FormatStateMessage(state));

    int64_t nTime2 = GetTimeMicros(); nTimeForks += nTime2 - nTime1;
    LogPrint(BCLog::BENCH, "    - Fork checks: %.2fms [%.2fs (%.2fms/blk)]\n", MILLI * (nTime2 - nTime1), nTimeForks * MICRO, nTimeForks * MILLI / nBlocksTotal);

    CBlockUndo blockundo;
    std::vector<std::pair<std::string, CBlockAssetUndo> > vUndoAssetData;

    /** XNA START */
    // DEPIN: the restriction state of every (asset, address) this block changes,
    // read from assetsCache before any of the block's transactions is applied to
    // it. This is the state before the block in every caller, including
    // VerifyDB, whose cache already holds the blocks it disconnected.
    // DisconnectBlock restores exactly this state.
    QualifierUndo qualifierUndo;
    if (assetsCache && !fJustCheck && !ignoreAddressIndex) {
        // VerifyDB reconnects into a scratch view with ignoreAddressIndex.
        for (const auto& pair : LegacyRootRemovals(block, pindex->nHeight))
            qualifierUndo.emplace_back(pair, assetsCache->CheckForAddressExactQualifier(pair.first, pair.second));
    }

    std::vector<CDepinRestrictionUndo> vDepinRestrictionUndo;
    if (assetsCache) {
        std::set<std::pair<std::string, std::string>> setDepinPairs;
        for (const auto& ptx : block.vtx)
            GetDepinRestrictionPairs(*ptx, setDepinPairs);
        for (const auto& pair : setDepinPairs) {
            vDepinRestrictionUndo.emplace_back(pair.first, pair.second,
                                               assetsCache->CheckForAddressRestriction(pair.first, pair.second, false),
                                               assetsCache->CheckForDEPINSelfRestriction(pair.first, pair.second, false));
        }
    }
    /** XNA END */

    auto blockExecutionStatus = std::make_shared<ScriptExecutionStatus>();
    ScriptExecutionStatusGuard localFailureGuard(blockExecutionStatus, state);

    std::vector<int> prevheights;
    CAmount nFees = 0;
    int nInputs = 0;
    int64_t nSigOpsCost = 0;
    CDiskTxPos pos(pindex->GetBlockPos(), GetSizeOfCompactSize(block.vtx.size()));
    std::vector<std::pair<uint256, CDiskTxPos> > vPos;
    vPos.reserve(block.vtx.size());
    blockundo.vtxundo.reserve(block.vtx.size() - 1);
    std::vector<PrecomputedTransactionData> txdata;
    txdata.reserve(block.vtx.size()); // Required so that pointers to individual PrecomputedTransactionData don't get invalidated

    std::vector<std::pair<CAddressIndexKey, CAmount> > addressIndex;
    std::vector<std::pair<CAddressUnspentKey, CAddressUnspentValue> > addressUnspentIndex;
    std::vector<std::pair<CSpentIndexKey, CSpentIndexValue> > spentIndex;
    std::vector<std::pair<CPubKeyIndexKey, CPubKeyIndexValue> > pubkeyIndex;

    std::set<CMessage> setMessages;
    std::vector<std::pair<std::string, CNullAssetTxData>> myNullAssetData;
    // DEPIN assets whose transfer state already changed in this block
    std::set<std::string> setDepinStateChangedInBlock;

    // NIP-014 (section 7.2): reference inputs resolve against the UTXO state
    // at block entry. Before the first UpdateCoins below, that state is view,
    // whoever the caller is: VerifyDB connects blocks over a view that is not
    // a cache over pcoinsTip, and pcoinsTip is the chain tip there. Each
    // reference is read from view when its transaction is checked, so no copy
    // of the block's referenced outputs is made ahead of the transactions. An
    // output spent earlier in this block is taken from that spend's undo
    // record; an output created in this block was not in the state at entry.
    bool fBlockHasRefInputs = false;
    for (const auto& ptx : block.vtx) {
        if (ptx->nVersion == 3 && !ptx->vrefin.empty()) {
            fBlockHasRefInputs = true;
            break;
        }
    }
    // Outputs spent so far in this block: index in blockundo.vtxundo and
    // input index of the spend. Only kept when the block has references.
    std::unordered_map<COutPoint, std::pair<size_t, size_t>, SaltedOutpointHasher> mapSpentInBlock;
    // Referenced outputs resolved so far in this block. A reference resolves
    // to the same output wherever its transaction sits in the block, because
    // the state at block entry does not change while the block connects, so
    // the first resolution serves every later one. A single copy of each
    // output is made and shared by the script checks of all the transactions
    // that reference it; without this, every reference would copy up to
    // MAX_SCRIPT_SIZE bytes of scriptPubKey for 36 bytes of block space, and
    // the check queue would hold those copies until it drains.
    std::unordered_map<COutPoint, std::shared_ptr<const CTxOut>, SaltedOutpointHasher> mapRefOutputs;

    std::vector<std::optional<MeteredWork>> recordedWork;
    if (fScriptChecks && (blockPoseidonWork || blockAssetAuthWork)) {
        recordedWork = GetMempoolRecordedWork(block);
    }
    // Drain queued checks before their transaction data goes out of scope.
    CCheckQueueControl<CScriptCheck> control(fScriptChecks && nScriptCheckThreads ? &scriptcheckqueue : nullptr);
    for (unsigned int i = 0; i < block.vtx.size(); i++)
    {
        const CTransaction &tx = *(block.vtx[i]);
        const uint256 txhash = tx.GetHash();

        nInputs += tx.vin.size();

        if (!tx.IsCoinBase())
        {
            CAmount txfee = 0;
            if (!Consensus::CheckTxInputs(tx, state, view, pindex->nHeight, txfee)) {
                state.SetFailedTransaction(tx.GetHash());
                return error("%s: Consensus::CheckTxInputs: %s, %s", __func__, tx.GetHash().ToString(), FormatStateMessage(state));
            }
            nFees += txfee;
            if (!MoneyRange(nFees)) {
                return state.DoS(100, error("%s: accumulated fee in the block out of range.", __func__),
                                 REJECT_INVALID, "bad-txns-accumulated-fee-outofrange");
            }

            /** XNA START */
            if (!AreAssetsDeployed()) {
                for (auto out : tx.vout)
                    if (out.scriptPubKey.IsAssetScript())
                        return state.DoS(100, error("%s : Received Block with tx that contained an asset when assets wasn't active", __func__), REJECT_INVALID, "bad-txns-assets-not-active");
                    else if (out.scriptPubKey.IsNullAsset())
                        return state.DoS(100, error("%s : Received Block with tx that contained an null asset data tx when assets wasn't active", __func__), REJECT_INVALID, "bad-txns-null-data-assets-not-active");
            }

            if (AreAssetsDeployed()) {
                std::vector<std::pair<std::string, uint256>> vReissueAssets;
                if (!Consensus::CheckTxAssets(tx, state, view, assetsCache, pindex->nHeight, false, vReissueAssets, false, &setMessages, block.nTime, &myNullAssetData, /*fUnconfirmedAssets=*/false)) {
                    state.SetFailedTransaction(tx.GetHash());
                    return error("%s: Consensus::CheckTxAssets: %s, %s", __func__, tx.GetHash().ToString(),
                                 FormatStateMessage(state));
                }

                // At most one DEPIN transfer state operation per asset per
                // block. Every operation is validated against the connected
                // tip (snapshot semantics), so from CLOSED an OPEN and a SEAL
                // in the same block would both pass on their own; this rule
                // makes the block invalid as a whole, before UpdateCoins and
                // before the assets cache is touched, and it also runs with
                // fJustCheck so TestBlockValidity and mining see it.
                std::set<std::string> setDepinStateOps;
                GetDepinStateOperations(tx, setDepinStateOps);
                for (const auto& depinAsset : setDepinStateOps) {
                    if (!setDepinStateChangedInBlock.insert(depinAsset).second) {
                        state.SetFailedTransaction(tx.GetHash());
                        return state.DoS(100, error("%s: more than one DEPIN transfer state operation for %s in block", __func__, depinAsset),
                                         REJECT_INVALID, "bad-txns-depin-state-multiple-changes-per-block");
                    }
                }
            }

            /** XNA END */

            // Check that transaction is BIP68 final
            // BIP68 lock checks (as opposed to nLockTime checks) must
            // be in ConnectBlock because they require the UTXO set
            prevheights.resize(tx.vin.size());
            for (size_t j = 0; j < tx.vin.size(); j++) {
                prevheights[j] = view.AccessCoin(tx.vin[j].prevout).nHeight;
            }

            if (!SequenceLocks(tx, nLockTimeFlags, &prevheights, *pindex)) {
                return state.DoS(100, error("%s: contains a non-BIP68-final transaction", __func__),
                                 REJECT_INVALID, "bad-txns-nonfinal");
            }

            if (fAddressIndex || fSpentIndex || fPubKeyIndex)
            {
                for (size_t j = 0; j < tx.vin.size(); j++) {
                    const CTxIn& input = tx.vin[j];
                    const Coin& coin = view.AccessCoin(input.prevout);
                    if (fAddressIndex || fSpentIndex) {
                        const CIndexedOutput indexed(coin.out, coin.nHeight);
                        if (fAddressIndex && !indexed.destination.IsNull()) {
                            addressIndex.emplace_back(CAddressIndexKey(indexed.destination, indexed.asset, pindex->nHeight, i, txhash, j, true),
                                                      -indexed.amount);
                            addressUnspentIndex.emplace_back(CAddressUnspentKey(indexed.destination, indexed.asset, input.prevout.hash, input.prevout.n),
                                                             CAddressUnspentValue());
                        }
                        if (fSpentIndex) {
                            spentIndex.emplace_back(CSpentIndexKey(input.prevout.hash, input.prevout.n),
                                                    CSpentIndexValue(txhash, j, pindex->nHeight, coin.out.nValue, indexed.destination));
                        }
                    }

                    // Public key discovery uses the spending context as before.
                    CDestinationIndexData addressData;
                    if (fPubKeyIndex && GetScriptDestinationIndexData(coin.out.scriptPubKey, addressData) &&
                        (addressData.type == DEST_INDEX_KEY || addressData.type == DEST_INDEX_WITNESS_V1_AUTHSCRIPT ||
                         addressData.type == DEST_INDEX_WITNESS_V2_STRICT_PQ || addressData.type == DEST_INDEX_WITNESS_V3_STRICT_ECDSA) &&
                        !addressData.payload.empty()) {
                        CPubKey pubkey;
                        if (ExtractIndexedPubKeyFromInput(input, addressData.payload, addressData.type, pubkey)) {
                            CPubKeyIndexKey key(addressData);
                            CPubKeyIndexValue value(pubkey, pindex->nHeight, txhash);
                            pubkeyIndex.push_back(std::make_pair(key, value));
                        }
                    }
                }

            }
        }

        // GetTransactionSigOpCost counts 3 types of sigops:
        // * legacy (always)
        // * p2sh (when P2SH enabled in flags and excludes coinbase)
        // * witness (when witness enabled in flags and excludes coinbase)
        nSigOpsCost += GetTransactionSigOpCost(tx, view, flags);
        if (nSigOpsCost > MAX_BLOCK_SIGOPS_COST)
            return state.DoS(100, error("ConnectBlock(): too many sigops"),
                             REJECT_INVALID, "bad-blk-sigops");

        // Consensus cleanup (BIP-54): per-transaction bound on the legacy
        // signature operations its inputs may execute, spent scriptPubKeys
        // included.
        if (chainparams.GetConsensus().IsConsensusCleanupActive(pindex->nHeight) &&
            GetLegacyExecutedSigOpCount(tx, view, flags) > MAX_TX_LEGACY_SIGOPS) {
            state.SetFailedTransaction(txhash);
            return state.DoS(100, error("ConnectBlock(): too many legacy sigops in transaction %s", txhash.ToString()),
                             REJECT_INVALID, "bad-txns-legacy-sigops");
        }

        txdata.emplace_back(tx);
        if (!tx.IsCoinBase())
        {
            // NIP-014: resolve reference inputs against the UTXO state at
            // block entry (see mapSpentInBlock above).
            std::shared_ptr<ReferencedOutputs> pRefOutputs;
            if (tx.nVersion == 3 && !tx.vrefin.empty()) {
                pRefOutputs = std::make_shared<ReferencedOutputs>();
                pRefOutputs->reserve(tx.vrefin.size());
                for (const auto& refout : tx.vrefin) {
                    const auto resolved = mapRefOutputs.find(refout);
                    if (resolved != mapRefOutputs.end()) {
                        pRefOutputs->push_back(resolved->second);
                        continue;
                    }
                    const Coin* coin = &view.AccessCoin(refout);
                    if (coin->IsSpent()) {
                        // Spent earlier in this block, or never existed.
                        const auto it = mapSpentInBlock.find(refout);
                        coin = it == mapSpentInBlock.end() ? nullptr :
                               &blockundo.vtxundo[it->second.first].vprevout[it->second.second];
                    }
                    // An output of this block, spent since or not, was not in
                    // the state at block entry either.
                    if (coin == nullptr || coin->IsSpent() || coin->nHeight >= static_cast<uint32_t>(pindex->nHeight)) {
                        return state.DoS(100, error("%s: referenced UTXO not found: %s", __func__, refout.ToString()),
                                         REJECT_INVALID, "bad-txns-vrefin-missing");
                    }
                    auto out = std::make_shared<const CTxOut>(coin->out);
                    mapRefOutputs.emplace(refout, out);
                    pRefOutputs->push_back(std::move(out));
                }
            }

            std::vector<CScriptCheck> vChecks;
            bool fCacheResults = fJustCheck; /* Don't cache results if we're actually connecting blocks (still consult the cache, though) */
            // NIP-026: chain context visible to OP_CHAINCONTEXT. HEIGHT is
            // the height of this block; MTP is the median-time-past of the
            // block's parent (BIP113 convention). CHAIN_ID per chainparams.
            ChainContext chainCtx{
                pindex->nHeight,
                pindex->pprev ? pindex->pprev->GetMedianTimePast() : 0,
                GetChainIdForParams(chainparams),
                true
            };
            // The mempool already ran the scripts of the transactions it
            // relayed and recorded their metered work; with that work the
            // script execution cache can serve them (see CheckInputs).
            const MeteredWork* hint = !recordedWork.empty() && recordedWork[i] ? &*recordedWork[i] : nullptr;
            if (!CheckInputs(tx, state, view, fScriptChecks, flags, fCacheResults, fCacheResults, txdata[i], nScriptCheckThreads ? &vChecks : nullptr, pRefOutputs, chainCtx, nullptr, blockPoseidonWork, blockExecutionStatus, /*fBlockValidation=*/true, blockAssetAuthWork, hint)) {
                if (blockPoseidonWork && blockPoseidonWork->Exceeded())
                    return state.DoS(100, false, REJECT_INVALID, "bad-blk-poseidon-work");
                if (blockAssetAuthWork && blockAssetAuthWork->Exceeded())
                    return state.DoS(100, false, REJECT_INVALID, "bad-blk-assetauth-work");
                return error("ConnectBlock(): CheckInputs on %s failed with %s",
                    tx.GetHash().ToString(), FormatStateMessage(state));
            }
            control.Add(vChecks);
        }

        if (fAddressIndex) {
            for (unsigned int k = 0; k < tx.vout.size(); k++) {
                const CTxOut &out = tx.vout[k];
                const CIndexedOutput indexed(out, pindex->nHeight);
                if (indexed.destination.IsNull()) continue;
                addressIndex.emplace_back(CAddressIndexKey(indexed.destination, indexed.asset, pindex->nHeight, i, txhash, k, false),
                                          indexed.amount);
                addressUnspentIndex.emplace_back(CAddressUnspentKey(indexed.destination, indexed.asset, txhash, k),
                                                 CAddressUnspentValue(indexed.amount, out.scriptPubKey, pindex->nHeight));
            }
        }

        CTxUndo undoDummy;
        if (i > 0) {
            blockundo.vtxundo.push_back(CTxUndo());
        }
        /** XNA START */
        // Create the basic empty string pair for the undoblock
        std::pair<std::string, CBlockAssetUndo> undoPair = std::make_pair("", CBlockAssetUndo());
        std::pair<std::string, CBlockAssetUndo>* undoAssetData = &undoPair;
        /** XNA END */

        UpdateCoins(tx, view, i == 0 ? undoDummy : blockundo.vtxundo.back(), pindex->nHeight, block.GetHash(), assetsCache, undoAssetData);

        // NIP-014: later references in this block still see these outputs.
        // UpdateCoins records the spent coin of input k at vprevout[k].
        if (fBlockHasRefInputs && i > 0) {
            const size_t undoIndex = blockundo.vtxundo.size() - 1;
            assert(blockundo.vtxundo[undoIndex].vprevout.size() == tx.vin.size());
            for (size_t k = 0; k < tx.vin.size(); k++) {
                mapSpentInBlock.emplace(tx.vin[k].prevout, std::make_pair(undoIndex, k));
            }
        }

        /** XNA START */
        if (!undoAssetData->first.empty()) {
            vUndoAssetData.emplace_back(*undoAssetData);
        }
        /** XNA END */

        vPos.push_back(std::make_pair(tx.GetHash(), pos));
        pos.nTxOffset += ::GetSerializeSize(tx, SER_DISK, CLIENT_VERSION);
    }
    int64_t nTime3 = GetTimeMicros(); nTimeConnect += nTime3 - nTime2;
    LogPrint(BCLog::BENCH, "      - Connect %u transactions: %.2fms (%.3fms/tx, %.3fms/txin) [%.2fs (%.2fms/blk)]\n", (unsigned)block.vtx.size(), MILLI * (nTime3 - nTime2), MILLI * (nTime3 - nTime2) / block.vtx.size(), nInputs <= 1 ? 0 : MILLI * (nTime3 - nTime2) / (nInputs-1), nTimeConnect * MICRO, nTimeConnect * MILLI / nBlocksTotal);

    CAmount blockReward = nFees + GetBlockSubsidy(pindex->nHeight, chainparams.GetConsensus());
    if (block.vtx[0]->GetValueOut(AreEnforcedValuesDeployed()) > blockReward)
        return state.DoS(100,
                         error("ConnectBlock(): coinbase pays too much (actual=%d vs limit=%d)",
                               block.vtx[0]->GetValueOut(AreEnforcedValuesDeployed()), blockReward),
                               REJECT_INVALID, "bad-cb-amount");

    const bool scriptsOk = control.Wait();
    if (!blockExecutionStatus->Apply(state)) return false;
    if (blockPoseidonWork && blockPoseidonWork->Exceeded())
        return state.DoS(100, false, REJECT_INVALID, "bad-blk-poseidon-work");
    if (blockAssetAuthWork && blockAssetAuthWork->Exceeded())
        return state.DoS(100, false, REJECT_INVALID, "bad-blk-assetauth-work");
    if (!scriptsOk)
        return state.DoS(100, error("%s: CheckQueue failed", __func__), REJECT_INVALID, "block-validation-failed");
    int64_t nTime4 = GetTimeMicros(); nTimeVerify += nTime4 - nTime2;
    LogPrint(BCLog::BENCH, "    - Verify %u txins: %.2fms (%.3fms/txin) [%.2fs (%.2fms/blk)]\n", nInputs - 1, MILLI * (nTime4 - nTime2), nInputs <= 1 ? 0 : MILLI * (nTime4 - nTime2) / (nInputs-1), nTimeVerify * MICRO, nTimeVerify * MILLI / nBlocksTotal);

    if (fJustCheck)
        return true;

    // Write undo information to disk
    if (pindex->GetUndoPos().IsNull() || !pindex->IsValid(BLOCK_VALID_SCRIPTS))
    {
        if (pindex->GetUndoPos().IsNull()) {
            CDiskBlockPos _pos;
            if (!FindUndoPos(state, pindex->nFile, _pos, ::GetSerializeSize(blockundo, SER_DISK, CLIENT_VERSION) + 40))
                return error("ConnectBlock(): FindUndoPos failed");
            if (!UndoWriteToDisk(blockundo, _pos, pindex->pprev->GetBlockHash(), chainparams.MessageStart()))
                return AbortNode(state, "Failed to write undo data");

            // update nUndoPos in block index
            pindex->nUndoPos = _pos.nPos;
            pindex->nStatus |= BLOCK_HAVE_UNDO;
        }

        pindex->RaiseValidity(BLOCK_VALID_SCRIPTS);
        setDirtyBlockIndex.insert(pindex);
    }

    /** XNA START */
    // The asset undo records live in the assets database, which
    // -reindex-chainstate wipes while the block undo files are kept: write them
    // on every connection, not only the first one. Their content only depends
    // on the state before the block.
    if (vUndoAssetData.size()) {
        if (!passetsdb->WriteBlockUndoAssetData(block.GetHash(), vUndoAssetData))
            return AbortNode(state, "Failed to write asset undo data");
    }
    if (!qualifierUndo.empty() && !passetsdb->WriteQualifierUndo(block.GetHash(), qualifierUndo))
        return AbortNode(state, "Failed to write qualifier undo data");
    if (!vDepinRestrictionUndo.empty()) {
        if (!passetsdb->WriteBlockUndoDepinRestrictions(block.GetHash(), vDepinRestrictionUndo))
            return AbortNode(state, "Failed to write DEPIN restriction undo data");
    }
    /** XNA END */

    if (fTxIndex)
        if (!pblocktree->WriteTxIndex(vPos))
            return AbortNode(state, "Failed to write transaction index");

    if (!ignoreAddressIndex && fAddressIndex) {
        if (!pblocktree->WriteAddressIndex(addressIndex)) {
            return AbortNode(state, "Failed to write address index");
        }

        if (!pblocktree->UpdateAddressUnspentIndex(addressUnspentIndex)) {
            return AbortNode(state, "Failed to write address unspent index");
        }
    }

    if (!ignoreAddressIndex && fSpentIndex)
        if (!pblocktree->UpdateSpentIndex(spentIndex))
            return AbortNode(state, "Failed to write transaction index");

    if (!ignoreAddressIndex && fPubKeyIndex)
        if (!pubkeyIndex.empty()) {
            if (depinRevealedKeys) CaptureDepinMembershipKeys(pubkeyIndex, *depinRevealedKeys);
            if (!pblocktree->WritePubKeyIndex(pubkeyIndex))
                return AbortNode(state, "Failed to write pubkey index");
        }

    if (!ignoreAddressIndex && fTimestampIndex) {
        unsigned int logicalTS = pindex->nTime;
        unsigned int prevLogicalTS = 0;

        // retrieve logical timestamp of the previous block
        if (pindex->pprev)
            if (!pblocktree->ReadTimestampBlockIndex(pindex->pprev->GetBlockHash(), prevLogicalTS))
                LogPrintf("%s: Failed to read previous block's logical timestamp\n", __func__);

        if (logicalTS <= prevLogicalTS) {
            logicalTS = prevLogicalTS + 1;
            LogPrintf("%s: Previous logical timestamp is newer Actual[%d] prevLogical[%d] Logical[%d]\n", __func__, pindex->nTime, prevLogicalTS, logicalTS);
        }

        if (!pblocktree->WriteTimestampIndex(CTimestampIndexKey(logicalTS, pindex->GetBlockHash())))
            return AbortNode(state, "Failed to write timestamp index");

        if (!pblocktree->WriteTimestampBlockIndex(CTimestampBlockIndexKey(pindex->GetBlockHash()), CTimestampBlockIndexValue(logicalTS)))
            return AbortNode(state, "Failed to write blockhash index");
    }

    // NIP-047 light client index, built from the block and its undo data like
    // the startup repair (silentpaymentindex.h).
    if (!ignoreAddressIndex && fSilentPaymentIndex &&
        pindex->nHeight >= silentpayments::IndexStartHeight(chainparams.GetConsensus())) {
        if (!silentpayments::IndexConnectedBlock(block, blockundo, pindex))
            return AbortNode(state, "Failed to write silent payment index");
    }

    // NIP-048 C: chain-wide channel message index, from the block and its undo data
    if (!ignoreAddressIndex && fChannelMessageIndex &&
        pindex->nHeight >= channelmessages::IndexStartHeight(chainparams)) {
        if (!channelmessages::IndexConnectedBlock(block, blockundo, pindex))
            return AbortNode(state, "Failed to write channel message index");
    }

    // DePIN reception keys (NKEM), with the public key index. In the PQ mode a
    // first registration changes the directory of the pool like a first key
    // reveal does in the classic mode.
    if (!ignoreAddressIndex && fPubKeyIndex && pindex->nHeight >= depinkem::IndexStartHeight(chainparams)) {
        if (!depinkem::IndexConnectedBlock(block, blockundo, pindex,
                                           depinRevealedKeys && IsDepinPQMode() ? depinRevealedKeys : nullptr))
            return AbortNode(state, "Failed to write DePIN KEM index");
    }

    if (AreMessagesDeployed() && fMessaging && setMessages.size()) {
        LOCK(cs_messaging);
        for (auto message : setMessages) {
            int nHeight = 0;
            if (pindex)
                nHeight = pindex->nHeight;
            message.nBlockHeight = nHeight;

            if (message.nExpiredTime == 0 || GetTime() < message.nExpiredTime)
                GetMainSignals().NewAssetMessage(message);

            if (IsChannelSubscribed(message.strName)) {
                AddMessage(message);
            }
        }
    }
#ifdef ENABLE_WALLET
    if (AreRestrictedAssetsDeployed() && myNullAssetData.size() && pmyrestricteddb) {
        for (auto item : myNullAssetData) {
            if (IsAssetNameAQualifier(item.second.asset_name)) {
                // TODO we can add block height to this data also, and use it to pull more info on when this was tagged/untagged
                pmyrestricteddb->WriteTaggedAddress(item.first, item.second.asset_name, item.second.flag ? true : false, block.nTime);
            } else if (IsAssetNameAnRestricted(item.second.asset_name)) {
                pmyrestricteddb->WriteRestrictedAddress(item.first, item.second.asset_name, item.second.flag ? true : false, block.nTime);
            }


            if (vpwallets.size())
                vpwallets[0]->UpdateMyRestrictedAssets(item.first, item.second.asset_name, item.second.flag, block.nTime);

        }
    }
#endif

    assert(pindex->phashBlock);
#ifdef ENABLE_SELDON
    if (!privacyUpdate.Publish(pindex, ignoreAddressIndex))
        return state.Error("seldon-index-publication");
#endif
    // add this block to the view's block chain
    view.SetBestBlock(pindex->GetBlockHash());

    int64_t nTime5 = GetTimeMicros(); nTimeIndex += nTime5 - nTime4;
    LogPrint(BCLog::BENCH, "    - Index writing: %.2fms [%.2fs (%.2fms/blk)]\n", MILLI * (nTime5 - nTime4), nTimeIndex * MICRO, nTimeIndex * MILLI / nBlocksTotal);

    int64_t nTime6 = GetTimeMicros(); nTimeCallbacks += nTime6 - nTime5;
    LogPrint(BCLog::BENCH, "    - Callbacks: %.2fms [%.2fs (%.2fms/blk)]\n", MILLI * (nTime6 - nTime5), nTimeCallbacks * MICRO, nTimeCallbacks * MILLI / nBlocksTotal);

    return true;
}

/**
 * Coins view best block as of the last full flush (null until one completes):
 * the coins, asset and restricted-asset databases all hold the state at that
 * block. It is the coins view's best block, not chainActive's tip: ConnectTip
 * and DisconnectTip flush after applying a block but before UpdateTip.
 * Guarded by cs_main.
 */
static uint256 hashFlushedBestBlock;

std::atomic<uint64_t> nFullStateFlushes{0};

/**
 * Blocks connected or disconnected so far. Two reads of it under cs_main
 * that agree bracket a stretch with no chainstate change, which the best
 * block alone cannot tell: a reorg can leave and come back (A -> B -> A).
 * Guarded by cs_main.
 */
static uint64_t nChainstateChanges = 0;

/**
 * Update the on-disk chain state.
 * The caches and indexes are flushed depending on the mode we're called with
 * if they're too large, if it's been a while since the last write,
 * or always and in all cases if we're in prune mode and are deleting files.
 */
bool static FlushStateToDisk(const CChainParams& chainparams, CValidationState &state, FlushStateMode mode, int nManualPruneHeight) {
    int64_t nMempoolUsage = mempool.DynamicMemoryUsage();
    LOCK(cs_main);
    static int64_t nLastWrite = 0;
    static int64_t nLastFlush = 0;
    static int64_t nLastSetChain = 0;
    std::set<int> setFilesToPrune;
    bool fFlushForPrune = false;
    bool fDoFullFlush = false;
    int64_t nNow = 0;

    try {
    {
        LOCK(cs_LastBlockFile);
        if (fPruneMode && (fCheckForPruning || nManualPruneHeight > 0) && !fReindex) {
            if (nManualPruneHeight > 0) {
                FindFilesToPruneManual(setFilesToPrune, nManualPruneHeight);
            } else {
                FindFilesToPrune(setFilesToPrune, chainparams.PruneAfterHeight());
                fCheckForPruning = false;
            }
            if (!setFilesToPrune.empty()) {
                fFlushForPrune = true;
                if (!fHavePruned) {
                    pblocktree->WriteFlag("prunedblockfiles", true);
                    fHavePruned = true;
                }
            }
        }
        nNow = GetTimeMicros();
        // Avoid writing/flushing immediately after startup.
        if (nLastWrite == 0) {
            nLastWrite = nNow;
        }
        if (nLastFlush == 0) {
            nLastFlush = nNow;
        }
        if (nLastSetChain == 0) {
            nLastSetChain = nNow;
        }

        // Get the size of the memory used by the asset cache.
        int64_t assetDynamicSize = 0;
        int64_t assetDirtyCacheSize = 0;
        size_t assetMapAmountSize = 0;
        if (AreAssetsDeployed()) {
            auto currentActiveAssetCache = GetCurrentAssetCache();
            if (currentActiveAssetCache) {
                assetDynamicSize = currentActiveAssetCache->DynamicMemoryUsage();
                assetDirtyCacheSize = currentActiveAssetCache->GetCacheSizeV2();
                assetMapAmountSize = currentActiveAssetCache->mapAssetsAddressAmount.size();
            }
        }

        int messageCacheSize = 0;

        if (fMessaging) {
                messageCacheSize = GetMessageDirtyCacheSize();
        }

        int64_t nMempoolSizeMax = gArgs.GetArg("-maxmempool", DEFAULT_MAX_MEMPOOL_SIZE) * 1000000;
        int64_t cacheSize = pcoinsTip->DynamicMemoryUsage() + assetDynamicSize + assetDirtyCacheSize + messageCacheSize;
        int64_t nTotalSpace = nCoinCacheUsage + std::max<int64_t>(nMempoolSizeMax - nMempoolUsage, 0);
        // The cache is large and we're within 10% and 10 MiB of the limit, but we have time now (not in the middle of a block processing).
        bool fCacheLarge = mode == FLUSH_STATE_PERIODIC && cacheSize > std::max((9 * nTotalSpace) / 10, nTotalSpace - MAX_BLOCK_COINSDB_USAGE * 1024 * 1024);
        // The cache is over the limit, we have to write now.
        bool fCacheCritical = mode == FLUSH_STATE_IF_NEEDED && (cacheSize > nTotalSpace || assetMapAmountSize > 1000000);
        // It's been a while since we wrote the block index to disk. Do this frequently, so we don't need to redownload after a crash.
        bool fPeriodicWrite = mode == FLUSH_STATE_PERIODIC && nNow > nLastWrite + (int64_t)DATABASE_WRITE_INTERVAL * 1000000;
        // It's been very long since we flushed the cache. Do this infrequently, to optimize cache usage.
        bool fPeriodicFlush = mode == FLUSH_STATE_PERIODIC && nNow > nLastFlush + (int64_t)DATABASE_FLUSH_INTERVAL * 1000000;

        // Combine all conditions that result in a full cache flush.
        fDoFullFlush = (mode == FLUSH_STATE_ALWAYS) || fCacheLarge || fCacheCritical || fPeriodicFlush || fFlushForPrune;

        if (!fDoFullFlush && IsInitialSyncSpeedUp() && nNow > nLastFlush + (int64_t) DATABASE_FLUSH_INTERVAL_SPEEDY * 1000000) {
            LogPrintf("Flushing to database sooner for speedy sync\n");
            fDoFullFlush = true;
        }

        // Write blocks and block index to disk.
        if (fDoFullFlush || fPeriodicWrite) {
            // Depend on nMinDiskSpace to ensure we can write block index
            if (!CheckDiskSpace(0))
                return state.Error("out of disk space");
            // First make sure all block and undo data is flushed to disk.
            FlushBlockFile();
            // Then update all block file information (which may refer to block and undo files).
            {
                std::vector<std::pair<int, const CBlockFileInfo*> > vFiles;
                vFiles.reserve(setDirtyFileInfo.size());
                for (std::set<int>::iterator it = setDirtyFileInfo.begin(); it != setDirtyFileInfo.end(); ) {
                    vFiles.push_back(std::make_pair(*it, &vinfoBlockFile[*it]));
                    setDirtyFileInfo.erase(it++);
                }
                std::vector<const CBlockIndex*> vBlocks;
                vBlocks.reserve(setDirtyBlockIndex.size());
                for (std::set<CBlockIndex*>::iterator it = setDirtyBlockIndex.begin(); it != setDirtyBlockIndex.end(); ) {
                    vBlocks.push_back(*it);
                    setDirtyBlockIndex.erase(it++);
                }
                // Silent payment records first: the chainstate flushed below
                // (or rolled forward by ReplayBlocks after a crash) never
                // covers a block whose record is not on disk.
                if (!silentpayments::FlushIndex()) {
                    return AbortNode(state, "Failed to write silent payment index");
                }
                if (!pblocktree->WriteBatchSync(vFiles, nLastBlockFile, vBlocks)) {
                    return AbortNode(state, "Failed to write to block index database");
                }
            }
            // Finally remove any pruned files
            if (fFlushForPrune)
                UnlinkPrunedFiles(setFilesToPrune);
            nLastWrite = nNow;
        }
        // Flush best chain related state. This can only be done if the blocks / block index write was also done.
        if (fDoFullFlush) {


            // Typical Coin structures on disk are around 48 bytes in size.
            // Pushing a new one to the database can cause it to be written
            // twice (once in the log, and once in the tables). This is already
            // an overestimation, as most will delete an existing entry or
            // overwrite one. Still, use a conservative safety factor of 2.
            if (!CheckDiskSpace((48 * 2 * 2 * pcoinsTip->GetCacheSize()) + assetDirtyCacheSize * 2)) /** XNA START */ /** XNA END */
                return state.Error("out of disk space");

            // The asset undo data of the connected blocks is written to the
            // asset database as each block connects, without waiting for it to
            // reach the disk. Make it durable before the coins database
            // records those blocks as part of the chain state.
            if (passetsdb && !passetsdb->Sync())
                return AbortNode(state, "Failed to write to asset database");

            // Flush the chainstate (which may refer to block index entries).
            if (!pcoinsTip->Flush())
                return AbortNode(state, "Failed to write to coin database");
            AssetFlushCrashPoint(1);

            /** XNA START */
            // Flush the asset state. The coins database is written first: the
            // asset databases record the block they are at, and when they
            // fall behind RecoverAssetStateDatabases brings them forward.
            // Before assets activate there is no state to write, only the
            // record of the block the databases are at.
            // Nor is anything written while the databases have not been
            // brought to the chain state: a flush on the way out of a failed
            // start must not record them as being at it.
            auto currentActiveAssetCache = GetCurrentAssetCache();
            if (!g_fAssetStateRecoveryPending && currentActiveAssetCache && passetsdb && prestricteddb && !pcoinsTip->GetBestBlock().IsNull()) {
                if (!currentActiveAssetCache->DumpCacheToDatabase(pcoinsTip->GetBestBlock()))
                    return AbortNode(state, "Failed to write to asset database");
            }

            if (fMessaging) {
                if (pmessagedb) {
                    LOCK(cs_messaging);
                    if (!pmessagedb->Flush())
                        return AbortNode(state, "Failed to Flush the message database");
                }

                if (pmessagechanneldb) {
                    LOCK(cs_messaging);
                    if (!pmessagechanneldb->Flush())
                        return AbortNode(state, "Failed to Flush the message channel database");
                }
            }
            // Every coin and asset change up to this block is now on disk.
            hashFlushedBestBlock = pcoinsTip->GetBestBlock();
            nFullStateFlushes++;
            /** XNA END */

            nLastFlush = nNow;
        }
    }
    if (fDoFullFlush || ((mode == FLUSH_STATE_ALWAYS || mode == FLUSH_STATE_PERIODIC) && nNow > nLastSetChain + (int64_t)DATABASE_WRITE_INTERVAL * 1000000)) {
        // Update best block in wallet (so we can detect restored wallets).
        GetMainSignals().SetBestChain(chainActive.GetLocator());
        nLastSetChain = nNow;
    }
    } catch (const std::runtime_error& e) {
        return AbortNode(state, std::string("System error while flushing: ") + e.what());
    }
    return true;
}

#ifdef ENABLE_SELDON
void seldon::RetryPending()
{
    TRY_LOCK(cs_main, lock);
    if (!lock || !PendingRecheck().Due(RecheckSchedule::Clock::now()) || fReindex || fImporting ||
        !pcoinsTip || !pblocktree || !chainActive.Tip()) return;
    // A fresh snapshot of the current tip and pool replaces any stale work.
    Recheck(chainActive.Tip(), mempool, true);
}

bool seldon::FlushImportedBlocks(const CChainParams& params)
{
    if (!Configured()) return true;
    LOCK(cs_main);
    if (ShutdownRequested()) return false;
    // The restart cursor must outlive the in-memory file positions. A
    // freshly initialized, empty directory has no imports to persist.
    if (!mapBlockIndex.empty()) {
        CValidationState state;
        if (!chainActive.Tip() || !FlushStateToDisk(params, state, FLUSH_STATE_ALWAYS))
            return error("Seldon v1 could not persist the imported block index");
    }
    return true;
}
#endif

void FlushStateToDisk() {
    CValidationState state;
    const CChainParams& chainparams = GetParams();
    FlushStateToDisk(chainparams, state, FLUSH_STATE_ALWAYS);
}

bool FlushStateForDatabaseReads() {
    LOCK(cs_main);
    // Coin and asset state only change together with the coins view's best
    // block, so a full flush at this block already put all of it on disk.
    // Public RPCs used to force a FLUSH_STATE_ALWAYS (fsync, block index and
    // UTXO writes) on every call. Without pcoinsTip, keep FlushStateToDisk()'s
    // behaviour.
    if (pcoinsTip && !hashFlushedBestBlock.IsNull() && pcoinsTip->GetBestBlock() == hashFlushedBestBlock)
        return false;
    FlushStateToDisk();
    return true;
}

void ReadAtOneChainstate(const std::function<void()>& scan, const std::function<void()>& finish) {
    for (int attempt = 0; attempt < 2; attempt++) {
        uint64_t nChangesBefore;
        {
            LOCK(cs_main);
            nChangesBefore = nChainstateChanges;
        }
        scan();
        LOCK(cs_main);
        // No block connected or disconnected meanwhile: the snapshot the scan
        // read and the state `finish` reads are the same one.
        if (nChainstateChanges == nChangesBefore) {
            finish();
            return;
        }
    }
    LOCK(cs_main);
    scan();
    finish();
}

void PruneAndFlush() {
    CValidationState state;
    fCheckForPruning = true;
    const CChainParams& chainparams = GetParams();
    FlushStateToDisk(chainparams, state, FLUSH_STATE_NONE);
}

static void DoWarning(const std::string& strWarning)
{
    static bool fWarned = false;
    SetMiscWarning(strWarning);
    if (!fWarned) {
        AlertNotify(strWarning);
        fWarned = true;
    }
}

/** Update chainActive and related internal data structures. */
void static UpdateTip(CBlockIndex *pindexNew, const CChainParams& chainParams) {
    chainActive.SetTip(pindexNew);

    // Default activation context for code without a block context (wallet,
    // RPC, address decoding): the block after the new tip.
    SetSignatureOpcodeCandidateHeight(pindexNew ? pindexNew->nHeight + 1 : 0);
    SetStrictAuthScriptActiveDefault(chainParams.GetConsensus().IsStrictAuthScriptActive(pindexNew ? pindexNew->nHeight + 1 : 0));

    // New best block
    mempool.AddTransactionsUpdated(1);

    cvBlockChange.notify_all();

    std::vector<std::string> warningMessages;
    const bool initialDownload = IsInitialBlockDownload();
    if (!initialDownload)
    {
        int nUpgraded = 0;
        const CBlockIndex* pindex = chainActive.Tip();
        for (int bit = 0; bit < VERSIONBITS_NUM_BITS; bit++) {
            WarningBitsConditionChecker checker(bit);
            ThresholdState state = checker.GetStateFor(pindex, chainParams.GetConsensus(), warningcache[bit]);
            if (state == THRESHOLD_ACTIVE || state == THRESHOLD_LOCKED_IN) {
                const std::string strWarning = strprintf(_("Warning: unknown new rules activated (versionbit %i)"), bit);
                if (bit == 28 || bit == 25) // DUMMY TEST BIT
                    continue;
                if (state == THRESHOLD_ACTIVE) {
                    DoWarning(strWarning);
                } else {
                    warningMessages.push_back(strWarning);
                }
            }
        }
        // Check the version of the last 100 blocks to see if we need to upgrade:
        for (int i = 0; i < 100 && pindex != nullptr; i++)
        {
            int32_t nExpectedVersion = ComputeBlockVersion(pindex->pprev, chainParams.GetConsensus());
            if (pindex->nVersion > nExpectedVersion)
                ++nUpgraded;
            pindex = pindex->pprev;
        }
        if (nUpgraded > 0)
            warningMessages.push_back(strprintf(_("%d of last 100 blocks have unexpected version"), nUpgraded));
        if (nUpgraded > 100/2)
        {
            std::string strWarning = _("Warning: Unknown block versions being mined! It's possible unknown rules are in effect");
            // notify GetWarnings(), called by Qt and the JSON-RPC code to warn the user:
            DoWarning(strWarning);
        }
    }
    // Retain full tip logging for diagnostics and once caught up.
    if (initialDownload && chainActive.Height() > 10 && chainActive.Height() % 1000 != 0 &&
        !LogAcceptCategory(BCLog::BENCH) && !LogAcceptCategory(BCLog::REINDEX)) return;
    LogPrintf("%s: new best=%s height=%d version=0x%08x log2_work=%.8g tx=%lu date='%s' progress=%f cache=%.1fMiB(%utxo)", __func__,
      chainActive.Tip()->GetBlockHash().ToString(), chainActive.Height(), chainActive.Tip()->nVersion,
      log(chainActive.Tip()->nChainWork.getdouble())/log(2.0), (unsigned long)chainActive.Tip()->nChainTx,
      DateTimeStrFormat("%Y-%m-%d %H:%M:%S", chainActive.Tip()->GetBlockTime()),
      GuessVerificationProgress(chainParams.TxData(), chainActive.Tip()), pcoinsTip->DynamicMemoryUsage() * (1.0 / (1<<20)), pcoinsTip->GetCacheSize());
    if (!warningMessages.empty())
        LogPrintf(" warning='%s'", boost::algorithm::join(warningMessages, ", "));
    LogPrintf("\n");
}

/** Disconnect chainActive's tip.
  * After calling, the mempool will be in an inconsistent state, with
  * transactions from disconnected blocks being added to disconnectpool.  You
  * should make the mempool consistent again by calling UpdateMempoolForReorg.
  * with cs_main held.
  *
  * If disconnectpool is nullptr, then no disconnected transactions are added to
  * disconnectpool (note that the caller is responsible for mempool consistency
  * in any case).
  */
bool static DisconnectTip(CValidationState& state, const CChainParams& chainparams, DisconnectedBlockTransactions *disconnectpool)
{
    CBlockIndex *pindexDelete = chainActive.Tip();
    assert(pindexDelete);
    // Read block from disk.
    std::shared_ptr<CBlock> pblock = std::make_shared<CBlock>();
    CBlock& block = *pblock;
    if (!ReadBlockFromDisk(block, pindexDelete, chainparams.GetConsensus()))
        return error("DisconnectTip() : Failed to read block");
#ifdef ENABLE_SELDON
    seldon::Work removedIds;
    if (!seldon::Verified().ReadDisconnect(pindexDelete, block, removedIds))
        return state.Error("seldon-disconnect-index");
#endif
    // Apply the block atomically to the chain state.
    int64_t nStart = GetTimeMicros();
    bool depinMembershipChanged = false;
    {
        CCoinsViewCache view(pcoinsTip);
        CAssetsCache assetCache;

        assert(view.GetBestBlock() == pindexDelete->GetBlockHash());
        const auto result = DisconnectBlock(block, pindexDelete, view, &assetCache, /*ignoreAddressIndex=*/false,
                                            /*databaseMessaging=*/true, /*updateSpentIndex=*/true);
        if (result == DISCONNECT_LEGACY_AMBIGUOUS)
            return state.Error(strprintf("Ambiguous legacy qualifier removal for block %s. Rebuild with %s",
                                         pindexDelete->GetBlockHash().ToString(), fPruneMode ? "-reindex" : "-reindex-chainstate"));
        if (result != DISCONNECT_OK)
            return error("DisconnectTip(): DisconnectBlock %s failed", pindexDelete->GetBlockHash().ToString());
        // A registration that leaves the active chain changes the PQ directory
        depinMembershipChanged = DepinMembershipAffected(assetCache) ||
            (IsDepinPQMode() && IsDepinMembershipTracking() && depinkem::BlockHasRegistrations(pindexDelete->GetBlockHash()));
        bool flushed = view.Flush();
        assert(flushed);

        bool assetsFlushed = assetCache.Flush();
        assert(assetsFlushed);
        nChainstateChanges++;
    }
    LogPrint(BCLog::BENCH, "- Disconnect block: %.2fms\n", (GetTimeMicros() - nStart) * MILLI);
    // Write the chain state to disk, if necessary.
    if (!FlushStateToDisk(chainparams, state, FLUSH_STATE_IF_NEEDED))
        return false;

    if (disconnectpool) {
        // Save transactions to re-add to mempool at end of reorg
        for (auto it = block.vtx.rbegin(); it != block.vtx.rend(); ++it) {
            disconnectpool->addTransaction(*it);
        }
        while (disconnectpool->DynamicMemoryUsage() > MAX_DISCONNECTED_TX_POOL_SIZE * 1000) {
            // Drop the earliest entry, and remove its children from the mempool.
            auto it = disconnectpool->queuedTx.get<insertion_order>().begin();
            mempool.removeRecursive(**it, MemPoolRemovalReason::REORG);
            disconnectpool->removeEntry(it);
        }
    }

    // NIP-048 B1: a snapshot captured on the disconnected block no longer
    // describes the active chain. Drop it; its request stays, so connecting a
    // block at that height captures a new one bound to the new block.
    if (pSnapshotRequestDb && pAssetSnapshotDb) {
        std::set<CSnapshotRequestDBEntry> snapshotRequests;
        if (pSnapshotRequestDb->RetrieveSnapshotRequestsForHeight("", pindexDelete->nHeight, snapshotRequests)) {
            for (const auto& snapshotRequest : snapshotRequests)
                pAssetSnapshotDb->RemoveOwnershipSnapshot(snapshotRequest.assetName, pindexDelete->nHeight);
        }
    }

    // Update chainActive and related variables.
    UpdateTip(pindexDelete->pprev, chainparams);
#ifdef ENABLE_SELDON
    if (!seldon::Verified().Disconnect(pindexDelete, removedIds))
        return AbortNode(state, "Seldon v1 filter disconnect failed");
    seldon::Recheck(chainActive.Tip(), mempool);
#endif
    NotifyDepinMembershipTip(pindexDelete->GetBlockHash(), depinMembershipChanged);
    // NIP-040: the mempool's target height moved back from
    // pindexDelete->nHeight + 1 to pindexDelete->nHeight; if that crossed
    // the marker fork, evict the outputs that are no longer minable.
    MempoolCheckAssetMarkerTransition(mempool, pindexDelete->nHeight + 1,
                                      pindexDelete->nHeight,
                                      chainparams.GetConsensus());
    MempoolCheckScriptRuleTransition(mempool, pindexDelete->nHeight + 1,
                                           pindexDelete->nHeight,
                                           chainparams.GetConsensus());
    // The pending flag exists for the re-admission pass of UpdateMempoolForReorg.
    // A disconnect with no disconnectpool (RewindBlockIndex at start-up) has no
    // such pass afterwards, so it must not leave the flag armed.
    if (!disconnectpool) {
        g_fScriptRuleTransitionPending = false;
    }
    // NIP-026: evict mempool entries whose OP_CHAINCONTEXT-dependent scripts
    // no longer validate at the new tip. Gated to avoid paying the cost on
    // chains where the opcode is not scheduled.
    if (chainparams.GetConsensus().IsOptInScheduled(chainparams.GetConsensus().nCHAINCONTEXTEnabled)) {
        if (pindexDelete->pprev)
            MempoolRemoveForNewTip(mempool, *pindexDelete->pprev, chainparams);
    }
    // Let wallets know transactions went from 1-confirmed to
    // 0-confirmed or conflicted:
    GetMainSignals().BlockDisconnected(pblock);
    return true;
}

static int64_t nTimeReadFromDisk = 0;
static int64_t nTimeConnectTotal = 0;
static int64_t nTimeFlush = 0;
static int64_t nTimeAssetFlush = 0;
static int64_t nTimeAssetTasks = 0;
static int64_t nTimeChainState = 0;
static int64_t nTimePostConnect = 0;

struct PerBlockConnectTrace {
    CBlockIndex* pindex = nullptr;
    std::shared_ptr<const CBlock> pblock;
    std::shared_ptr<std::vector<CTransactionRef>> conflictedTxs;
    PerBlockConnectTrace() : conflictedTxs(std::make_shared<std::vector<CTransactionRef>>()) {}
};
/**
 * Used to track blocks whose transactions were applied to the UTXO state as a
 * part of a single ActivateBestChainStep call.
 *
 * This class also tracks transactions that are removed from the mempool as
 * conflicts (per block) and can be used to pass all those transactions
 * through SyncTransaction.
 *
 * This class assumes (and asserts) that the conflicted transactions for a given
 * block are added via mempool callbacks prior to the BlockConnected() associated
 * with those transactions. If any transactions are marked conflicted, it is
 * assumed that an associated block will always be added.
 *
 * This class is single-use, once you call GetBlocksConnected() you have to throw
 * it away and make a new one.
 */
class ConnectTrace {
private:
    std::vector<PerBlockConnectTrace> blocksConnected;
    CTxMemPool &pool;
    boost::signals2::connection m_notifyEntryRemovedConnection;

public:
    explicit ConnectTrace(CTxMemPool &_pool) : blocksConnected(1), pool(_pool) {
        m_notifyEntryRemovedConnection = pool.NotifyEntryRemoved.connect(boost::bind(&ConnectTrace::NotifyEntryRemoved, this, _1, _2));
    }

    ~ConnectTrace() {
        m_notifyEntryRemovedConnection.disconnect();
    }

    void BlockConnected(CBlockIndex* pindex, std::shared_ptr<const CBlock> pblock) {
        assert(!blocksConnected.back().pindex);
        assert(pindex);
        assert(pblock);
        blocksConnected.back().pindex = pindex;
        blocksConnected.back().pblock = std::move(pblock);
        blocksConnected.emplace_back();
    }

    std::vector<PerBlockConnectTrace>& GetBlocksConnected() {
        // We always keep one extra block at the end of our list because
        // blocks are added after all the conflicted transactions have
        // been filled in. Thus, the last entry should always be an empty
        // one waiting for the transactions from the next block. We pop
        // the last entry here to make sure the list we return is sane.
        assert(!blocksConnected.back().pindex);
        assert(blocksConnected.back().conflictedTxs->empty());
        blocksConnected.pop_back();
        return blocksConnected;
    }

    void NotifyEntryRemoved(CTransactionRef txRemoved, MemPoolRemovalReason reason) {
        assert(!blocksConnected.back().pindex);
        if (reason == MemPoolRemovalReason::CONFLICT) {
            blocksConnected.back().conflictedTxs->emplace_back(std::move(txRemoved));
        }
    }
};

/**
 * Connect a new block to chainActive. pblock is either nullptr or a pointer to a CBlock
 * corresponding to pindexNew, to bypass loading it again from disk.
 *
 * The block is added to connectTrace if connection succeeds.
 */
bool static ConnectTip(CValidationState& state, const CChainParams& chainparams, CBlockIndex* pindexNew, const std::shared_ptr<const CBlock>& pblock, ConnectTrace& connectTrace, DisconnectedBlockTransactions &disconnectpool)
{
    assert(pindexNew->pprev == chainActive.Tip());
    // Read block from disk.
    int64_t nTime1 = GetTimeMicros();
    std::shared_ptr<const CBlock> pthisBlock;
    if (!pblock) {
        std::shared_ptr<CBlock> pblockNew = std::make_shared<CBlock>();
        if (!ReadBlockFromDisk(*pblockNew, pindexNew, chainparams.GetConsensus()))
            return AbortNode(state, "Failed to read block");
        pthisBlock = pblockNew;
    } else {
        pthisBlock = pblock;
    }
    const CBlock& blockConnecting = *pthisBlock;
    // Apply the block atomically to the chain state.
    int64_t nTime2 = GetTimeMicros(); nTimeReadFromDisk += nTime2 - nTime1;
    int64_t nTime3;
    int64_t nTime4;
    int64_t nTimeAssetsFlush;
    LogPrint(BCLog::BENCH, "  - Load block from disk: %.2fms [%.2fs]\n", (nTime2 - nTime1) * MILLI, nTimeReadFromDisk * MICRO);

    /** XNA START */
    // Initialize sets used from removing asset entries from the mempool
    ConnectedBlockAssetData assetDataFromBlock;
    bool depinMembershipChanged = false;
    std::set<std::string> depinRevealedKeys;
    /** XNA END */

    {
        CCoinsViewCache view(pcoinsTip);
        /** XNA START */
        // Create the empty asset cache, that will be sent into the connect block
        // All new data will be added to the cache, and will be flushed back into passets after a successful
        // Connect Block cycle
        CAssetsCache assetCache;
        std::vector<std::pair<std::string, CNullAssetTxData>> myNullAssetData;
        /** XNA END */

        int64_t nTimeConnectStart = GetTimeMicros();

        bool rv = ConnectBlock(blockConnecting, state, pindexNew, view, chainparams, &assetCache,
                               false, false, IsDepinMembershipTracking() ? &depinRevealedKeys : nullptr);
        GetMainSignals().BlockChecked(blockConnecting, state);
        if (!rv) {
            if (state.IsInvalid())
                InvalidBlockFound(pindexNew, state);
            return error("ConnectTip(): ConnectBlock %s failed", pindexNew->GetBlockHash().ToString());
        }
        int64_t nTimeConnectDone = GetTimeMicros();
        LogPrint(BCLog::BENCH, "  - Connect Block only time: %.2fms [%.2fs (%.2fms/blk)]\n", (nTimeConnectDone - nTimeConnectStart) * MILLI, nTimeConnectTotal * MICRO, nTimeConnectTotal * MILLI / nBlocksTotal);

        int64_t nTimeAssetsStart = GetTimeMicros();
        /** XNA START */
        // Get the newly created assets, from the connectblock assetCache so we can remove the correct assets from the mempool
        assetDataFromBlock = {assetCache.setNewAssetsToAdd, assetCache.setNewRestrictedVerifierToAdd, assetCache.setNewRestrictedAddressToAdd, assetCache.setNewRestrictedGlobalToAdd, assetCache.setNewQualifierAddressToAdd, assetCache.setNewDepinStateToAdd, assetCache.setNewSelfRestrictionToAdd};

        // Remove all tx hashes, that were marked as reissued script from the mapReissuedTx.
        // Without this check, you wouldn't be able to reissue for those assets again, as this maps block it
        for (auto tx : blockConnecting.vtx) {
            uint256 txHash = tx->GetHash();
            if (mapReissuedTx.count(txHash)) {
                mapReissuedAssets.erase(mapReissuedTx.at(txHash));
                mapReissuedTx.erase(txHash);
            }
        }
        int64_t nTimeAssetsEnd = GetTimeMicros(); nTimeAssetTasks += nTimeAssetsEnd - nTimeAssetsStart;
        LogPrint(BCLog::BENCH, "  - Compute Asset Tasks total: %.2fms [%.2fs (%.2fms/blk)]\n", (nTimeAssetsEnd - nTimeAssetsStart) * MILLI, nTimeAssetTasks * MICRO, nTimeAssetTasks * MILLI / nBlocksTotal);
        /** XNA END */

        nTime3 = GetTimeMicros(); nTimeConnectTotal += nTime3 - nTime2;
        LogPrint(BCLog::BENCH, "  - Connect total: %.2fms [%.2fs (%.2fms/blk)]\n", (nTime3 - nTime2) * MILLI, nTimeConnectTotal * MICRO, nTimeConnectTotal * MILLI / nBlocksTotal);
        bool flushed = view.Flush();
        assert(flushed);
        nTime4 = GetTimeMicros(); nTimeFlush += nTime4 - nTime3;
        LogPrint(BCLog::BENCH, "  - Flush XNA: %.2fms [%.2fs (%.2fms/blk)]\n", (nTime4 - nTime3) * MILLI, nTimeFlush * MICRO, nTimeFlush * MILLI / nBlocksTotal);

        /** XNA START */
        nTimeAssetsFlush = GetTimeMicros();
        depinMembershipChanged = DepinMembershipAffected(assetCache, depinRevealedKeys);
        bool assetFlushed = assetCache.Flush();
        assert(assetFlushed);
        nChainstateChanges++;
        int64_t nTimeAssetFlushFinished = GetTimeMicros(); nTimeAssetFlush += nTimeAssetFlushFinished - nTimeAssetsFlush;
        LogPrint(BCLog::BENCH, "  - Flush Assets: %.2fms [%.2fs (%.2fms/blk)]\n", (nTimeAssetFlushFinished - nTimeAssetsFlush) * MILLI, nTimeAssetFlush * MICRO, nTimeAssetFlush * MILLI / nBlocksTotal);
        /** XNA END */
    }

    // Write the chain state to disk, if necessary.
    if (!FlushStateToDisk(chainparams, state, FLUSH_STATE_IF_NEEDED))
        return false;
    int64_t nTime5 = GetTimeMicros(); nTimeChainState += nTime5 - nTime4;
    LogPrint(BCLog::BENCH, "  - Writing chainstate: %.2fms [%.2fs (%.2fms/blk)]\n", (nTime5 - nTime4) * MILLI, nTimeChainState * MICRO, nTimeChainState * MILLI / nBlocksTotal);
    // Remove conflicting transactions from the mempool.;
    mempool.removeForBlock(blockConnecting.vtx, pindexNew->nHeight, assetDataFromBlock);
    disconnectpool.removeForBlock(blockConnecting.vtx);
    // Update chainActive & related variables.
    UpdateTip(pindexNew, chainparams);
#ifdef ENABLE_SELDON
    seldon::Recheck(chainActive.Tip(), mempool);
#endif
    NotifyDepinMembershipTip(pindexNew->pprev ? pindexNew->pprev->GetBlockHash() : uint256(), depinMembershipChanged);
    // NIP-040: the mempool's target height advanced from pindexNew->nHeight
    // to pindexNew->nHeight + 1; if that crossed the marker fork (i.e. we
    // just connected H-1), evict the legacy-marker outputs.
    MempoolCheckAssetMarkerTransition(mempool, pindexNew->nHeight,
                                      pindexNew->nHeight + 1,
                                      chainparams.GetConsensus());
    MempoolCheckNoRbfTransition(mempool, pindexNew->nHeight,
                                pindexNew->nHeight + 1,
                                chainparams.GetConsensus());
    MempoolCheckScriptRuleTransition(mempool, pindexNew->nHeight,
                                           pindexNew->nHeight + 1,
                                           chainparams.GetConsensus());
    // NIP-026: see DisconnectTip. A reorg goes DisconnectTip → ConnectTip, so
    // both sides re-validate the tagged entries.
    if (chainparams.GetConsensus().IsOptInScheduled(chainparams.GetConsensus().nCHAINCONTEXTEnabled)) {
        MempoolRemoveForNewTip(mempool, *pindexNew, chainparams);
    }

    int64_t nTime6 = GetTimeMicros(); nTimePostConnect += nTime6 - nTime5; nTimeTotal += nTime6 - nTime1;
    LogPrint(BCLog::BENCH, "  - Connect postprocess: %.2fms [%.2fs (%.2fms/blk)]\n", (nTime6 - nTime5) * MILLI, nTimePostConnect * MICRO, nTimePostConnect * MILLI / nBlocksTotal);
    LogPrint(BCLog::BENCH, "- Connect block: %.2fms [%.2fs (%.2fms/blk)]\n", (nTime6 - nTime1) * MILLI, nTimeTotal * MICRO, nTimeTotal * MILLI / nBlocksTotal);

    connectTrace.BlockConnected(pindexNew, std::move(pthisBlock));

    /** XNA START */

    //  Determine if the new block height has any pending snapshot requests,
    //      and if so, capture a snapshot of the relevant target assets.
    if (pSnapshotRequestDb != nullptr) {
        //  Retrieve the scheduled snapshot requests
        std::set<CSnapshotRequestDBEntry> assetsToSnapshot;
        if (pSnapshotRequestDb->RetrieveSnapshotRequestsForHeight("", pindexNew->nHeight, assetsToSnapshot)) {
            //  Loop through them
            for (auto const & assetEntry : assetsToSnapshot) {
                //  Add a snapshot entry for the target asset ownership, bound to this block
                if (!pAssetSnapshotDb->AddAssetOwnershipSnapshot(assetEntry.assetName, pindexNew->nHeight, pindexNew->GetBlockHash())) {
                   LogPrint(BCLog::REWARDS, "ConnectTip: Failed to snapshot owners for '%s' at height %d!\n",
                       assetEntry.assetName.c_str(), pindexNew->nHeight);
                }
            }
        }
        else {
            LogPrint(BCLog::REWARDS, "ConnectTip: Failed to load payable Snapshot Requests at height %d!\n", pindexNew->nHeight);
        }
    }
    // NIP-048 B0: the node no longer builds or sends reward payments here.
    /** XNA END */

    return true;
}

/**
 * Return the tip of the chain with the most work in it, that isn't
 * known to be invalid (it's however far from certain to be valid).
 */
static CBlockIndex* FindMostWorkChain() {
    do {
        CBlockIndex *pindexNew = nullptr;

        // Find the best candidate header.
        {
            std::set<CBlockIndex*, CBlockIndexWorkComparator>::reverse_iterator it = setBlockIndexCandidates.rbegin();
            if (it == setBlockIndexCandidates.rend())
                return nullptr;
            pindexNew = *it;
        }

        // Check whether all blocks on the path between the currently active chain and the candidate are valid.
        // Just going until the active chain is an optimization, as we know all blocks in it are valid already.
        CBlockIndex *pindexTest = pindexNew;
        bool fInvalidAncestor = false;
        while (pindexTest && !chainActive.Contains(pindexTest)) {
            assert(pindexTest->nChainTx || pindexTest->nHeight == 0);

            // Pruned nodes may have entries in setBlockIndexCandidates for
            // which block files have been deleted.  Remove those as candidates
            // for the most work chain if we come across them; we can't switch
            // to a chain unless we have all the non-active-chain parent blocks.
            bool fFailedChain = pindexTest->nStatus & BLOCK_FAILED_MASK;
            bool fMissingData = !(pindexTest->nStatus & BLOCK_HAVE_DATA);
            if (fFailedChain || fMissingData) {
                // Candidate chain is not usable (either invalid or missing data)
                if (fFailedChain && (pindexBestInvalid == nullptr || pindexNew->nChainWork > pindexBestInvalid->nChainWork))
                    pindexBestInvalid = pindexNew;
                CBlockIndex *pindexFailed = pindexNew;
                // Remove the entire chain from the set.
                while (pindexTest != pindexFailed) {
                    if (fFailedChain) {
                        pindexFailed->nStatus |= BLOCK_FAILED_CHILD;
                    } else if (fMissingData) {
                        // If we're missing data, then add back to mapBlocksUnlinked,
                        // so that if the block arrives in the future we can try adding
                        // to setBlockIndexCandidates again.
                        mapBlocksUnlinked.insert(std::make_pair(pindexFailed->pprev, pindexFailed));
                    }
                    setBlockIndexCandidates.erase(pindexFailed);
                    pindexFailed = pindexFailed->pprev;
                }
                setBlockIndexCandidates.erase(pindexTest);
                fInvalidAncestor = true;
                break;
            }
            pindexTest = pindexTest->pprev;
        }
        if (!fInvalidAncestor)
            return pindexNew;
    } while(true);
}

/** Delete all entries in setBlockIndexCandidates that are worse than the current tip. */
static void PruneBlockIndexCandidates() {
    // Note that we can't delete the current block itself, as we may need to return to it later in case a
    // reorganization to a better block fails.
    std::set<CBlockIndex*, CBlockIndexWorkComparator>::iterator it = setBlockIndexCandidates.begin();
    while (it != setBlockIndexCandidates.end() && setBlockIndexCandidates.value_comp()(*it, chainActive.Tip())) {
        setBlockIndexCandidates.erase(it++);
    }
    // Either the current tip or a successor of it we're working towards is left in setBlockIndexCandidates.
    assert(!setBlockIndexCandidates.empty());
}

/**
 * Try to make some progress towards making pindexMostWork the active block.
 * pblock is either nullptr or a pointer to a CBlock corresponding to pindexMostWork.
 */
static bool ActivateBestChainStep(CValidationState& state, const CChainParams& chainparams, CBlockIndex* pindexMostWork, const std::shared_ptr<const CBlock>& pblock, bool& fInvalidFound, ConnectTrace& connectTrace)
{
    AssertLockHeld(cs_main);
    const CBlockIndex *pindexOldTip = chainActive.Tip();
    const CBlockIndex *pindexFork = chainActive.FindFork(pindexMostWork);

    // Disconnect active blocks which are no longer in the best chain.
    bool fBlocksDisconnected = false;
    DisconnectedBlockTransactions disconnectpool;
    while (chainActive.Tip() && chainActive.Tip() != pindexFork) {
        if (!DisconnectTip(state, chainparams, &disconnectpool)) {
            // This is likely a fatal error, but keep the mempool consistent,
            // just in case. Only remove from the mempool in this case.
            UpdateMempoolForReorg(disconnectpool, false);

            // If we're unable to disconnect a block during normal operation,
            // then that is a failure of our local system -- we should abort
            // rather than stay on a less work chain.
            AbortNode(state, "Failed to disconnect block; see debug.log for details");

            return false;
        }
        fBlocksDisconnected = true;
    }

    // Build list of new blocks to connect.
    std::vector<CBlockIndex*> vpindexToConnect;
    bool fContinue = true;
    int nHeight = pindexFork ? pindexFork->nHeight : -1;
    while (fContinue && nHeight != pindexMostWork->nHeight) {
        // Don't iterate the entire list of potential improvements toward the best tip, as we likely only need
        // a few blocks along the way.
        int nTargetHeight = std::min(nHeight + 32, pindexMostWork->nHeight);
        vpindexToConnect.clear();
        vpindexToConnect.reserve(nTargetHeight - nHeight);
        CBlockIndex *pindexIter = pindexMostWork->GetAncestor(nTargetHeight);
        while (pindexIter && pindexIter->nHeight != nHeight) {
            vpindexToConnect.push_back(pindexIter);
            pindexIter = pindexIter->pprev;
        }
        nHeight = nTargetHeight;

        // Connect new blocks.
        for (CBlockIndex *pindexConnect : reverse_iterate(vpindexToConnect)) {
            if (!ConnectTip(state, chainparams, pindexConnect, pindexConnect == pindexMostWork ? pblock : std::shared_ptr<const CBlock>(), connectTrace, disconnectpool)) {
                if (state.IsInvalid()) {
                    // The block violates a consensus rule.
                    if (!state.CorruptionPossible()) {
                        InvalidChainFound(vpindexToConnect.back());
                    }
                    state = CValidationState();
                    fInvalidFound = true;
                    fContinue = false;
                    break;
                } else {
                    // Without an active tip there is no mempool state to reconcile.
                    if (chainActive.Tip()) UpdateMempoolForReorg(disconnectpool, false);
                    return false;
                }
            } else {
                PruneBlockIndexCandidates();
                if (!pindexOldTip || chainActive.Tip()->nChainWork > pindexOldTip->nChainWork) {
                    // We're in a better position than we were. Return temporarily to release the lock.
                    fContinue = false;
                    break;
                }
            }
        }
    }

    if (fBlocksDisconnected) {
        // If any blocks were disconnected, disconnectpool may be non empty.  Add
        // any disconnected transactions back to the mempool.
        UpdateMempoolForReorg(disconnectpool, true);
    }
    mempool.check(pcoinsTip);

    // Callbacks/notifications for a new best chain.
    if (fInvalidFound)
        CheckForkWarningConditionsOnNewFork(vpindexToConnect.back());
    else
        CheckForkWarningConditions();

    return true;
}

static void NotifyHeaderTip() {
    bool fNotify = false;
    bool fInitialBlockDownload = false;
    static CBlockIndex* pindexHeaderOld = nullptr;
    CBlockIndex* pindexHeader = nullptr;
    {
        LOCK(cs_main);
        pindexHeader = pindexBestHeader;

        if (pindexHeader != pindexHeaderOld) {
            fNotify = true;
            fInitialBlockDownload = IsInitialBlockDownload();
            pindexHeaderOld = pindexHeader;
        }
    }
    // Send block tip changed notifications without cs_main
    if (fNotify) {
        uiInterface.NotifyHeaderTip(fInitialBlockDownload, pindexHeader);
    }
}

/**
 * Make the best chain active, in multiple steps. The result is either failure
 * or an activated best chain. pblock is either nullptr or a pointer to a block
 * that is already loaded (to avoid loading it again from disk).
 */
bool ActivateBestChain(CValidationState &state, const CChainParams& chainparams, std::shared_ptr<const CBlock> pblock) {
    // Note that while we're often called here from ProcessNewBlock, this is
    // far from a guarantee. Things in the P2P/RPC will often end up calling
    // us in the middle of ProcessNewBlock - do not assume pblock is set
    // sanely for performance or correctness!

    CBlockIndex *pindexMostWork = nullptr;
    CBlockIndex *pindexNewTip = nullptr;
    int nStopAtHeight = gArgs.GetArg("-stopatheight", DEFAULT_STOPATHEIGHT);
    do {
        boost::this_thread::interruption_point();
        if (ShutdownRequested())
            break;

        const CBlockIndex *pindexFork;
        bool fInitialDownload;
        {
            LOCK(cs_main);
            ConnectTrace connectTrace(mempool); // Destructed before cs_main is unlocked

            CBlockIndex *pindexOldTip = chainActive.Tip();
            if (pindexMostWork == nullptr) {
                pindexMostWork = FindMostWorkChain();
            }
#ifdef ENABLE_SELDON
            // On a resumed import the genesis callback can already see later
            // candidates. Asset duplicate checks require reindex to be over.
            // ThreadImport activates the full branch after clearing the flag.
            if (fReindex && seldon::Configured() && pindexMostWork) {
                if (chainActive.Tip()) return true;
                pindexMostWork = pindexMostWork->GetAncestor(0);
            }
#endif

            // Whether we have anything to do at all.
            if (pindexMostWork == nullptr || pindexMostWork == chainActive.Tip())
                return true;

            bool fInvalidFound = false;
            std::shared_ptr<const CBlock> nullBlockPtr;
            if (!ActivateBestChainStep(state, chainparams, pindexMostWork, pblock && pblock->GetHash() == pindexMostWork->GetBlockHash() ? pblock : nullBlockPtr, fInvalidFound, connectTrace))
                return false;

            if (fInvalidFound) {
                // Wipe cache, we may need another branch now.
                pindexMostWork = nullptr;
            }
            pindexNewTip = chainActive.Tip();
            pindexFork = chainActive.FindFork(pindexOldTip);
            fInitialDownload = IsInitialBlockDownload();

            for (const PerBlockConnectTrace& trace : connectTrace.GetBlocksConnected()) {
                assert(trace.pblock && trace.pindex);
                GetMainSignals().BlockConnected(trace.pblock, trace.pindex, *trace.conflictedTxs);
            }
        }
        // When we reach this point, we switched to a new tip (stored in pindexNewTip).

        // Notifications/callbacks that can run without cs_main

        // Notify external listeners about the new tip.
        GetMainSignals().UpdatedBlockTip(pindexNewTip, pindexFork, fInitialDownload);

        // Always notify the UI if a new block tip was connected
        if (pindexFork != pindexNewTip) {
            uiInterface.NotifyBlockTip(fInitialDownload, pindexNewTip);
        }

        if (nStopAtHeight && pindexNewTip && pindexNewTip->nHeight >= nStopAtHeight) StartShutdown();
    } while (pindexNewTip != pindexMostWork);
    CheckBlockIndex(chainparams.GetConsensus());

    // Write changes periodically to disk, after relay.
    if (!FlushStateToDisk(chainparams, state, FLUSH_STATE_PERIODIC)) {
        return false;
    }

    return true;
}


bool PreciousBlock(CValidationState& state, const CChainParams& params, CBlockIndex *pindex)
{
    {
        LOCK(cs_main);
        if (pindex->nChainWork < chainActive.Tip()->nChainWork) {
            // Nothing to do, this block is not at the tip.
            return true;
        }
        if (chainActive.Tip()->nChainWork > nLastPreciousChainwork) {
            // The chain has been extended since the last call, reset the counter.
            nBlockReverseSequenceId = -1;
        }
        nLastPreciousChainwork = chainActive.Tip()->nChainWork;
        setBlockIndexCandidates.erase(pindex);
        pindex->nSequenceId = nBlockReverseSequenceId;
        if (nBlockReverseSequenceId > std::numeric_limits<int32_t>::min()) {
            // We can't keep reducing the counter if somebody really wants to
            // call preciousblock 2**31-1 times on the same set of tips...
            nBlockReverseSequenceId--;
        }
        if (pindex->IsValid(BLOCK_VALID_TRANSACTIONS) && pindex->nChainTx) {
            setBlockIndexCandidates.insert(pindex);
            PruneBlockIndexCandidates();
        }
    }

    return ActivateBestChain(state, params);
}

bool InvalidateBlock(CValidationState& state, const CChainParams& chainparams, CBlockIndex *pindex)
{
    AssertLockHeld(cs_main);

    // We first disconnect backwards and then mark the blocks as invalid.
    // This prevents a case where pruned nodes may fail to invalidateblock
    // and be left unable to start as they have no tip candidates (as there
    // are no blocks that meet the "have data and are not invalid per
    // nStatus" criteria for inclusion in setBlockIndexCandidates).

    bool pindex_was_in_chain = false;
    CBlockIndex *invalid_walk_tip = chainActive.Tip();

    DisconnectedBlockTransactions disconnectpool;
    while (chainActive.Contains(pindex)) {
        pindex_was_in_chain = true;
        // ActivateBestChain considers blocks already in chainActive
        // unconditionally valid already, so force disconnect away from it.
        if (!DisconnectTip(state, chainparams, &disconnectpool)) {
            // It's probably hopeless to try to make the mempool consistent
            // here if DisconnectTip failed, but we can try.
            UpdateMempoolForReorg(disconnectpool, false);
            return false;
        }
    }

    // Now mark the blocks we just disconnected as descendants invalid
    // (note this may not be all descendants).
    while (pindex_was_in_chain && invalid_walk_tip != pindex) {
        invalid_walk_tip->nStatus |= BLOCK_FAILED_CHILD;
        setDirtyBlockIndex.insert(invalid_walk_tip);
        setBlockIndexCandidates.erase(invalid_walk_tip);
        invalid_walk_tip = invalid_walk_tip->pprev;
    }

    // Mark the block itself as invalid.
    pindex->nStatus |= BLOCK_FAILED_VALID;
    setDirtyBlockIndex.insert(pindex);
    setBlockIndexCandidates.erase(pindex);
    g_failed_blocks.insert(pindex);

    // DisconnectTip will add transactions to disconnectpool; try to add these
    // back to the mempool.
    UpdateMempoolForReorg(disconnectpool, true);

    // The resulting new best tip may not be in setBlockIndexCandidates anymore, so
    // add it again.
    BlockMap::iterator it = mapBlockIndex.begin();
    while (it != mapBlockIndex.end()) {
        if (it->second->IsValid(BLOCK_VALID_TRANSACTIONS) && it->second->nChainTx && !setBlockIndexCandidates.value_comp()(it->second, chainActive.Tip())) {
            setBlockIndexCandidates.insert(it->second);
        }
        it++;
    }

    InvalidChainFound(pindex);
    uiInterface.NotifyBlockTip(IsInitialBlockDownload(), pindex->pprev);
    return true;
}

bool ResetBlockFailureFlags(CBlockIndex *pindex) {
    AssertLockHeld(cs_main);

    int nHeight = pindex->nHeight;

    // Remove the invalidity flag from this block and all its descendants.
    BlockMap::iterator it = mapBlockIndex.begin();
    while (it != mapBlockIndex.end()) {
        if (!it->second->IsValid() && it->second->GetAncestor(nHeight) == pindex) {
            it->second->nStatus &= ~BLOCK_FAILED_MASK;
            setDirtyBlockIndex.insert(it->second);
            if (it->second->IsValid(BLOCK_VALID_TRANSACTIONS) && it->second->nChainTx && setBlockIndexCandidates.value_comp()(chainActive.Tip(), it->second)) {
                setBlockIndexCandidates.insert(it->second);
            }
            if (it->second == pindexBestInvalid) {
                // Reset invalid block marker if it was pointing to one of those.
                pindexBestInvalid = nullptr;
            }
            g_failed_blocks.erase(it->second);
        }
        it++;
    }

    // Remove the invalidity flag from all ancestors too.
    while (pindex != nullptr) {
        if (pindex->nStatus & BLOCK_FAILED_MASK) {
            pindex->nStatus &= ~BLOCK_FAILED_MASK;
            setDirtyBlockIndex.insert(pindex);
        }
        pindex = pindex->pprev;
    }
    return true;
}

static CBlockIndex* AddToBlockIndex(const CBlockHeader& block)
{
    // Check for duplicate
    uint256 hash = block.GetHash();
    BlockMap::iterator it = mapBlockIndex.find(hash);
    if (it != mapBlockIndex.end())
        return it->second;

    // Construct new block index object
    CBlockIndex* pindexNew = new CBlockIndex(block);
    // We assign the sequence id to blocks only when the full data is available,
    // to avoid miners withholding blocks but broadcasting headers, to get a
    // competitive advantage.
    pindexNew->nSequenceId = 0;
    BlockMap::iterator mi = mapBlockIndex.insert(std::make_pair(hash, pindexNew)).first;
    pindexNew->phashBlock = &((*mi).first);
    BlockMap::iterator miPrev = mapBlockIndex.find(block.hashPrevBlock);
    if (miPrev != mapBlockIndex.end())
    {
        pindexNew->pprev = (*miPrev).second;
        pindexNew->nHeight = pindexNew->pprev->nHeight + 1;
        pindexNew->BuildSkip();
    }
    pindexNew->nTimeMax = (pindexNew->pprev ? std::max(pindexNew->pprev->nTimeMax, pindexNew->nTime) : pindexNew->nTime);
    pindexNew->nChainWork = (pindexNew->pprev ? pindexNew->pprev->nChainWork : 0) + GetBlockProof(*pindexNew);
    pindexNew->RaiseValidity(BLOCK_VALID_TREE);
    if (pindexBestHeader == nullptr || pindexBestHeader->nChainWork < pindexNew->nChainWork)
        pindexBestHeader = pindexNew;

    setDirtyBlockIndex.insert(pindexNew);

    return pindexNew;
}

/** Mark a block as having its data received and checked (up to BLOCK_VALID_TRANSACTIONS). */
static bool ReceivedBlockTransactions(const CBlock &block, CValidationState& state, CBlockIndex *pindexNew, const CDiskBlockPos& pos, const Consensus::Params& consensusParams)
{
    pindexNew->nTx = block.vtx.size();
    pindexNew->nChainTx = 0;
    pindexNew->nFile = pos.nFile;
    pindexNew->nDataPos = pos.nPos;
    pindexNew->nUndoPos = 0;
    pindexNew->nStatus |= BLOCK_HAVE_DATA;
    if (IsWitnessEnabled(pindexNew->pprev, consensusParams)) {
        pindexNew->nStatus |= BLOCK_OPT_WITNESS;
    }
    pindexNew->RaiseValidity(BLOCK_VALID_TRANSACTIONS);
    setDirtyBlockIndex.insert(pindexNew);

    if (pindexNew->pprev == nullptr || pindexNew->pprev->nChainTx) {
        // If pindexNew is the genesis block or all parents are BLOCK_VALID_TRANSACTIONS.
        std::deque<CBlockIndex*> queue;
        queue.push_back(pindexNew);

        // Recursively process any descendant blocks that now may be eligible to be connected.
        while (!queue.empty()) {
            CBlockIndex *pindex = queue.front();
            queue.pop_front();
            pindex->nChainTx = (pindex->pprev ? pindex->pprev->nChainTx : 0) + pindex->nTx;
            {
                LOCK(cs_nBlockSequenceId);
                pindex->nSequenceId = nBlockSequenceId++;
            }
            if (chainActive.Tip() == nullptr || !setBlockIndexCandidates.value_comp()(pindex, chainActive.Tip())) {
                setBlockIndexCandidates.insert(pindex);
            }
            std::pair<std::multimap<CBlockIndex*, CBlockIndex*>::iterator, std::multimap<CBlockIndex*, CBlockIndex*>::iterator> range = mapBlocksUnlinked.equal_range(pindex);
            while (range.first != range.second) {
                std::multimap<CBlockIndex*, CBlockIndex*>::iterator it = range.first;
                queue.push_back(it->second);
                range.first++;
                mapBlocksUnlinked.erase(it);
            }
        }
    } else {
        if (pindexNew->pprev && pindexNew->pprev->IsValid(BLOCK_VALID_TREE)) {
            mapBlocksUnlinked.insert(std::make_pair(pindexNew->pprev, pindexNew));
        }
    }

    return true;
}

static bool FindBlockPos(CValidationState &state, CDiskBlockPos &pos, unsigned int nAddSize, unsigned int nHeight, uint64_t nTime, bool fKnown = false)
{
    LOCK(cs_LastBlockFile);

    unsigned int nFile = fKnown ? pos.nFile : nLastBlockFile;
    if (vinfoBlockFile.size() <= nFile) {
        vinfoBlockFile.resize(nFile + 1);
    }

    if (!fKnown) {
        while (vinfoBlockFile[nFile].nSize + nAddSize >= MAX_BLOCKFILE_SIZE) {
            nFile++;
            if (vinfoBlockFile.size() <= nFile) {
                vinfoBlockFile.resize(nFile + 1);
            }
        }
        pos.nFile = nFile;
        pos.nPos = vinfoBlockFile[nFile].nSize;
    }

    if ((int)nFile != nLastBlockFile) {
        if (!fKnown) {
            LogPrintf("Leaving block file %i: %s\n", nLastBlockFile, vinfoBlockFile[nLastBlockFile].ToString());
        }
        FlushBlockFile(!fKnown);
        nLastBlockFile = nFile;
    }

    vinfoBlockFile[nFile].AddBlock(nHeight, nTime);
    if (fKnown)
        vinfoBlockFile[nFile].nSize = std::max(pos.nPos + nAddSize, vinfoBlockFile[nFile].nSize);
    else
        vinfoBlockFile[nFile].nSize += nAddSize;

    if (!fKnown) {
        unsigned int nOldChunks = (pos.nPos + BLOCKFILE_CHUNK_SIZE - 1) / BLOCKFILE_CHUNK_SIZE;
        unsigned int nNewChunks = (vinfoBlockFile[nFile].nSize + BLOCKFILE_CHUNK_SIZE - 1) / BLOCKFILE_CHUNK_SIZE;
        if (nNewChunks > nOldChunks) {
            if (fPruneMode)
                fCheckForPruning = true;
            if (CheckDiskSpace(nNewChunks * BLOCKFILE_CHUNK_SIZE - pos.nPos)) {
                FILE *file = OpenBlockFile(pos);
                if (file) {
                    LogPrintf("Pre-allocating up to position 0x%x in blk%05u.dat\n", nNewChunks * BLOCKFILE_CHUNK_SIZE, pos.nFile);
                    AllocateFileRange(file, pos.nPos, nNewChunks * BLOCKFILE_CHUNK_SIZE - pos.nPos);
                    fclose(file);
                }
            }
            else
                return state.Error("out of disk space");
        }
    }

    setDirtyFileInfo.insert(nFile);
    return true;
}

static bool FindUndoPos(CValidationState &state, int nFile, CDiskBlockPos &pos, unsigned int nAddSize)
{
    pos.nFile = nFile;

    LOCK(cs_LastBlockFile);

    unsigned int nNewSize;
    pos.nPos = vinfoBlockFile[nFile].nUndoSize;
    nNewSize = vinfoBlockFile[nFile].nUndoSize += nAddSize;
    setDirtyFileInfo.insert(nFile);

    unsigned int nOldChunks = (pos.nPos + UNDOFILE_CHUNK_SIZE - 1) / UNDOFILE_CHUNK_SIZE;
    unsigned int nNewChunks = (nNewSize + UNDOFILE_CHUNK_SIZE - 1) / UNDOFILE_CHUNK_SIZE;
    if (nNewChunks > nOldChunks) {
        if (fPruneMode)
            fCheckForPruning = true;
        if (CheckDiskSpace(nNewChunks * UNDOFILE_CHUNK_SIZE - pos.nPos)) {
            FILE *file = OpenUndoFile(pos);
            if (file) {
                LogPrintf("Pre-allocating up to position 0x%x in rev%05u.dat\n", nNewChunks * UNDOFILE_CHUNK_SIZE, pos.nFile);
                AllocateFileRange(file, pos.nPos, nNewChunks * UNDOFILE_CHUNK_SIZE - pos.nPos);
                fclose(file);
            }
        }
        else
            return state.Error("out of disk space");
    }

    return true;
}

// Pending failures are collected before chainstate is available. Nothing is
// marked invalid until recovery can disconnect the active chain safely.
static std::vector<CBlockIndex*> pendingPoWFailures;

static CBlockIndex* LastPoWCheckpoint(const CChainParams& params)
{
    AssertLockHeld(cs_main);
    for (auto it = params.Checkpoints().mapCheckpoints.rbegin();
         it != params.Checkpoints().mapCheckpoints.rend(); ++it) {
        const auto found = mapBlockIndex.find(it->second);
        if (found != mapBlockIndex.end() && found->second->nHeight == it->first &&
            !(found->second->nStatus & BLOCK_FAILED_MASK)) return found->second;
    }
    return nullptr;
}

static CBlockIndex* LastPoWAnchor(const CChainParams& params)
{
    AssertLockHeld(cs_main);
    CBlockIndex* anchor = LastPoWCheckpoint(params);
    // An indexed fixed anchor authenticates its ancestry just like a checkpoint.
    const auto& anchors = params.HeaderAnchors();
    for (size_t i = anchors.size(); i > 0; --i) {
        const int height = int(i) * HEADER_ANCHOR_INTERVAL;
        if (anchor && height <= anchor->nHeight) break;
        const auto found = mapBlockIndex.find(anchors[i - 1]);
        if (found != mapBlockIndex.end() && found->second->nHeight == height &&
            !(found->second->nStatus & BLOCK_FAILED_MASK)) {
            anchor = found->second;
            break;
        }
    }
    return anchor;
}

static bool IsPoWAncestor(const CBlockIndex* index, const CBlockIndex* anchor)
{
    return anchor && index->nHeight <= anchor->nHeight &&
           anchor->GetAncestor(index->nHeight) == index;
}

static bool UsesCheckpointPoWShortcut(const CBlockHeader& block)
{
    AssertLockHeld(cs_main);
    if (!fCheckpointsEnabled || block.nTime < nKAWPOWActivationTime) return false;
    const auto found = mapBlockIndex.find(block.GetHash());
    return found != mapBlockIndex.end() &&
           !(found->second->nStatus & BLOCK_FAILED_MASK) &&
           IsPoWAncestor(found->second, LastPoWAnchor(GetParams()));
}

static std::vector<CBlockIndex*> BlockIndexesByHeight()
{
    std::vector<CBlockIndex*> indexes;
    indexes.reserve(mapBlockIndex.size());
    for (const auto& entry : mapBlockIndex) indexes.push_back(entry.second);
    std::sort(indexes.begin(), indexes.end(), [](const CBlockIndex* a, const CBlockIndex* b) {
        return a->nHeight < b->nHeight;
    });
    return indexes;
}

static bool RevalidateBlockIndexPoW(const CChainParams& params, CValidationState& state)
{
    AssertLockHeld(cs_main);
    pendingPoWFailures.clear();
    if (bNetwork.fSHA256Mining) return true;
    const auto& checkpoints = params.Checkpoints().mapCheckpoints;
    if (checkpoints.empty()) return true;
    const auto checkpoint = LastPoWCheckpoint(params);
    const auto anchor = LastPoWAnchor(params);
    const auto started = GetTimeMillis();
    size_t checked = 0;
    std::set<CBlockIndex*> failed;
    for (auto index : BlockIndexesByHeight()) {
        boost::this_thread::interruption_point();
        if (index->pprev && failed.count(index->pprev)) {
            failed.insert(index);
            continue;
        }
        // The old shortcut required a checkpoint already present in the index.
        // Do not repeat PoW above that checkpoint on every partial-IBD restart.
        // Without one, audit siblings at the configured checkpoint heights.
        const bool eligible = checkpoint ? index->nHeight <= checkpoint->nHeight :
                                           checkpoints.count(index->nHeight) != 0;
        if ((index->nStatus & BLOCK_FAILED_MASK) || !eligible ||
            index->nTime < nKAWPOWActivationTime || IsPoWAncestor(index, anchor)) continue;
        CValidationState checkedState;
        ++checked;
        const auto header = index->GetBlockHeader();
        if (!CheckKAWPOWHeaderAdmission(header, checkedState, params.GetConsensus()) ||
            !CheckBlockHeaderPoWFull(header, checkedState, params.GetConsensus())) {
            if (checkedState.IsError()) {
                pendingPoWFailures.clear();
                pindexBestHeader = nullptr;
                setBlockIndexCandidates.clear();
                return state.Error("Cannot revalidate block index PoW: " + checkedState.GetRejectReason() +
                                   ". Free memory and restart; the index has not been invalidated.");
            }
            failed.insert(index);
            pendingPoWFailures.push_back(index);
        }
    }
    LogPrintf("Block index PoW audit: checked=%u invalid_roots=%u descendants=%u elapsed_ms=%d\n",
              checked, pendingPoWFailures.size(), failed.size() - pendingPoWFailures.size(),
              GetTimeMillis() - started);
    return true;
}

static bool IsDefinitivePoWFailure(const CValidationState& state)
{
    return state.IsInvalid() && !state.CorruptionPossible() &&
           (state.GetRejectReason() == "high-hash" || state.GetRejectReason() == "invalid-mix-hash");
}

static bool RecoverPoWFailures(const CChainParams& params,
                               const std::vector<CBlockIndex*>& roots, CValidationState& state)
{
    AssertLockHeld(cs_main);
    if (roots.empty()) return true;
    CBlockIndex* first = nullptr;
    for (auto index : roots)
        if (chainActive.Contains(index) && (!first || index->nHeight < first->nHeight)) first = index;
    const std::string recoveryError =
        "Cannot rewind an invalid PoW chain: block/undo data unavailable or inconsistent. "
        "Restore the data and restart, or use -reindex (redownload the blockchain if pruned).";

    // Preflight the entire suffix BEFORE disconnecting or changing failure flags.
    // ReadBlockFromDisk checks the stored identity/cheap hash; full PoW cannot be
    // required here because these are precisely the legacy blocks being removed.
    for (auto walk = chainActive.Tip(); first && walk->nHeight >= first->nHeight; walk = walk->pprev) {
        CBlock block;
        CBlockUndo undo;
        if (!walk->pprev || !(walk->nStatus & BLOCK_HAVE_DATA) || !(walk->nStatus & BLOCK_HAVE_UNDO) ||
            !ReadBlockFromDisk(block, walk, params.GetConsensus()) ||
            !UndoReadFromDisk(undo, walk->GetUndoPos(), walk->pprev->GetBlockHash()))
            return state.Error(recoveryError);
    }
    while (first && chainActive.Height() >= first->nHeight) {
        if (!DisconnectTip(state, params, nullptr)) return state.Error(recoveryError);
    }
    for (auto index : roots) {
        index->nStatus |= BLOCK_FAILED_VALID;
        setDirtyBlockIndex.insert(index);
        g_failed_blocks.insert(index);
    }
    pindexBestHeader = nullptr;
    pindexBestInvalid = nullptr;
    setBlockIndexCandidates.clear();
    for (auto index : BlockIndexesByHeight()) {
        if (index->pprev && (index->pprev->nStatus & BLOCK_FAILED_MASK) &&
            !(index->nStatus & BLOCK_FAILED_MASK)) {
            index->nStatus |= BLOCK_FAILED_CHILD;
            setDirtyBlockIndex.insert(index);
        }
        if (index->nStatus & BLOCK_FAILED_MASK) {
            if (!pindexBestInvalid || index->nChainWork > pindexBestInvalid->nChainWork)
                pindexBestInvalid = index;
            continue;
        }
        if (index->IsValid(BLOCK_VALID_TREE) &&
            (!pindexBestHeader || CBlockIndexWorkComparator()(pindexBestHeader, index)))
            pindexBestHeader = index;
        if (index->IsValid(BLOCK_VALID_TRANSACTIONS) && (index->nChainTx || !index->pprev) &&
            (!chainActive.Tip() || !CBlockIndexWorkComparator()(index, chainActive.Tip())))
            setBlockIndexCandidates.insert(index);
    }
    for (auto it = mapBlocksUnlinked.begin(); it != mapBlocksUnlinked.end();) {
        if (it->second->nStatus & BLOCK_FAILED_MASK) it = mapBlocksUnlinked.erase(it);
        else ++it;
    }
    // Remove transactions made invalid by rewinding; the active suffix is not
    // re-admitted from a chain whose PoW was never valid.
    DisconnectedBlockTransactions empty;
    if (chainActive.Tip()) UpdateMempoolForReorg(empty, false);
    return FlushStateToDisk(params, state, FLUSH_STATE_ALWAYS);
}

bool RecoverBlockIndexPoW(const CChainParams& params, CValidationState& state)
{
    LOCK(cs_main);
    if (!RecoverPoWFailures(params, pendingPoWFailures, state)) return false;
    pendingPoWFailures.clear();
    return true;
}

static bool RecoverKnownInvalidPoW(const CBlockHeader& header, const CValidationState& invalid,
                                  const CChainParams& params)
{
    AssertLockHeld(cs_main);
    if (!IsDefinitivePoWFailure(invalid)) return false;
    const auto found = mapBlockIndex.find(header.GetHash());
    if (found == mapBlockIndex.end() || (found->second->nStatus & BLOCK_FAILED_MASK)) return false;
    CValidationState recovery;
    if (!RecoverPoWFailures(params, {found->second}, recovery)) {
        AbortNode(recovery, recovery.GetRejectReason());
        return false;
    }
    return true;
}

bool NeedsFullKAWPOWCheck(const CBlockHeader& block)
{
    AssertLockHeld(cs_main);
    return !bNetwork.fSHA256Mining && block.nTime >= nKAWPOWActivationTime && !UsesCheckpointPoWShortcut(block);
}

static std::atomic<uint64_t> nFullKawpowChecks{0};

uint64_t GetFullKawpowCheckCount()
{
    return nFullKawpowChecks.load(std::memory_order_relaxed);
}

bool CheckBlockHeaderPoWFull(const CBlockHeader& block, CValidationState& state,
                           const Consensus::Params& consensusParams, const ethash::epoch_context& context)
{
    if (!ethash::is_valid_block_number(block.nHeight))
        return state.DoS(100, false, REJECT_INVALID, "bad-kawpow-height-range");
    nFullKawpowChecks.fetch_add(1, std::memory_order_relaxed);
    uint256 mix_hash;
    if (!CheckProofOfWork(KAWPOWHash(block, mix_hash, context), block.nBits, consensusParams)) {
        return state.DoS(50, false, REJECT_INVALID, "high-hash", false, "proof of work failed");
    }
    if (mix_hash != block.mix_hash) {
        return state.DoS(50, false, REJECT_INVALID, "invalid-mix-hash", false, "mix_hash validity failed");
    }
    return true;
}

bool CheckBlockHeaderPoWFull(const CBlockHeader& block, CValidationState& state,
                           const Consensus::Params& consensusParams)
{
    if (!ethash::is_valid_block_number(block.nHeight))
        return state.DoS(100, false, REJECT_INVALID, "bad-kawpow-height-range");
    EpochContextCache::Context context;
    try {
        context = KawpowValidationCache().Get(ethash::get_epoch_number(block.nHeight));
    } catch (const std::exception& e) {
        LogPrintf("KAWPOW context construction failed: %s\n", e.what());
        return state.Error("KAWPOW context unavailable");
    }
    return CheckBlockHeaderPoWFull(block, state, consensusParams, *context);
}

// KAWPOW admission must precede context construction, including CheckBlock's
// callers outside AcceptBlockHeader. Preserve the separately activated equality rule.
bool CheckKAWPOWHeaderAdmission(const CBlockHeader& block, CValidationState& state,
                                const Consensus::Params& consensusParams)
{
    if (bNetwork.fSHA256Mining || block.nTime < nKAWPOWActivationTime) return true;
    LOCK(cs_main);
    const auto previous = mapBlockIndex.find(block.hashPrevBlock);
    if (previous != mapBlockIndex.end()) {
        const int64_t height = int64_t(previous->second->nHeight) + 1;
        if (!ethash::is_valid_block_number(block.nHeight) ||
            int64_t(block.nHeight) > height + ETHASH_EPOCH_LENGTH) {
            return state.DoS(100, false, REJECT_INVALID, "bad-kawpow-height-range");
        }
        if (!CheckKAWPOWHeaderHeight(block, height, consensusParams))
            return state.DoS(100, false, REJECT_INVALID, "bad-blk-height");
        return true;
    }
    // Without a parent this is temporary resource admission, not proof of
    // consensus invalidity. An advancing header chain can make a retry admissible.
    const int64_t height = pindexBestHeader ? pindexBestHeader->nHeight : 0;
    if (!ethash::is_valid_block_number(block.nHeight) ||
        int64_t(block.nHeight) > height + ETHASH_EPOCH_LENGTH)
        return state.Error("kawpow-height-unavailable");
    return true;
}

static bool CheckBlockHeader(const CBlockHeader& block, CValidationState& state, const Consensus::Params& consensusParams, bool fCheckPOW = true, bool* fullKawpow = nullptr)
{
    if (fCheckPOW && !CheckKAWPOWHeaderAdmission(block, state, consensusParams)) return false;
    if (!fCheckPOW) return true;
    // CheckBlock also runs without cs_main. Only the checkpoint lookup needs it;
    // the retained context and hashing are independent of mutable chain state.
    bool shortcut = false;
    if (block.nTime >= nKAWPOWActivationTime) {
        LOCK(cs_main);
        shortcut = UsesCheckpointPoWShortcut(block);
    }
    if (shortcut) {
        if (!CheckProofOfWork(block.GetHash(), block.nBits, consensusParams)) {
            return state.DoS(50, false, REJECT_INVALID, "high-hash", false, "proof of work failed with mix_hash only check");
        }
        return true;
    }
    if (!bNetwork.fSHA256Mining && block.nTime >= nKAWPOWActivationTime) {
        if (!CheckBlockHeaderPoWFull(block, state, consensusParams)) return false;
        if (fullKawpow) *fullKawpow = true;
        return true;
    }

    uint256 mix_hash;
    // Check proof of work matches claimed amount
    if (fCheckPOW && !CheckProofOfWork(block.GetHashFull(mix_hash), block.nBits, consensusParams)) {
        return state.DoS(50, false, REJECT_INVALID, "high-hash", false, "proof of work failed");
    }

    if (fCheckPOW && block.nTime >= nKAWPOWActivationTime) {
        if (mix_hash != block.mix_hash) {
            return state.DoS(50, false, REJECT_INVALID, "invalid-mix-hash", false, "mix_hash validity failed");
        }
    }

    return true;
}

bool CheckBlock(const CBlock& block, CValidationState& state, const Consensus::Params& consensusParams, bool fCheckPOW, bool fCheckMerkleRoot, bool fDBCheck)
{
    // These are checks that are independent of context.

    if (block.fChecked)
        return true;

    // Check that the header is valid (particularly PoW).  This is mostly
    // redundant with the call in AcceptBlockHeader.
    if (!CheckBlockHeader(block, state, consensusParams, fCheckPOW))
        return error("%s: Consensus::CheckBlockHeader: %s", __func__, FormatStateMessage(state));

    // Check the merkle root.
    if (fCheckMerkleRoot) {
        bool mutated;
        uint256 hashMerkleRoot2 = BlockMerkleRoot(block, &mutated);
        if (block.hashMerkleRoot != hashMerkleRoot2)
            return state.DoS(100, false, REJECT_INVALID, "bad-txnmrklroot", true, "hashMerkleRoot mismatch");

        // Check for merkle tree malleability (CVE-2012-2459): repeating sequences
        // of transactions in a block without affecting the merkle root of a block,
        // while still invalidating it.
        if (mutated)
            return state.DoS(100, false, REJECT_INVALID, "bad-txns-duplicate", true, "duplicate transaction");
    }

    // All potential-corruption validation must be done before we do any
    // transaction validation, as otherwise we may mark the header as invalid
    // because we receive the wrong transactions for it.
    // Note that witness malleability is checked in ContextualCheckBlock, so no
    // checks that use witness data may be performed here.

    // Size limits
    if (block.vtx.empty() || block.vtx.size() * WITNESS_SCALE_FACTOR > GetMaxBlockWeight() || ::GetSerializeSize(block, SER_NETWORK, PROTOCOL_VERSION | SERIALIZE_TRANSACTION_NO_WITNESS) * WITNESS_SCALE_FACTOR > GetMaxBlockWeight())
        return state.DoS(100, false, REJECT_INVALID, "bad-blk-length", false, "size limits failed");

    // First transaction must be coinbase, the rest must not be
    if (block.vtx.empty() || !block.vtx[0]->IsCoinBase())
        return state.DoS(100, false, REJECT_INVALID, "bad-cb-missing", false, "first tx is not coinbase");

    for (unsigned int i = 1; i < block.vtx.size(); i++)
        if (block.vtx[i]->IsCoinBase())
            return state.DoS(100, false, REJECT_INVALID, "bad-cb-multiple", false, "more than one coinbase");

    // Check transactions
    bool fCheckBlock = CHECK_BLOCK_TRANSACTION_TRUE;
    bool fCheckDuplicates = CHECK_DUPLICATE_TRANSACTION_TRUE;
    bool fCheckMempool = CHECK_MEMPOOL_TRANSACTION_FALSE;
    for (const auto& tx : block.vtx) {
        // We only want to check the blocks when they are added to our chain
        // We want to make sure when nodes shutdown and restart that they still
        // verify the blocks in the database correctly even if Enforce Value BIP is active
        fCheckBlock = CHECK_BLOCK_TRANSACTION_TRUE;
        if (fDBCheck){
            fCheckBlock = CHECK_BLOCK_TRANSACTION_FALSE;
        }

        if (!CheckTransaction(*tx, state, fCheckDuplicates, fCheckMempool, fCheckBlock)) {
            state.SetFailedTransaction(tx->GetHash());
            return state.Invalid(false, state.GetRejectCode(), state.GetRejectReason(),
                                 strprintf("Transaction check failed (tx hash %s) %s %s", tx->GetHash().ToString(),
                                           state.GetDebugMessage(), state.GetRejectReason()));
        }
    }

    unsigned int nSigOps = 0;
    for (const auto& tx : block.vtx)
    {
        nSigOps += GetLegacySigOpCount(*tx);
    }
    if (nSigOps * WITNESS_SCALE_FACTOR > MAX_BLOCK_SIGOPS_COST)
        return state.DoS(100, false, REJECT_INVALID, "bad-blk-sigops", false, "out-of-bounds SigOpCount");

    if (fCheckPOW && fCheckMerkleRoot)
        block.fChecked = true;

    return true;
}

bool IsWitnessEnabled(const CBlockIndex* pindexPrev, const Consensus::Params& params)
{
    return params.nSegwitEnabled;
}

bool IsWitnessEnabled(const Consensus::Params& params) {
	return params.nSegwitEnabled;
}
// Compute at which vout of the block's coinbase transaction the witness
// commitment occurs, or -1 if not found.
static int GetWitnessCommitmentIndex(const CBlock& block)
{
    int commitpos = -1;
    if (!block.vtx.empty()) {
        for (size_t o = 0; o < block.vtx[0]->vout.size(); o++) {
            if (block.vtx[0]->vout[o].scriptPubKey.size() >= 38 && block.vtx[0]->vout[o].scriptPubKey[0] == OP_RETURN && block.vtx[0]->vout[o].scriptPubKey[1] == 0x24 && block.vtx[0]->vout[o].scriptPubKey[2] == 0xaa && block.vtx[0]->vout[o].scriptPubKey[3] == 0x21 && block.vtx[0]->vout[o].scriptPubKey[4] == 0xa9 && block.vtx[0]->vout[o].scriptPubKey[5] == 0xed) {
                commitpos = o;
            }
        }
    }
    return commitpos;
}

void UpdateUncommittedBlockStructures(CBlock& block, const CBlockIndex* pindexPrev, const Consensus::Params& consensusParams)
{
    int commitpos = GetWitnessCommitmentIndex(block);
    static const std::vector<unsigned char> nonce(32, 0x00);
    if (commitpos != -1 && IsWitnessEnabled(pindexPrev, consensusParams) && !block.vtx[0]->HasWitness()) {
        CMutableTransaction tx(*block.vtx[0]);
        tx.vin[0].scriptWitness.stack.resize(1);
        tx.vin[0].scriptWitness.stack[0] = nonce;
        block.vtx[0] = MakeTransactionRef(std::move(tx));
    }
}

std::vector<unsigned char> GenerateCoinbaseCommitment(CBlock& block, const CBlockIndex* pindexPrev, const Consensus::Params& consensusParams)
{
    std::vector<unsigned char> commitment;
    int commitpos = GetWitnessCommitmentIndex(block);
    std::vector<unsigned char> ret(32, 0x00);
    if(consensusParams.nSegwitEnabled) { // if (consensusParams.vDeployments[Consensus::DEPLOYMENT_SEGWIT].nTimeout != 0) {
		if (commitpos == -1) {
			uint256 witnessroot = BlockWitnessMerkleRoot(block, nullptr);
			CHash256().Write(witnessroot.begin(), 32).Write(ret.data(), 32).Finalize(witnessroot.begin());
			CTxOut out;
			out.nValue = 0;
			out.scriptPubKey.resize(38);
			out.scriptPubKey[0] = OP_RETURN;
			out.scriptPubKey[1] = 0x24;
			out.scriptPubKey[2] = 0xaa;
			out.scriptPubKey[3] = 0x21;
			out.scriptPubKey[4] = 0xa9;
			out.scriptPubKey[5] = 0xed;
			memcpy(&out.scriptPubKey[6], witnessroot.begin(), 32);
			commitment = std::vector<unsigned char>(out.scriptPubKey.begin(), out.scriptPubKey.end());
			CMutableTransaction tx(*block.vtx[0]);
			tx.vout.push_back(out);
			block.vtx[0] = MakeTransactionRef(std::move(tx));
		}
    }
	UpdateUncommittedBlockStructures(block, pindexPrev, consensusParams);
    return commitment;
}

/** Context-dependent validity checks.
 *  By "context", we mean only the previous block headers, but not the UTXO
 *  set; UTXO-related validity checks are done in ConnectBlock(). */
bool CheckKAWPOWHeaderHeight(const CBlockHeader& block, int nHeight, const Consensus::Params& consensusParams)
{
    // Not yet activated on this chain / at this height.
    if (nHeight < consensusParams.nKAWPOWHeaderHeightCheckActivation)
        return true;
    // Pre-KAWPOW headers do not carry a meaningful nHeight (it is not serialized
    // before KAWPOW activation), so the rule does not apply to them. This gate also
    // matches CheckBlockHeader's checkpoint shortcut, so every header that can take
    // that shortcut is covered here.
    if (block.nTime < nKAWPOWActivationTime)
        return true;
    // The declared header height must equal the real chain height.
    return block.nHeight == static_cast<uint32_t>(nHeight);
}

// Use the candidate's own parent, including forks. This check is cheap and
// independent of the current tip, and must precede full PoW and block-body work.
static bool CheckBlockHeaderDifficulty(const CBlockHeader& block, CValidationState& state,
                                      const Consensus::Params& params, const CBlockIndex* prev)
{
    AssertLockHeld(cs_main);
    if (block.nBits != GetNextWorkRequired(prev, &block, params))
        return state.DoS(100, false, REJECT_INVALID, "bad-diffbits", false, "incorrect proof of work");
    return true;
}

static bool ContextualCheckBlockHeader(const CBlockHeader& block, CValidationState& state, const CChainParams& params, const CBlockIndex* pindexPrev, int64_t nAdjustedTime)
{
    assert(pindexPrev != nullptr);
    const int nHeight = pindexPrev->nHeight + 1;
    const Consensus::Params& consensusParams = params.GetConsensus();

    // NIP-028: at heights >= activation, the NIP-028 hardfork flag must
    // be set in block.nVersion. Placed at the top of this function so it
    // fires before the bad-diffbits check below and is the primary reject
    // reason for legacy-mined blocks at every height >= activation,
    // regardless of whether DGW has also diverged at that height. This
    // prioritization is intentional: it makes the hardfork-marker
    // rejection the canonical, single reject reason an unupgraded miner
    // sees in upgraded-node logs. Mainnet inert
    // (nBlockTimeReductionHeight = INT_MAX -> predicate false).
    if (IsBlockTimeReductionActive(nHeight, consensusParams) &&
        (block.nVersion & VERSIONBITS_FLAG_NIP028) == 0) {
        return state.Invalid(false, REJECT_OBSOLETE,
                             strprintf("bad-version-nip028(0x%08x)", block.nVersion),
                             strprintf("rejected nVersion=0x%08x block: NIP-028 flag (0x%08x) "
                                       "required at height %d",
                                       block.nVersion, VERSIONBITS_FLAG_NIP028, nHeight));
    }
    //If this is a reorg, check that it is not too deep
    // -maxreorg counts blocks; the default cap counts time across NIP-028.
    int nMinReorgPeers = gArgs.GetArg("-minreorgpeers", GetParams().MinReorganizationPeers());
    int nMinReorgAge = gArgs.GetArg("-minreorgage", GetParams().MinReorganizationAge());
    bool fGreaterThanMaxReorg = gArgs.IsArgSet("-maxreorg")
        ? (chainActive.Height() - (nHeight - 1)) >= gArgs.GetArg("-maxreorg", 0)
        : GetParams().ReachesMaxReorganizationDepth(nHeight, chainActive.Height());
    if (fGreaterThanMaxReorg && g_connman) {
        int nCurrentNodeCount = g_connman->GetNodeCount(CConnman::CONNECTIONS_ALL);
        bool bIsCurrentChainCaughtUp = (GetTime() - chainActive.Tip()->nTime) <= nMinReorgAge;
        if ((nCurrentNodeCount >= nMinReorgPeers) && bIsCurrentChainCaughtUp)
            return state.DoS(10,
                             error("%s: forked chain older than max reorganization depth (height %d), with connections (count %d), and caught up with active chain (%s)",
                                   __func__, nHeight, nCurrentNodeCount, bIsCurrentChainCaughtUp ? "true" : "false"),
                             REJECT_MAXREORGDEPTH, "bad-fork-prior-to-maxreorgdepth");
    }

    // Check proof of work
    if (!CheckBlockHeaderDifficulty(block, state, consensusParams, pindexPrev)) return false;

    // Enforce that a KAWPOW header's declared height matches the real chain
    // height derived from its parent. Without this, CheckBlockHeader's checkpoint
    // shortcut (which validates PoW using only the miner-supplied mix_hash and
    // trusts block.nHeight) can be triggered by a block that sits above the last
    // checkpoint but declares a height below it, letting an attacker skip real
    // KAWPOW work. This must live in the contextual check: only here is the true
    // height (pindexPrev->nHeight + 1) known. Gated on nKAWPOWActivationTime so it
    // never touches pre-KAWPOW headers, which do not carry nHeight; that gate also
    // matches the checkpoint shortcut's own gate, so every block eligible for the
    // shortcut is subject to this rule.
    if (!CheckKAWPOWHeaderHeight(block, nHeight, consensusParams)) {
        return state.DoS(100,
            error("%s: declared header height %u does not match chain height %d",
                  __func__, block.nHeight, nHeight),
            REJECT_INVALID, "bad-blk-height");
    }

    // Check against checkpoints
    if (fCheckpointsEnabled) {
        // Don't accept any forks from the main chain prior to last checkpoint.
        // GetLastCheckpoint finds the last checkpoint in MapCheckpoints that's in our
        // MapBlockIndex.
        CBlockIndex* pcheckpoint = Checkpoints::GetLastCheckpoint(params.Checkpoints());
        if (pcheckpoint && nHeight < pcheckpoint->nHeight)
            return state.DoS(100, error("%s: forked chain older than last checkpoint (height %d)", __func__, nHeight), REJECT_CHECKPOINT, "bad-fork-prior-to-checkpoint");
    }

    // Check timestamp against prev
    if (block.GetBlockTime() <= pindexPrev->GetMedianTimePast())
        return state.Invalid(false, REJECT_INVALID, "time-too-old", "block's timestamp is too early");

    // Consensus cleanup (BIP-54 timestamp rules). Dark Gravity Wave retargets
    // on every block, so both rules apply to every block rather than only to
    // the boundaries of a retarget period.
    if (consensusParams.IsConsensusCleanupActive(nHeight)) {
        if (block.GetBlockTime() < pindexPrev->GetBlockTime() - MAX_BLOCK_TIME_REGRESSION)
            return state.Invalid(false, REJECT_INVALID, "time-too-early-for-parent",
                                 "block's timestamp is too far before its parent's");
        if (block.GetBlockTime() < GetConsensusCleanupMinimumTime(pindexPrev))
            return state.Invalid(false, REJECT_INVALID, "time-too-early-for-window",
                                 "block's timestamp is before the first block of its retarget window");
    }

    // Check timestamp
    if (IsDGWActive(pindexPrev->nHeight+1))
    {
        if (block.GetBlockTime() > nAdjustedTime + MAX_FUTURE_BLOCK_TIME_DGW)
            return state.Invalid(false, REJECT_INVALID, "time-too-new", "block timestamp too far in the future");
    }
    else
    {
        if (block.GetBlockTime() > nAdjustedTime + MAX_FUTURE_BLOCK_TIME)
            return state.Invalid(false, REJECT_INVALID, "time-too-new", "block timestamp too far in the future");
    }

    // Reject outdated version blocks when 95% (75% on testnet) of the network has upgraded:
    // check for version 2, 3 and 4 upgrades
    // if((block.nVersion < 2 && nHeight >= consensusParams.BIP34Height) ||
    //    (block.nVersion < 3 && nHeight >= consensusParams.BIP66Height) ||
    //    (block.nVersion < 4 && nHeight >= consensusParams.BIP65Height))
    //         return state.Invalid(false, REJECT_OBSOLETE, strprintf("bad-version(0x%08x)", block.nVersion),
    //                              strprintf("rejected nVersion=0x%08x block", block.nVersion));

    // Reject outdated version blocks once assets are active.
    // On networks that activate assets by height, a block at or below the
    // activation height is mined on a tip where assets are not active yet: a
    // node past the activation must still accept a competing chain that
    // starts there.
    const bool fBeforeAssetActivation =
        params.GetConsensus().nAssetRip5ActivationByHeightEnabled && params.GetAssetActivationHeight() > 0 &&
        nHeight <= params.GetAssetActivationHeight();
    if (AreAssetsDeployed() && !fBeforeAssetActivation && block.nVersion < VERSIONBITS_TOP_BITS_ASSETS)
        return state.Invalid(false, REJECT_OBSOLETE, strprintf("bad-version(0x%08x)", block.nVersion), strprintf("rejected nVersion=0x%08x block", block.nVersion));

    return true;
}

static bool ContextualCheckBlock(const CBlock& block, CValidationState& state, const Consensus::Params& consensusParams, const CBlockIndex* pindexPrev, CAssetsCache* assetCache)
{
    const int nHeight = pindexPrev == nullptr ? 0 : pindexPrev->nHeight + 1;

    // Start enforcing BIP113 (Median Time Past) using versionbits logic.
    int nLockTimeFlags = 0;
    if(consensusParams.nCSVEnabled == true) {
    		nLockTimeFlags |= LOCKTIME_MEDIAN_TIME_PAST;
    }

    int64_t nLockTimeCutoff = ((nLockTimeFlags & LOCKTIME_MEDIAN_TIME_PAST) && pindexPrev)
                              ? pindexPrev->GetMedianTimePast()
                              : block.GetBlockTime();

    // Check that all transactions are finalized
    for (const auto& tx : block.vtx) {
        if (!IsFinalTx(*tx, nHeight, nLockTimeCutoff)) {
            return state.DoS(10, false, REJECT_INVALID, "bad-txns-nonfinal", false, "non-final transaction");
        }
    }

    if (!CheckBlockHeightTxRules(block, state, consensusParams, nHeight))
        return false;

    // Consensus cleanup (BIP-54): no transaction, coinbase included, may
    // serialize to exactly 64 bytes without witness, the size of an inner node
    // of the Merkle tree. This serialization is the preimage of the txid, so it
    // keeps the reference inputs record.
    if (consensusParams.IsConsensusCleanupActive(nHeight)) {
        for (const auto& tx : block.vtx) {
            if (::GetSerializeSize(*tx, SER_NETWORK, PROTOCOL_VERSION | SERIALIZE_TRANSACTION_NO_WITNESS) == 64) {
                return state.DoS(100, false, REJECT_INVALID, "bad-txns-64-byte", false,
                                 strprintf("transaction %s is 64 bytes without witness", tx->GetHash().ToString()));
            }
        }
    }

    // Enforce rule that the coinbase starts with serialized block height
    CScript expect = CScript() << nHeight;

    if (consensusParams.nBIP34Enabled)
    {
		if (block.vtx[0]->vin[0].scriptSig.size() < expect.size() ||
			!std::equal(expect.begin(), expect.end(), block.vtx[0]->vin[0].scriptSig.begin())) {
			return state.DoS(100, false, REJECT_INVALID, "bad-cb-height", false, "block height mismatch in coinbase");
		}
    }
    // Validation for witness commitments.
    // * We compute the witness hash (which is the hash including witnesses) of all the block's transactions, except the
    //   coinbase (where 0x0000....0000 is used instead).
    // * The coinbase scriptWitness is a stack of a single 32-byte vector, containing a witness nonce (unconstrained).
    // * We build a merkle tree with all those witness hashes as leaves (similar to the hashMerkleRoot in the block header).
    // * There must be at least one output whose scriptPubKey is a single 36-byte push, the first 4 bytes of which are
    //   {0xaa, 0x21, 0xa9, 0xed}, and the following 32 bytes are SHA256^2(witness root, witness nonce). In case there are
    //   multiple, the last one is used.
    bool fHaveWitness = false;
    if(IsWitnessEnabled(consensusParams)) {
		int commitpos = GetWitnessCommitmentIndex(block);
		if (commitpos != -1) {
			bool malleated = false;
			uint256 hashWitness = BlockWitnessMerkleRoot(block, &malleated);
			// The malleation check is ignored; as the transaction tree itself
			// already does not permit it, it is impossible to trigger in the
			// witness tree.
			if (block.vtx[0]->vin[0].scriptWitness.stack.size() != 1 || block.vtx[0]->vin[0].scriptWitness.stack[0].size() != 32) {
				return state.DoS(100, false, REJECT_INVALID, "bad-witness-nonce-size", true, strprintf("%s : invalid witness nonce size", __func__));
			}
			CHash256().Write(hashWitness.begin(), 32).Write(&block.vtx[0]->vin[0].scriptWitness.stack[0][0], 32).Finalize(hashWitness.begin());
			if (memcmp(hashWitness.begin(), &block.vtx[0]->vout[commitpos].scriptPubKey[6], 32)) {
				return state.DoS(100, false, REJECT_INVALID, "bad-witness-merkle-match", true, strprintf("%s : witness merkle commitment mismatch", __func__));
			}
			fHaveWitness = true;
		}
    }
    // No witness data is allowed in blocks that don't commit to witness data, as this would otherwise leave room for spam
    if (!fHaveWitness) {
      for (const auto& tx : block.vtx) {
            if (tx->HasWitness()) {
                return state.DoS(100, false, REJECT_INVALID, "unexpected-witness", true, strprintf("%s : unexpected witness data found", __func__));
            }
        }
    }

    // After the coinbase witness nonce and commitment are verified,
    // we can check if the block weight passes (before we've checked the
    // coinbase witness, it would be possible for the weight to be too
    // large by filling up the coinbase witness, which doesn't change
    // the block hash, so we couldn't mark the block as permanently
    // failed).
    if (GetBlockWeight(block) > GetMaxBlockWeight()) {
        return state.DoS(100, false, REJECT_INVALID, "bad-blk-weight", false, strprintf("%s : weight limit failed", __func__));
    }

    // From the NIP-028 height on, the serialized size, witness included, is
    // limited as well. Checked here for the same reason as the weight: the
    // witness is now committed, so an oversized block is permanently invalid.
    if (::GetSerializeSize(block, SER_NETWORK, PROTOCOL_VERSION) > GetMaxBlockSerializedSizeAtHeight(nHeight, consensusParams)) {
        return state.DoS(100, false, REJECT_INVALID, "bad-blk-length", false, strprintf("%s : size limit failed", __func__));
    }

    return true;
}

static bool AcceptBlockHeader(const CBlockHeader& block, CValidationState& state, const CChainParams& chainparams, CBlockIndex** ppindex, bool fCheckPoW = true, bool* checkedPoW = nullptr)
{
    AssertLockHeld(cs_main);
    // Only attest to a check performed in this call. A known header may have
    // entered the index through an anchor, and genesis bypasses this check.
    if (checkedPoW) *checkedPoW = false;
    // Check for duplicate
    uint256 hash = block.GetHash();
    bool fullKawpow = false;
    BlockMap::iterator miSelf = mapBlockIndex.find(hash);
    CBlockIndex *pindex = nullptr;
    if (hash != chainparams.GetConsensus().hashGenesisBlock) {

        if (miSelf != mapBlockIndex.end()) {
            // Block header is already known.
            pindex = miSelf->second;
            if (ppindex)
                *ppindex = pindex;
            if (pindex->nStatus & BLOCK_FAILED_MASK)
                return state.Invalid(error("%s: block %s is marked invalid", __func__, hash.ToString()), 0, "duplicate");
            return true;
        }

        // Get prev block index
        CBlockIndex* pindexPrev = nullptr;
        BlockMap::iterator mi = mapBlockIndex.find(block.hashPrevBlock);
        if (mi == mapBlockIndex.end())
            return state.DoS(10, error("%s: prev block not found", __func__), 0, "prev-blk-not-found");
        pindexPrev = (*mi).second;
        if (pindexPrev->nStatus & BLOCK_FAILED_MASK)
            return state.DoS(100, error("%s: prev block invalid", __func__), REJECT_INVALID, "bad-prevblk");
        if (!CheckKAWPOWHeaderAdmission(block, state, chainparams.GetConsensus())) return false;
        if (!CheckBlockHeaderDifficulty(block, state, chainparams.GetConsensus(), pindexPrev)) return false;
        if (!CheckBlockHeader(block, state, chainparams.GetConsensus(), fCheckPoW, &fullKawpow))
            return error("%s: Consensus::CheckBlockHeader: %s, %s", __func__, hash.ToString(), FormatStateMessage(state));
        if (checkedPoW) *checkedPoW = fCheckPoW;
        if (!ContextualCheckBlockHeader(block, state, chainparams, pindexPrev, GetAdjustedTime()))
            return error("%s: Consensus::ContextualCheckBlockHeader: %s, %s", __func__, hash.ToString(), FormatStateMessage(state));

        if (!pindexPrev->IsValid(BLOCK_VALID_SCRIPTS)) {
            for (const CBlockIndex* failedit : g_failed_blocks) {
                if (pindexPrev->GetAncestor(failedit->nHeight) == failedit) {
                    assert(failedit->nStatus & BLOCK_FAILED_VALID);
                    CBlockIndex* invalid_walk = pindexPrev;
                    while (invalid_walk != failedit) {
                        invalid_walk->nStatus |= BLOCK_FAILED_CHILD;
                        setDirtyBlockIndex.insert(invalid_walk);
                        invalid_walk = invalid_walk->pprev;
                    }
                    return state.DoS(100, error("%s: prev block invalid", __func__), REJECT_INVALID, "bad-prevblk");
                }
            }
        }
    }
    if (pindex == nullptr)
        pindex = AddToBlockIndex(block);
    if (fullKawpow && pindex->MatchesKawpowHeader(block)) pindex->fKawpowVerified = true;

    if (ppindex)
        *ppindex = pindex;

    CheckBlockIndex(chainparams.GetConsensus());

    return true;
}

bool AcceptBlockHeaders(const std::vector<CBlockHeader>& headers, CValidationState& state,
    const CChainParams& chainparams, const CBlockIndex** ppindex,
    CBlockHeader* first_invalid, const std::vector<uint8_t>* pow_checked)
{
    AssertLockHeld(cs_main);
    if (first_invalid != nullptr) first_invalid->SetNull();
    const bool have_checks = pow_checked && pow_checked->size() == headers.size();
    for (size_t i = 0; i < headers.size(); ++i) {
        const CBlockHeader& header = headers[i];
        CBlockIndex *pindex = nullptr; // Avoid a const_cast of ppindex.
        if (!AcceptBlockHeader(header, state, chainparams, &pindex, !have_checks || (*pow_checked)[i] == 0)) {
            if (first_invalid) *first_invalid = header;
            return false;
        }
        if (ppindex) *ppindex = pindex;
    }
    return true;
}

// Exposed wrapper for AcceptBlockHeader; notifications run without cs_main.
bool ProcessNewBlockHeaders(const std::vector<CBlockHeader>& headers, CValidationState& state, const CChainParams& chainparams, const CBlockIndex** ppindex, CBlockHeader *first_invalid, const std::vector<uint8_t>* pow_checked)
{
    {
        LOCK(cs_main);
        if (!AcceptBlockHeaders(headers, state, chainparams, ppindex, first_invalid, pow_checked)) return false;
    }
    NotifyHeaderTip();
    return true;
}

// Only incoming blocks may reuse an earlier header check. VerifyDB and
// explicit CheckBlock calls retain their independent verification semantics.
static bool CheckIncomingBlock(const CBlock& block, CValidationState& state,
                               const Consensus::Params& params, bool checkedNow = false)
{
    if (block.fChecked) return true;
    if (!checkedNow && !bNetwork.fSHA256Mining && block.nTime >= nKAWPOWActivationTime) {
        LOCK(cs_main);
        const uint256 hash = block.GetHash();
        const auto known = mapBlockIndex.find(hash);
        if (known != mapBlockIndex.end() && known->second->fKawpowVerified &&
            known->second->MatchesKawpowHeader(block) && CheckProofOfWork(hash, block.nBits, params)) {
            if (!CheckKAWPOWHeaderAdmission(block, state, params)) return false;
            checkedNow = true;
        }
    }
    if (!CheckBlock(block, state, params, !checkedNow, true)) return false;
    // CheckBlock does not set this flag when called without the PoW check.
    if (checkedNow) block.fChecked = true;
    return true;
}

/** Store block on disk. If dbp is non-nullptr, the file is known to already reside on disk */
static bool AcceptBlock(const std::shared_ptr<const CBlock>& pblock, CValidationState& state, const CChainParams& chainparams, CBlockIndex** ppindex, bool fRequested, const CDiskBlockPos* dbp, bool* fNewBlock, bool fFromLoad = false)
{
    const CBlock& block = *pblock;

    if (fNewBlock) *fNewBlock = false;
    AssertLockHeld(cs_main);

    CBlockIndex *pindexDummy = nullptr;
    CBlockIndex *&pindex = ppindex ? *ppindex : pindexDummy;

    bool checkedHeaderPoW = false;
    if (!AcceptBlockHeader(block, state, chainparams, &pindex, true, &checkedHeaderPoW))
        return false;

    CStrictAuthScriptContext strictAuthScriptContext(chainparams.GetConsensus().IsStrictAuthScriptActive(pindex->nHeight));

    // Try to process all requested blocks that we don't have, but only
    // process an unrequested block if it's new and has enough work to
    // advance our tip, and isn't too many blocks ahead.
    bool fAlreadyHave = pindex->nStatus & BLOCK_HAVE_DATA;
    bool fHasMoreWork = (chainActive.Tip() ? pindex->nChainWork > chainActive.Tip()->nChainWork : true);
    // Blocks that are too out-of-order needlessly limit the effectiveness of
    // pruning, because pruning will not delete block files that contain any
    // blocks which are too close in height to the tip.  Apply this test
    // regardless of whether pruning is enabled; it should generally be safe to
    // not process unrequested blocks.
    bool fTooFarAhead = (pindex->nHeight > int(chainActive.Height() + MIN_BLOCKS_TO_KEEP));
    // TODO: Decouple this function from the block download logic by removing fRequested
    // This requires some new chain data structure to efficiently look up if a
    // block is in a chain leading to a candidate for best tip, despite not
    // being such a candidate itself.

    // TODO: deal better with return value and error conditions for duplicate
    // and unrequested blocks.
    if (fAlreadyHave) return true;
    if (!fRequested) {  // If we didn't ask for it:
        if (pindex->nTx != 0) return true;  // This is a previously-processed block that was pruned
        if (!fHasMoreWork) return true;     // Don't process less-work chains
        if (fTooFarAhead) return true;      // Block height is too high

        // Protect against DoS attacks from low-work chains.
        // If our tip is behind, a peer could try to send us
        // low-work blocks on a fake chain that we would never
        // request; don't process these.
        if (pindex->nChainWork < nMinimumChainWork) return true;
    }

    if (fNewBlock) *fNewBlock = true;

    auto currentActiveAssetCache = GetCurrentAssetCache();
    const bool checkedBlock = CheckIncomingBlock(block, state, chainparams.GetConsensus(), checkedHeaderPoW);
    // Dont force the CheckBlock asset duplciates when checking from this state
    if (!checkedBlock ||
        !ContextualCheckBlock(block, state, chainparams.GetConsensus(), pindex->pprev, currentActiveAssetCache)) {
        if (fFromLoad && state.GetRejectReason() == "bad-txns-transfer-asset-bad-deserialize") {
            // keep going, we are only loading blocks from database
            CValidationState new_state;
            state = new_state;
        } else {
            if (IsDefinitivePoWFailure(state)) {
                RecoverKnownInvalidPoW(block, state, chainparams);
            } else if (state.IsInvalid() && !state.CorruptionPossible()) {
                pindex->nStatus |= BLOCK_FAILED_VALID;
                setDirtyBlockIndex.insert(pindex);
            }
            return error("%s: %s", __func__, FormatStateMessage(state));
        }
    }

    // Header is valid/has work, merkle tree and segwit merkle tree are good...RELAY NOW
    // (but if it does not build on our best tip, let the SendMessages loop relay it)
    if (!IsInitialBlockDownload() && chainActive.Tip() == pindex->pprev)
        GetMainSignals().NewPoWValidBlock(pindex, pblock);

    int nHeight = pindex->nHeight;

    // Write block to history file
    try {
        unsigned int nBlockSize = ::GetSerializeSize(block, SER_DISK, CLIENT_VERSION);
        CDiskBlockPos blockPos;
        if (dbp != nullptr)
            blockPos = *dbp;
        if (!FindBlockPos(state, blockPos, nBlockSize+8, nHeight, block.GetBlockTime(), dbp != nullptr))
            return error("AcceptBlock(): FindBlockPos failed");
        if (dbp == nullptr)
            if (!WriteBlockToDisk(block, blockPos, chainparams.MessageStart()))
                AbortNode(state, "Failed to write block");
        if (!ReceivedBlockTransactions(block, state, pindex, blockPos, chainparams.GetConsensus()))
            return error("AcceptBlock(): ReceivedBlockTransactions failed");
    } catch (const std::runtime_error& e) {
        return AbortNode(state, std::string("System error: ") + e.what());
    }

    if (fCheckForPruning)
        FlushStateToDisk(chainparams, state, FLUSH_STATE_NONE); // we just allocated more disk space for block files

    return true;
}

bool IsStrictAuthScriptActiveForChildOf(const uint256& hashPrevBlock)
{
    LOCK(cs_main);
    BlockMap::const_iterator mi = mapBlockIndex.find(hashPrevBlock);
    if (mi != mapBlockIndex.end() && mi->second) {
        return GetParams().GetConsensus().IsStrictAuthScriptActive(mi->second->nHeight + 1);
    }
    return IsStrictAuthScriptActiveInContext();
}

// Network/RPC admission only. Disk import already accepts headers before
// checking bodies; reindex also queues children whose parents arrive later.
static bool CheckBlockWorkAdmission(const CBlockHeader& block, CValidationState& state,
                                    const CChainParams& params)
{
    LOCK(cs_main);
    if (block.hashPrevBlock.IsNull() && block.GetHash() == params.GetConsensus().hashGenesisBlock)
        return true;
    const auto prev = mapBlockIndex.find(block.hashPrevBlock);
    // Do not punish the peer or cache an invalidity verdict for missing context.
    // The same block may be retried once its parent is known.
    if (prev == mapBlockIndex.end()) return state.Error("block-parent-unavailable");
    if (prev->second->nStatus & BLOCK_FAILED_MASK)
        return state.DoS(100, false, REJECT_INVALID, "bad-prevblk");
    if (!CheckKAWPOWHeaderAdmission(block, state, params.GetConsensus())) return false;
    return CheckBlockHeaderDifficulty(block, state, params.GetConsensus(), prev->second);
}

bool ProcessNewBlock(const CChainParams& chainparams, const std::shared_ptr<const CBlock> pblock, bool fForceProcessing, bool *fNewBlock)
{
    if (fNewBlock) *fNewBlock = false;
    CValidationState state;
    bool ret = CheckBlockWorkAdmission(*pblock, state, chainparams);
    bool recovered = false;
    {
        // Keep this block-specific parsing context out of chain activation.
        CStrictAuthScriptContext strictAuthScriptContext(IsStrictAuthScriptActiveForChildOf(pblock->hashPrevBlock));
        ret = ret && CheckIncomingBlock(*pblock, state, chainparams.GetConsensus());
        LOCK(cs_main);
        CBlockIndex* index = nullptr;
        if (ret) ret = AcceptBlock(pblock, state, chainparams, &index, fForceProcessing, nullptr, fNewBlock);
        else recovered = RecoverKnownInvalidPoW(*pblock, state, chainparams);
        CheckBlockIndex(chainparams.GetConsensus());
    }
    if (!ret) {
        GetMainSignals().BlockChecked(*pblock, state);
        if (recovered) {
            NotifyHeaderTip();
            CValidationState activation;
            if (!ActivateBestChain(activation, chainparams)) return false;
        }
        return error("%s: AcceptBlock FAILED (%s)", __func__, FormatStateMessage(state));
    }
    NotifyHeaderTip();
    CValidationState activation;
    if (!ActivateBestChain(activation, chainparams, pblock))
        return error("%s: ActivateBestChain failed", __func__);
    return true;
}

bool TestBlockValidity(CValidationState& state, const CChainParams& chainparams, const CBlock& block, CBlockIndex* pindexPrev, bool fCheckPOW, bool fCheckMerkleRoot)
{
    AssertLockHeld(cs_main);
    assert(pindexPrev && pindexPrev == chainActive.Tip());
    CCoinsViewCache viewNew(pcoinsTip);
    CBlockIndex indexDummy(block);
    indexDummy.pprev = pindexPrev;
    indexDummy.nHeight = pindexPrev->nHeight + 1;
    CStrictAuthScriptContext strictAuthScriptContext(chainparams.GetConsensus().IsStrictAuthScriptActive(indexDummy.nHeight));

    /** XNA START */
    CAssetsCache assetCache = *GetCurrentAssetCache();
    /** XNA END */

    // NOTE: CheckBlockHeader is called by CheckBlock
    if (!ContextualCheckBlockHeader(block, state, chainparams, pindexPrev, GetAdjustedTime()))
        return error("%s: Consensus::ContextualCheckBlockHeader: %s", __func__, FormatStateMessage(state));
    if (!CheckBlock(block, state, chainparams.GetConsensus(), fCheckPOW, fCheckMerkleRoot))
        return error("%s: Consensus::CheckBlock: %s", __func__, FormatStateMessage(state));
    if (!ContextualCheckBlock(block, state, chainparams.GetConsensus(), pindexPrev, &assetCache))
        return error("%s: Consensus::ContextualCheckBlock: %s", __func__, FormatStateMessage(state));
    if (!ConnectBlock(block, state, &indexDummy, viewNew, chainparams, &assetCache, true)) /** XNA START */ /*Add asset to function */ /** XNA END*/
        return error("%s: Consensus::ConnectBlock: %s", __func__, FormatStateMessage(state));
    assert(state.IsValid());

    return true;
}

/**
 * BLOCK PRUNING CODE
 */

/* Calculate the amount of disk space the block & undo files currently use */
uint64_t CalculateCurrentUsage()
{
    LOCK(cs_LastBlockFile);

    uint64_t retval = 0;
    for (const CBlockFileInfo &file : vinfoBlockFile) {
        retval += file.nSize + file.nUndoSize;
    }
    return retval;
}

/* Prune a block file (modify associated database entries)*/
void PruneOneBlockFile(const int fileNumber)
{
    LOCK(cs_LastBlockFile);

    for (BlockMap::iterator it = mapBlockIndex.begin(); it != mapBlockIndex.end(); ++it) {
        CBlockIndex* pindex = it->second;
        if (pindex->nFile == fileNumber) {
            pindex->nStatus &= ~BLOCK_HAVE_DATA;
            pindex->nStatus &= ~BLOCK_HAVE_UNDO;
            pindex->nFile = 0;
            pindex->nDataPos = 0;
            pindex->nUndoPos = 0;
            setDirtyBlockIndex.insert(pindex);

            // Prune from mapBlocksUnlinked -- any block we prune would have
            // to be downloaded again in order to consider its chain, at which
            // point it would be considered as a candidate for
            // mapBlocksUnlinked or setBlockIndexCandidates.
            std::pair<std::multimap<CBlockIndex*, CBlockIndex*>::iterator, std::multimap<CBlockIndex*, CBlockIndex*>::iterator> range = mapBlocksUnlinked.equal_range(pindex->pprev);
            while (range.first != range.second) {
                std::multimap<CBlockIndex *, CBlockIndex *>::iterator _it = range.first;
                range.first++;
                if (_it->second == pindex) {
                    mapBlocksUnlinked.erase(_it);
                }
            }
        }
    }

    vinfoBlockFile[fileNumber].SetNull();
    setDirtyFileInfo.insert(fileNumber);
}


void UnlinkPrunedFiles(const std::set<int>& setFilesToPrune)
{
    for (std::set<int>::iterator it = setFilesToPrune.begin(); it != setFilesToPrune.end(); ++it) {
        CDiskBlockPos pos(*it, 0);
        fs::remove(GetBlockPosFilename(pos, "blk"));
        fs::remove(GetBlockPosFilename(pos, "rev"));
        LogPrintf("Prune: %s deleted blk/rev (%05u)\n", __func__, *it);
    }
}

/* Calculate the block/rev files to delete based on height specified by user with RPC command pruneblockchain */
static void FindFilesToPruneManual(std::set<int>& setFilesToPrune, int nManualPruneHeight)
{
    assert(fPruneMode && nManualPruneHeight > 0);

    LOCK2(cs_main, cs_LastBlockFile);
    if (chainActive.Tip() == nullptr)
        return;

    // last block to prune is the lesser of (user-specified height, MIN_BLOCKS_TO_KEEP from the tip)
    unsigned int nLastBlockWeCanPrune = std::min((unsigned)nManualPruneHeight, chainActive.Tip()->nHeight - MIN_BLOCKS_TO_KEEP);
    int count=0;
    for (int fileNumber = 0; fileNumber < nLastBlockFile; fileNumber++) {
        if (vinfoBlockFile[fileNumber].nSize == 0 || vinfoBlockFile[fileNumber].nHeightLast > nLastBlockWeCanPrune)
            continue;
        PruneOneBlockFile(fileNumber);
        setFilesToPrune.insert(fileNumber);
        count++;
    }
    LogPrintf("Prune (Manual): prune_height=%d removed %d blk/rev pairs\n", nLastBlockWeCanPrune, count);
}

/* This function is called from the RPC code for pruneblockchain */
void PruneBlockFilesManual(int nManualPruneHeight)
{
    CValidationState state;
    const CChainParams& chainparams = GetParams();
    FlushStateToDisk(chainparams, state, FLUSH_STATE_NONE, nManualPruneHeight);
}

/**
 * Prune block and undo files (blk???.dat and undo???.dat) so that the disk space used is less than a user-defined target.
 * The user sets the target (in MB) on the command line or in config file.  This will be run on startup and whenever new
 * space is allocated in a block or undo file, staying below the target. Changing back to unpruned requires a reindex
 * (which in this case means the blockchain must be re-downloaded.)
 *
 * Pruning functions are called from FlushStateToDisk when the global fCheckForPruning flag has been set.
 * Block and undo files are deleted in lock-step (when blk00003.dat is deleted, so is rev00003.dat.)
 * Pruning cannot take place until the longest chain is at least a certain length (100000 on mainnet, 1000 on testnet, 1000 on regtest).
 * Pruning will never delete a block within a defined distance (currently 288) from the active chain's tip.
 * The block index is updated by unsetting HAVE_DATA and HAVE_UNDO for any blocks that were stored in the deleted files.
 * A db flag records the fact that at least some block files have been pruned.
 *
 * @param[out]   setFilesToPrune   The set of file indices that can be unlinked will be returned
 */
static void FindFilesToPrune(std::set<int>& setFilesToPrune, uint64_t nPruneAfterHeight)
{
    LOCK2(cs_main, cs_LastBlockFile);
    if (chainActive.Tip() == nullptr || nPruneTarget == 0) {
        return;
    }
    if ((uint64_t)chainActive.Tip()->nHeight <= nPruneAfterHeight) {
        return;
    }

    unsigned int nLastBlockWeCanPrune = chainActive.Tip()->nHeight - MIN_BLOCKS_TO_KEEP;
    uint64_t nCurrentUsage = CalculateCurrentUsage();
    // We don't check to prune until after we've allocated new space for files
    // So we should leave a buffer under our target to account for another allocation
    // before the next pruning.
    uint64_t nBuffer = BLOCKFILE_CHUNK_SIZE + UNDOFILE_CHUNK_SIZE;
    uint64_t nBytesToPrune;
    int count=0;

    if (nCurrentUsage + nBuffer >= nPruneTarget) {
        for (int fileNumber = 0; fileNumber < nLastBlockFile; fileNumber++) {
            nBytesToPrune = vinfoBlockFile[fileNumber].nSize + vinfoBlockFile[fileNumber].nUndoSize;

            if (vinfoBlockFile[fileNumber].nSize == 0)
                continue;

            if (nCurrentUsage + nBuffer < nPruneTarget)  // are we below our target?
                break;

            // don't prune files that could have a block within MIN_BLOCKS_TO_KEEP of the main chain's tip but keep scanning
            if (vinfoBlockFile[fileNumber].nHeightLast > nLastBlockWeCanPrune)
                continue;

            PruneOneBlockFile(fileNumber);
            // Queue up the files for removal
            setFilesToPrune.insert(fileNumber);
            nCurrentUsage -= nBytesToPrune;
            count++;
        }
    }

    LogPrint(BCLog::PRUNE, "Prune: target=%dMiB actual=%dMiB diff=%dMiB max_prune_height=%d removed %d blk/rev pairs\n",
           nPruneTarget/1024/1024, nCurrentUsage/1024/1024,
           ((int64_t)nPruneTarget - (int64_t)nCurrentUsage)/1024/1024,
           nLastBlockWeCanPrune, count);
}

bool CheckDiskSpace(uint64_t nAdditionalBytes)
{
    uint64_t nFreeBytesAvailable = fs::space(GetDataDir()).available;

    // Check for nMinDiskSpace bytes (currently 50MB)
    if (nFreeBytesAvailable < nMinDiskSpace + nAdditionalBytes)
        return AbortNode("Disk space is low!", _("Error: Disk space is low!"));

    return true;
}

static FILE* OpenDiskFile(const CDiskBlockPos &pos, const char *prefix, bool fReadOnly)
{
    if (pos.IsNull())
        return nullptr;
    fs::path path = GetBlockPosFilename(pos, prefix);
    fs::create_directories(path.parent_path());
    FILE* file = fsbridge::fopen(path, "rb+");
    if (!file && !fReadOnly)
        file = fsbridge::fopen(path, "wb+");
    if (!file) {
        LogPrintf("Unable to open file %s\n", path.string());
        return nullptr;
    }
    if (pos.nPos) {
        if (fseek(file, pos.nPos, SEEK_SET)) {
            LogPrintf("Unable to seek to position %u of %s\n", pos.nPos, path.string());
            fclose(file);
            return nullptr;
        }
    }
    return file;
}

FILE* OpenBlockFile(const CDiskBlockPos &pos, bool fReadOnly) {
    return OpenDiskFile(pos, "blk", fReadOnly);
}

/** Open an undo file (rev?????.dat) */
static FILE* OpenUndoFile(const CDiskBlockPos &pos, bool fReadOnly) {
    return OpenDiskFile(pos, "rev", fReadOnly);
}

fs::path GetBlockPosFilename(const CDiskBlockPos &pos, const char *prefix)
{
    return GetDataDir() / "blocks" / strprintf("%s%05u.dat", prefix, pos.nFile);
}

CBlockIndex * InsertBlockIndex(uint256 hash)
{
    if (hash.IsNull())
        return nullptr;

    // Return existing
    BlockMap::iterator mi = mapBlockIndex.find(hash);
    if (mi != mapBlockIndex.end())
        return (*mi).second;

    // Create new
    CBlockIndex* pindexNew = new CBlockIndex();
    mi = mapBlockIndex.insert(std::make_pair(hash, pindexNew)).first;
    pindexNew->phashBlock = &((*mi).first);

    return pindexNew;
}

size_t PruneBrokenBlockIndex(BlockMap& blockIndex)
{
    // Order by height so a parent is always visited before its children (a child's
    // height is always parent height + 1). A placeholder entry, created for a parent
    // that was never loaded, keeps its default nBits == 0; genesis and every real
    // block have nBits != 0. Mark those placeholders and every descendant as broken.
    std::vector<std::pair<int, CBlockIndex*> > vByHeight;
    vByHeight.reserve(blockIndex.size());
    for (const std::pair<uint256, CBlockIndex*>& item : blockIndex)
        vByHeight.push_back(std::make_pair(item.second->nHeight, item.second));
    sort(vByHeight.begin(), vByHeight.end());

    std::set<CBlockIndex*> setBroken;
    for (const std::pair<int, CBlockIndex*>& item : vByHeight) {
        CBlockIndex* pindex = item.second;
        if (pindex->nBits == 0)
            setBroken.insert(pindex);                 // unfilled placeholder (missing parent)
        else if (pindex->pprev && setBroken.count(pindex->pprev))
            setBroken.insert(pindex);                 // descends from a broken entry
    }

    // The whole broken subtree is in setBroken and no surviving entry references any of
    // them (a block whose pprev is broken was itself marked broken), so it is safe to
    // both unlink and free them here.
    for (CBlockIndex* pindex : setBroken) {
        blockIndex.erase(pindex->GetBlockHash());
        delete pindex;
    }
    return setBroken.size();
}

bool static LoadBlockIndexDB(const CChainParams& chainparams)
{
    if (!pblocktree->LoadBlockIndexGuts(chainparams.GetConsensus(), InsertBlockIndex))
        return false;

    boost::this_thread::interruption_point();

    // Recovery pass: remove block index entries that cannot be trusted after load.
    // LoadBlockIndexGuts skips on-disk entries whose reconstructed header no longer
    // satisfies PoW (e.g. an index contaminated by the KAWPOW header-height issue).
    // Skipping such a parent leaves a placeholder entry behind (nBits == 0); drop it
    // and every descendant so they cannot pollute chainwork, candidates or best-header
    // below. On a healthy index this is a no-op.
    {
        size_t nPruned = PruneBrokenBlockIndex(mapBlockIndex);
        if (nPruned > 0)
            LogPrintf("%s: pruned %u block index entr%s with a missing or inconsistent ancestor\n",
                      __func__, (unsigned)nPruned, nPruned == 1 ? "y" : "ies");
    }

    // Calculate nChainWork
    std::vector<std::pair<int, CBlockIndex*> > vSortedByHeight;
    vSortedByHeight.reserve(mapBlockIndex.size());
    for (const std::pair<uint256, CBlockIndex*>& item : mapBlockIndex)
    {
        CBlockIndex* pindex = item.second;
        vSortedByHeight.push_back(std::make_pair(pindex->nHeight, pindex));
    }
    sort(vSortedByHeight.begin(), vSortedByHeight.end());
    for (const std::pair<int, CBlockIndex*>& item : vSortedByHeight)
    {
        CBlockIndex* pindex = item.second;
        pindex->nChainWork = (pindex->pprev ? pindex->pprev->nChainWork : 0) + GetBlockProof(*pindex);
        pindex->nTimeMax = (pindex->pprev ? std::max(pindex->pprev->nTimeMax, pindex->nTime) : pindex->nTime);
        // We can link the chain of blocks for which we've received transactions at some point.
        // Pruned nodes may have deleted the block.
        if (pindex->nTx > 0) {
            if (pindex->pprev) {
                if (pindex->pprev->nChainTx) {
                    pindex->nChainTx = pindex->pprev->nChainTx + pindex->nTx;
                } else {
                    pindex->nChainTx = 0;
                    mapBlocksUnlinked.insert(std::make_pair(pindex->pprev, pindex));
                }
            } else {
                pindex->nChainTx = pindex->nTx;
            }
        }
        if (!(pindex->nStatus & BLOCK_FAILED_MASK) && pindex->pprev && (pindex->pprev->nStatus & BLOCK_FAILED_MASK)) {
            pindex->nStatus |= BLOCK_FAILED_CHILD;
            setDirtyBlockIndex.insert(pindex);
        }
        if (pindex->IsValid(BLOCK_VALID_TRANSACTIONS) && (pindex->nChainTx || pindex->pprev == nullptr))
            setBlockIndexCandidates.insert(pindex);
        if (pindex->nStatus & BLOCK_FAILED_MASK && (!pindexBestInvalid || pindex->nChainWork > pindexBestInvalid->nChainWork))
            pindexBestInvalid = pindex;
        if (pindex->pprev)
            pindex->BuildSkip();
        if (pindex->IsValid(BLOCK_VALID_TREE) && (pindexBestHeader == nullptr || CBlockIndexWorkComparator()(pindexBestHeader, pindex)))
            pindexBestHeader = pindex;
    }

    // Load block file info
    pblocktree->ReadLastBlockFile(nLastBlockFile);
    vinfoBlockFile.resize(nLastBlockFile + 1);
    LogPrintf("%s: last block file = %i\n", __func__, nLastBlockFile);
    for (int nFile = 0; nFile <= nLastBlockFile; nFile++) {
        pblocktree->ReadBlockFileInfo(nFile, vinfoBlockFile[nFile]);
    }
    LogPrintf("%s: last block file info: %s\n", __func__, vinfoBlockFile[nLastBlockFile].ToString());
    for (int nFile = nLastBlockFile + 1; true; nFile++) {
        CBlockFileInfo info;
        if (pblocktree->ReadBlockFileInfo(nFile, info)) {
            vinfoBlockFile.push_back(info);
        } else {
            break;
        }
    }

    // Check presence of blk files
    LogPrintf("Checking all blk files are present...\n");
    std::set<int> setBlkDataFiles;
    for (const std::pair<uint256, CBlockIndex*>& item : mapBlockIndex)
    {
        CBlockIndex* pindex = item.second;
        if (pindex->nStatus & BLOCK_HAVE_DATA) {
            setBlkDataFiles.insert(pindex->nFile);
        }
    }
    for (std::set<int>::iterator it = setBlkDataFiles.begin(); it != setBlkDataFiles.end(); it++)
    {
        CDiskBlockPos pos(*it, 0);
        if (CAutoFile(OpenBlockFile(pos, true), SER_DISK, CLIENT_VERSION).IsNull()) {
            return false;
        }
    }

    // Check whether we have ever pruned block & undo files
    pblocktree->ReadFlag("prunedblockfiles", fHavePruned);
    if (fHavePruned)
        LogPrintf("LoadBlockIndexDB(): Block files have previously been pruned\n");

    // Check whether we need to continue reindexing
    bool fReindexing = false;
    pblocktree->ReadReindexing(fReindexing);
    if(fReindexing) fReindex = true;

    // Check whether we have a transaction index
    pblocktree->ReadFlag("txindex", fTxIndex);
    LogPrintf("%s: transaction index %s\n", __func__, fTxIndex ? "enabled" : "disabled");

    pblocktree->ReadFlag("assetindex", fAssetIndex);
    LogPrintf("%s: asset index %s\n", __func__, fAssetIndex ? "enabled" : "disabled");

    // Check whether we have an address index
    pblocktree->ReadFlag("addressindex", fAddressIndex);
    LogPrintf("%s: address index %s\n", __func__, fAddressIndex ? "enabled" : "disabled");

    // Check whether we have a timestamp index
    pblocktree->ReadFlag("timestampindex", fTimestampIndex);
    LogPrintf("%s: timestamp index %s\n", __func__, fTimestampIndex ? "enabled" : "disabled");

    // Check whether we have a spent index
    pblocktree->ReadFlag("spentindex", fSpentIndex);
    LogPrintf("%s: spent index %s\n", __func__, fSpentIndex ? "enabled" : "disabled");

    // Check whether we have a pubkey index
    pblocktree->ReadFlag("pubkeyindex", fPubKeyIndex);
    LogPrintf("%s: pubkey index %s\n", __func__, fPubKeyIndex ? "enabled" : "disabled");

    return true;
}

bool LoadChainTip(const CChainParams& chainparams)
{
    if (chainActive.Tip() && chainActive.Tip()->GetBlockHash() == pcoinsTip->GetBestBlock()) return true;

    if (pcoinsTip->GetBestBlock().IsNull() && mapBlockIndex.size() == 1) {
        // In case we just added the genesis block, connect it now, so
        // that we always have a chainActive.Tip() when we return.
        LogPrintf("%s: Connecting genesis block...\n", __func__);
        CValidationState state;
        if (!ActivateBestChain(state, chainparams)) {
            return false;
        }
    }

    // Load pointer to end of best chain
    BlockMap::iterator it = mapBlockIndex.find(pcoinsTip->GetBestBlock());
    if (it == mapBlockIndex.end())
        return false;
    chainActive.SetTip(it->second);
#ifdef ENABLE_SELDON
    if (!seldon::CheckTip(chainActive.Tip())) return false;
#endif
    SetSignatureOpcodeCandidateHeight(it->second->nHeight + 1);
    SetStrictAuthScriptActiveDefault(chainparams.GetConsensus().IsStrictAuthScriptActive(it->second->nHeight + 1));

    PruneBlockIndexCandidates();

    LogPrintf("Loaded best chain: hashBestChain=%s height=%d date=%s progress=%f\n",
        chainActive.Tip()->GetBlockHash().ToString(), chainActive.Height(),
        DateTimeStrFormat("%Y-%m-%d %H:%M:%S", chainActive.Tip()->GetBlockTime()),
        GuessVerificationProgress(chainparams.TxData(), chainActive.Tip()));
    return true;
}

CVerifyDB::CVerifyDB()
{
    uiInterface.ShowProgress(_("Verifying blocks..."), 0, false);
}

CVerifyDB::~CVerifyDB()
{
    uiInterface.ShowProgress("", 100, false);
}

bool CVerifyDB::VerifyDB(const CChainParams& chainparams, CCoinsView *coinsview, int nCheckLevel, int nCheckDepth, bool startup)
{
    LOCK(cs_main);
    if (chainActive.Tip() == nullptr || chainActive.Tip()->pprev == nullptr)
        return true;

    // Verify blocks in the best chain
    if (nCheckDepth <= 0 || nCheckDepth > chainActive.Height())
        nCheckDepth = chainActive.Height();
    nCheckLevel = std::max(0, std::min(4, nCheckLevel));
    LogPrintf("Verifying last %i blocks at level %i\n", nCheckDepth, nCheckLevel);
    CCoinsViewCache coins(coinsview);
    CBlockIndex* pindexState = chainActive.Tip();
    CBlockIndex* pindexFailure = nullptr;
    int nGoodTransactions = 0;
    CValidationState state;
    int reportDone = 0;

    auto currentActiveAssetCache = GetCurrentAssetCache();
    CAssetsCache assetCache(*currentActiveAssetCache);
    LogPrintf("[0%%]...");
    for (CBlockIndex* pindex = chainActive.Tip(); pindex && pindex->pprev; pindex = pindex->pprev)
    {
        CStrictAuthScriptContext strictAuthScriptContext(chainparams.GetConsensus().IsStrictAuthScriptActive(pindex->nHeight));
        boost::this_thread::interruption_point();
        int percentageDone = std::max(1, std::min(99, (int)(((double)(chainActive.Height() - pindex->nHeight)) / (double)nCheckDepth * (nCheckLevel >= 4 ? 50 : 100))));
        if (reportDone < percentageDone/10) {
            // report every 10% step
            LogPrintf("[%d%%]...", percentageDone);
            reportDone = percentageDone/10;
        }
        uiInterface.ShowProgress(_("Verifying blocks..."), percentageDone, false);
        if (pindex->nHeight < chainActive.Height()-nCheckDepth)
            break;
        if (fPruneMode && !(pindex->nStatus & BLOCK_HAVE_DATA)) {
            // If pruning, only go back as far as we have data.
            LogPrintf("VerifyDB(): block verification stopping at height %d (pruning, no data)\n", pindex->nHeight);
            break;
        }
        CBlock block;
        // check level 0: read from disk
        if (!ReadBlockFromDisk(block, pindex, chainparams.GetConsensus()))
            return error("VerifyDB(): *** ReadBlockFromDisk failed at %d, hash=%s", pindex->nHeight, pindex->GetBlockHash().ToString());
        // check level 1: verify block validity
        const bool fCheckPoW = true;
        const bool fCheckMerkleRoot = true;
        const bool fDBCheck = true;
        if (nCheckLevel >= 1 && !CheckBlock(block, state, chainparams.GetConsensus(), fCheckPoW, fCheckMerkleRoot, fDBCheck)) // fCheckAssetDuplicate set to false, because we don't want to fail because the asset exists in our database, when loading blocks from our asset databse
            return error("%s: *** found bad block at %d, hash=%s (%s)\n", __func__,
                         pindex->nHeight, pindex->GetBlockHash().ToString(), FormatStateMessage(state));
        // check level 2: verify undo validity
        if (nCheckLevel >= 2 && pindex) {
            CBlockUndo undo;
            CDiskBlockPos pos = pindex->GetUndoPos();
            if (!pos.IsNull()) {
                if (!UndoReadFromDisk(undo, pos, pindex->pprev->GetBlockHash()))
                    return error("VerifyDB(): *** found bad undo data at %d, hash=%s\n", pindex->nHeight, pindex->GetBlockHash().ToString());
            }
        }
        // check level 3: check for inconsistencies during memory-only disconnect of tip blocks
        if (nCheckLevel >= 3 && pindex == pindexState && (coins.DynamicMemoryUsage() + pcoinsTip->DynamicMemoryUsage()) <= nCoinCacheUsage) {
            assert(coins.GetBestBlock() == pindex->GetBlockHash());
            DisconnectResult res = DisconnectBlock(block, pindex, coins, &assetCache, true, false);
            if (res == DISCONNECT_LEGACY_AMBIGUOUS) {
                if (!startup)
                    return false;
                // Keep checking older block and undo data at levels 0-2.
                // Level 4 reconnects only the blocks we actually disconnected.
                LogPrintf("VerifyDB(): limiting startup disconnect checks at height %d (missing legacy qualifier history)\n", pindex->nHeight);
                continue;
            }
            if (res == DISCONNECT_FAILED) {
                return error("VerifyDB(): *** irrecoverable inconsistency in block data at %d, hash=%s", pindex->nHeight, pindex->GetBlockHash().ToString());
            }
            pindexState = pindex->pprev;
            if (res == DISCONNECT_UNCLEAN) {
                nGoodTransactions = 0;
                pindexFailure = pindex;
            } else {
                nGoodTransactions += block.vtx.size();
            }
        }
        if (ShutdownRequested())
            return true;
    }
    if (pindexFailure)
        return error("VerifyDB(): *** coin database inconsistencies found (last %i blocks, %i good transactions before that)\n", chainActive.Height() - pindexFailure->nHeight + 1, nGoodTransactions);

    // check level 4: try reconnecting blocks
    if (nCheckLevel >= 4) {
        // Asset checks read the state before a block from passets, as
        // ConnectTip connects each block on an empty cache over passets and
        // flushes it there. Here that state is assetCache, which holds every
        // disconnected block, not the tip: point passets at it and connect
        // the same way.
        CAssetsCache* const pTipAssets = passets;
        passets = &assetCache;
        struct RestoreTipAssets {
            CAssetsCache* const pTip;
            ~RestoreTipAssets() { passets = pTip; }
        } restoreTipAssets{pTipAssets};

        CBlockIndex *pindex = pindexState;
        while (pindex != chainActive.Tip()) {
            boost::this_thread::interruption_point();
            uiInterface.ShowProgress(_("Verifying blocks..."), std::max(1, std::min(99, 100 - (int)(((double)(chainActive.Height() - pindex->nHeight)) / (double)nCheckDepth * 50))), false);
            pindex = chainActive.Next(pindex);
            CBlock block;
            if (!ReadBlockFromDisk(block, pindex, chainparams.GetConsensus()))
                return error("VerifyDB(): *** ReadBlockFromDisk failed at %d, hash=%s", pindex->nHeight, pindex->GetBlockHash().ToString());
            CAssetsCache blockAssets;
            if (!ConnectBlock(block, state, pindex, coins, chainparams, &blockAssets, false, true))
                return error("VerifyDB(): *** found unconnectable block at %d, hash=%s", pindex->nHeight, pindex->GetBlockHash().ToString());
            if (!blockAssets.Flush())
                return error("VerifyDB(): *** failed to apply the assets of block %d, hash=%s", pindex->nHeight, pindex->GetBlockHash().ToString());
        }
    }

    LogPrintf("[DONE].\n");
    LogPrintf("No coin database inconsistencies in last %i blocks (%i transactions)\n", chainActive.Height() - pindexState->nHeight, nGoodTransactions);

    return true;
}

/** Apply the effects of a block on the utxo cache, ignoring that it may already have been applied. */
static bool RollforwardBlock(const CBlockIndex* pindex, CCoinsViewCache& inputs, const CChainParams& params, CAssetsCache* assetsCache = nullptr)
{
    // TODO: merge with ConnectBlock
    CBlock block;
    if (!ReadBlockFromDisk(block, pindex, params.GetConsensus())) {
        return error("ReplayBlock(): ReadBlockFromDisk failed at %d, hash=%s", pindex->nHeight, pindex->GetBlockHash().ToString());
    }

    for (const CTransactionRef& tx : block.vtx) {
        if (!tx->IsCoinBase()) {
            for (const CTxIn &txin : tx->vin) {
                inputs.SpendCoin(txin.prevout, nullptr, assetsCache);
            }
        }
        // Pass check = true as every addition may be an overwrite.
        AddCoins(inputs, *tx, pindex->nHeight, pindex->GetBlockHash(), true, assetsCache);
    }
    return true;
}

bool ReplayBlocks(const CChainParams& params, CCoinsView* view)
{
    LOCK(cs_main);

    CCoinsViewCache cache(view);

    std::vector<uint256> hashHeads = view->GetHeadBlocks();
    if (hashHeads.empty()) return true; // We're already in a consistent state.
    if (hashHeads.size() != 2) return error("ReplayBlocks(): unknown inconsistent state");

    // Only the coins are replayed here. The asset state is written after the
    // coins, so an interrupted coins flush leaves it at the old tip, and
    // RecoverAssetStateDatabases brings it to the new one from its own best
    // block records. A database written by a version without that record is
    // marked as being at the old tip, which is where such a flush left it.
    if (!hashHeads[1].IsNull()) {
        uint256 hashAssetState;
        if (passetsdb && !passetsdb->ReadBestBlock(hashAssetState) && !passetsdb->WriteBestBlock(hashHeads[1]))
            return error("ReplayBlocks(): failed to write to the asset database");
        if (prestricteddb && !prestricteddb->ReadBestBlock(hashAssetState) && !prestricteddb->WriteBestBlock(hashHeads[1]))
            return error("ReplayBlocks(): failed to write to the restricted asset database");
    }

    uiInterface.ShowProgress(_("Replaying blocks..."), 0, false);
    LogPrintf("Replaying blocks\n");

    const CBlockIndex* pindexOld = nullptr;  // Old tip during the interrupted flush.
    const CBlockIndex* pindexNew;            // New tip during the interrupted flush.
    const CBlockIndex* pindexFork = nullptr; // Latest block common to both the old and the new tip.

    if (mapBlockIndex.count(hashHeads[0]) == 0) {
        return error("ReplayBlocks(): reorganization to unknown block requested");
    }
    pindexNew = mapBlockIndex[hashHeads[0]];

    if (!hashHeads[1].IsNull()) { // The old tip is allowed to be 0, indicating it's the first flush.
        if (mapBlockIndex.count(hashHeads[1]) == 0) {
            return error("ReplayBlocks(): reorganization from unknown block requested");
        }
        pindexOld = mapBlockIndex[hashHeads[1]];
        pindexFork = LastCommonAncestor(pindexOld, pindexNew);
        assert(pindexFork != nullptr);
    }

    // Rollback along the old branch.
    while (pindexOld != pindexFork) {
        if (pindexOld->nHeight > 0) { // Never disconnect the genesis block.
            CBlock block;
            if (!ReadBlockFromDisk(block, pindexOld, params.GetConsensus())) {
                return error("RollbackBlock(): ReadBlockFromDisk() failed at %d, hash=%s", pindexOld->nHeight, pindexOld->GetBlockHash().ToString());
            }
            LogPrintf("Rolling back %s (%i)\n", pindexOld->GetBlockHash().ToString(), pindexOld->nHeight);
            // The asset changes of the disconnection are dropped with this cache
            CAssetsCache assetsCacheDiscarded;
            // Coin replay discards asset changes. Restricted state is recovered separately.
            assetsCacheDiscarded.nStateDatabases = ASSET_STATE_DB_ASSETS;
            DisconnectResult res = DisconnectBlock(block, pindexOld, cache, &assetsCacheDiscarded);
            if (res != DISCONNECT_OK && res != DISCONNECT_UNCLEAN) {
                return error("RollbackBlock(): DisconnectBlock failed at %d, hash=%s", pindexOld->nHeight, pindexOld->GetBlockHash().ToString());
            }
            // If DISCONNECT_UNCLEAN is returned, it means a non-existing UTXO was deleted, or an existing UTXO was
            // overwritten. It corresponds to cases where the block-to-be-disconnect never had all its operations
            // applied to the UTXO set. However, as both writing a UTXO and deleting a UTXO are idempotent operations,
            // the result is still a version of the UTXO set with the effects of that block undone.
        }
        pindexOld = pindexOld->pprev;
    }

    // Roll forward from the forking point to the new tip.
    int nForkHeight = pindexFork ? pindexFork->nHeight : 0;
    for (int nHeight = nForkHeight + 1; nHeight <= pindexNew->nHeight; ++nHeight) {
        const CBlockIndex* pindex = pindexNew->GetAncestor(nHeight);
        LogPrintf("Rolling forward %s (%i)\n", pindex->GetBlockHash().ToString(), nHeight);
        if (!RollforwardBlock(pindex, cache, params)) return false;
    }

    cache.SetBestBlock(pindexNew->GetBlockHash());
    cache.Flush();
    uiInterface.ShowProgress("", 100, false);
    return true;
}

void AssetFlushCrashPoint(int nPoint)
{
    static const int nCrashPoint = gArgs.GetArg("-assetflushcrashpoint", 0);
    if (nCrashPoint == 0 || nCrashPoint != nPoint || !GetParams().MineBlocksOnDemand())
        return;
    // Points 1 and 2 belong to a flush of the chain state at a given height
    const int nCrashHeight = gArgs.GetArg("-assetflushcrashheight", -1);
    if (nPoint <= 2 && nCrashHeight >= 0 && chainActive.Height() != nCrashHeight)
        return;
    LogPrintf("Simulating a crash at asset flush point %d. Goodbye.\n", nPoint);
    _Exit(0);
}

namespace {

const char* AssetStateDatabaseName(unsigned int nDatabase)
{
    return nDatabase == ASSET_STATE_DB_ASSETS ? "assets" : "restricted assets";
}

bool ReadAssetStateBestBlock(unsigned int nDatabase, uint256& hashBlock)
{
    return nDatabase == ASSET_STATE_DB_ASSETS ? passetsdb->ReadBestBlock(hashBlock) : prestricteddb->ReadBestBlock(hashBlock);
}

/**
 * The asset state of a block is applied under two deployments that latch on
 * the tip: AreAssetsDeployed() and IsRip5Active(). These tell, as they did
 * while the child of `pindex` was connected, whether each one was active.
 */
bool AssetsWereDeployedAfter(const CBlockIndex* pindex, const CChainParams& params)
{
    const Consensus::Params& consensus = params.GetConsensus();
    if (consensus.nAssetsActiveFromGenesis)
        return true;
    if (consensus.nAssetRip5ActivationByHeightEnabled && params.GetAssetActivationHeight() > 0 &&
        pindex->nHeight >= params.GetAssetActivationHeight())
        return true;
    return VersionBitsState(pindex, consensus, Consensus::DEPLOYMENT_ASSETS, versionbitscache) == THRESHOLD_ACTIVE;
}

bool Rip5WasActiveAfter(const CBlockIndex* pindex, const CChainParams& params)
{
    const Consensus::Params& consensus = params.GetConsensus();
    if (consensus.nAssetsActiveFromGenesis)
        return true;
    if (consensus.nAssetRip5ActivationByHeightEnabled && params.MessagingActivationBlock() > 0 &&
        pindex->nHeight >= (int)params.MessagingActivationBlock())
        return true;
    return VersionBitsState(pindex, consensus, Consensus::DEPLOYMENT_MSG_REST_ASSETS, versionbitscache) == THRESHOLD_ACTIVE;
}

/**
 * How the asset state of `pindex` can be taken to another block:
 *  - before assets were deployed a block has no asset state at all;
 *  - with both deployments active it is applied as when it was connected;
 *  - in between, the rules depend on which of them had latched, and the
 *    block cannot be applied again reliably.
 */
enum class AssetStateStep { NONE, APPLY, UNSUPPORTED };

AssetStateStep AssetStateStepFor(const CBlockIndex* pindex, const CChainParams& params)
{
    if (!pindex->pprev || !AssetsWereDeployedAfter(pindex->pprev, params))
        return AssetStateStep::NONE;
    return Rip5WasActiveAfter(pindex->pprev, params) ? AssetStateStep::APPLY : AssetStateStep::UNSUPPORTED;
}

/** Record that the selected databases are at `hashBlock`, with no change to their state. */
bool WriteAssetStateBestBlock(unsigned int nDatabases, const uint256& hashBlock)
{
    if ((nDatabases & ASSET_STATE_DB_ASSETS) && !passetsdb->WriteBestBlock(hashBlock))
        return false;
    if ((nDatabases & ASSET_STATE_DB_RESTRICTED) && !prestricteddb->WriteBestBlock(hashBlock))
        return false;
    return true;
}

/** Wait until every write to the selected databases has reached the disk. */
bool SyncAssetStateDatabases(unsigned int nDatabases)
{
    if ((nDatabases & ASSET_STATE_DB_ASSETS) && !passetsdb->Sync())
        return false;
    if ((nDatabases & ASSET_STATE_DB_RESTRICTED) && !prestricteddb->Sync())
        return false;
    return true;
}

bool HaveBlockAndUndo(const CBlockIndex* pindex)
{
    return (pindex->nStatus & BLOCK_HAVE_DATA) && (pindex->nStatus & BLOCK_HAVE_UNDO) && !pindex->GetUndoPos().IsNull();
}

/**
 * Write the changes `cache` holds for one database, as the state of
 * `hashBlock`. The cache was restricted to that database (nStateDatabases), so
 * every change was computed from the state that database is at, whichever
 * block the other one holds.
 */
bool CommitAssetStateStep(CAssetsCache& cache, unsigned int nDatabase, const uint256& hashBlock)
{
    if (!cache.Flush())
        return false;
    // One batch per block, not waited for: the database keeps the writes in
    // order, so whatever part of them survives an interruption ends at a
    // complete block. RecoverAssetStateDatabases syncs once at the end.
    return passets->DumpCacheToDatabase(hashBlock, nDatabase, /*fSync=*/false);
}

/** Undo the asset state of one block in the selected databases, which are left at its parent. */
bool AssetStateStepBack(const CBlockIndex* pindex, unsigned int nDatabase, const CChainParams& params, std::string& strError)
{
    const AssetStateStep step = AssetStateStepFor(pindex, params);
    if (step == AssetStateStep::UNSUPPORTED) {
        strError = strprintf("block %s (height %d) was connected while assets were activating", pindex->GetBlockHash().ToString(), pindex->nHeight);
        return false;
    }
    if (step == AssetStateStep::NONE) {
        if (!pindex->pprev || !WriteAssetStateBestBlock(nDatabase, pindex->pprev->GetBlockHash())) {
            strError = "failed to write the asset state";
            return false;
        }
        return true;
    }

    CBlock block;
    if (!HaveBlockAndUndo(pindex) || !ReadBlockFromDisk(block, pindex, params.GetConsensus())) {
        strError = strprintf("block %s (height %d) is not available", pindex->GetBlockHash().ToString(), pindex->nHeight);
        return false;
    }

    // The coins database is not touched: the block is undone on a scratch
    // view that holds its outputs. Its inputs come from the undo data.
    CCoinsView viewEmpty;
    CCoinsViewCache viewScratch(&viewEmpty);
    {
        CStrictAuthScriptContext strictAuthScriptContext(params.GetConsensus().IsStrictAuthScriptActive(pindex->nHeight));
        for (const CTransactionRef& tx : block.vtx)
            AddCoins(viewScratch, *tx, pindex->nHeight, pindex->GetBlockHash(), true);
    }

    CAssetsCache cache;
    cache.nStateDatabases = nDatabase;
    const auto result = DisconnectBlock(block, pindex, viewScratch, &cache, /*ignoreAddressIndex=*/true, /*databaseMessaging=*/false);
    if (result != DISCONNECT_OK && result != DISCONNECT_UNCLEAN) {
        strError = strprintf("failed to undo block %s (height %d)", pindex->GetBlockHash().ToString(), pindex->nHeight);
        return false;
    }
    if (!CommitAssetStateStep(cache, nDatabase, pindex->pprev->GetBlockHash())) {
        strError = "failed to write the asset state";
        return false;
    }
    return true;
}

/** Apply the asset state of one block to the selected databases, which must be at its parent. */
bool AssetStateStepForward(const CBlockIndex* pindex, unsigned int nDatabase, const CChainParams& params, std::string& strError)
{
    const AssetStateStep step = AssetStateStepFor(pindex, params);
    if (step == AssetStateStep::UNSUPPORTED) {
        strError = strprintf("block %s (height %d) was connected while assets were activating", pindex->GetBlockHash().ToString(), pindex->nHeight);
        return false;
    }
    if (step == AssetStateStep::NONE) {
        if (!WriteAssetStateBestBlock(nDatabase, pindex->GetBlockHash())) {
            strError = "failed to write the asset state";
            return false;
        }
        return true;
    }

    CBlock block;
    CBlockUndo blockUndo;
    if (!HaveBlockAndUndo(pindex) || !ReadBlockFromDisk(block, pindex, params.GetConsensus()) ||
        !UndoReadFromDisk(blockUndo, pindex->GetUndoPos(), pindex->pprev->GetBlockHash())) {
        strError = strprintf("block %s (height %d) is not available", pindex->GetBlockHash().ToString(), pindex->nHeight);
        return false;
    }
    if (blockUndo.vtxundo.size() + 1 != block.vtx.size()) {
        strError = strprintf("undo data of block %s (height %d) does not match the block", pindex->GetBlockHash().ToString(), pindex->nHeight);
        return false;
    }

    // The coins database already holds the block. Its effects on the asset
    // state are applied again on a scratch view, with the coins it spent
    // taken from its undo data.
    CStrictAuthScriptContext strictAuthScriptContext(params.GetConsensus().IsStrictAuthScriptActive(pindex->nHeight));
    CCoinsView viewEmpty;
    CCoinsViewCache viewScratch(&viewEmpty);
    CAssetsCache cache;
    cache.nStateDatabases = nDatabase;
    for (size_t i = 0; i < block.vtx.size(); i++) {
        const CTransaction& tx = *block.vtx[i];
        if (!tx.IsCoinBase()) {
            const CTxUndo& txundo = blockUndo.vtxundo[i - 1];
            if (txundo.vprevout.size() != tx.vin.size()) {
                strError = strprintf("undo data of block %s (height %d) does not match the block", pindex->GetBlockHash().ToString(), pindex->nHeight);
                return false;
            }
            for (size_t j = 0; j < tx.vin.size(); j++) {
                viewScratch.AddCoin(tx.vin[j].prevout, Coin(txundo.vprevout[j]), true);
                if (!viewScratch.SpendCoin(tx.vin[j].prevout, nullptr, &cache)) {
                    strError = strprintf("failed to apply block %s (height %d)", pindex->GetBlockHash().ToString(), pindex->nHeight);
                    return false;
                }
            }
        }
        // A reissue that changes units, IPFS or verifier fills this entry. The
        // block's asset undo data was stored when it was first connected, from
        // the state before it, and is not written again.
        std::pair<std::string, CBlockAssetUndo> undoAssetDataDiscarded;
        AddCoins(viewScratch, tx, pindex->nHeight, pindex->GetBlockHash(), true, &cache, &undoAssetDataDiscarded);
    }
    if (!CommitAssetStateStep(cache, nDatabase, pindex->GetBlockHash())) {
        strError = "failed to write the asset state";
        return false;
    }
    return true;
}

} // namespace

bool AssetStateDatabasesHoldState()
{
    uint256 hashState;
    return (passetsdb && passetsdb->ReadBestBlock(hashState)) || (prestricteddb && prestricteddb->ReadBestBlock(hashState));
}

namespace {

/**
 * Take the selected databases, all of them at `pindexState`, to `pindexTip`:
 * back to the common ancestor and forward from it. Several databases at the
 * same block go together, reading each block once.
 */
bool BringAssetStateTo(unsigned int nDatabases, const CBlockIndex* pindexState, const CBlockIndex* pindexTip,
                       const CChainParams& params, std::string& strError)
{
    const CBlockIndex* pindexFork = LastCommonAncestor(pindexState, pindexTip);
    if (!pindexFork) {
        strError = "its block does not belong to this chain";
        return false;
    }
    for (const unsigned int nDatabase : {ASSET_STATE_DB_ASSETS, ASSET_STATE_DB_RESTRICTED}) {
        if (nDatabases & nDatabase)
            LogPrintf("The %s database is at block %s (height %d) and the chain state at block %s (height %d): bringing it to the chain state\n",
                      AssetStateDatabaseName(nDatabase), pindexState->GetBlockHash().ToString(), pindexState->nHeight,
                      pindexTip->GetBlockHash().ToString(), pindexTip->nHeight);
    }
    uiInterface.InitMessage(_("Recovering the asset state..."));

    // Each step commits the state of one block together with its record,
    // so an interruption resumes from the last block that was completed.
    for (const CBlockIndex* pindex = pindexState; pindex != pindexFork; pindex = pindex->pprev) {
        if (!AssetStateStepBack(pindex, nDatabases, params, strError))
            return false;
        AssetFlushCrashPoint(3);
    }
    for (int nHeight = pindexFork->nHeight + 1; nHeight <= pindexTip->nHeight; ++nHeight) {
        if (!AssetStateStepForward(pindexTip->GetAncestor(nHeight), nDatabases, params, strError))
            return false;
        AssetFlushCrashPoint(3);
    }
    if (!SyncAssetStateDatabases(nDatabases)) {
        strError = "failed to write the asset state";
        return false;
    }
    for (const unsigned int nDatabase : {ASSET_STATE_DB_ASSETS, ASSET_STATE_DB_RESTRICTED}) {
        if (nDatabases & nDatabase)
            LogPrintf("The %s database is at the chain state again\n", AssetStateDatabaseName(nDatabase));
    }
    return true;
}

} // namespace

bool RecoverAssetStateDatabases(const CChainParams& params, std::string& strError)
{
    LOCK(cs_main);
    if (!passetsdb || !prestricteddb || !passets) {
        g_fAssetStateRecoveryPending = false;
        return true;
    }

    // Null while the coins database is empty (new or being rebuilt)
    const CBlockIndex* pindexTip = pcoinsTip && !pcoinsTip->GetBestBlock().IsNull() ? chainActive.Tip() : nullptr;

    // The block each database is at, for the ones that are not at the tip
    std::map<unsigned int, const CBlockIndex*> mapBehind;
    for (const unsigned int nDatabase : {ASSET_STATE_DB_ASSETS, ASSET_STATE_DB_RESTRICTED}) {
        const char* name = AssetStateDatabaseName(nDatabase);
        uint256 hashState;
        if (!ReadAssetStateBestBlock(nDatabase, hashState)) {
            // Empty, or written by a version that did not record the block. Its
            // position cannot be told: it is taken to be at the chain state,
            // which is what those versions assumed.
            if (pindexTip) {
                if (!WriteAssetStateBestBlock(nDatabase, pindexTip->GetBlockHash()) || !SyncAssetStateDatabases(nDatabase)) {
                    strError = strprintf("Failed to write to the %s database", name);
                    return false;
                }
                LogPrintf("The %s database records no block: taken to be at the chain state, block %s (height %d)\n",
                          name, pindexTip->GetBlockHash().ToString(), pindexTip->nHeight);
            }
            continue;
        }
        if (pindexTip && hashState == pindexTip->GetBlockHash())
            continue;

        BlockMap::const_iterator it = mapBlockIndex.find(hashState);
        if (!pindexTip || it == mapBlockIndex.end()) {
            strError = strprintf("The %s database does not match the chain state and cannot be brought to it (its block is not in the block index)", name);
            return false;
        }
        mapBehind[nDatabase] = it->second;
    }

    // Databases at the same block go together; otherwise one at a time, each
    // from its own block.
    std::vector<std::pair<unsigned int, const CBlockIndex*>> vPasses;
    if (mapBehind.size() == 2 && mapBehind[ASSET_STATE_DB_ASSETS] == mapBehind[ASSET_STATE_DB_RESTRICTED]) {
        vPasses.emplace_back(ASSET_STATE_DB_ALL, mapBehind[ASSET_STATE_DB_ASSETS]);
    } else {
        for (const auto& behind : mapBehind)
            vPasses.emplace_back(behind.first, behind.second);
    }
    for (const auto& pass : vPasses) {
        std::string strPassError;
        if (!BringAssetStateTo(pass.first, pass.second, pindexTip, params, strPassError)) {
            strError = strprintf("The %s database does not match the chain state and cannot be brought to it (%s)",
                                 pass.first == ASSET_STATE_DB_ALL ? "asset" : AssetStateDatabaseName(pass.first), strPassError);
            return false;
        }
    }

    if (!vPasses.empty()) {
        // Nothing of the steps stays in memory: the databases hold the state
        passets->ClearDirtyCache();
        for (auto* cache : {passetsQualifierCache, passetsRestrictionCache, passetsSelfRestrictionCache,
                            passetsGlobalRestrictionCache, passetsDepinTransferStateCache})
            if (cache) cache->Clear();
        if (passetsCache) passetsCache->Clear();
        if (passetsVerifierCache) passetsVerifierCache->Clear();
    }
    g_fAssetStateRecoveryPending = false;
    return true;
}

bool RewindBlockIndex(const CChainParams& params)
{
    LOCK(cs_main);

    // Note that during -reindex-chainstate we are called with an empty chainActive!

    int nHeight = 1;
    while (nHeight <= chainActive.Height()) {
        if (IsWitnessEnabled(chainActive[nHeight - 1], params.GetConsensus()) && !(chainActive[nHeight]->nStatus & BLOCK_OPT_WITNESS)) {
            break;
        }
        nHeight++;
    }

    // nHeight is now the height of the first insufficiently-validated block, or tipheight + 1
    CValidationState state;
    CBlockIndex* pindex = chainActive.Tip();
    while (chainActive.Height() >= nHeight) {
        if (fPruneMode && !(chainActive.Tip()->nStatus & BLOCK_HAVE_DATA)) {
            // If pruning, don't try rewinding past the HAVE_DATA point;
            // since older blocks can't be served anyway, there's
            // no need to walk further, and trying to DisconnectTip()
            // will fail (and require a needless reindex/redownload
            // of the blockchain).
            break;
        }
        if (!DisconnectTip(state, params, nullptr)) {
            return error("RewindBlockIndex: unable to disconnect block at height %i", pindex->nHeight);
        }
        // Occasionally flush state to disk.
        if (!FlushStateToDisk(params, state, FLUSH_STATE_PERIODIC))
            return false;
    }

    // Reduce validity flag and have-data flags.
    // We do this after actual disconnecting, otherwise we'll end up writing the lack of data
    // to disk before writing the chainstate, resulting in a failure to continue if interrupted.
    for (BlockMap::iterator it = mapBlockIndex.begin(); it != mapBlockIndex.end(); it++) {
        CBlockIndex* pindexIter = it->second;

        // Note: If we encounter an insufficiently validated block that
        // is on chainActive, it must be because we are a pruning node, and
        // this block or some successor doesn't HAVE_DATA, so we were unable to
        // rewind all the way.  Blocks remaining on chainActive at this point
        // must not have their validity reduced.
        if (IsWitnessEnabled(pindexIter->pprev, params.GetConsensus()) && !(pindexIter->nStatus & BLOCK_OPT_WITNESS) && !chainActive.Contains(pindexIter)) {
            // Reduce validity
            pindexIter->nStatus = std::min<unsigned int>(pindexIter->nStatus & BLOCK_VALID_MASK, BLOCK_VALID_TREE) | (pindexIter->nStatus & ~BLOCK_VALID_MASK);
            // Remove have-data flags.
            pindexIter->nStatus &= ~(BLOCK_HAVE_DATA | BLOCK_HAVE_UNDO);
            // Remove storage location.
            pindexIter->nFile = 0;
            pindexIter->nDataPos = 0;
            pindexIter->nUndoPos = 0;
            // Remove various other things
            pindexIter->nTx = 0;
            pindexIter->nChainTx = 0;
            pindexIter->nSequenceId = 0;
            // Make sure it gets written.
            setDirtyBlockIndex.insert(pindexIter);
            // Update indexes
            setBlockIndexCandidates.erase(pindexIter);
            std::pair<std::multimap<CBlockIndex*, CBlockIndex*>::iterator, std::multimap<CBlockIndex*, CBlockIndex*>::iterator> ret = mapBlocksUnlinked.equal_range(pindexIter->pprev);
            while (ret.first != ret.second) {
                if (ret.first->second == pindexIter) {
                    mapBlocksUnlinked.erase(ret.first++);
                } else {
                    ++ret.first;
                }
            }
        } else if (pindexIter->IsValid(BLOCK_VALID_TRANSACTIONS) && pindexIter->nChainTx) {
            setBlockIndexCandidates.insert(pindexIter);
        }
    }

    if (chainActive.Tip() != nullptr) {
        // We can't prune block index candidates based on our tip if we have
        // no tip due to chainActive being empty!
        PruneBlockIndexCandidates();

        CheckBlockIndex(params.GetConsensus());

        // FlushStateToDisk can possibly read chainActive. Be conservative
        // and skip it here, we're about to -reindex-chainstate anyway, so
        // it'll get called a bunch real soon.
        if (!FlushStateToDisk(params, state, FLUSH_STATE_ALWAYS)) {
            return false;
        }
    }

    return true;
}

bool CheckNoRbfChainstate(const CChainParams& params, std::string& strError)
{
    const int nRuleHeight = params.GetConsensus().nNoRbfHeight;
    // Every block of the active chain at or above nCheckedFrom went through
    // the rule. Older builds never applied it and wrote no flag.
    int nCheckedFrom = std::numeric_limits<int>::max();
    const bool fHaveFlag = pblocktree->ReadIntFlag(NO_RBF_HEIGHT_FLAG, nCheckedFrom);

    if (nRuleHeight < nCheckedFrom) {
        LOCK(cs_main);
        const int nLast = std::min(nCheckedFrom - 1, chainActive.Height());
        if (nRuleHeight <= nLast) {
            LogPrintf("Checking blocks %d to %d against the no-RBF sequence rule\n", nRuleHeight, nLast);
            uiInterface.InitMessage(_("Checking blocks against the no-RBF sequence rule..."));
        }
        for (int nHeight = nRuleHeight; nHeight <= nLast; nHeight++) {
            const CBlockIndex* pindex = chainActive[nHeight];
            CBlock block;
            if (!(pindex->nStatus & BLOCK_HAVE_DATA) || !ReadBlockFromDisk(block, pindex, params.GetConsensus())) {
                strError = strprintf(_("Block %s at height %d cannot be checked against the no-RBF sequence rule because its data is missing. Rebuild the database using -reindex."),
                                     pindex->GetBlockHash().ToString(), nHeight);
                return false;
            }
            for (const auto& tx : block.vtx) {
                CValidationState state;
                if (!Consensus::CheckNoRbfSequences(*tx, state)) {
                    strError = strprintf(_("Block %s at height %d breaks the no-RBF sequence rule (%s). Rebuild the database using %s."),
                                         pindex->GetBlockHash().ToString(), nHeight, FormatStateMessage(state),
                                         fPruneMode ? "-reindex" : "-reindex-chainstate");
                    return false;
                }
            }
        }
    }

    if ((!fHaveFlag || nCheckedFrom != nRuleHeight) && !pblocktree->WriteIntFlag(NO_RBF_HEIGHT_FLAG, nRuleHeight)) {
        strError = _("Error writing the no-RBF sequence rule flag");
        return false;
    }
    return true;
}

// May NOT be used after any connections are up as much
// of the peer-processing logic assumes a consistent
// block index state
void UnloadBlockIndex()
{
    LOCK(cs_main);
    pendingPoWFailures.clear();
    setBlockIndexCandidates.clear();
    chainActive.SetTip(nullptr);
#ifdef ENABLE_SELDON
    seldon::Verified() = seldon::VerifiedIndex{};
    seldon::PendingRecheck() = seldon::RecheckSchedule{};
#endif
    pindexBestInvalid = nullptr;
    pindexBestHeader = nullptr;
    mempool.clear();
    mapBlocksUnlinked.clear();
    vinfoBlockFile.clear();
    nLastBlockFile = 0;
    nBlockSequenceId = 1;
    setDirtyBlockIndex.clear();
    g_failed_blocks.clear();
    setDirtyFileInfo.clear();
    versionbitscache.Clear();
    for (int b = 0; b < VERSIONBITS_NUM_BITS; b++) {
        warningcache[b].clear();
    }
    // The sticky activation flags cache VersionBits/height state derived from
    // the chain being unloaded; reset them so a fresh chain (tests, reindex)
    // re-evaluates them instead of inheriting the previous chain's answer.
    fAssetsIsActive = false;
    fRip5IsActive = false;
    fTransferScriptIsActive = false;
    fEnforcedValuesIsActive = false;
    fCheckCoinbaseAssetsIsActive = false;

    for (BlockMap::value_type& entry : mapBlockIndex) {
        delete entry.second;
    }
    mapBlockIndex.clear();
    fHavePruned = false;
    // The databases are about to be reopened or rebuilt: a block they matched
    // before says nothing about them now.
    hashFlushedBestBlock.SetNull();
}

bool LoadBlockIndex(const CChainParams& chainparams, std::string* powError)
{
    LOCK(cs_main);
    if (powError) powError->clear();
    // Load block index from databases
    bool needs_init = fReindex;
    if (!fReindex) {
        bool ret = LoadBlockIndexDB(chainparams);
        if (!ret) return false;
        CValidationState powState;
        if (!RevalidateBlockIndexPoW(chainparams, powState)) {
            if (powError) *powError = powState.GetRejectReason();
            return false;
        }
        needs_init = mapBlockIndex.empty();
    }

    if (needs_init) {
        // Everything here is for *new* reindex/DBs. Thus, though
        // LoadBlockIndexDB may have set fReindex if we shut down
        // mid-reindex previously, we don't check fReindex and
        // instead only check it prior to LoadBlockIndexDB to set
        // needs_init.

        LogPrintf("Initializing databases...\n");

        // Use the provided setting for -txindex in the new database
        fTxIndex = gArgs.GetBoolArg("-txindex", DEFAULT_TXINDEX);
        pblocktree->WriteFlag("txindex", fTxIndex);
        LogPrintf("%s: transaction index %s\n", __func__, fTxIndex ? "enabled" : "disabled");

        // Use the provided setting for -assetindex in the new database
        fAssetIndex = gArgs.GetBoolArg("-assetindex", DEFAULT_ASSETINDEX);
        pblocktree->WriteFlag("assetindex", fAssetIndex);
        LogPrintf("%s: asset index %s\n", __func__, fAssetIndex ? "enabled" : "disabled");

        // Use the provided setting for -addressindex in the new database
        fAddressIndex = gArgs.GetBoolArg("-addressindex", DEFAULT_ADDRESSINDEX);
        pblocktree->WriteFlag("addressindex", fAddressIndex);
        LogPrintf("%s: address index %s\n", __func__, fAddressIndex ? "enabled" : "disabled");

        // Use the provided setting for -timestampindex in the new database
        fTimestampIndex = gArgs.GetBoolArg("-timestampindex", DEFAULT_TIMESTAMPINDEX);
        pblocktree->WriteFlag("timestampindex", fTimestampIndex);
        LogPrintf("%s: timestamp index %s\n", __func__, fTimestampIndex ? "enabled" : "disabled");

        // Use the provided setting for -spentindex in the new database
        fSpentIndex = gArgs.GetBoolArg("-spentindex", DEFAULT_SPENTINDEX);
        pblocktree->WriteFlag("spentindex", fSpentIndex);
        LogPrintf("%s: spent index %s\n", __func__, fSpentIndex ? "enabled" : "disabled");

        // Use the provided setting for -pubkeyindex in the new database
        fPubKeyIndex = gArgs.GetBoolArg("-pubkeyindex", DEFAULT_PUBKEYINDEX);
        pblocktree->WriteFlag("pubkeyindex", fPubKeyIndex);
        LogPrintf("%s: pubkey index %s\n", __func__, fPubKeyIndex ? "enabled" : "disabled");

        if (!pblocktree->WriteDestinationIndexSchema(chainparams.GetConsensus().nStrictAuthScriptHeight))
            return error("%s: failed to initialize destination index schema", __func__);
        LogPrintf("%s: destination index schema version %d\n", __func__, DESTINATION_INDEX_SCHEMA_VERSION);

        // Every block connected into this new index writes its DEPIN restriction undo record
        pblocktree->WriteIntFlag(DEPIN_RESTRICTION_UNDO_SCHEMA_FLAG, DEPIN_RESTRICTION_UNDO_SCHEMA_VERSION);

    }
    return true;
}

bool LoadGenesisBlock(const CChainParams& chainparams)
{
    LOCK(cs_main);

    // Check whether we're already initialized by checking for genesis in
    // mapBlockIndex. Note that we can't use chainActive here, since it is
    // set based on the coins db, not the block index db, which is the only
    // thing loaded at this point.
    if (mapBlockIndex.count(chainparams.GenesisBlock().GetHash()))
        return true;

    try {
        CBlock &block = const_cast<CBlock&>(chainparams.GenesisBlock());
        // Start new block file
        unsigned int nBlockSize = ::GetSerializeSize(block, SER_DISK, CLIENT_VERSION);
        CDiskBlockPos blockPos;
        CValidationState state;
        if (!FindBlockPos(state, blockPos, nBlockSize+8, 0, block.GetBlockTime()))
            return error("%s: FindBlockPos failed", __func__);
        if (!WriteBlockToDisk(block, blockPos, chainparams.MessageStart()))
            return error("%s: writing genesis block to disk failed", __func__);
        CBlockIndex *pindex = AddToBlockIndex(block);
        if (!ReceivedBlockTransactions(block, state, pindex, blockPos, chainparams.GetConsensus()))
            return error("%s: genesis block not accepted", __func__);
    } catch (const std::runtime_error& e) {
        return error("%s: failed to write genesis block: %s", __func__, e.what());
    }

    return true;
}

bool LoadExternalBlockFile(const CChainParams& chainparams, FILE* fileIn, CDiskBlockPos *dbp)
{
    // Map of disk positions for blocks with unknown parent (only used for reindex)
    static std::multimap<uint256, CDiskBlockPos> mapBlocksUnknownParent;
    int64_t nStart = GetTimeMillis();

    int nLoaded = 0;
    try {
        // This takes over fileIn and calls fclose() on it in the CBufferedFile destructor
        CBufferedFile blkdat(fileIn, 2*GetMaxBlockSerializedSize(), GetMaxBlockSerializedSize()+8, SER_DISK, CLIENT_VERSION);
        uint64_t nRewind = blkdat.GetPos();
        while (!blkdat.eof()) {
            boost::this_thread::interruption_point();

            blkdat.SetPos(nRewind);
            nRewind++; // start one byte further next time, in case of failure
            blkdat.SetLimit(); // remove former limit
            unsigned int nSize = 0;
            try {
                // locate a header
                unsigned char buf[CMessageHeader::MESSAGE_START_SIZE];
                blkdat.FindByte(chainparams.MessageStart()[0]);
                nRewind = blkdat.GetPos()+1;
                blkdat >> FLATDATA(buf);
                if (memcmp(buf, chainparams.MessageStart(), CMessageHeader::MESSAGE_START_SIZE))
                    continue;
                // read size
                blkdat >> nSize;
                if (nSize < 80 || nSize > GetMaxBlockSerializedSize())
                    continue;
            } catch (const std::exception&) {
                // no valid block header found; don't complain
                break;
            }
            try {
                // read block
                uint64_t nBlockPos = blkdat.GetPos();
                if (dbp)
                    dbp->nPos = nBlockPos;
                blkdat.SetLimit(nBlockPos + nSize);
                blkdat.SetPos(nBlockPos);
                std::shared_ptr<CBlock> pblock = std::make_shared<CBlock>();
                CBlock& block = *pblock;
                blkdat >> block;
                nRewind = blkdat.GetPos();

                // detect out of order blocks, and store them for later
                uint256 hash = block.GetHash();
                {
                    LOCK(cs_main);
                    if (hash != chainparams.GetConsensus().hashGenesisBlock && mapBlockIndex.find(block.hashPrevBlock) == mapBlockIndex.end()) {
                        LogPrint(BCLog::REINDEX, "%s: Out of order block %s, parent %s not known\n", __func__, hash.ToString(),
                                block.hashPrevBlock.ToString());
                        if (dbp)
                            mapBlocksUnknownParent.insert(std::make_pair(block.hashPrevBlock, *dbp));
                        continue;
                    }

                    // process in case the block isn't known yet
                    const auto known = mapBlockIndex.find(hash);
                    if (known == mapBlockIndex.end() || (known->second->nStatus & BLOCK_HAVE_DATA) == 0) {
                        CValidationState state;
                        if (AcceptBlock(pblock, state, chainparams, nullptr, true, dbp, nullptr, true)) {
                            nLoaded++;
                        }
                        if (state.IsError()) {
                            break;
                        }
                    } else if (hash != chainparams.GetConsensus().hashGenesisBlock && known->second->nHeight % 1000 == 0) {
                        LogPrint(BCLog::REINDEX, "Block Import: already had block %s at height %d\n", hash.ToString(), known->second->nHeight);
                    }
                }

                // Activate the genesis block so normal node progress can continue
                if (hash == chainparams.GetConsensus().hashGenesisBlock) {
                    CValidationState state;
                    if (!ActivateBestChain(state, chainparams)) {
                        break;
                    }
                }

                NotifyHeaderTip();

                // Recursively process earlier encountered successors of this block
                std::deque<uint256> queue;
                queue.push_back(hash);
                while (!queue.empty()) {
                    uint256 head = queue.front();
                    queue.pop_front();
                    std::pair<std::multimap<uint256, CDiskBlockPos>::iterator, std::multimap<uint256, CDiskBlockPos>::iterator> range = mapBlocksUnknownParent.equal_range(head);
                    while (range.first != range.second) {
                        std::multimap<uint256, CDiskBlockPos>::iterator it = range.first;
                        std::shared_ptr<CBlock> pblockrecursive = std::make_shared<CBlock>();
                        if (ReadBlockFromDisk(*pblockrecursive, it->second, chainparams.GetConsensus()))
                        {
                            LogPrint(BCLog::REINDEX, "%s: Processing out of order child %s of %s\n", __func__, pblockrecursive->GetHash().ToString(),
                                    head.ToString());
                            LOCK(cs_main);
                            CValidationState dummy;
                            if (AcceptBlock(pblockrecursive, dummy, chainparams, nullptr, true, &it->second, nullptr, true))
                            {
                                nLoaded++;
                                queue.push_back(pblockrecursive->GetHash());
                            }
                        }
                        range.first++;
                        mapBlocksUnknownParent.erase(it);
                        NotifyHeaderTip();
                    }
                }
            } catch (const std::exception& e) {
                LogPrintf("%s: Deserialize or I/O error - %s\n", __func__, e.what());
            }
        }
    } catch (const std::runtime_error& e) {
        AbortNode(std::string("System error: ") + e.what());
    }
    if (nLoaded > 0)
        LogPrintf("Loaded %i blocks from external file in %dms\n", nLoaded, GetTimeMillis() - nStart);
    return nLoaded > 0;
}

void static CheckBlockIndex(const Consensus::Params& consensusParams)
{
    if (!fCheckBlockIndex) {
        return;
    }

    LOCK(cs_main);

    // During a reindex, we read the genesis block and call CheckBlockIndex before ActivateBestChain,
    // so we have the genesis block in mapBlockIndex but no active chain.  (A few of the tests when
    // iterating the block tree require that chainActive has been initialized.)
    if (chainActive.Height() < 0) {
        assert(mapBlockIndex.size() <= 1);
        return;
    }

    // Build forward-pointing map of the entire block tree.
    std::multimap<CBlockIndex*,CBlockIndex*> forward;
    for (BlockMap::iterator it = mapBlockIndex.begin(); it != mapBlockIndex.end(); it++) {
        forward.insert(std::make_pair(it->second->pprev, it->second));
    }

    assert(forward.size() == mapBlockIndex.size());

    std::pair<std::multimap<CBlockIndex*,CBlockIndex*>::iterator,std::multimap<CBlockIndex*,CBlockIndex*>::iterator> rangeGenesis = forward.equal_range(nullptr);
    CBlockIndex *pindex = rangeGenesis.first->second;
    rangeGenesis.first++;
    assert(rangeGenesis.first == rangeGenesis.second); // There is only one index entry with parent nullptr.

    // Iterate over the entire block tree, using depth-first search.
    // Along the way, remember whether there are blocks on the path from genesis
    // block being explored which are the first to have certain properties.
    size_t nNodes = 0;
    int nHeight = 0;
    CBlockIndex* pindexFirstInvalid = nullptr; // Oldest ancestor of pindex which is invalid.
    CBlockIndex* pindexFirstMissing = nullptr; // Oldest ancestor of pindex which does not have BLOCK_HAVE_DATA.
    CBlockIndex* pindexFirstNeverProcessed = nullptr; // Oldest ancestor of pindex for which nTx == 0.
    CBlockIndex* pindexFirstNotTreeValid = nullptr; // Oldest ancestor of pindex which does not have BLOCK_VALID_TREE (regardless of being valid or not).
    CBlockIndex* pindexFirstNotTransactionsValid = nullptr; // Oldest ancestor of pindex which does not have BLOCK_VALID_TRANSACTIONS (regardless of being valid or not).
    CBlockIndex* pindexFirstNotChainValid = nullptr; // Oldest ancestor of pindex which does not have BLOCK_VALID_CHAIN (regardless of being valid or not).
    CBlockIndex* pindexFirstNotScriptsValid = nullptr; // Oldest ancestor of pindex which does not have BLOCK_VALID_SCRIPTS (regardless of being valid or not).
    while (pindex != nullptr) {
        nNodes++;
        if (pindexFirstInvalid == nullptr && pindex->nStatus & BLOCK_FAILED_VALID) pindexFirstInvalid = pindex;
        if (pindexFirstMissing == nullptr && !(pindex->nStatus & BLOCK_HAVE_DATA)) pindexFirstMissing = pindex;
        if (pindexFirstNeverProcessed == nullptr && pindex->nTx == 0) pindexFirstNeverProcessed = pindex;
        if (pindex->pprev != nullptr && pindexFirstNotTreeValid == nullptr && (pindex->nStatus & BLOCK_VALID_MASK) < BLOCK_VALID_TREE) pindexFirstNotTreeValid = pindex;
        if (pindex->pprev != nullptr && pindexFirstNotTransactionsValid == nullptr && (pindex->nStatus & BLOCK_VALID_MASK) < BLOCK_VALID_TRANSACTIONS) pindexFirstNotTransactionsValid = pindex;
        if (pindex->pprev != nullptr && pindexFirstNotChainValid == nullptr && (pindex->nStatus & BLOCK_VALID_MASK) < BLOCK_VALID_CHAIN) pindexFirstNotChainValid = pindex;
        if (pindex->pprev != nullptr && pindexFirstNotScriptsValid == nullptr && (pindex->nStatus & BLOCK_VALID_MASK) < BLOCK_VALID_SCRIPTS) pindexFirstNotScriptsValid = pindex;

        // Begin: actual consistency checks.
        if (pindex->pprev == nullptr) {
            // Genesis block checks.
            assert(pindex->GetBlockHash() == consensusParams.hashGenesisBlock); // Genesis block's hash must match.
            assert(pindex == chainActive.Genesis()); // The current active chain's genesis block must be this block.
        }
        if (pindex->nChainTx == 0) assert(pindex->nSequenceId <= 0);  // nSequenceId can't be set positive for blocks that aren't linked (negative is used for preciousblock)
        // VALID_TRANSACTIONS is equivalent to nTx > 0 for all nodes (whether or not pruning has occurred).
        // HAVE_DATA is only equivalent to nTx > 0 (or VALID_TRANSACTIONS) if no pruning has occurred.
        if (!fHavePruned) {
            // If we've never pruned, then HAVE_DATA should be equivalent to nTx > 0
            assert(!(pindex->nStatus & BLOCK_HAVE_DATA) == (pindex->nTx == 0));
            assert(pindexFirstMissing == pindexFirstNeverProcessed);
        } else {
            // If we have pruned, then we can only say that HAVE_DATA implies nTx > 0
            if (pindex->nStatus & BLOCK_HAVE_DATA) assert(pindex->nTx > 0);
        }
        if (pindex->nStatus & BLOCK_HAVE_UNDO) assert(pindex->nStatus & BLOCK_HAVE_DATA);
        assert(((pindex->nStatus & BLOCK_VALID_MASK) >= BLOCK_VALID_TRANSACTIONS) == (pindex->nTx > 0)); // This is pruning-independent.
        // All parents having had data (at some point) is equivalent to all parents being VALID_TRANSACTIONS, which is equivalent to nChainTx being set.
        assert((pindexFirstNeverProcessed != nullptr) == (pindex->nChainTx == 0)); // nChainTx != 0 is used to signal that all parent blocks have been processed (but may have been pruned).
        assert((pindexFirstNotTransactionsValid != nullptr) == (pindex->nChainTx == 0));
        assert(pindex->nHeight == nHeight); // nHeight must be consistent.
        assert(pindex->pprev == nullptr || pindex->nChainWork >= pindex->pprev->nChainWork); // For every block except the genesis block, the chainwork must be larger than the parent's.
        assert(nHeight < 2 || (pindex->pskip && (pindex->pskip->nHeight < nHeight))); // The pskip pointer must point back for all but the first 2 blocks.
        assert(pindexFirstNotTreeValid == nullptr); // All mapBlockIndex entries must at least be TREE valid
        if ((pindex->nStatus & BLOCK_VALID_MASK) >= BLOCK_VALID_TREE) assert(pindexFirstNotTreeValid == nullptr); // TREE valid implies all parents are TREE valid
        if ((pindex->nStatus & BLOCK_VALID_MASK) >= BLOCK_VALID_CHAIN) assert(pindexFirstNotChainValid == nullptr); // CHAIN valid implies all parents are CHAIN valid
        if ((pindex->nStatus & BLOCK_VALID_MASK) >= BLOCK_VALID_SCRIPTS) assert(pindexFirstNotScriptsValid == nullptr); // SCRIPTS valid implies all parents are SCRIPTS valid
        if (pindexFirstInvalid == nullptr) {
            // Checks for not-invalid blocks.
            assert((pindex->nStatus & BLOCK_FAILED_MASK) == 0); // The failed mask cannot be set for blocks without invalid parents.
        }
        if (!CBlockIndexWorkComparator()(pindex, chainActive.Tip()) && pindexFirstNeverProcessed == nullptr) {
            if (pindexFirstInvalid == nullptr) {
                // If this block sorts at least as good as the current tip and
                // is valid and we have all data for its parents, it must be in
                // setBlockIndexCandidates.  chainActive.Tip() must also be there
                // even if some data has been pruned.
                if (pindexFirstMissing == nullptr || pindex == chainActive.Tip()) {
                    assert(setBlockIndexCandidates.count(pindex));
                }
                // If some parent is missing, then it could be that this block was in
                // setBlockIndexCandidates but had to be removed because of the missing data.
                // In this case it must be in mapBlocksUnlinked -- see test below.
            }
        } else { // If this block sorts worse than the current tip or some ancestor's block has never been seen, it cannot be in setBlockIndexCandidates.
            assert(setBlockIndexCandidates.count(pindex) == 0);
        }
        // Check whether this block is in mapBlocksUnlinked.
        std::pair<std::multimap<CBlockIndex*,CBlockIndex*>::iterator,std::multimap<CBlockIndex*,CBlockIndex*>::iterator> rangeUnlinked = mapBlocksUnlinked.equal_range(pindex->pprev);
        bool foundInUnlinked = false;
        while (rangeUnlinked.first != rangeUnlinked.second) {
            assert(rangeUnlinked.first->first == pindex->pprev);
            if (rangeUnlinked.first->second == pindex) {
                foundInUnlinked = true;
                break;
            }
            rangeUnlinked.first++;
        }
        if (pindex->pprev && (pindex->nStatus & BLOCK_HAVE_DATA) && pindexFirstNeverProcessed != nullptr && pindexFirstInvalid == nullptr) {
            // If this block has block data available, some parent was never received, and has no invalid parents, it must be in mapBlocksUnlinked.
            assert(foundInUnlinked);
        }
        if (!(pindex->nStatus & BLOCK_HAVE_DATA)) assert(!foundInUnlinked); // Can't be in mapBlocksUnlinked if we don't HAVE_DATA
        if (pindexFirstMissing == nullptr) assert(!foundInUnlinked); // We aren't missing data for any parent -- cannot be in mapBlocksUnlinked.
        if (pindex->pprev && (pindex->nStatus & BLOCK_HAVE_DATA) && pindexFirstNeverProcessed == nullptr && pindexFirstMissing != nullptr) {
            // We HAVE_DATA for this block, have received data for all parents at some point, but we're currently missing data for some parent.
            assert(fHavePruned); // We must have pruned.
            // This block may have entered mapBlocksUnlinked if:
            //  - it has a descendant that at some point had more work than the
            //    tip, and
            //  - we tried switching to that descendant but were missing
            //    data for some intermediate block between chainActive and the
            //    tip.
            // So if this block is itself better than chainActive.Tip() and it wasn't in
            // setBlockIndexCandidates, then it must be in mapBlocksUnlinked.
            if (!CBlockIndexWorkComparator()(pindex, chainActive.Tip()) && setBlockIndexCandidates.count(pindex) == 0) {
                if (pindexFirstInvalid == nullptr) {
                    assert(foundInUnlinked);
                }
            }
        }
        // assert(pindex->GetBlockHash() == pindex->GetBlockHeader().GetHash()); // Perhaps too slow
        // End: actual consistency checks.

        // Try descending into the first subnode.
        std::pair<std::multimap<CBlockIndex*,CBlockIndex*>::iterator,std::multimap<CBlockIndex*,CBlockIndex*>::iterator> range = forward.equal_range(pindex);
        if (range.first != range.second) {
            // A subnode was found.
            pindex = range.first->second;
            nHeight++;
            continue;
        }
        // This is a leaf node.
        // Move upwards until we reach a node of which we have not yet visited the last child.
        while (pindex) {
            // We are going to either move to a parent or a sibling of pindex.
            // If pindex was the first with a certain property, unset the corresponding variable.
            if (pindex == pindexFirstInvalid) pindexFirstInvalid = nullptr;
            if (pindex == pindexFirstMissing) pindexFirstMissing = nullptr;
            if (pindex == pindexFirstNeverProcessed) pindexFirstNeverProcessed = nullptr;
            if (pindex == pindexFirstNotTreeValid) pindexFirstNotTreeValid = nullptr;
            if (pindex == pindexFirstNotTransactionsValid) pindexFirstNotTransactionsValid = nullptr;
            if (pindex == pindexFirstNotChainValid) pindexFirstNotChainValid = nullptr;
            if (pindex == pindexFirstNotScriptsValid) pindexFirstNotScriptsValid = nullptr;
            // Find our parent.
            CBlockIndex* pindexPar = pindex->pprev;
            // Find which child we just visited.
            std::pair<std::multimap<CBlockIndex*,CBlockIndex*>::iterator,std::multimap<CBlockIndex*,CBlockIndex*>::iterator> rangePar = forward.equal_range(pindexPar);
            while (rangePar.first->second != pindex) {
                assert(rangePar.first != rangePar.second); // Our parent must have at least the node we're coming from as child.
                rangePar.first++;
            }
            // Proceed to the next one.
            rangePar.first++;
            if (rangePar.first != rangePar.second) {
                // Move to the sibling.
                pindex = rangePar.first->second;
                break;
            } else {
                // Move up further.
                pindex = pindexPar;
                nHeight--;
                continue;
            }
        }
    }

    // Check that we actually traversed the entire map.
    assert(nNodes == forward.size());
}

std::string CBlockFileInfo::ToString() const
{
    return strprintf("CBlockFileInfo(blocks=%u, size=%u, heights=%u...%u, time=%s...%s)", nBlocks, nSize, nHeightFirst, nHeightLast, DateTimeStrFormat("%Y-%m-%d", nTimeFirst), DateTimeStrFormat("%Y-%m-%d", nTimeLast));
}

CBlockFileInfo* GetBlockFileInfo(size_t n)
{
    LOCK(cs_LastBlockFile);

    return &vinfoBlockFile.at(n);
}

ThresholdState VersionBitsTipState(const Consensus::Params& params, Consensus::DeploymentPos pos)
{
    LOCK(cs_main);
    return VersionBitsState(chainActive.Tip(), params, pos, versionbitscache);
}

BIP9Stats VersionBitsTipStatistics(const Consensus::Params& params, Consensus::DeploymentPos pos)
{
    LOCK(cs_main);
    return VersionBitsStatistics(chainActive.Tip(), params, pos);
}

int VersionBitsTipStateSinceHeight(const Consensus::Params& params, Consensus::DeploymentPos pos)
{
    LOCK(cs_main);
    return VersionBitsStateSinceHeight(chainActive.Tip(), params, pos, versionbitscache);
}

static const uint64_t MEMPOOL_DUMP_VERSION = 1;

bool LoadMempool(void)
{
    const CChainParams& chainparams = GetParams();
    int64_t nExpiryTimeout = gArgs.GetArg("-mempoolexpiry", DEFAULT_MEMPOOL_EXPIRY) * 60 * 60;
    FILE* filestr = fsbridge::fopen(GetDataDir() / "mempool.dat", "rb");
    CAutoFile file(filestr, SER_DISK, CLIENT_VERSION);
    if (file.IsNull()) {
        LogPrintf("Failed to open mempool file from disk. Continuing anyway.\n");
        return false;
    }

    int64_t count = 0;
    int64_t expired = 0;
    int64_t failed = 0;
    int64_t already_there = 0;
    int64_t nNow = GetTime();

    try {
        uint64_t version;
        file >> version;
        if (version != MEMPOOL_DUMP_VERSION) {
            return false;
        }
        uint64_t num;
        file >> num;
        while (num--) {
            CTransactionRef tx;
            int64_t nTime;
            int64_t nFeeDelta;
            file >> tx;
            file >> nTime;
            file >> nFeeDelta;

            CAmount amountdelta = nFeeDelta;
            if (amountdelta) {
                mempool.PrioritiseTransaction(tx->GetHash(), amountdelta);
            }
            CValidationState state;
            if (nTime + nExpiryTimeout > nNow) {
                LOCK(cs_main);
                AcceptToMemoryPoolWithTime(chainparams, mempool, state, tx, nullptr /* pfMissingInputs */, nTime,
                                           false /* bypass_limits */, 0 /* nAbsurdFee */,
                                           false /* test_accept */);
                if (state.IsValid()) {
                    ++count;
                } else {
                    // mempool may contain the transaction already, e.g. from
                    // wallet(s) having loaded it while we were processing
                    // mempool transactions; consider these as valid, instead of
                    // failed, but mark them as 'already there'
                    if (mempool.exists(tx->GetHash())) {
                        ++already_there;
                    } else {
                        ++failed;
                    }
                }
            } else {
                ++expired;
            }
            if (ShutdownRequested())
                return false;
        }
        std::map<uint256, CAmount> mapDeltas;
        file >> mapDeltas;

        for (const auto& i : mapDeltas) {
            mempool.PrioritiseTransaction(i.first, i.second);
        }
    } catch (const std::exception& e) {
        LogPrintf("Failed to deserialize mempool data on disk: %s. Continuing anyway.\n", e.what());
        return false;
    }

    LogPrintf("Imported mempool transactions from disk: %i succeeded, %i failed, %i expired, %i already there\n", count, failed, expired, already_there);
    return true;
}

bool DumpMempool(void)
{
    int64_t start = GetTimeMicros();

    std::map<uint256, CAmount> mapDeltas;
    std::vector<TxMempoolInfo> vinfo;

    {
        LOCK(mempool.cs);
        for (const auto &i : mempool.mapDeltas) {
            mapDeltas[i.first] = i.second;
        }
        vinfo = mempool.infoAll();
    }

    int64_t mid = GetTimeMicros();

    try {
        FILE* filestr = fsbridge::fopen(GetDataDir() / "mempool.dat.new", "wb");
        if (!filestr) {
            return false;
        }

        CAutoFile file(filestr, SER_DISK, CLIENT_VERSION);

        uint64_t version = MEMPOOL_DUMP_VERSION;
        file << version;

        file << (uint64_t)vinfo.size();
        for (const auto& i : vinfo) {
            file << *(i.tx);
            file << (int64_t)i.nTime;
            file << (int64_t)i.nFeeDelta;
            mapDeltas.erase(i.tx->GetHash());
        }

        file << mapDeltas;
        FileCommit(file.Get());
        file.fclose();
        RenameOver(GetDataDir() / "mempool.dat.new", GetDataDir() / "mempool.dat");
        int64_t last = GetTimeMicros();
        LogPrintf("Dumped mempool: %gs to copy, %gs to dump\n", (mid-start)*MICRO, (last-mid)*MICRO);
    } catch (const std::exception& e) {
        LogPrintf("Failed to dump mempool: %s. Continuing anyway.\n", e.what());
        return false;
    }
    return true;
}

//! Guess how far we are in the verification process at the given block index
double GuessVerificationProgress(const ChainTxData& data, CBlockIndex *pindex) {
    if (pindex == nullptr)
        return 0.0;

    int64_t nNow = time(nullptr);

    double fTxTotal;

    if (pindex->nChainTx <= data.nTxCount) {
        fTxTotal = data.nTxCount + (nNow - data.nTime) * data.dTxRate;
    } else {
        fTxTotal = pindex->nChainTx + (nNow - pindex->GetBlockTime()) * data.dTxRate;
    }

    return pindex->nChainTx / fTxTotal;
}

/** XNA START */

// Only used by test framework
void SetEnforcedValues(bool value) {
    fEnforcedValuesIsActive = value;
}

void SetEnforcedCoinbase(bool value)
{
    fCheckCoinbaseAssetsIsActive = value;
}

// Fresh test networks run assets, RIP5 and the asset VersionBits deployments
// from the genesis block as a pure rule (Consensus::Params::
// nAssetsActiveFromGenesis): the answer never depends on the chain tip, so a
// reorg down to genesis validates early blocks exactly like a fresh node. The
// sticky flag is still set because other readers (e.g. the undo record limits)
// consult it directly, and true is the correct value for the whole chain.
static bool AssetDeploymentActiveFromGenesis(bool& fStickyFlag)
{
    if (!GetParams().GetConsensus().nAssetsActiveFromGenesis)
        return false;
    fStickyFlag = true;
    return true;
}

bool AreEnforcedValuesDeployed()
{
    if (AssetDeploymentActiveFromGenesis(fEnforcedValuesIsActive))
        return true;

    if (fEnforcedValuesIsActive)
        return true;

    const ThresholdState thresholdState = VersionBitsTipState(GetParams().GetConsensus(), Consensus::DEPLOYMENT_ENFORCE_VALUE);
    if (thresholdState == THRESHOLD_ACTIVE || thresholdState == THRESHOLD_LOCKED_IN)
        fEnforcedValuesIsActive = true;

    return fEnforcedValuesIsActive;
}

bool AreCoinbaseCheckAssetsDeployed()
{
    if (AssetDeploymentActiveFromGenesis(fCheckCoinbaseAssetsIsActive))
        return true;

    if (fCheckCoinbaseAssetsIsActive)
        return true;

    const ThresholdState thresholdState = VersionBitsTipState(GetParams().GetConsensus(), Consensus::DEPLOYMENT_COINBASE_ASSETS);
    if (thresholdState == THRESHOLD_ACTIVE)
        fCheckCoinbaseAssetsIsActive = true;

    return fCheckCoinbaseAssetsIsActive;
}

bool AreAssetsDeployed()
{
    if (AssetDeploymentActiveFromGenesis(fAssetsIsActive))
        return true;

    if (fAssetsIsActive)
        return true;

    // Height shortcut only on fresh test networks (NIP revision 004). On
    // mainnet this stays VersionBits-only, exactly like origin/main — the
    // shortcut with height 10 would activate assets on historical blocks that
    // predate the real deployment and break IBD.
    if (GetParams().GetConsensus().nAssetRip5ActivationByHeightEnabled) {
        int nAssetActivationHeight = GetParams().GetAssetActivationHeight();
        if (nAssetActivationHeight > 0 && chainActive.Height() >= nAssetActivationHeight) {
            fAssetsIsActive = true;
            return true;
        }
    }

    const ThresholdState thresholdState = VersionBitsTipState(GetParams().GetConsensus(), Consensus::DEPLOYMENT_ASSETS);
    if (thresholdState == THRESHOLD_ACTIVE)
        fAssetsIsActive = true;

    return fAssetsIsActive;
}

bool IsRip5Active()
{
    if (AssetDeploymentActiveFromGenesis(fRip5IsActive))
        return true;

    if (fRip5IsActive)
        return true;

    // Height shortcut only on fresh test networks (NIP revision 004). On
    // mainnet this stays VersionBits-only, exactly like origin/main; the
    // shortcut with height 10 would activate RIP5 (messaging/restricted) on
    // historical blocks that predate the real deployment and break IBD.
    if (GetParams().GetConsensus().nAssetRip5ActivationByHeightEnabled) {
        int nMessagingActivationBlock = GetParams().MessagingActivationBlock();
        if (nMessagingActivationBlock > 0 && chainActive.Height() >= nMessagingActivationBlock) {
            fRip5IsActive = true;
            return true;
        }
    }

    const ThresholdState thresholdState = VersionBitsTipState(GetParams().GetConsensus(), Consensus::DEPLOYMENT_MSG_REST_ASSETS);
    if (thresholdState == THRESHOLD_ACTIVE)
        fRip5IsActive = true;

    return fRip5IsActive;
}

bool AreMessagesDeployed() {

    return IsRip5Active();
}

bool AreTransferScriptsSizeDeployed() {

    if (AssetDeploymentActiveFromGenesis(fTransferScriptIsActive))
        return true;

    if (fTransferScriptIsActive)
        return true;

    const ThresholdState thresholdState = VersionBitsTipState(GetParams().GetConsensus(), Consensus::DEPLOYMENT_TRANSFER_SCRIPT_SIZE);
    if (thresholdState == THRESHOLD_ACTIVE)
        fTransferScriptIsActive = true;

    return fTransferScriptIsActive;
}

bool AreRestrictedAssetsDeployed() {

    return IsRip5Active();
}

bool IsDGWActive(unsigned int nBlockNumber) {
    return nBlockNumber >= GetParams().DGWActivationBlock();
}

bool IsBlockTimeReductionActive(int nHeight, const Consensus::Params& params)
{
    return params.IsBlockTimeReductionActive(nHeight);
}

bool IsForkPeerFloorActive()
{
    LOCK(cs_main);
    const CBlockIndex* tip = chainActive.Tip();
    if (!tip) return false;
    const auto& chain = GetParams();
    const auto& consensus = chain.GetConsensus();
    // Public testnet already enforces NIP-028. Keep old peers until the
    // separate Seldon boundary, including after a rollback below it.
    if (chain.NetworkIDString() == CBaseChainParams::TESTNET &&
        consensus.nSeldonHeight != Consensus::NO_ACTIVATION_HEIGHT)
        return consensus.IsSeldonActive(tip->nHeight);
    return IsBlockTimeReductionActive(tip->nHeight, consensus);
}

int64_t GetEffectivePowTargetSpacing(int nHeight, const Consensus::Params& params)
{
    return IsBlockTimeReductionActive(nHeight, params)
        ? params.nPowTargetSpacingPost
        : params.nPowTargetSpacing;
}

int64_t GetEffectivePowTargetSpacingOnTip()
{
    LOCK(cs_main);
    return GetEffectivePowTargetSpacing(chainActive.Height(), GetParams().GetConsensus());
}

int64_t GetEffectivePowTargetTimespan(int nHeight, const Consensus::Params& params)
{
    return IsBlockTimeReductionActive(nHeight, params)
        ? params.nPowTargetTimespanPost
        : params.nPowTargetTimespan;
}

bool IsMessagingActive(unsigned int nBlockNumber) {
    if (GetParams().MessagingActivationBlock()) {
        return nBlockNumber > GetParams().MessagingActivationBlock();
    } else {
        return AreMessagesDeployed();
    }
}

bool IsRestrictedActive(unsigned int nBlockNumber)
{
    if (GetParams().RestrictedActivationBlock()) {
        return nBlockNumber > GetParams().RestrictedActivationBlock();
    } else {
        return AreRestrictedAssetsDeployed();
    }
}

CAssetsCache* GetCurrentAssetCache()
{
    return passets;
}
/** XNA END */

class CMainCleanup
{
public:
    CMainCleanup() {}
    ~CMainCleanup() {
        // block headers
        BlockMap::iterator it1 = mapBlockIndex.begin();
        for (; it1 != mapBlockIndex.end(); it1++)
            delete (*it1).second;
        mapBlockIndex.clear();
    }
} instance_of_cmaincleanup;
