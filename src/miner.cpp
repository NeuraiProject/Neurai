// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2016 The Bitcoin Core developers
// Copyright (c) 2017-2020 The Neurai developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "miner.h"
#ifdef ENABLE_SELDON
#include "reserve.h"
#include "pending.h"
#include "work.h"
#endif

#include "amount.h"
#include "chain.h"
#include "chainparams.h"
#include "coins.h"
#include "consensus/consensus.h"
#include "consensus/tx_verify.h"
#include "consensus/merkle.h"
#include "consensus/validation.h"
#include "hash.h"
#include "validation.h"
#include "net.h"
#include "policy/feerate.h"
#include "policy/policy.h"
#include "pow.h"
#include "primitives/transaction.h"
#include "script/standard.h"
#include "timedata.h"
#include "txmempool.h"
#include "util.h"
#include "utilmoneystr.h"
#include "validationinterface.h"

#include "wallet/wallet.h"
//#include "wallet/rpcwallet.h"


#include <boost/thread.hpp>
#include <algorithm>
#include <atomic>
#include <limits>
#include <queue>
#include <utility>


extern std::vector<CWalletRef> vpwallets;
//////////////////////////////////////////////////////////////////////////////
//
// NeuraiMiner
//

//
// Unconfirmed transactions in the memory pool often depend on other
// transactions in the memory pool. When we select transactions from the
// pool, we select by highest fee rate of a transaction combined with all
// its ancestors.

uint64_t nLastBlockTx = 0;
uint64_t nLastBlockWeight = 0;
static uint64_t nMiningTimeStart = 0;
std::atomic<uint64_t> nHashesPerSec{0};
std::atomic<uint64_t> nMinerTemplatesRejected{0};
static std::atomic<uint64_t> nHashesDone{0};


int64_t GetMinimumBlockTime(const CBlockIndex* pindexPrev)
{
    // The consensus cleanup bounds apply on every network and before their
    // activation height. A node in sync with the network is never held back by
    // them, and its templates are already valid when the rules activate.
    return std::max<int64_t>(pindexPrev->GetMedianTimePast() + 1, GetConsensusCleanupMinimumTime(pindexPrev));
}

int64_t UpdateTime(CBlockHeader* pblock, const Consensus::Params& consensusParams, const CBlockIndex* pindexPrev)
{
    int64_t nOldTime = pblock->nTime;
    int64_t nNewTime = std::max(GetMinimumBlockTime(pindexPrev), GetAdjustedTime());

    if (nOldTime < nNewTime)
        pblock->nTime = nNewTime;

    // Updating time can change work required on testnet:
    if (consensusParams.fPowAllowMinDifficultyBlocks)
        pblock->nBits = GetNextWorkRequired(pindexPrev, pblock, consensusParams);

    return nNewTime - nOldTime;
}

BlockAssembler::Options::Options() {
    blockMinFeeRate = CFeeRate(DEFAULT_BLOCK_MIN_TX_FEE);
    nBlockMaxWeight = GetMaxBlockWeight() - 4000;
    nBlockMaxSize = GetMaxBlockSerializedSize() - 1000;
}

BlockAssembler::BlockAssembler(const CChainParams& params, const Options& options) : chainparams(params)
{
    blockMinFeeRate = options.blockMinFeeRate;
    // Limit weight to between 4K and MAX_BLOCK_WEIGHT-4K for sanity:
    nBlockMaxWeight = std::max<size_t>(4000, std::min<size_t>(GetMaxBlockWeight() - 4000, options.nBlockMaxWeight));
    // Limit size to between 1K and MAX_BLOCK_SERIALIZED_SIZE_RIP2-1K for sanity;
    // CreateNewBlock lowers it to the limit at the height of the block.
    nBlockMaxSizeOption = std::max<size_t>(1000, std::min<size_t>(GetMaxBlockSerializedSize() - 1000, options.nBlockMaxSize));
    nBlockMaxSize = nBlockMaxSizeOption;
}

static BlockAssembler::Options DefaultOptions(const CChainParams& params)
{
    // Block resource limits
    // If neither -blockmaxsize or -blockmaxweight is given, limit to DEFAULT_BLOCK_MAX_*
    // If only one is given, only restrict the specified resource.
    // If both are given, restrict both.
    BlockAssembler::Options options;
    options.nBlockMaxWeight = gArgs.GetArg("-blockmaxweight",  GetMaxBlockWeight() - 4000);
    options.nBlockMaxSize = gArgs.GetArg("-blockmaxsize", GetMaxBlockSerializedSize() - 1000);
    if (gArgs.IsArgSet("-blockmintxfee")) {
        CAmount n = 0;
        ParseMoney(gArgs.GetArg("-blockmintxfee", ""), n);
        options.blockMinFeeRate = CFeeRate(n);
    } else {
        options.blockMinFeeRate = CFeeRate(DEFAULT_BLOCK_MIN_TX_FEE);
    }
    return options;
}

BlockAssembler::BlockAssembler(const CChainParams& params) : BlockAssembler(params, DefaultOptions(params)) {}

void BlockAssembler::resetBlock()
{
    inBlock.clear();

    // Reserve space for coinbase tx
    nBlockWeight = 4000;
    nBlockSize = 1000;
    nBlockSigOpsCost = 400;
    nBlockPoseidonWork = 0;
    nBlockAssetAuthWork = 0;
#ifdef ENABLE_SELDON
    nBlockSeldonWork = 0;
#endif
    fIncludeWitness = false;

    // These counters do not include coinbase tx
    nBlockTx = 0;
    nFees = 0;
}

std::unique_ptr<CBlockTemplate> BlockAssembler::CreateNewBlock(const CScript& scriptPubKeyIn, bool fMineWitnessTx)
{
    int64_t nTimeStart = GetTimeMicros();

    resetBlock();

    pblocktemplate.reset(new CBlockTemplate());

    if(!pblocktemplate.get())
        return nullptr;
    pblock = &pblocktemplate->block; // pointer for convenience

    // Add dummy coinbase tx as first transaction
    pblock->vtx.emplace_back();
    pblocktemplate->vTxFees.push_back(-1); // updated at end
    pblocktemplate->vTxSigOpsCost.push_back(-1); // updated at end

    LOCK2(cs_main, mempool.cs);
    CBlockIndex* pindexPrev = chainActive.Tip();
    assert(pindexPrev != nullptr);
    nHeight = pindexPrev->nHeight + 1;
    nBlockMaxSize = std::min<size_t>(nBlockMaxSizeOption,
                                     GetMaxBlockSerializedSizeAtHeight(nHeight, chainparams.GetConsensus()) - 1000);

    pblock->nVersion = ComputeBlockVersion(pindexPrev, chainparams.GetConsensus());
    // -regtest only: allow overriding block.nVersion with
    // -blockversion=N to test forking scenarios
    if (chainparams.MineBlocksOnDemand())
        pblock->nVersion = gArgs.GetArg("-blockversion", pblock->nVersion);

    pblock->nTime = GetAdjustedTime();
    const int64_t nMedianTimePast = pindexPrev->GetMedianTimePast();

    nLockTimeCutoff = (STANDARD_LOCKTIME_VERIFY_FLAGS & LOCKTIME_MEDIAN_TIME_PAST)
                       ? nMedianTimePast
                       : pblock->GetBlockTime();

    // Decide whether to include witness transactions
    // This is only needed in case the witness softfork activation is reverted
    // (which would require a very deep reorganization) or when
    // -promiscuousmempoolflags is used.
    // TODO: replace this with a call to main to assess validity of a mempool
    // transaction (which in most cases can be a no-op).
    fIncludeWitness = IsWitnessEnabled(pindexPrev, chainparams.GetConsensus()) && fMineWitnessTx;

    int nPackagesSelected = 0;
    int nDescendantsUpdated = 0;
    addPackageTxs(nPackagesSelected, nDescendantsUpdated);

    int64_t nTime1 = GetTimeMicros();

    nLastBlockTx = nBlockTx;
    nLastBlockWeight = nBlockWeight;

    // Create coinbase transaction.
    CMutableTransaction coinbaseTx;
    coinbaseTx.vin.resize(1);
    coinbaseTx.vin[0].prevout.SetNull();
    coinbaseTx.vout.resize(1);
    coinbaseTx.vout[0].scriptPubKey = scriptPubKeyIn;
    coinbaseTx.vout[0].nValue = nFees + GetBlockSubsidy(nHeight, chainparams.GetConsensus());
    coinbaseTx.vin[0].scriptSig = CScript() << nHeight << OP_0;
    pblock->vtx[0] = MakeTransactionRef(std::move(coinbaseTx));
    pblocktemplate->vchCoinbaseCommitment = GenerateCoinbaseCommitment(*pblock, pindexPrev, chainparams.GetConsensus());
    pblocktemplate->vTxFees[0] = -nFees;

    LogPrintf("CreateNewBlock(): block weight: %u size: %u txs: %u fees: %ld sigops %d\n", GetBlockWeight(*pblock), ::GetSerializeSize(*pblock, SER_NETWORK, PROTOCOL_VERSION), nBlockTx, nFees, nBlockSigOpsCost);

    // Fill in header
    pblock->hashPrevBlock  = pindexPrev->GetBlockHash();
    UpdateTime(pblock, chainparams.GetConsensus(), pindexPrev);
    pblock->nBits          = GetNextWorkRequired(pindexPrev, pblock, chainparams.GetConsensus());
    pblock->nNonce         = 0;
    pblock->nNonce64         = 0;
    pblock->nHeight          = nHeight;
    // The coinbase counts its sigops as ConnectBlock does, with the flags of
    // this block.
    const script_verify_flags coinbaseFlags = ApplyConsensusOptIns(SCRIPT_VERIFY_NONE, chainparams.GetConsensus(),
        chainparams.GetConsensus().IsStrictAuthScriptActive(nHeight), nHeight);
    pblocktemplate->vTxSigOpsCost[0] = WITNESS_SCALE_FACTOR * GetLegacySigOpCount(*pblock->vtx[0],
        GetOptionalSigOpCosts(coinbaseFlags));

    CValidationState state;
    if (!TestBlockValidity(state, chainparams, *pblock, pindexPrev, false, false)) {
        if (state.IsTransactionError()) {
            if (gArgs.GetBoolArg("-autofixmempool", false)) {
                {
                    TRY_LOCK(mempool.cs, fLockMempool);
                    if (fLockMempool) {
                        LogPrintf("%s failed because of a transaction %s. -autofixmempool is set to true. Clearing the mempool\n", __func__,
                                  state.GetFailedTransaction().GetHex());
                        mempool.clear();
                    }
                }
            } else {
                {
                    TRY_LOCK(mempool.cs, fLockMempool);
                    if (fLockMempool) {
                        auto mempoolTx = mempool.get(state.GetFailedTransaction());
                        if (mempoolTx) {
                            LogPrintf("%s : Failed because of a transaction %s. Trying to remove the transaction from the mempool\n", __func__, state.GetFailedTransaction().GetHex());
                            mempool.removeRecursive(*mempoolTx, MemPoolRemovalReason::CONFLICT);
                        }
                    }
                }
            }
        }
        throw std::runtime_error(strprintf("%s: TestBlockValidity failed: %s", __func__, FormatStateMessage(state)));
    }
    int64_t nTime2 = GetTimeMicros();

    LogPrint(BCLog::BENCH, "CreateNewBlock() packages: %.2fms (%d packages, %d updated descendants), validity: %.2fms (total %.2fms)\n", 0.001 * (nTime1 - nTimeStart), nPackagesSelected, nDescendantsUpdated, 0.001 * (nTime2 - nTime1), 0.001 * (nTime2 - nTimeStart));

    return std::move(pblocktemplate);
}

void BlockAssembler::onlyUnconfirmed(CTxMemPool::setEntries& testSet)
{
    for (CTxMemPool::setEntries::iterator iit = testSet.begin(); iit != testSet.end(); ) {
        // Only test txs not already in the block
        if (inBlock.count(*iit)) {
            testSet.erase(iit++);
        }
        else {
            iit++;
        }
    }
}

bool BlockAssembler::BlockAlmostFull() const
{
    return nBlockWeight > nBlockMaxWeight - 4000 || nBlockSize > nBlockMaxSize - 1000;
}

bool BlockAssembler::TestPackage(uint64_t packageSize, int64_t packageSigOpsCost) const
{
    // TODO: switch to weight-based accounting for packages instead of vsize-based accounting.
    // From the NIP-028 height on the virtual size counts the script work,
    // which takes no room: TestPackageSize checks the weight then.
    if (!IsWorkWeightActive(nHeight, chainparams.GetConsensus()) &&
        nBlockWeight + WITNESS_SCALE_FACTOR * packageSize >= nBlockMaxWeight)
        return false;
    if (nBlockSigOpsCost + packageSigOpsCost >= MAX_BLOCK_SIGOPS_COST)
        return false;
    return true;
}

bool BlockAssembler::TestPackageSize(const CTxMemPool::setEntries& package) const
{
    // The weight does not bound the serialized size once the NIP-028 limit
    // applies: witness data counts in full there.
    uint64_t nPackageSize = 0;
    int64_t nPackageWeight = 0;
    for (const CTxMemPool::txiter it : package) {
        nPackageSize += ::GetSerializeSize(it->GetTx(), SER_NETWORK, PROTOCOL_VERSION);
        nPackageWeight += it->GetTxWeight();
    }
    // From that height on the virtual size also counts the script work (A1):
    // it orders and prices the packages, but the room they take is their
    // weight. The work has block budgets of its own (TestPackageTransactions)
    // and the sigops theirs (TestPackage).
    if (IsWorkWeightActive(nHeight, chainparams.GetConsensus()) &&
        nBlockWeight + nPackageWeight >= nBlockMaxWeight)
        return false;
    return nBlockSize + nPackageSize < nBlockMaxSize;
}

// Perform transaction-level checks before adding to block:
// - transaction finality (locktime)
// - premature witness (in case segwit transactions are added to mempool before
//   segwit activation)
bool BlockAssembler::TestPackageTransactions(const CTxMemPool::setEntries& package)
{
#ifdef ENABLE_SELDON
    seldon::Work privacy;
    privacy.units = nBlockSeldonWork;
#endif
    uint64_t poseidonWork = nBlockPoseidonWork;
    uint64_t assetAuthWork = nBlockAssetAuthWork;
    const uint64_t nMaxPoseidonWork = GetMaxBlockPoseidonWork(nHeight, chainparams.GetConsensus());
    const uint64_t nMaxAssetAuthWork = GetMaxBlockAssetAuthWork(nHeight, chainparams.GetConsensus());
    // Issuance has no ceiling, so the fees on offer can exceed MAX_MONEY.
    // Neither the fees of a block nor its coinbase output may.
    CAmount nFeeRoom = MAX_MONEY - GetBlockSubsidy(nHeight, chainparams.GetConsensus()) - nFees;
    for (const CTxMemPool::txiter it : package) {
        if (it->GetFee() > nFeeRoom) return false;
        nFeeRoom -= it->GetFee();
    }
    for (const CTxMemPool::txiter it : package) {
#ifdef ENABLE_SELDON
        // An unscheduled network has no reserved OP_RETURN prefix. After a
        // rollback, keep pending deposits out of pre-activation templates.
        if (seldon::Configured()) {
            seldon::Bytes row;
            if (!seldon::Row(it->GetTx(), row)) return false;
            if (!row.empty() && (!seldon::Enabled(nHeight) || seldon::RecheckIncomplete() || !privacy.Add(row, true, true)))
                return false;
        }
#endif
        if (chainparams.GetConsensus().IsPoseidonWorkActive(nHeight)) {
            if (it->GetPoseidonWork() > nMaxPoseidonWork - poseidonWork) return false;
            poseidonWork += it->GetPoseidonWork();
        }
        // NIP-054: the template must stay within the block budget, or it
        // would fail TestBlockValidity.
        if (chainparams.GetConsensus().IsAssetAuthActive(nHeight)) {
            if (it->GetAssetAuthWork() > nMaxAssetAuthWork - assetAuthWork) return false;
            assetAuthWork += it->GetAssetAuthWork();
        }
        if (!IsFinalTx(it->GetTx(), nHeight, nLockTimeCutoff))
            return false;
        // The mempool is purged when the no-RBF sequence rule activates; this
        // only keeps a stale entry out of the template.
        if (chainparams.GetConsensus().IsNoRbfActive(nHeight)) {
            CValidationState sequenceState;
            if (!Consensus::CheckNoRbfSequences(it->GetTx(), sequenceState))
                return false;
        }
        if (!fIncludeWitness && it->GetTx().HasWitness())
            return false;
        // NIP-014: skip transactions whose reference inputs conflict with block template
        if (it->GetTx().nVersion == 3 && !it->GetTx().vrefin.empty()) {
            for (const auto& refin : it->GetTx().vrefin) {
                if (blockSpentOutpoints.count(refin)) {
                    return false;  // referenced UTXO already spent in this template
                }
            }
        }
    }
    return true;
}

void BlockAssembler::AddToBlock(CTxMemPool::txiter iter)
{
    pblock->vtx.emplace_back(iter->GetSharedTx());
    pblocktemplate->vTxFees.push_back(iter->GetFee());
    pblocktemplate->vTxSigOpsCost.push_back(iter->GetSigOpCost());
    nBlockWeight += iter->GetTxWeight();
    nBlockSize += ::GetSerializeSize(iter->GetTx(), SER_NETWORK, PROTOCOL_VERSION);
    ++nBlockTx;
    nBlockSigOpsCost += iter->GetSigOpCost();
    nBlockPoseidonWork += iter->GetPoseidonWork();
    nBlockAssetAuthWork += iter->GetAssetAuthWork();
#ifdef ENABLE_SELDON
    seldon::Bytes row;
    if (seldon::Enabled(nHeight) && seldon::Row(iter->GetTx(), row) && !row.empty())
        nBlockSeldonWork += seldon::UNITS[row.front()];
#endif
    nFees += iter->GetFee();
    inBlock.insert(iter);

    // NIP-014: track spent outpoints for reference input validation
    for (const auto& txin : iter->GetTx().vin) {
        blockSpentOutpoints.insert(txin.prevout);
    }

    bool fPrintPriority = gArgs.GetBoolArg("-printpriority", DEFAULT_PRINTPRIORITY);
    if (fPrintPriority) {
        LogPrintf("fee %s txid %s\n",
                  CFeeRate(iter->GetModifiedFee(), iter->GetTxSize()).ToString(),
                  iter->GetTx().GetHash().ToString());
    }
}

int BlockAssembler::UpdatePackagesForAdded(const CTxMemPool::setEntries& alreadyAdded,
        indexed_modified_transaction_set &mapModifiedTx)
{
    int nDescendantsUpdated = 0;
    for (const CTxMemPool::txiter it : alreadyAdded) {
        CTxMemPool::setEntries descendants;
        mempool.CalculateDescendants(it, descendants);
        // Insert all descendants (not yet in block) into the modified set
        for (CTxMemPool::txiter desc : descendants) {
            if (alreadyAdded.count(desc))
                continue;
            ++nDescendantsUpdated;
            modtxiter mit = mapModifiedTx.find(desc);
            if (mit == mapModifiedTx.end()) {
                CTxMemPoolModifiedEntry modEntry(desc);
                modEntry.nSizeWithAncestors -= it->GetTxSize();
                modEntry.nModFeesWithAncestors -= it->GetModifiedFee();
                modEntry.nSigOpCostWithAncestors -= it->GetSigOpCost();
                mapModifiedTx.insert(modEntry);
            } else {
                mapModifiedTx.modify(mit, update_for_parent_inclusion(it));
            }
        }
    }
    return nDescendantsUpdated;
}

// Skip entries in mapTx that are already in a block or are present
// in mapModifiedTx (which implies that the mapTx ancestor state is
// stale due to ancestor inclusion in the block)
// Also skip transactions that we've already failed to add. This can happen if
// we consider a transaction in mapModifiedTx and it fails: we can then
// potentially consider it again while walking mapTx.  It's currently
// guaranteed to fail again, but as a belt-and-suspenders check we put it in
// failedTx and avoid re-evaluation, since the re-evaluation would be using
// cached size/sigops/fee values that are not actually correct.
bool BlockAssembler::SkipMapTxEntry(CTxMemPool::txiter it, indexed_modified_transaction_set &mapModifiedTx, CTxMemPool::setEntries &failedTx)
{
    assert (it != mempool.mapTx.end());
    return mapModifiedTx.count(it) || inBlock.count(it) || failedTx.count(it);
}

void BlockAssembler::SortForBlock(const CTxMemPool::setEntries& package, CTxMemPool::txiter entry, std::vector<CTxMemPool::txiter>& sortedEntries)
{
    // Sort package by ancestor count
    // If a transaction A depends on transaction B, then A's ancestor count
    // must be greater than B's.  So this is sufficient to validly order the
    // transactions for block inclusion.
    sortedEntries.clear();
    sortedEntries.insert(sortedEntries.begin(), package.begin(), package.end());
    std::sort(sortedEntries.begin(), sortedEntries.end(), CompareTxIterByAncestorCount());
}

// This transaction selection algorithm orders the mempool based
// on feerate of a transaction including all unconfirmed ancestors.
// Since we don't remove transactions from the mempool as we select them
// for block inclusion, we need an alternate method of updating the feerate
// of a transaction with its not-yet-selected ancestors as we go.
// This is accomplished by walking the in-mempool descendants of selected
// transactions and storing a temporary modified state in mapModifiedTxs.
// Each time through the loop, we compare the best transaction in
// mapModifiedTxs with the next transaction in the mempool to decide what
// transaction package to work on next.
void BlockAssembler::addPackageTxs(int &nPackagesSelected, int &nDescendantsUpdated)
{
    // mapModifiedTx will store sorted packages after they are modified
    // because some of their txs are already in the block
    indexed_modified_transaction_set mapModifiedTx;
    // Keep track of entries that failed inclusion, to avoid duplicate work
    CTxMemPool::setEntries failedTx;

#ifdef ENABLE_SELDON
    // Entry age is local mining policy, independent of consensus.
    // The existing fee floor, ancestor checks and block validation still apply.
    const bool useAge = gArgs.GetBoolArg("-seldonminingage", false);
    std::vector<CTxMemPool::txiter> waiting;
    const auto standalonePool = [](CTxMemPool::txiter it) {
        if (it->GetCountWithAncestors() != 1 ||
            it->GetCountWithDescendants() != 1) return false;
        return seldon::Pending().Rows().count(it->GetTx().GetHash()) != 0;
    };
    // A withdrawal can fund transparent payments. Evaluate the parent
    // individually and leave descendants to normal package selection.
    if (useAge && nHeight > 1 && seldon::Enabled(nHeight) && !seldon::RecheckIncomplete()) {
        for (const auto& item : seldon::Pending().Rows()) {
            auto it = mempool.mapTx.find(item.first);
            if (it == mempool.mapTx.end() || it->GetHeight() >= unsigned(nHeight - 1) ||
                it->GetCountWithAncestors() != 1 ||
                (it->GetCountWithDescendants() != 1 && !IsSeldonSpend(it->GetTx())) ||
                it->GetModFeesWithAncestors() <
                    blockMinFeeRate.GetFee(it->GetSizeWithAncestors())) continue;
            waiting.push_back(it);
        }
        std::sort(waiting.begin(), waiting.end(), [](const auto& a, const auto& b) {
            if (a->GetHeight() != b->GetHeight()) return a->GetHeight() < b->GetHeight();
            return CompareTxMemPoolEntryByAncestorFee()(*a, *b);
        });
    }
    auto nextWaiting = waiting.cbegin();
#endif

    // Start by adding all descendants of previously added txs to mapModifiedTx
    // and modifying them for their already included ancestors
    UpdatePackagesForAdded(inBlock, mapModifiedTx);

    CTxMemPool::indexed_transaction_set::index<ancestor_score>::type::iterator mi = mempool.mapTx.get<ancestor_score>().begin();
    CTxMemPool::txiter iter;

    // Limit the number of attempts to add transactions to the block when it is
    // close to full; this is just a simple heuristic to finish quickly if the
    // mempool has a lot of entries.
    const int64_t MAX_CONSECUTIVE_FAILURES = 1000;
    int64_t nConsecutiveFailed = 0;

    while (mi != mempool.mapTx.get<ancestor_score>().end() || !mapModifiedTx.empty())
    {
        // First try to find a new transaction in mapTx to evaluate.
        if (mi != mempool.mapTx.get<ancestor_score>().end() &&
                SkipMapTxEntry(mempool.mapTx.project<0>(mi), mapModifiedTx, failedTx)) {
            ++mi;
            continue;
        }

        // Now that mi is not stale, determine which transaction to evaluate:
        // the next entry from mapTx, or the best from mapModifiedTx?
        bool fUsingModified = false;

        modtxscoreiter modit = mapModifiedTx.get<ancestor_score>().begin();
        if (mi == mempool.mapTx.get<ancestor_score>().end()) {
            // We're out of entries in mapTx; use the entry from mapModifiedTx
            iter = modit->iter;
            fUsingModified = true;
        } else {
            // Try to compare the mapTx entry to the mapModifiedTx entry
            iter = mempool.mapTx.project<0>(mi);
            if (modit != mapModifiedTx.get<ancestor_score>().end() &&
                    CompareModifiedEntry()(*modit, CTxMemPoolModifiedEntry(iter))) {
                // The best entry in mapModifiedTx has higher score
                // than the one from mapTx.
                // Switch which transaction (package) to consider
                iter = modit->iter;
                fUsingModified = true;
            } else {
                // Either no entry in mapModifiedTx, or it's worse than mapTx.
#ifdef ENABLE_SELDON
                // Only substitute at the position of a standalone pool entry.
                // Keep the original cursor if we select another entry.
                while (nextWaiting != waiting.cend() &&
                       SkipMapTxEntry(*nextWaiting, mapModifiedTx, failedTx))
                    ++nextWaiting;
                if (nextWaiting != waiting.cend() && standalonePool(iter)) {
                    const auto chosen = *nextWaiting++;
                    if (chosen == iter) ++mi;
                    iter = chosen;
                } else
#endif
                {
                    ++mi;
                }
            }
        }

        // We skip mapTx entries that are inBlock, and mapModifiedTx shouldn't
        // contain anything that is inBlock.
        assert(!inBlock.count(iter));

        uint64_t packageSize = iter->GetSizeWithAncestors();
        CAmount packageFees = iter->GetModFeesWithAncestors();
        int64_t packageSigOpsCost = iter->GetSigOpCostWithAncestors();
        if (fUsingModified) {
            packageSize = modit->nSizeWithAncestors;
            packageFees = modit->nModFeesWithAncestors;
            packageSigOpsCost = modit->nSigOpCostWithAncestors;
        }

        if (packageFees < blockMinFeeRate.GetFee(packageSize)) {
            // Everything else we might consider has a lower fee rate
            return;
        }

        if (!TestPackage(packageSize, packageSigOpsCost)) {
            if (fUsingModified) {
                // Since we always look at the best entry in mapModifiedTx,
                // we must erase failed entries so that we can consider the
                // next best entry on the next loop iteration
                mapModifiedTx.get<ancestor_score>().erase(modit);
                failedTx.insert(iter);
            }

            ++nConsecutiveFailed;

            if (nConsecutiveFailed > MAX_CONSECUTIVE_FAILURES && BlockAlmostFull()) {
                // Give up if we're close to full and haven't succeeded in a while
                break;
            }
            continue;
        }

        CTxMemPool::setEntries ancestors;
        uint64_t nNoLimit = std::numeric_limits<uint64_t>::max();
        std::string dummy;
        mempool.CalculateMemPoolAncestors(*iter, ancestors, nNoLimit, nNoLimit, nNoLimit, nNoLimit, dummy, false);

        onlyUnconfirmed(ancestors);
        ancestors.insert(iter);

        // The serialized size is a block limit like the weight: a package
        // that does not fit counts towards giving up on a full block.
        if (!TestPackageSize(ancestors)) {
            if (fUsingModified) {
                mapModifiedTx.get<ancestor_score>().erase(modit);
                failedTx.insert(iter);
            }

            ++nConsecutiveFailed;

            if (nConsecutiveFailed > MAX_CONSECUTIVE_FAILURES && BlockAlmostFull()) {
                break;
            }
            continue;
        }

        // Test if all tx's are Final
        if (!TestPackageTransactions(ancestors)) {
            if (fUsingModified) {
                mapModifiedTx.get<ancestor_score>().erase(modit);
                failedTx.insert(iter);
            }
            continue;
        }

        // This transaction will make it in; reset the failed counter.
        nConsecutiveFailed = 0;

        // Package can be added. Sort the entries in a valid order.
        std::vector<CTxMemPool::txiter> sortedEntries;
        SortForBlock(ancestors, iter, sortedEntries);

        for (size_t i=0; i<sortedEntries.size(); ++i) {
            AddToBlock(sortedEntries[i]);
            // Erase from the modified set, if present
            mapModifiedTx.erase(sortedEntries[i]);
        }

        ++nPackagesSelected;

        // Update transactions that depend on each of these
        nDescendantsUpdated += UpdatePackagesForAdded(ancestors, mapModifiedTx);
    }
}

void IncrementExtraNonce(CBlock* pblock, const CBlockIndex* pindexPrev, unsigned int& nExtraNonce)
{
    // Update nExtraNonce
    static uint256 hashPrevBlock;
    if (hashPrevBlock != pblock->hashPrevBlock)
    {
        nExtraNonce = 0;
        hashPrevBlock = pblock->hashPrevBlock;
    }
    ++nExtraNonce;
    unsigned int nHeight = pindexPrev->nHeight+1; // Height first in coinbase required for block.version=2
    CMutableTransaction txCoinbase(*pblock->vtx[0]);
    txCoinbase.vin[0].scriptSig = (CScript() << nHeight << CScriptNum(nExtraNonce)) + COINBASE_FLAGS;
    assert(txCoinbase.vin[0].scriptSig.size() <= 100);

    pblock->vtx[0] = MakeTransactionRef(std::move(txCoinbase));
    pblock->hashMerkleRoot = BlockMerkleRoot(*pblock);
}


MiningScanResult ScanBlockNonces(CBlockHeader& block, const arith_uint256& target,
                                uint32_t max_tries, uint64_t& hashes_done)
{
    bool kawpow = block.nTime >= nKAWPOWActivationTime;
    if (bNetwork.fSHA256Mining) kawpow = false;
    hashes_done = 0;
    for (uint32_t attempt = 0; attempt < max_tries; ++attempt) {
        boost::this_thread::interruption_point();
        uint256 mix;
        const uint256 hash = block.GetHashFull(mix);
        ++hashes_done;
        if (UintToArith256(hash) <= target) {
            block.mix_hash = mix;
            return MiningScanResult::FOUND;
        }
        // Test the last nonce once, then rebuild rather than wrapping and
        // repeating the same work. The other algorithm's nonce is untouched.
        if (kawpow) {
            if (block.nNonce64 == std::numeric_limits<uint64_t>::max())
                return MiningScanResult::EXHAUSTED;
            ++block.nNonce64;
        } else {
            if (block.nNonce == std::numeric_limits<uint32_t>::max())
                return MiningScanResult::EXHAUSTED;
            ++block.nNonce;
        }
    }
    return MiningScanResult::MORE;
}

static bool ProcessBlockFound(const CBlock* pblock, const CChainParams& chainparams)
{
    LogPrintf("%s\n", pblock->ToString());
    LogPrintf("generated %s\n", FormatMoney(pblock->vtx[0]->vout[0].nValue));

    // Found a solution
    {
        LOCK(cs_main);
        if (pblock->hashPrevBlock != chainActive.Tip()->GetBlockHash())
            return error("ProcessBlockFound -- generated block is stale");
    }

    // Inform about the new block
    GetMainSignals().BlockFound(pblock->GetHash());

    // Process this block the same as if we had received it from another node
    //CValidationState state;
    //std::shared_ptr<CBlock> shared_pblock = std::make_shared<CBlock>(pblock);
    std::shared_ptr<const CBlock> shared_pblock = std::make_shared<const CBlock>(*pblock);
    if (!ProcessNewBlock(chainparams, shared_pblock, true, nullptr))
        return error("ProcessBlockFound -- ProcessNewBlock() failed, block not accepted");

    return true;
}

/** Regtest only: the first -minertemplatefailures templates the internal miner
 *  asks for are refused, the way a template that does not pass
 *  TestBlockValidity is. */
static void MinerTemplateFailurePoint(const CChainParams& chainparams)
{
    static std::atomic<int64_t> nRefused{0};
    if (!chainparams.MineBlocksOnDemand())
        return;
    if (nRefused.load() >= gArgs.GetArg("-minertemplatefailures", 0))
        return;
    ++nRefused;
    throw std::runtime_error("template refused by -minertemplatefailures");
}

static void NeuraiMiner(const CChainParams& chainparams)
{
    LogPrintf("NeuraiMiner -- started\n");
    SetThreadPriority(THREAD_PRIORITY_LOWEST);
    RenameThread("neurai-miner");

    try {
#ifdef ENABLE_WALLET
        // Wallets are loaded before RPC mining starts and are destroyed only
        // after GenerateNeurais(false, ...) has joined all mining threads.
        if (vpwallets.empty()) {
            LogPrintf("NeuraiMiner -- Wallet not available\n");
            return;
        }
        CWallet* wallet = vpwallets.front();
        std::shared_ptr<CReserveScript> coinbaseScript;
        wallet->GetScriptForMining(coinbaseScript);
        if (!coinbaseScript || coinbaseScript->reserveScript.empty())
            throw std::runtime_error("No coinbase script available (mining requires a wallet)");

        unsigned int extraNonce = 0;
        while (true) {
            boost::this_thread::interruption_point();
            const unsigned int transactionsUpdated = mempool.GetTransactionsUpdated();
            CBlockIndex* previous;
            std::unique_ptr<CBlockTemplate> blockTemplate;
            bool fTemplateRejected = false;
            {
                // The template, parent and extranonce must describe one tip.
                LOCK(cs_main);
                previous = chainActive.Tip();
                if (!previous) return;
                try {
                    MinerTemplateFailurePoint(chainparams);
                    blockTemplate = BlockAssembler(chainparams).CreateNewBlock(coinbaseScript->reserveScript);
                } catch (const std::runtime_error& e) {
                    // The template did not pass TestBlockValidity. CreateNewBlock
                    // has dropped the transaction it blames, so the next
                    // template can succeed: keep mining.
                    LogPrintf("NeuraiMiner -- template rejected, retrying: %s\n", e.what());
                    ++nMinerTemplatesRejected;
                    fTemplateRejected = true;
                }
                if (!fTemplateRejected) {
                    if (!blockTemplate)
                        throw std::runtime_error("Could not create a mining template");
                    IncrementExtraNonce(&blockTemplate->block, previous, extraNonce);
                }
            }
            if (fTemplateRejected) {
                MilliSleep(1000);
                continue;
            }
            CBlock& block = blockTemplate->block;
            const int64_t started = GetTime();
            arith_uint256 target = arith_uint256().SetCompact(block.nBits);
            while (true) {
                uint64_t hashes = 0;
                const MiningScanResult result = ScanBlockNonces(block, target, 256, hashes);
                const uint64_t total = nHashesDone.fetch_add(hashes) + hashes;
                nHashesPerSec.store(total / ((GetTimeMicros() - nMiningTimeStart) / 1000000 + 1));
                if (result == MiningScanResult::FOUND) {
                    SetThreadPriority(THREAD_PRIORITY_NORMAL);
                    const bool accepted = ProcessBlockFound(&block, chainparams);
                    SetThreadPriority(THREAD_PRIORITY_LOWEST);
                    if (accepted) {
                        coinbaseScript->KeepScript();
                        if (chainparams.MineBlocksOnDemand()) return;
                    }
                    // A found (or stale) solution needs a new template.
                    break;
                }
                if (result == MiningScanResult::EXHAUSTED) break;
                if (mempool.GetTransactionsUpdated() != transactionsUpdated && GetTime() - started > 60)
                    break;
                {
                    LOCK(cs_main);
                    if (previous != chainActive.Tip()) break;
                    if (UpdateTime(&block, chainparams.GetConsensus(), previous) < 0) break;
                    if (chainparams.GetConsensus().fPowAllowMinDifficultyBlocks)
                        target.SetCompact(block.nBits);
                }
            }
        }
#else
        LogPrintf("NeuraiMiner -- Mining requires wallet support\n");
#endif
    } catch (const boost::thread_interrupted&) {
        LogPrintf("NeuraiMiner -- terminated\n");
    } catch (const std::exception& e) {
        LogPrintf("NeuraiMiner -- local error: %s\n", e.what());
    }
}

int GenerateNeurais(bool generate, int threads, const CChainParams& chainparams)
{
    // Serialize concurrent start/stop RPCs. Joining before returning also
    // keeps old workers away from metrics resets and wallet/chain teardown.
    static CCriticalSection cs_mining;
    static std::unique_ptr<boost::thread_group> minerThreads;
    LOCK(cs_mining);
    const int cores = GetNumCores();
    if (threads < 0) threads = cores;
    if (minerThreads) {
        minerThreads->interrupt_all();
        minerThreads->join_all();
        minerThreads.reset();
    }
    nMiningTimeStart = GetTimeMicros();
    nHashesDone.store(0);
    nHashesPerSec.store(0);
    generate = generate && threads != 0;
    gArgs.ForceSetArg("-gen", generate ? "1" : "0");
    gArgs.ForceSetArg("-genproclimit", itostr(threads));
    if (!generate) return cores;

    minerThreads.reset(new boost::thread_group());
    for (int i = 0; i < threads; ++i)
        minerThreads->create_thread(boost::bind(&NeuraiMiner, boost::cref(chainparams)));
    return cores;
}
