// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2016 The Bitcoin Core developers
// Copyright (c) 2017-2021 The Neurai developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "txmempool.h"

#include "chainparams.h"

#include "consensus/consensus.h"
#include "consensus/tx_verify.h"
#include "consensus/validation.h"
#include "validation.h"
#ifdef ENABLE_SELDON
#include <pending.h>
#endif
#include "policy/policy.h"
#include "policy/fees.h"
#include "reverse_iterator.h"
#include "streams.h"
#include "timedata.h"
#include "util.h"
#include "utilmoneystr.h"
#include "utiltime.h"
#include "hash.h"

CTxMemPoolEntry::CTxMemPoolEntry(const CTransactionRef& _tx, const CAmount& _nFee,
                                 int64_t _nTime, unsigned int _entryHeight,
                                 bool _spendsCoinbase, int64_t _sigOpsCost, LockPoints lp,
                                 bool _fUsesChainContext):
    tx(_tx), nFee(_nFee), nTime(_nTime), entryHeight(_entryHeight),
    spendsCoinbase(_spendsCoinbase), sigOpCost(_sigOpsCost), lockPoints(lp),
    fUsesChainContext(_fUsesChainContext)
{
    nTxWeight = GetTransactionWeight(*tx);
    nUsageSize = RecursiveDynamicUsage(tx);

    nCountWithDescendants = 1;
    nSizeWithDescendants = GetTxSize();
    nModFeesWithDescendants = nFee;

    feeDelta = 0;

    nCountWithAncestors = 1;
    nSizeWithAncestors = GetTxSize();
    nModFeesWithAncestors = nFee;
    nSigOpCostWithAncestors = sigOpCost;
}

void CTxMemPoolEntry::UpdateFeeDelta(int64_t newFeeDelta)
{
    nModFeesWithDescendants += newFeeDelta - feeDelta;
    nModFeesWithAncestors += newFeeDelta - feeDelta;
    feeDelta = newFeeDelta;
}

void CTxMemPoolEntry::UpdateLockPoints(const LockPoints& lp)
{
    lockPoints = lp;
}

size_t CTxMemPoolEntry::GetTxSize() const
{
    return GetVirtualTransactionSize(nTxWeight, sigOpCost, nWorkWeight);
}

void CTxMemPoolEntry::SetWorkWeight(int64_t workWeight)
{
    const int64_t nOldSize = GetTxSize();
    nWorkWeight = workWeight;
    const int64_t nDelta = static_cast<int64_t>(GetTxSize()) - nOldSize;
    nSizeWithDescendants += nDelta;
    nSizeWithAncestors += nDelta;
}

// Update the given tx for any in-mempool descendants.
// Assumes that setMemPoolChildren is correct for the given tx and all
// descendants.
void CTxMemPool::UpdateForDescendants(txiter updateIt, cacheMap &cachedDescendants, const std::set<uint256> &setExclude)
{
    setEntries stageEntries, setAllDescendants;
    stageEntries = GetMemPoolChildren(updateIt);

    while (!stageEntries.empty()) {
        const txiter cit = *stageEntries.begin();
        setAllDescendants.insert(cit);
        stageEntries.erase(cit);
        const setEntries &setChildren = GetMemPoolChildren(cit);
        for (const txiter childEntry : setChildren) {
            cacheMap::iterator cacheIt = cachedDescendants.find(childEntry);
            if (cacheIt != cachedDescendants.end()) {
                // We've already calculated this one, just add the entries for this set
                // but don't traverse again.
                for (const txiter cacheEntry : cacheIt->second) {
                    setAllDescendants.insert(cacheEntry);
                }
            } else if (!setAllDescendants.count(childEntry)) {
                // Schedule for later processing
                stageEntries.insert(childEntry);
            }
        }
    }
    // setAllDescendants now contains all in-mempool descendants of updateIt.
    // Update and add to cached descendant map
    int64_t modifySize = 0;
    CAmount modifyFee = 0;
    int64_t modifyCount = 0;
    for (txiter cit : setAllDescendants) {
        if (!setExclude.count(cit->GetTx().GetHash())) {
            modifySize += cit->GetTxSize();
            modifyFee += cit->GetModifiedFee();
            modifyCount++;
            cachedDescendants[updateIt].insert(cit);
            // Update ancestor state for each descendant
            mapTx.modify(cit, update_ancestor_state(updateIt->GetTxSize(), updateIt->GetModifiedFee(), 1, updateIt->GetSigOpCost()));
        }
    }
    mapTx.modify(updateIt, update_descendant_state(modifySize, modifyFee, modifyCount));
}

// vHashesToUpdate is the set of transaction hashes from a disconnected block
// which has been re-added to the mempool.
// for each entry, look for descendants that are outside vHashesToUpdate, and
// add fee/size information for such descendants to the parent.
// for each such descendant, also update the ancestor state to include the parent.
void CTxMemPool::UpdateTransactionsFromBlock(const std::vector<uint256> &vHashesToUpdate)
{
    LOCK(cs);
    // For each entry in vHashesToUpdate, store the set of in-mempool, but not
    // in-vHashesToUpdate transactions, so that we don't have to recalculate
    // descendants when we come across a previously seen entry.
    cacheMap mapMemPoolDescendantsToUpdate;

    // Use a set for lookups into vHashesToUpdate (these entries are already
    // accounted for in the state of their ancestors)
    std::set<uint256> setAlreadyIncluded(vHashesToUpdate.begin(), vHashesToUpdate.end());

    // Iterate in reverse, so that whenever we are looking at a transaction
    // we are sure that all in-mempool descendants have already been processed.
    // This maximizes the benefit of the descendant cache and guarantees that
    // setMemPoolChildren will be updated, an assumption made in
    // UpdateForDescendants.
    for (const uint256 &hash : reverse_iterate(vHashesToUpdate)) {
        // we cache the in-mempool children to avoid duplicate updates
        setEntries setChildren;
        // calculate children from mapNextTx
        txiter it = mapTx.find(hash);
        if (it == mapTx.end()) {
            continue;
        }
        auto iter = mapNextTx.lower_bound(COutPoint(hash, 0));
        // First calculate the children, and update setMemPoolChildren to
        // include them, and update their setMemPoolParents to include this tx.
        for (; iter != mapNextTx.end() && iter->first->hash == hash; ++iter) {
            const uint256 &childHash = iter->second->GetHash();
            txiter childIter = mapTx.find(childHash);
            assert(childIter != mapTx.end());
            // We can skip updating entries we've encountered before or that
            // are in the block (which are already accounted for).
            if (setChildren.insert(childIter).second && !setAlreadyIncluded.count(childHash)) {
                UpdateChild(it, childIter, true);
                UpdateParent(childIter, it, true);
            }
        }
        UpdateForDescendants(it, mapMemPoolDescendantsToUpdate, setAlreadyIncluded);
    }
}

bool CTxMemPool::CalculateMemPoolAncestors(const CTxMemPoolEntry &entry, setEntries &setAncestors, uint64_t limitAncestorCount, uint64_t limitAncestorSize, uint64_t limitDescendantCount, uint64_t limitDescendantSize, std::string &errString, bool fSearchForParents /* = true */) const
{
    LOCK(cs);

    setEntries parentHashes;
    const CTransaction &tx = entry.GetTx();

    if (fSearchForParents) {
        // Get parents of this transaction that are in the mempool
        // GetMemPoolParents() is only valid for entries in the mempool, so we
        // iterate mapTx to find parents.
        for (unsigned int i = 0; i < tx.vin.size(); i++) {
            txiter piter = mapTx.find(tx.vin[i].prevout.hash);
            if (piter != mapTx.end()) {
                parentHashes.insert(piter);
                if (parentHashes.size() + 1 > limitAncestorCount) {
                    errString = strprintf("too many unconfirmed parents [limit: %u]", limitAncestorCount);
                    return false;
                }
            }
        }
    } else {
        // If we're not searching for parents, we require this to be an
        // entry in the mempool already.
        txiter it = mapTx.iterator_to(entry);
        parentHashes = GetMemPoolParents(it);
    }

    size_t totalSizeWithAncestors = entry.GetTxSize();

    while (!parentHashes.empty()) {
        txiter stageit = *parentHashes.begin();

        setAncestors.insert(stageit);
        parentHashes.erase(stageit);
        totalSizeWithAncestors += stageit->GetTxSize();

        if (stageit->GetSizeWithDescendants() + entry.GetTxSize() > limitDescendantSize) {
            errString = strprintf("exceeds descendant size limit for tx %s got: %u [limit: %u]", stageit->GetTx().GetHash().ToString(),stageit->GetSizeWithDescendants() + entry.GetTxSize(), limitDescendantSize);
            return false;
        } else if (stageit->GetCountWithDescendants() + 1 > limitDescendantCount) {
            errString = strprintf("too many descendants for tx %s [limit: %u]", stageit->GetTx().GetHash().ToString(), limitDescendantCount);
            return false;
        } else if (totalSizeWithAncestors > limitAncestorSize) {
            errString = strprintf("exceeds ancestor size limit [limit: %u]", limitAncestorSize);
            return false;
        }

        const setEntries & setMemPoolParents = GetMemPoolParents(stageit);
        for (const txiter &phash : setMemPoolParents) {
            // If this is a new ancestor, add it.
            if (setAncestors.count(phash) == 0) {
                parentHashes.insert(phash);
            }
            if (parentHashes.size() + setAncestors.size() + 1 > limitAncestorCount) {
                errString = strprintf("too many unconfirmed ancestors [limit: %u]", limitAncestorCount);
                return false;
            }
        }
    }

    return true;
}

void CTxMemPool::UpdateAncestorsOf(bool add, txiter it, setEntries &setAncestors)
{
    setEntries parentIters = GetMemPoolParents(it);
    // add or remove this tx as a child of each parent
    for (txiter piter : parentIters) {
        UpdateChild(piter, it, add);
    }
    const int64_t updateCount = (add ? 1 : -1);
    const int64_t updateSize = updateCount * it->GetTxSize();
    const CAmount updateFee = updateCount * it->GetModifiedFee();
    for (txiter ancestorIt : setAncestors) {
        mapTx.modify(ancestorIt, update_descendant_state(updateSize, updateFee, updateCount));
    }
}

void CTxMemPool::UpdateEntryForAncestors(txiter it, const setEntries &setAncestors)
{
    int64_t updateCount = setAncestors.size();
    int64_t updateSize = 0;
    CAmount updateFee = 0;
    int64_t updateSigOpsCost = 0;
    for (txiter ancestorIt : setAncestors) {
        updateSize += ancestorIt->GetTxSize();
        updateFee += ancestorIt->GetModifiedFee();
        updateSigOpsCost += ancestorIt->GetSigOpCost();
    }
    mapTx.modify(it, update_ancestor_state(updateSize, updateFee, updateCount, updateSigOpsCost));
}

void CTxMemPool::UpdateChildrenForRemoval(txiter it)
{
    const setEntries &setMemPoolChildren = GetMemPoolChildren(it);
    for (txiter updateIt : setMemPoolChildren) {
        UpdateParent(updateIt, it, false);
    }
}

void CTxMemPool::UpdateForRemoveFromMempool(const setEntries &entriesToRemove, bool updateDescendants)
{
    // For each entry, walk back all ancestors and decrement size associated with this
    // transaction
    const uint64_t nNoLimit = std::numeric_limits<uint64_t>::max();
    if (updateDescendants) {
        // updateDescendants should be true whenever we're not recursively
        // removing a tx and all its descendants, eg when a transaction is
        // confirmed in a block.
        // Here we only update statistics and not data in mapLinks (which
        // we need to preserve until we're finished with all operations that
        // need to traverse the mempool).
        for (txiter removeIt : entriesToRemove) {
            setEntries setDescendants;
            CalculateDescendants(removeIt, setDescendants);
            setDescendants.erase(removeIt); // don't update state for self
            int64_t modifySize = -((int64_t)removeIt->GetTxSize());
            CAmount modifyFee = -removeIt->GetModifiedFee();
            int modifySigOps = -removeIt->GetSigOpCost();
            for (txiter dit : setDescendants) {
                mapTx.modify(dit, update_ancestor_state(modifySize, modifyFee, -1, modifySigOps));
            }
        }
    }
    for (txiter removeIt : entriesToRemove) {
        setEntries setAncestors;
        const CTxMemPoolEntry &entry = *removeIt;
        std::string dummy;
        // Since this is a tx that is already in the mempool, we can call CMPA
        // with fSearchForParents = false.  If the mempool is in a consistent
        // state, then using true or false should both be correct, though false
        // should be a bit faster.
        // However, if we happen to be in the middle of processing a reorg, then
        // the mempool can be in an inconsistent state.  In this case, the set
        // of ancestors reachable via mapLinks will be the same as the set of
        // ancestors whose packages include this transaction, because when we
        // add a new transaction to the mempool in addUnchecked(), we assume it
        // has no children, and in the case of a reorg where that assumption is
        // false, the in-mempool children aren't linked to the in-block tx's
        // until UpdateTransactionsFromBlock() is called.
        // So if we're being called during a reorg, ie before
        // UpdateTransactionsFromBlock() has been called, then mapLinks[] will
        // differ from the set of mempool parents we'd calculate by searching,
        // and it's important that we use the mapLinks[] notion of ancestor
        // transactions as the set of things to update for removal.
        CalculateMemPoolAncestors(entry, setAncestors, nNoLimit, nNoLimit, nNoLimit, nNoLimit, dummy, false);
        // Note that UpdateAncestorsOf severs the child links that point to
        // removeIt in the entries for the parents of removeIt.
        UpdateAncestorsOf(false, removeIt, setAncestors);
    }
    // After updating all the ancestor sizes, we can now sever the link between each
    // transaction being removed and any mempool children (ie, update setMemPoolParents
    // for each direct child of a transaction being removed).
    for (txiter removeIt : entriesToRemove) {
        UpdateChildrenForRemoval(removeIt);
    }
}

void CTxMemPoolEntry::UpdateDescendantState(int64_t modifySize, CAmount modifyFee, int64_t modifyCount)
{
    nSizeWithDescendants += modifySize;
    assert(int64_t(nSizeWithDescendants) > 0);
    nModFeesWithDescendants += modifyFee;
    nCountWithDescendants += modifyCount;
    assert(int64_t(nCountWithDescendants) > 0);
}

void CTxMemPoolEntry::UpdateAncestorState(int64_t modifySize, CAmount modifyFee, int64_t modifyCount, int modifySigOps)
{
    nSizeWithAncestors += modifySize;
    assert(int64_t(nSizeWithAncestors) > 0);
    nModFeesWithAncestors += modifyFee;
    nCountWithAncestors += modifyCount;
    assert(int64_t(nCountWithAncestors) > 0);
    nSigOpCostWithAncestors += modifySigOps;
    assert(int(nSigOpCostWithAncestors) >= 0);
}

CTxMemPool::CTxMemPool(CBlockPolicyEstimator* estimator) :
    nTransactionsUpdated(0), minerPolicyEstimator(estimator)
{
    _clear(); //lock free clear

    // Sanity checks off by default for performance, because otherwise
    // accepting transactions becomes O(N^2) where N is the number
    // of transactions in the pool
    nCheckFrequency = 0;
}

bool CTxMemPool::isSpent(const COutPoint& outpoint)
{
    LOCK(cs);
    return mapNextTx.count(outpoint);
}

unsigned int CTxMemPool::GetTransactionsUpdated() const
{
    LOCK(cs);
    return nTransactionsUpdated;
}

void CTxMemPool::AddTransactionsUpdated(unsigned int n)
{
    LOCK(cs);
    nTransactionsUpdated += n;
}

bool CTxMemPool::addUnchecked(const uint256& hash, const CTxMemPoolEntry &entry, setEntries &setAncestors, bool validFeeEstimate)
{
    NotifyEntryAdded(entry.GetSharedTx());
    // Add to memory pool without checking anything.
    // Used by AcceptToMemoryPool(), which DOES do
    // all the appropriate checks.
    LOCK(cs);
    indexed_transaction_set::iterator newit = mapTx.insert(entry).first;
#ifdef ENABLE_SELDON
    if (this == &mempool && seldon::Incremental()) seldon::Pending().Insert(newit->GetSharedTx());
#endif
    mapLinks.insert(std::make_pair(newit, TxLinks()));

    // Update transaction for any feeDelta created by PrioritiseTransaction
    // TODO: refactor so that the fee delta is calculated before inserting
    // into mapTx.
    std::map<uint256, CAmount>::const_iterator pos = mapDeltas.find(hash);
    if (pos != mapDeltas.end()) {
        const CAmount &delta = pos->second;
        if (delta) {
            mapTx.modify(newit, update_fee_delta(delta));
        }
    }

    // Update cachedInnerUsage to include contained transaction's usage.
    // (When we update the entry for in-mempool parents, memory usage will be
    // further updated.)
    cachedInnerUsage += entry.DynamicMemoryUsage();

    const CTransaction& tx = newit->GetTx();
    std::set<uint256> setParentTransactions;
    for (unsigned int i = 0; i < tx.vin.size(); i++) {
        mapNextTx.insert(std::make_pair(&tx.vin[i].prevout, &tx));
        setParentTransactions.insert(tx.vin[i].prevout.hash);
    }
    // NIP-014: index reference inputs
    if (tx.nVersion == 3) {
        for (const auto& refin : tx.vrefin) {
            mapRefTx[refin].insert(tx.GetHash());
        }
    }
    // Don't bother worrying about child transactions of this one.
    // Normal case of a new transaction arriving is that there can't be any
    // children, because such children would be orphans.
    // An exception to that is if a transaction enters that used to be in a block.
    // In that case, our disconnect block logic will call UpdateTransactionsFromBlock
    // to clean up the mess we're leaving here.

    // Update ancestors with information about this tx
    for (const uint256 &phash : setParentTransactions) {
        txiter pit = mapTx.find(phash);
        if (pit != mapTx.end()) {
            UpdateParent(newit, pit, true);
        }
    }
    UpdateAncestorsOf(true, newit, setAncestors);
    UpdateEntryForAncestors(newit, setAncestors);

    nTransactionsUpdated++;
    totalTxSize += entry.GetTxSize();
    if (entry.GetUsesChainContext()) nChainContextWeight += entry.GetTxWeight();
    if (minerPolicyEstimator) {minerPolicyEstimator->processTransaction(entry, validFeeEstimate);}

    vTxHashes.emplace_back(tx.GetWitnessHash(), newit);
    newit->vTxHashesIdx = vTxHashes.size() - 1;

    return true;
}

void CTxMemPool::refreshDestinationIndexes(CCoinsView& coins, int nextHeight)
{
    if (!fAddressIndex && !fSpentIndex) return;
    LOCK(cs);
    mapAddress.clear();
    mapAddressInserted.clear();
    mapSpent.clear();
    mapSpentInserted.clear();
    CCoinsViewMemPool overlay(&coins, *this);
    for (const auto& entry : mapTx) {
        CCoinsViewCache view(&overlay);
        if (fAddressIndex) addAddressIndex(entry, view, nextHeight);
        if (fSpentIndex) addSpentIndex(entry, view, nextHeight);
    }
}

void CTxMemPool::addAddressIndex(const CTxMemPoolEntry &entry, const CCoinsViewCache &view, int nextHeight)
{
    LOCK(cs);
    const CTransaction& tx = entry.GetTx();
    std::vector<CMempoolAddressDeltaKey> inserted;

    uint256 txhash = tx.GetHash();
    for (unsigned int j = 0; j < tx.vin.size(); j++) {
        const COutPoint& prev = tx.vin[j].prevout;
        const Coin& coin = view.AccessCoin(prev);
        const CIndexedOutput indexed(coin.out, coin.nHeight == MEMPOOL_HEIGHT ? nextHeight : coin.nHeight);
        if (indexed.destination.IsNull()) continue;
        CMempoolAddressDeltaKey key(indexed.destination, indexed.asset, txhash, j, 1);
        mapAddress.emplace(key, CMempoolAddressDelta(entry.GetTime(), -indexed.amount, prev.hash, prev.n));
        inserted.push_back(key);
    }

    for (unsigned int k = 0; k < tx.vout.size(); k++) {
        const CIndexedOutput indexed(tx.vout[k], nextHeight);
        if (indexed.destination.IsNull()) continue;
        CMempoolAddressDeltaKey key(indexed.destination, indexed.asset, txhash, k, 0);
        mapAddress.emplace(key, CMempoolAddressDelta(entry.GetTime(), indexed.amount));
        inserted.push_back(key);
    }

    mapAddressInserted.insert(std::make_pair(txhash, inserted));
}

bool CTxMemPool::getAddressIndex(std::vector<CDestinationIndexData> &addresses, std::string assetName,
                                 std::vector<std::pair<CMempoolAddressDeltaKey, CMempoolAddressDelta> > &results)
{
    LOCK(cs);
    for (std::vector<CDestinationIndexData>::iterator it = addresses.begin(); it != addresses.end(); it++) {
        addressDeltaMap::iterator ait = mapAddress.lower_bound(CMempoolAddressDeltaKey(*it, assetName));
        while (ait != mapAddress.end() && (*ait).first.addressBytes == (*it).payload && (*ait).first.type == (*it).type
                && (*ait).first.asset == assetName) {
            results.push_back(*ait);
            ait++;
        }
    }
    return true;
}

bool CTxMemPool::getAddressIndex(std::vector<CDestinationIndexData> &addresses,
                                 std::vector<std::pair<CMempoolAddressDeltaKey, CMempoolAddressDelta> > &results)
{
    LOCK(cs);
    for (std::vector<CDestinationIndexData>::iterator it = addresses.begin(); it != addresses.end(); it++) {
        addressDeltaMap::iterator ait = mapAddress.lower_bound(CMempoolAddressDeltaKey(*it));
        while (ait != mapAddress.end() && (*ait).first.addressBytes == (*it).payload && (*ait).first.type == (*it).type) {
            results.push_back(*ait);
            ait++;
        }
    }
    return true;
}

bool CTxMemPool::removeAddressIndex(const uint256 txhash)
{
    LOCK(cs);
    addressDeltaMapInserted::iterator it = mapAddressInserted.find(txhash);

    if (it != mapAddressInserted.end()) {
        std::vector<CMempoolAddressDeltaKey> keys = (*it).second;
        for (std::vector<CMempoolAddressDeltaKey>::iterator mit = keys.begin(); mit != keys.end(); mit++) {
            mapAddress.erase(*mit);
        }
        mapAddressInserted.erase(it);
    }

    return true;
}

void CTxMemPool::addSpentIndex(const CTxMemPoolEntry &entry, const CCoinsViewCache &view, int nextHeight)
{
    LOCK(cs);

    const CTransaction& tx = entry.GetTx();
    std::vector<CSpentIndexKey> inserted;

    uint256 txhash = tx.GetHash();
    for (unsigned int j = 0; j < tx.vin.size(); j++) {
        const COutPoint& prev = tx.vin[j].prevout;
        const Coin& coin = view.AccessCoin(prev);
        const CIndexedOutput indexed(coin.out, coin.nHeight == MEMPOOL_HEIGHT ? nextHeight : coin.nHeight);
        CSpentIndexKey key(prev.hash, prev.n);
        mapSpent.emplace(key, CSpentIndexValue(txhash, j, -1, coin.out.nValue, indexed.destination));
        inserted.push_back(key);
    }

    mapSpentInserted.insert(std::make_pair(txhash, inserted));
}

bool CTxMemPool::getSpentIndex(CSpentIndexKey &key, CSpentIndexValue &value)
{
    LOCK(cs);
    mapSpentIndex::iterator it;

    it = mapSpent.find(key);
    if (it != mapSpent.end()) {
        value = it->second;
        return true;
    }
    return false;
}

bool CTxMemPool::removeSpentIndex(const uint256 txhash)
{
    LOCK(cs);
    mapSpentIndexInserted::iterator it = mapSpentInserted.find(txhash);

    if (it != mapSpentInserted.end()) {
        std::vector<CSpentIndexKey> keys = (*it).second;
        for (std::vector<CSpentIndexKey>::iterator mit = keys.begin(); mit != keys.end(); mit++) {
            mapSpent.erase(*mit);
        }
        mapSpentInserted.erase(it);
    }

    return true;
}

void CTxMemPool::removeUnchecked(txiter it, MemPoolRemovalReason reason)
{
    NotifyEntryRemoved(it->GetSharedTx(), reason);
    const uint256 hash = it->GetTx().GetHash();
    for (const CTxIn& txin : it->GetTx().vin)
        mapNextTx.erase(txin.prevout);

    // NIP-014: clean up reference input index
    if (it->GetTx().nVersion == 3) {
        for (const auto& refin : it->GetTx().vrefin) {
            auto refIt = mapRefTx.find(refin);
            if (refIt != mapRefTx.end()) {
                refIt->second.erase(hash);
                if (refIt->second.empty()) {
                    mapRefTx.erase(refIt);
                }
            }
        }
    }

    if (vTxHashes.size() > 1) {
        vTxHashes[it->vTxHashesIdx] = std::move(vTxHashes.back());
        vTxHashes[it->vTxHashesIdx].second->vTxHashesIdx = it->vTxHashesIdx;
        vTxHashes.pop_back();
        if (vTxHashes.size() * 2 < vTxHashes.capacity())
            vTxHashes.shrink_to_fit();
    } else
        vTxHashes.clear();

    totalTxSize -= it->GetTxSize();
    if (it->GetUsesChainContext()) nChainContextWeight -= it->GetTxWeight();
    cachedInnerUsage -= it->DynamicMemoryUsage();
    cachedInnerUsage -= memusage::DynamicUsage(mapLinks[it].parents) + memusage::DynamicUsage(mapLinks[it].children);
    mapLinks.erase(it);
#ifdef ENABLE_SELDON
    if (this == &mempool && seldon::Incremental()) seldon::Pending().Remove(hash);
#endif
    mapTx.erase(it);
    nTransactionsUpdated++;
    if (minerPolicyEstimator) {minerPolicyEstimator->removeTx(hash, false);}
    removeAddressIndex(hash);
    removeSpentIndex(hash);

    /** XNA START */
    // If the transaction being removed from the mempool is locking other reissues. Free them
    if (mapReissuedTx.count(hash)) {
        if (mapReissuedAssets.count(mapReissuedTx.at(hash))) {
            mapReissuedAssets.erase(mapReissuedTx.at((hash)));
            mapReissuedTx.erase(hash);
        }
    }

    // Erase from the asset mempool maps if they match txid
    if (mapHashToAsset.count(hash)) {
        mapAssetToHash.erase(mapHashToAsset.at(hash));
        mapHashToAsset.erase(hash);
    }

    // Erase from the restricted asset mempool maps if they match txids
    if (mapHashToAddressMarkedFrozen.count(hash)) {
        for (auto item : mapHashToAddressMarkedFrozen.at(hash))
            mapAddressesMarkedFrozen.at(item).erase(hash);
        mapHashToAddressMarkedFrozen.erase(hash);
    }

    if (mapHashMarkedGlobalFrozen.count(hash)) {
        for (auto item : mapHashMarkedGlobalFrozen.at(hash))
            mapAssetMarkedGlobalFrozen.at(item).erase(hash);
        mapHashMarkedGlobalFrozen.erase(hash);
    }

    if (mapHashQualifiersChanged.count(hash)) {
        for (auto item : mapHashQualifiersChanged.at(hash))
            mapAddressesQualifiersChanged.at(item).erase(hash);
        mapHashQualifiersChanged.erase(hash);
    }

    if (mapHashVerifierChanged.count(hash)) {
        for (auto item : mapHashVerifierChanged.at(hash))
            mapAssetVerifierChanged.at(item).erase(hash);
        mapHashVerifierChanged.erase(hash);
    }

    if (mapHashGlobalFreezingAssetTransactions.count(hash)) {
        for (auto item : mapHashGlobalFreezingAssetTransactions.at(hash)) {
            if (mapGlobalFreezingAssetTransactions.count(item)) {
                mapGlobalFreezingAssetTransactions.at(item).erase(hash);
                if (mapGlobalFreezingAssetTransactions.at(item).size() == 0)
                    mapGlobalFreezingAssetTransactions.erase(item);
            }
        }
        mapHashGlobalFreezingAssetTransactions.erase(hash);
    }

    if (mapHashGlobalUnFreezingAssetTransactions.count(hash)) {
        for (auto item : mapHashGlobalUnFreezingAssetTransactions.at(hash)) {
            if (mapGlobalUnFreezingAssetTransactions.count(item)) {
                mapGlobalUnFreezingAssetTransactions.at(item).erase(hash);
                if (mapGlobalUnFreezingAssetTransactions.at(item).size() == 0)
                    mapGlobalUnFreezingAssetTransactions.erase(item);
            }
        }
        mapHashGlobalUnFreezingAssetTransactions.erase(hash);
    }

    if (mapHashDepinStateChanges.count(hash)) {
        for (auto item : mapHashDepinStateChanges.at(hash)) {
            if (mapDepinStateChanges.count(item)) {
                mapDepinStateChanges.at(item).erase(hash);
                if (mapDepinStateChanges.at(item).size() == 0)
                    mapDepinStateChanges.erase(item);
            }
        }
        mapHashDepinStateChanges.erase(hash);
    }

    if (mapHashDepinHolderTransfers.count(hash)) {
        for (auto item : mapHashDepinHolderTransfers.at(hash)) {
            if (mapDepinHolderTransfers.count(item)) {
                mapDepinHolderTransfers.at(item).erase(hash);
                if (mapDepinHolderTransfers.at(item).size() == 0)
                    mapDepinHolderTransfers.erase(item);
            }
        }
        mapHashDepinHolderTransfers.erase(hash);
    }

    if (mapHashDepinOwnerAddressOps.count(hash)) {
        for (const auto& item : mapHashDepinOwnerAddressOps.at(hash)) {
            auto itOps = mapDepinOwnerAddressOps.find(item);
            if (itOps != mapDepinOwnerAddressOps.end()) {
                itOps->second.erase(hash);
                if (itOps->second.empty())
                    mapDepinOwnerAddressOps.erase(itOps);
            }
        }
        mapHashDepinOwnerAddressOps.erase(hash);
    }

    if (mapHashToAddressAddedTag.count(hash)) {
        for (auto item : mapHashToAddressAddedTag.at(hash)) {
            if (mapAddressAddedTag.count(item)) {
                mapAddressAddedTag.at(item).erase(hash);
                if (mapAddressAddedTag.at(item).size() == 0)
                    mapAddressAddedTag.erase(item);
            }
        }
        mapHashToAddressAddedTag.erase(hash);
    }

    if (mapHashToAddressRemoveTag.count(hash)) {
        for (auto item : mapHashToAddressRemoveTag.at(hash)) {
            if (mapAddressRemoveTag.count(item)) {
                mapAddressRemoveTag.at(item).erase(hash);
                if (mapAddressRemoveTag.at(item).size() == 0)
                    mapAddressRemoveTag.erase(item);
            }
        }
        mapHashToAddressRemoveTag.erase(hash);
    }
    /** XNA END */
}

// Calculates descendants of entry that are not already in setDescendants, and adds to
// setDescendants. Assumes entryit is already a tx in the mempool and setMemPoolChildren
// is correct for tx and all descendants.
// Also assumes that if an entry is in setDescendants already, then all
// in-mempool descendants of it are already in setDescendants as well, so that we
// can save time by not iterating over those entries.
void CTxMemPool::CalculateDescendants(txiter entryit, setEntries& setDescendants) const
{
    setEntries stage;
    if (setDescendants.count(entryit) == 0) {
        stage.insert(entryit);
    }
    // Traverse down the children of entry, only adding children that are not
    // accounted for in setDescendants already (because those children have either
    // already been walked, or will be walked in this iteration).
    while (!stage.empty()) {
        txiter it = *stage.begin();
        setDescendants.insert(it);
        stage.erase(it);

        const setEntries &setChildren = GetMemPoolChildren(it);
        for (const txiter &childiter : setChildren) {
            if (!setDescendants.count(childiter)) {
                stage.insert(childiter);
            }
        }
    }
}

void CTxMemPool::removeRecursive(const CTransaction &origTx, MemPoolRemovalReason reason)
{
    // Remove transaction from memory pool
    {
        LOCK(cs);
        setEntries txToRemove;
        txiter origit = mapTx.find(origTx.GetHash());
        if (origit != mapTx.end()) {
            txToRemove.insert(origit);
        } else {
            // When recursively removing but origTx isn't in the mempool
            // be sure to remove any children that are in the pool. This can
            // happen during chain re-orgs if origTx isn't re-accepted into
            // the mempool for any reason.
            for (unsigned int i = 0; i < origTx.vout.size(); i++) {
                auto it = mapNextTx.find(COutPoint(origTx.GetHash(), i));
                if (it == mapNextTx.end())
                    continue;
                txiter nextit = mapTx.find(it->second->GetHash());
                assert(nextit != mapTx.end());
                txToRemove.insert(nextit);
            }
        }
        setEntries setAllRemoves;
        for (txiter it : txToRemove) {
            CalculateDescendants(it, setAllRemoves);
        }

        RemoveStaged(setAllRemoves, false, reason);
    }
}

void CTxMemPool::removeForReorg(const CCoinsViewCache *pcoins, unsigned int nMemPoolHeight, int flags)
{
    // Remove transactions spending a coinbase which are now immature and no-longer-final transactions
    LOCK(cs);
    setEntries txToRemove;
    // Disconnected parents have already been readmitted. Include their outputs
    // when checking restricted transfers against the restored asset state.
    CCoinsViewMemPool mempoolView(const_cast<CCoinsViewCache*>(pcoins), *this);
    CCoinsViewCache assetView(&mempoolView);
    for (indexed_transaction_set::const_iterator it = mapTx.begin(); it != mapTx.end(); it++) {
        const CTransaction& tx = it->GetTx();
        LockPoints lp = it->GetLockPoints();
        bool validLP =  TestLockPointValidity(&lp);
        if (!CheckFinalTx(tx, flags) || !CheckSequenceLocks(tx, flags, &lp, validLP)) {
            // Note if CheckSequenceLocks fails the LockPoints may still be invalid
            // So it's critical that we remove the tx and not depend on the LockPoints.
            txToRemove.insert(it);
        } else if (it->GetSpendsCoinbase()) {
            for (const CTxIn& txin : tx.vin) {
                indexed_transaction_set::const_iterator it2 = mapTx.find(txin.prevout.hash);
                if (it2 != mapTx.end())
                    continue;
                const Coin &coin = pcoins->AccessCoin(txin.prevout);
                if (nCheckFrequency != 0) assert(!coin.IsSpent());
                if (coin.IsSpent() || (coin.IsCoinBase() && ((signed long)nMemPoolHeight) - coin.nHeight < GetCoinbaseMaturity())) {
                    txToRemove.insert(it);
                    break;
                }
            }
        }
        // A disconnected tag, verifier update or unfreeze can invalidate an
        // otherwise final transfer or tag command. Remove descendants
        // together after finishing the walk.
        if (passets && AreRestrictedAssetsDeployed() &&
            (mapHashToAddressAddedTag.count(tx.GetHash()) ||
             mapHashToAddressRemoveTag.count(tx.GetHash()) ||
             mapHashVerifierChanged.count(tx.GetHash()) ||
             mapHashMarkedGlobalFrozen.count(tx.GetHash()))) {
            CValidationState state;
            std::vector<std::pair<std::string, uint256>> reissues;
            if (!Consensus::CheckTxAssets(tx, state, assetView, passets,
                                         nMemPoolHeight, false, reissues) ||
                !HasOnlyExactQualifierRemovals(tx, *passets, nMemPoolHeight))
                txToRemove.insert(it);
        }
        // Reference inputs must remain confirmed and uncontested after a reorg.
        // A disconnected reference transaction may have been re-admitted to the
        // mempool, but that does not make its outputs eligible as references.
        // These dependencies are not vin ancestors, so ordinary input/sequence
        // checks above do not catch them. Remove descendants with the referencer.
        for (const COutPoint& refout : tx.vrefin) {
            if (!pcoins->HaveCoin(refout) || mapNextTx.count(refout)) {
                txToRemove.insert(it);
                break;
            }
        }
        if (!validLP) {
            mapTx.modify(it, update_lock_points(lp));
        }
    }
    setEntries setAllRemoves;
    for (txiter it : txToRemove) {
        CalculateDescendants(it, setAllRemoves);
    }
    RemoveStaged(setAllRemoves, false, MemPoolRemovalReason::REORG);
}

void CTxMemPool::removeForNewTip(std::function<bool(const CTxMemPoolEntry&)> shouldEvict)
{
    // NIP-026: walk tagged entries and ask the caller whether each one
    // still validates against the new tip. The caller (validation.cpp)
    // re-runs CheckInputs with a fresh ChainContext. Untagged entries
    // cannot contain OP_CHAINCONTEXT observations, so they are skipped.
    LOCK(cs);
    setEntries txToRemove;
    for (indexed_transaction_set::const_iterator it = mapTx.begin(); it != mapTx.end(); it++) {
        if (!it->GetUsesChainContext())
            continue;
        if (shouldEvict(*it))
            txToRemove.insert(it);
    }
    setEntries setAllRemoves;
    for (txiter it : txToRemove) {
        CalculateDescendants(it, setAllRemoves);
    }
    RemoveStaged(setAllRemoves, false, MemPoolRemovalReason::REORG);
}

void CTxMemPool::removeForDepinStateTip(CAssetsCache* assetCache, int nSpendHeight)
{
    LOCK(cs);
    if (!assetCache || (mapDepinHolderTransfers.empty() && mapDepinStateChanges.empty() && mapDepinOwnerAddressOps.empty()))
        return;

    setEntries txToRemove;

    // Holder transfers, re-judged against the new tip: the state may no longer
    // be OPEN, and an undone unfreeze or self-revocation changes what an address
    // may send. Self-revocations are valid in every state and stay.
    CCoinsViewMemPool mempoolView(pcoinsTip, *this);
    CCoinsViewCache assetView(&mempoolView);
    for (const auto& item : mapDepinHolderTransfers) {
        for (const uint256& hash : item.second) {
            indexed_transaction_set::iterator i = mapTx.find(hash);
            if (i == mapTx.end() || txToRemove.count(i))
                continue;
            CValidationState state;
            std::vector<std::pair<std::string, uint256>> reissues;
            if (!Consensus::CheckTxAssets(i->GetTx(), state, assetView, assetCache, nSpendHeight, false, reissues))
                txToRemove.insert(i);
        }
    }

    // Owner freezes and unfreezes, re-judged against the new tip: a
    // disconnected freeze or unfreeze changes whether the address is frozen,
    // and an unfreeze stays valid only while the address is frozen or
    // self-revoked.
    for (const auto& item : mapDepinOwnerAddressOps) {
        for (const uint256& hash : item.second) {
            indexed_transaction_set::iterator i = mapTx.find(hash);
            if (i == mapTx.end() || txToRemove.count(i))
                continue;
            CValidationState state;
            std::vector<std::pair<std::string, uint256>> reissues;
            if (!Consensus::CheckTxAssets(i->GetTx(), state, assetView, assetCache, nSpendHeight, false, reissues))
                txToRemove.insert(i);
        }
    }

    // Pending state operations must still be a valid transition from the tip
    for (const auto& item : mapDepinStateChanges) {
        for (const uint256& hash : item.second) {
            indexed_transaction_set::iterator i = mapTx.find(hash);
            if (i == mapTx.end())
                continue;
            bool fStillValid = true;
            for (const CTxOut& txout : i->GetTx().vout) {
                if (!txout.scriptPubKey.IsNullGlobalRestrictionAssetTxDataScript())
                    continue;
                std::string strError;
                if (!ContextualCheckGlobalAssetTxOut(txout, assetCache, nSpendHeight, strError)) {
                    fStillValid = false;
                    break;
                }
            }
            if (!fStillValid)
                txToRemove.insert(i);
        }
    }

    setEntries setAllRemoves;
    for (txiter it : txToRemove) {
        CalculateDescendants(it, setAllRemoves);
    }
    RemoveStaged(setAllRemoves, false, MemPoolRemovalReason::REORG);
}

void CTxMemPool::removeForAssetMarkerTransition(bool fNip040Active)
{
    // NIP-040: the caller detected that IsAssetMarkerNip040Active() flipped
    // for the mempool's candidate height. Every asset output must now carry
    // the marker matching the new state; transactions with the stale marker
    // can never be mined at the new target height, so drop them with their
    // descendants. Inputs are never inspected — spending legacy UTXOs is
    // always valid.
    LOCK(cs);
    setEntries txToRemove;
    for (indexed_transaction_set::const_iterator it = mapTx.begin(); it != mapTx.end(); it++) {
        for (const CTxOut& txout : it->GetTx().vout) {
            int nType = 0;
            bool fIsOwner = false;
            int nStartingIndex = 0;
            AssetMarker marker = AssetMarker::LEGACY_RVN;
            if (!txout.scriptPubKey.IsAssetScript(nType, fIsOwner, nStartingIndex, marker))
                continue;
            if ((fNip040Active && marker == AssetMarker::LEGACY_RVN) ||
                (!fNip040Active && marker == AssetMarker::NEURAI_XNA)) {
                txToRemove.insert(it);
                break;
            }
        }
    }
    setEntries setAllRemoves;
    for (txiter it : txToRemove) {
        CalculateDescendants(it, setAllRemoves);
    }
    RemoveStaged(setAllRemoves, false, MemPoolRemovalReason::REORG);
}

void CTxMemPool::removeForNoRbfTransition()
{
    // Entries admitted for a candidate height below the rule may carry a
    // replaceability signal; no block at the new target height can include
    // them, so drop them with their descendants.
    LOCK(cs);
    setEntries txToRemove;
    for (indexed_transaction_set::const_iterator it = mapTx.begin(); it != mapTx.end(); it++) {
        const CTransaction& tx = it->GetTx();
        for (const CTxIn& txin : tx.vin) {
            if (!CTxIn::IsNoRbfSequenceAllowed(tx.nVersion, txin.nSequence)) {
                txToRemove.insert(it);
                break;
            }
        }
    }
    setEntries setAllRemoves;
    for (txiter it : txToRemove) {
        CalculateDescendants(it, setAllRemoves);
    }
    RemoveStaged(setAllRemoves, false, MemPoolRemovalReason::REORG);
}

void CTxMemPool::removeForStrictAuthScriptTransition(std::function<bool(const CTxMemPoolEntry&)> isAffected)
{
    LOCK(cs);
    setEntries txToRemove;
    for (indexed_transaction_set::const_iterator it = mapTx.begin(); it != mapTx.end(); it++) {
        if (isAffected(*it)) {
            txToRemove.insert(it);
        }
    }
    setEntries setAllRemoves;
    for (txiter it : txToRemove) {
        CalculateDescendants(it, setAllRemoves);
    }
    RemoveStaged(setAllRemoves, false, MemPoolRemovalReason::REORG);
}

void CTxMemPool::removeConflicts(const CTransaction &tx)
{
    // Remove transactions which depend on inputs of tx, recursively
    LOCK(cs);
    for (const CTxIn &txin : tx.vin) {
        auto it = mapNextTx.find(txin.prevout);
        if (it != mapNextTx.end()) {
            const CTransaction &txConflict = *it->second;
            if (txConflict != tx)
            {
                ClearPrioritisation(txConflict.GetHash());
                removeRecursive(txConflict, MemPoolRemovalReason::CONFLICT);
            }
        }
    }
}


/**
 * Called when a block is connected. Removes from mempool and updates the miner fee estimator.
 */
void CTxMemPool::removeForBlock(const std::vector<CTransactionRef>& vtx, unsigned int nBlockHeight)
{
    ConnectedBlockAssetData connectedBlockAssetData;
    removeForBlock(vtx, nBlockHeight, connectedBlockAssetData);
}

/**
 * Called when a block is connected. Removes from mempool and updates the miner fee estimator.
 */
void CTxMemPool::removeForBlock(const std::vector<CTransactionRef>& vtx, unsigned int nBlockHeight, ConnectedBlockAssetData& connectedBlockData)
{
    LOCK(cs);
    std::set<uint256> setAlreadyRemoving;
    std::set<uint256> confirmed;
    for (const auto& tx : vtx)
        confirmed.insert(tx->GetHash());
    CCoinsViewMemPool mempoolView(pcoinsTip, *this);
    CCoinsViewCache assetView(&mempoolView);
    const auto assetsStillValid = [&](const CTransaction& tx) {
        // Confirmed transactions lose their spent inputs from the chain view.
        // Their children remain eligible and must not be removed recursively.
        if (confirmed.count(tx.GetHash()))
            return true;
        CValidationState state;
        std::vector<std::pair<std::string, uint256>> reissues;
        return Consensus::CheckTxAssets(tx, state, assetView, passets,
                                       nBlockHeight + 1, false, reissues) &&
               HasOnlyExactQualifierRemovals(tx, *passets, nBlockHeight + 1);
    };

    std::vector<const CTxMemPoolEntry*> entries;
    for (const auto& tx : vtx)
    {
        uint256 hash = tx->GetHash();

        indexed_transaction_set::iterator i = mapTx.find(hash);
        if (i != mapTx.end())
            entries.push_back(&*i);
    }

    /** XNA START */
    // Get the newly added assets, and make sure they are in the entries
    std::vector<CTransaction> trans;
    for (auto it : connectedBlockData.newAssetsToAdd) {
        if (mapAssetToHash.count(it.asset.strName)) {
            indexed_transaction_set::iterator i = mapTx.find(mapAssetToHash.at(it.asset.strName));
            if (i != mapTx.end()) {
                entries.push_back(&*i);
                trans.emplace_back(i->GetTx());
                setAlreadyRemoving.insert(mapAssetToHash.at(it.asset.strName));
            }
        }
    }

    for (auto it : connectedBlockData.newVerifiersToAdd) {
        if (mapAssetVerifierChanged.count(it.assetName)) {
            for (auto hash : mapAssetVerifierChanged.at(it.assetName)) {
                indexed_transaction_set::iterator i = mapTx.find(hash);
                if (i != mapTx.end()) {
                    if (!setAlreadyRemoving.count(hash) && !assetsStillValid(i->GetTx())) {
                        entries.push_back(&*i);
                        trans.emplace_back(i->GetTx());
                        setAlreadyRemoving.insert(hash);
                    }
                }
            }
        }
    }

    // A changed child can invalidate its parent's pending ADD. Collect the
    // affected hashes first, as recursive removal modifies all these indexes.
    std::set<uint256> qualifierCandidates;
    const auto collectPair = [&](const std::string& address, const std::string& tag) {
        for (const auto* index : {&mapAddressAddedTag, &mapAddressRemoveTag}) {
            auto it = index->find({address, tag});
            if (it != index->end())
                qualifierCandidates.insert(it->second.begin(), it->second.end());
        }
    };
    for (const auto& change : connectedBlockData.newQualifiersToAdd) {
        auto it = mapAddressesQualifiersChanged.find(change.address);
        if (it != mapAddressesQualifiersChanged.end())
            qualifierCandidates.insert(it->second.begin(), it->second.end());
        collectPair(change.address, change.assetName);
        if (IsAssetNameASubQualifier(change.assetName))
            collectPair(change.address, GetParentName(change.assetName));
    }
    const auto& params = GetParams().GetConsensus();
    if (!params.IsQualifierRemoveExactActive(nBlockHeight) && params.IsQualifierRemoveExactActive(nBlockHeight + 1)) {
        // Eligibility also changes across an empty block at H-1.
        for (const auto& item : mapHashToAddressAddedTag)
            qualifierCandidates.insert(item.first);
        for (const auto& item : mapHashToAddressRemoveTag)
            qualifierCandidates.insert(item.first);
        for (const auto& item : mapHashQualifiersChanged)
            qualifierCandidates.insert(item.first);
        for (const auto& item : mapHashMarkedGlobalFrozen)
            qualifierCandidates.insert(item.first);
    }
    for (const auto& hash : qualifierCandidates) {
        auto i = mapTx.find(hash);
        if (i != mapTx.end() && !setAlreadyRemoving.count(hash) && !assetsStillValid(i->GetTx())) {
            entries.push_back(&*i);
            trans.emplace_back(i->GetTx());
            setAlreadyRemoving.insert(hash);
        }
    }

    for (auto it : connectedBlockData.newGlobalRestrictionsToAdd) {
        if (it.type == RestrictedType::GLOBAL_FREEZE) {
            if (mapAssetVerifierChanged.count(it.assetName)) {
                for (auto hash : mapAssetVerifierChanged.at(it.assetName)) {
                    indexed_transaction_set::iterator i = mapTx.find(hash);
                    if (i != mapTx.end()) {
                        if (!setAlreadyRemoving.count(hash) && !assetsStillValid(i->GetTx())) {
                            entries.push_back(&*i);
                            trans.emplace_back(i->GetTx());
                            setAlreadyRemoving.insert(hash);
                        }
                    }
                }
            }

            if (mapGlobalFreezingAssetTransactions.count(it.assetName)) {
                for (auto hash : mapGlobalFreezingAssetTransactions.at(it.assetName)) {
                    indexed_transaction_set::iterator i = mapTx.find(hash);
                    if (i != mapTx.end()) {
                        CValidationState state;
                        if (!setAlreadyRemoving.count(hash)) {
                            entries.push_back(&*i);
                            trans.emplace_back(i->GetTx());
                            setAlreadyRemoving.insert(hash);
                        }
                    }
                }
            }
        } else if (it.type == RestrictedType::GLOBAL_UNFREEZE) {
            if (mapGlobalUnFreezingAssetTransactions.count(it.assetName)) {
                for (auto hash : mapGlobalUnFreezingAssetTransactions.at(it.assetName)) {
                    indexed_transaction_set::iterator i = mapTx.find(hash);
                    if (i != mapTx.end()) {
                        CValidationState state;
                        if (!setAlreadyRemoving.count(hash)) {
                            entries.push_back(&*i);
                            trans.emplace_back(i->GetTx());
                            setAlreadyRemoving.insert(hash);
                        }
                    }
                }
            }
        }
    }

    // Pending DEPIN holder transfers (transfers of &X without the owner escort)
    // of an asset the block changed, re-judged against the new tip. Only the
    // invalid ones go: the map also holds self-revocations, valid in every
    // state, and a transfer can survive the change.
    const auto evictInvalidDepinHolderTransfers = [&](const std::string& assetName) {
        auto itTransfers = mapDepinHolderTransfers.find(assetName);
        if (itTransfers == mapDepinHolderTransfers.end())
            return;
        for (const uint256& hash : itTransfers->second) {
            indexed_transaction_set::iterator i = mapTx.find(hash);
            if (i != mapTx.end() && !setAlreadyRemoving.count(hash) && !assetsStillValid(i->GetTx())) {
                entries.push_back(&*i);
                trans.emplace_back(i->GetTx());
                setAlreadyRemoving.insert(hash);
            }
        }
    };

    // DEPIN transfer state changes connected by this block:
    //  (a) CLOSED or SEALED invalidates the pending holder transfers of the
    //      asset (a holder transfer is only valid while the asset is OPEN);
    //  (b) any new state evicts every pending state operation of the same
    //      asset, since the transition it was built on may no longer hold.
    for (auto it : connectedBlockData.newDepinStatesToAdd) {
        if (it.state != DepinTransferState::OPEN)
            evictInvalidDepinHolderTransfers(it.assetName);

        if (mapDepinStateChanges.count(it.assetName)) {
            for (auto hash : mapDepinStateChanges.at(it.assetName)) {
                indexed_transaction_set::iterator i = mapTx.find(hash);
                if (i != mapTx.end() && !setAlreadyRemoving.count(hash)) {
                    entries.push_back(&*i);
                    trans.emplace_back(i->GetTx());
                    setAlreadyRemoving.insert(hash);
                }
            }
        }
    }

    for (auto it : connectedBlockData.newAddressRestrictionsToAdd) {
        if (it.type == RestrictedType::FREEZE_ADDRESS) {
            // A DEPIN owner freeze invalidates the holder transfers from that address
            if (IsAssetNameADEPIN(it.assetName))
                evictInvalidDepinHolderTransfers(it.assetName);

            // Output indexing also covers transfers spending unconfirmed
            // parents, which the confirmed-input freeze index cannot see.
            if (mapAssetVerifierChanged.count(it.assetName)) {
                for (auto hash : mapAssetVerifierChanged.at(it.assetName)) {
                    indexed_transaction_set::iterator i = mapTx.find(hash);
                    if (i != mapTx.end()) {
                        if (!setAlreadyRemoving.count(hash) && !assetsStillValid(i->GetTx())) {
                            entries.push_back(&*i);
                            trans.emplace_back(i->GetTx());
                            setAlreadyRemoving.insert(hash);
                        }
                    }
                }
            }
        }
    }

    // A confirmed self-revocation invalidates the other holder transfers from that address
    for (const auto& it : connectedBlockData.newSelfRestrictionsToAdd) {
        if (it.isSelfRevoke)
            evictInvalidDepinHolderTransfers(it.assetName);
    }

    // Pending DEPIN owner operations (freeze / unfreeze) on an address whose
    // restriction state the block changed, re-judged against the new tip: a
    // second freeze of an address the block froze, or an unfreeze of an
    // address the block left active, can no longer be mined.
    const auto evictInvalidDepinOwnerOps = [&](const std::string& assetName, const std::string& address) {
        auto itOps = mapDepinOwnerAddressOps.find(std::make_pair(assetName, address));
        if (itOps == mapDepinOwnerAddressOps.end())
            return;
        for (const uint256& hash : itOps->second) {
            indexed_transaction_set::iterator i = mapTx.find(hash);
            if (i != mapTx.end() && !setAlreadyRemoving.count(hash) && !assetsStillValid(i->GetTx())) {
                entries.push_back(&*i);
                trans.emplace_back(i->GetTx());
                setAlreadyRemoving.insert(hash);
            }
        }
    };
    for (const auto& it : connectedBlockData.newAddressRestrictionsToAdd) {
        if (IsAssetNameADEPIN(it.assetName))
            evictInvalidDepinOwnerOps(it.assetName, it.address);
    }
    for (const auto& it : connectedBlockData.newSelfRestrictionsToAdd)
        evictInvalidDepinOwnerOps(it.assetName, it.address);
    /** XNA END */

    // Before the txs in the new block have been removed from the mempool, update policy estimates
    if (minerPolicyEstimator) {minerPolicyEstimator->processBlock(nBlockHeight, entries);}
    for (const auto& tx : vtx)
    {
        txiter it = mapTx.find(tx->GetHash());
        if (it != mapTx.end()) {
            setEntries stage;
            stage.insert(it);
            RemoveStaged(stage, true, MemPoolRemovalReason::BLOCK);
        }
        removeConflicts(*tx);
        ClearPrioritisation(tx->GetHash());
    }

    // NIP-014: evict mempool referencers when their referenced UTXOs are spent
    for (const auto& tx : vtx) {
        for (const auto& txin : tx->vin) {
            auto refIt = mapRefTx.find(txin.prevout);
            if (refIt != mapRefTx.end()) {
                std::set<uint256> referencers = refIt->second; // copy — iterating while removing
                for (const auto& refTxHash : referencers) {
                    auto it = mapTx.find(refTxHash);
                    if (it != mapTx.end()) {
                        CTransaction refTx = it->GetTx();
                        removeRecursive(refTx, MemPoolRemovalReason::REFINPUT_SPENT);
                    }
                }
            }
        }
    }

    /** XNA START */
    // Remove newly added asset issue transactions from the mempool if they haven't been removed already
    for (auto tx : trans)
    {
        if (confirmed.count(tx.GetHash()))
            continue;
        // These transactions were invalidated, not mined. Their outputs do
        // not enter the UTXO set, so descendants must be removed as well.
        removeRecursive(tx, MemPoolRemovalReason::CONFLICT);
        removeConflicts(tx);
        ClearPrioritisation(tx.GetHash());
    }
    /** XNA END */

    lastRollingFeeUpdate = GetTime();
    blockSinceLastRollingFeeBump = true;
}

void CTxMemPool::_clear()
{
    mapLinks.clear();
    mapTx.clear();
    mapNextTx.clear();
    mapRefTx.clear(); // NIP-014
    totalTxSize = 0;
    cachedInnerUsage = 0;
    nChainContextWeight = 0;
    lastRollingFeeUpdate = GetTime();
    blockSinceLastRollingFeeBump = false;
    rollingMinimumFeeRate = 0;
    ++nTransactionsUpdated;
    mapAssetToHash.clear();
    mapHashToAsset.clear();

    mapAddressesMarkedFrozen.clear();
    mapHashToAddressMarkedFrozen.clear();
    mapAssetMarkedGlobalFrozen.clear();
    mapHashMarkedGlobalFrozen.clear();
    mapAddressesQualifiersChanged.clear();
    mapHashQualifiersChanged.clear();
    mapAssetVerifierChanged.clear();
    mapHashVerifierChanged.clear();

    mapHashToAddressAddedTag.clear();
    mapAddressAddedTag.clear();
    mapHashToAddressRemoveTag.clear();
    mapAddressRemoveTag.clear();

    mapGlobalFreezingAssetTransactions.clear();
    mapHashGlobalFreezingAssetTransactions.clear();

    mapGlobalUnFreezingAssetTransactions.clear();
    mapHashGlobalUnFreezingAssetTransactions.clear();

    mapDepinStateChanges.clear();
    mapHashDepinStateChanges.clear();
    mapDepinHolderTransfers.clear();
    mapHashDepinHolderTransfers.clear();
    mapDepinOwnerAddressOps.clear();
    mapHashDepinOwnerAddressOps.clear();
}

void CTxMemPool::clear()
{
    LOCK(cs);
    _clear();
#ifdef ENABLE_SELDON
    if (this == &mempool && seldon::Incremental()) seldon::Pending().Clear();
#endif

    // The pending reissues describe this mempool too. They are not members:
    // cs_main guards them, and the caller holds it. They are left out of
    // _clear(), which also runs when the global mempool is constructed.
    mapReissuedAssets.clear();
    mapReissuedTx.clear();
}

static void CheckInputsAndUpdateCoins(const CTransaction& tx, CCoinsViewCache& mempoolDuplicate, const int64_t spendheight) {
    CValidationState state;
    CAmount txfee = 0;
    bool fCheckResult = tx.IsCoinBase() || Consensus::CheckTxInputs(tx, state, mempoolDuplicate, spendheight, txfee);
    /** XNA START */
    if (AreAssetsDeployed()) {
        std::vector<std::pair<std::string, uint256>> vReissueAssets;
        bool fCheckAssets = Consensus::CheckTxAssets(tx, state, mempoolDuplicate, passets, static_cast<int>(spendheight), false, vReissueAssets);
        assert(fCheckResult && fCheckAssets);
    } else
        assert(fCheckResult);
    /** XNA END */
    UpdateCoins(tx, mempoolDuplicate, 1000000);
}

void CTxMemPool::check(const CCoinsViewCache *pcoins) const
{
    if (nCheckFrequency == 0)
        return;

    if (GetRand(std::numeric_limits<uint32_t>::max()) >= nCheckFrequency)
        return;

    LogPrint(BCLog::MEMPOOL, "Checking mempool with %u transactions and %u inputs\n", (unsigned int)mapTx.size(), (unsigned int)mapNextTx.size());

    uint64_t checkTotal = 0;
    uint64_t checkChainContextWeight = 0;
    uint64_t innerUsage = 0;

    CCoinsViewCache mempoolDuplicate(const_cast<CCoinsViewCache*>(pcoins));
    const int64_t spendheight = GetSpendHeight(mempoolDuplicate);

    LOCK(cs);
    std::list<const CTxMemPoolEntry*> waitingOnDependants;
    for (indexed_transaction_set::const_iterator it = mapTx.begin(); it != mapTx.end(); it++) {
        unsigned int i = 0;
        checkTotal += it->GetTxSize();
        if (it->GetUsesChainContext()) checkChainContextWeight += it->GetTxWeight();
        innerUsage += it->DynamicMemoryUsage();
        const CTransaction& tx = it->GetTx();
        txlinksMap::const_iterator linksiter = mapLinks.find(it);
        assert(linksiter != mapLinks.end());
        const TxLinks &links = linksiter->second;
        innerUsage += memusage::DynamicUsage(links.parents) + memusage::DynamicUsage(links.children);
        bool fDependsWait = false;
        setEntries setParentCheck;
        int64_t parentSizes = 0;
        int64_t parentSigOpCost = 0;
        for (const CTxIn &txin : tx.vin) {
            // Check that every mempool transaction's inputs refer to available coins, or other mempool tx's.
            indexed_transaction_set::const_iterator it2 = mapTx.find(txin.prevout.hash);
            if (it2 != mapTx.end()) {
                const CTransaction& tx2 = it2->GetTx();
                assert(tx2.vout.size() > txin.prevout.n && !tx2.vout[txin.prevout.n].IsNull());
                fDependsWait = true;
                if (setParentCheck.insert(it2).second) {
                    parentSizes += it2->GetTxSize();
                    parentSigOpCost += it2->GetSigOpCost();
                }
            } else {
                assert(pcoins->HaveCoin(txin.prevout));
            }
            // Check whether its inputs are marked in mapNextTx.
            auto it3 = mapNextTx.find(txin.prevout);
            assert(it3 != mapNextTx.end());
            assert(it3->first == &txin.prevout);
            assert(it3->second == &tx);
            i++;
        }
        assert(setParentCheck == GetMemPoolParents(it));
        // Verify ancestor state is correct.
        setEntries setAncestors;
        uint64_t nNoLimit = std::numeric_limits<uint64_t>::max();
        std::string dummy;
        CalculateMemPoolAncestors(*it, setAncestors, nNoLimit, nNoLimit, nNoLimit, nNoLimit, dummy);
        uint64_t nCountCheck = setAncestors.size() + 1;
        uint64_t nSizeCheck = it->GetTxSize();
        CAmount nFeesCheck = it->GetModifiedFee();
        int64_t nSigOpCheck = it->GetSigOpCost();

        for (txiter ancestorIt : setAncestors) {
            nSizeCheck += ancestorIt->GetTxSize();
            nFeesCheck += ancestorIt->GetModifiedFee();
            nSigOpCheck += ancestorIt->GetSigOpCost();
        }

        assert(it->GetCountWithAncestors() == nCountCheck);
        assert(it->GetSizeWithAncestors() == nSizeCheck);
        assert(it->GetSigOpCostWithAncestors() == nSigOpCheck);
        assert(it->GetModFeesWithAncestors() == nFeesCheck);

        // Check children against mapNextTx
        CTxMemPool::setEntries setChildrenCheck;
        auto iter = mapNextTx.lower_bound(COutPoint(it->GetTx().GetHash(), 0));
        int64_t childSizes = 0;
        for (; iter != mapNextTx.end() && iter->first->hash == it->GetTx().GetHash(); ++iter) {
            txiter childit = mapTx.find(iter->second->GetHash());
            assert(childit != mapTx.end()); // mapNextTx points to in-mempool transactions
            if (setChildrenCheck.insert(childit).second) {
                childSizes += childit->GetTxSize();
            }
        }
        assert(setChildrenCheck == GetMemPoolChildren(it));
        // Also check to make sure size is greater than sum with immediate children.
        // just a sanity check, not definitive that this calc is correct...
        assert(it->GetSizeWithDescendants() >= childSizes + it->GetTxSize());

        if (fDependsWait)
            waitingOnDependants.push_back(&(*it));
        else {
            CheckInputsAndUpdateCoins(tx, mempoolDuplicate, spendheight);
        }
    }
    unsigned int stepsSinceLastRemove = 0;
    while (!waitingOnDependants.empty()) {
        const CTxMemPoolEntry* entry = waitingOnDependants.front();
        waitingOnDependants.pop_front();
        CValidationState state;
        if (!mempoolDuplicate.HaveInputs(entry->GetTx())) {
            waitingOnDependants.push_back(entry);
            stepsSinceLastRemove++;
            assert(stepsSinceLastRemove < waitingOnDependants.size());
        } else {
            CheckInputsAndUpdateCoins(entry->GetTx(), mempoolDuplicate, spendheight);
            stepsSinceLastRemove = 0;
        }
    }
    for (auto it = mapNextTx.cbegin(); it != mapNextTx.cend(); it++) {
        uint256 hash = it->second->GetHash();
        indexed_transaction_set::const_iterator it2 = mapTx.find(hash);
        const CTransaction& tx = it2->GetTx();
        assert(it2 != mapTx.end());
        assert(&tx == it->second);
    }

    assert(totalTxSize == checkTotal);
    assert(nChainContextWeight == checkChainContextWeight);
    assert(innerUsage == cachedInnerUsage);
}

bool CTxMemPool::CompareDepthAndScore(const uint256& hasha, const uint256& hashb)
{
    LOCK(cs);
    indexed_transaction_set::const_iterator i = mapTx.find(hasha);
    if (i == mapTx.end()) return false;
    indexed_transaction_set::const_iterator j = mapTx.find(hashb);
    if (j == mapTx.end()) return true;
    uint64_t counta = i->GetCountWithAncestors();
    uint64_t countb = j->GetCountWithAncestors();
    if (counta == countb) {
        return CompareTxMemPoolEntryByScore()(*i, *j);
    }
    return counta < countb;
}

namespace {
class DepthAndScoreComparator
{
public:
    bool operator()(const CTxMemPool::indexed_transaction_set::const_iterator& a, const CTxMemPool::indexed_transaction_set::const_iterator& b)
    {
        uint64_t counta = a->GetCountWithAncestors();
        uint64_t countb = b->GetCountWithAncestors();
        if (counta == countb) {
            return CompareTxMemPoolEntryByScore()(*a, *b);
        }
        return counta < countb;
    }
};
} // namespace

std::vector<CTxMemPool::indexed_transaction_set::const_iterator> CTxMemPool::GetSortedDepthAndScore() const
{
    std::vector<indexed_transaction_set::const_iterator> iters;
    AssertLockHeld(cs);

    iters.reserve(mapTx.size());

    for (indexed_transaction_set::iterator mi = mapTx.begin(); mi != mapTx.end(); ++mi) {
        iters.push_back(mi);
    }
    std::sort(iters.begin(), iters.end(), DepthAndScoreComparator());
    return iters;
}

void CTxMemPool::queryHashes(std::vector<uint256>& vtxid)
{
    LOCK(cs);
    auto iters = GetSortedDepthAndScore();

    vtxid.clear();
    vtxid.reserve(mapTx.size());

    for (auto it : iters) {
        vtxid.push_back(it->GetTx().GetHash());
    }
}

static TxMempoolInfo GetInfo(CTxMemPool::indexed_transaction_set::const_iterator it) {
    return TxMempoolInfo{it->GetSharedTx(), it->GetTime(), CFeeRate(it->GetFee(), it->GetTxSize()), it->GetModifiedFee() - it->GetFee()};
}

std::vector<TxMempoolInfo> CTxMemPool::infoAll() const
{
    LOCK(cs);
    auto iters = GetSortedDepthAndScore();

    std::vector<TxMempoolInfo> ret;
    ret.reserve(mapTx.size());
    for (auto it : iters) {
        ret.push_back(GetInfo(it));
    }

    return ret;
}

CTransactionRef CTxMemPool::get(const uint256& hash) const
{
    LOCK(cs);
    indexed_transaction_set::const_iterator i = mapTx.find(hash);
    if (i == mapTx.end())
        return nullptr;
    return i->GetSharedTx();
}

TxMempoolInfo CTxMemPool::info(const uint256& hash) const
{
    LOCK(cs);
    indexed_transaction_set::const_iterator i = mapTx.find(hash);
    if (i == mapTx.end())
        return TxMempoolInfo();
    return GetInfo(i);
}

void CTxMemPool::PrioritiseTransaction(const uint256& hash, const CAmount& nFeeDelta)
{
    {
        LOCK(cs);
        CAmount &delta = mapDeltas[hash];
        delta += nFeeDelta;
        txiter it = mapTx.find(hash);
        if (it != mapTx.end()) {
            mapTx.modify(it, update_fee_delta(delta));
            // Now update all ancestors' modified fees with descendants
            setEntries setAncestors;
            uint64_t nNoLimit = std::numeric_limits<uint64_t>::max();
            std::string dummy;
            CalculateMemPoolAncestors(*it, setAncestors, nNoLimit, nNoLimit, nNoLimit, nNoLimit, dummy, false);
            for (txiter ancestorIt : setAncestors) {
                mapTx.modify(ancestorIt, update_descendant_state(0, nFeeDelta, 0));
            }
            // Now update all descendants' modified fees with ancestors
            setEntries setDescendants;
            CalculateDescendants(it, setDescendants);
            setDescendants.erase(it);
            for (txiter descendantIt : setDescendants) {
                mapTx.modify(descendantIt, update_ancestor_state(0, nFeeDelta, 0, 0));
            }
            ++nTransactionsUpdated;
        }
    }
    LogPrintf("PrioritiseTransaction: %s feerate += %s\n", hash.ToString(), FormatMoney(nFeeDelta));
}

void CTxMemPool::ApplyDelta(const uint256 hash, CAmount &nFeeDelta) const
{
    LOCK(cs);
    std::map<uint256, CAmount>::const_iterator pos = mapDeltas.find(hash);
    if (pos == mapDeltas.end())
        return;
    const CAmount &delta = pos->second;
    nFeeDelta += delta;
}

void CTxMemPool::ClearPrioritisation(const uint256 hash)
{
    LOCK(cs);
    mapDeltas.erase(hash);
}

bool CTxMemPool::HasNoInputsOf(const CTransaction &tx) const
{
    for (unsigned int i = 0; i < tx.vin.size(); i++)
        if (exists(tx.vin[i].prevout.hash))
            return false;
    return true;
}

CCoinsViewMemPool::CCoinsViewMemPool(CCoinsView* baseIn, const CTxMemPool& mempoolIn) : CCoinsViewBacked(baseIn), mempool(mempoolIn) { }

bool CCoinsViewMemPool::GetCoin(const COutPoint &outpoint, Coin &coin) const {
    // If an entry in the mempool exists, always return that one, as it's guaranteed to never
    // conflict with the underlying cache, and it cannot have pruned entries (as it contains full)
    // transactions. First checking the underlying cache risks returning a pruned entry instead.
    CTransactionRef ptx = mempool.get(outpoint.hash);
    if (ptx) {
        if (outpoint.n < ptx->vout.size()) {
            coin = Coin(ptx->vout[outpoint.n], MEMPOOL_HEIGHT, false);
            return true;
        } else {
            return false;
        }
    }
    return base->GetCoin(outpoint, coin);
}

size_t CTxMemPool::DynamicMemoryUsage() const {
    LOCK(cs);
    // Estimate the overhead of mapTx to be 15 pointers + an allocation, as no exact formula for boost::multi_index_contained is implemented.
    return memusage::MallocUsage(sizeof(CTxMemPoolEntry) + 15 * sizeof(void*)) * mapTx.size() + memusage::DynamicUsage(mapNextTx) + memusage::DynamicUsage(mapDeltas) + memusage::DynamicUsage(mapLinks) + memusage::DynamicUsage(vTxHashes) + cachedInnerUsage;
}

void CTxMemPool::RemoveStaged(setEntries &stage, bool updateDescendants, MemPoolRemovalReason reason) {
    AssertLockHeld(cs);
    UpdateForRemoveFromMempool(stage, updateDescendants);
    for (const txiter& it : stage) {
        removeUnchecked(it, reason);
    }
}

int CTxMemPool::Expire(int64_t time) {
    LOCK(cs);
    indexed_transaction_set::index<entry_time>::type::iterator it = mapTx.get<entry_time>().begin();
    setEntries toremove;
    while (it != mapTx.get<entry_time>().end() && it->GetTime() < time) {
        toremove.insert(mapTx.project<0>(it));
        it++;
    }
    setEntries stage;
    for (txiter removeit : toremove) {
        CalculateDescendants(removeit, stage);
    }
    RemoveStaged(stage, false, MemPoolRemovalReason::EXPIRY);
    return stage.size();
}

bool CTxMemPool::addUnchecked(const uint256&hash, const CTxMemPoolEntry &entry, bool validFeeEstimate)
{
    LOCK(cs);
    setEntries setAncestors;
    uint64_t nNoLimit = std::numeric_limits<uint64_t>::max();
    std::string dummy;
    CalculateMemPoolAncestors(entry, setAncestors, nNoLimit, nNoLimit, nNoLimit, nNoLimit, dummy);
    return addUnchecked(hash, entry, setAncestors, validFeeEstimate);
}

void CTxMemPool::UpdateChild(txiter entry, txiter child, bool add)
{
    setEntries s;
    if (add && mapLinks[entry].children.insert(child).second) {
        cachedInnerUsage += memusage::IncrementalDynamicUsage(s);
    } else if (!add && mapLinks[entry].children.erase(child)) {
        cachedInnerUsage -= memusage::IncrementalDynamicUsage(s);
    }
}

void CTxMemPool::UpdateParent(txiter entry, txiter parent, bool add)
{
    setEntries s;
    if (add && mapLinks[entry].parents.insert(parent).second) {
        cachedInnerUsage += memusage::IncrementalDynamicUsage(s);
    } else if (!add && mapLinks[entry].parents.erase(parent)) {
        cachedInnerUsage -= memusage::IncrementalDynamicUsage(s);
    }
}

const CTxMemPool::setEntries & CTxMemPool::GetMemPoolParents(txiter entry) const
{
    assert (entry != mapTx.end());
    txlinksMap::const_iterator it = mapLinks.find(entry);
    assert(it != mapLinks.end());
    return it->second.parents;
}

const CTxMemPool::setEntries & CTxMemPool::GetMemPoolChildren(txiter entry) const
{
    assert (entry != mapTx.end());
    txlinksMap::const_iterator it = mapLinks.find(entry);
    assert(it != mapLinks.end());
    return it->second.children;
}

CFeeRate CTxMemPool::GetMinFee(size_t sizelimit) const {
    LOCK(cs);
    if (!blockSinceLastRollingFeeBump || rollingMinimumFeeRate == 0)
        return CFeeRate(llround(rollingMinimumFeeRate));

    int64_t time = GetTime();
    if (time > lastRollingFeeUpdate + 10) {
        double halflife = ROLLING_FEE_HALFLIFE;
        if (DynamicMemoryUsage() < sizelimit / 4)
            halflife /= 4;
        else if (DynamicMemoryUsage() < sizelimit / 2)
            halflife /= 2;

        rollingMinimumFeeRate = rollingMinimumFeeRate / pow(2.0, (time - lastRollingFeeUpdate) / halflife);
        lastRollingFeeUpdate = time;

        if (rollingMinimumFeeRate < (double)incrementalRelayFee.GetFeePerK() / 2) {
            rollingMinimumFeeRate = 0;
            return CFeeRate(0);
        }
    }
    return std::max(CFeeRate(llround(rollingMinimumFeeRate)), incrementalRelayFee);
}

void CTxMemPool::trackPackageRemoved(const CFeeRate& rate) {
    AssertLockHeld(cs);
    if (rate.GetFeePerK() > rollingMinimumFeeRate) {
        rollingMinimumFeeRate = rate.GetFeePerK();
        blockSinceLastRollingFeeBump = false;
    }
}

void CTxMemPool::TrimToSize(size_t sizelimit, std::vector<COutPoint>* pvNoSpendsRemaining) {
    LOCK(cs);

    unsigned nTxnRemoved = 0;
    CFeeRate maxFeeRateRemoved(0);
    while (!mapTx.empty() && DynamicMemoryUsage() > sizelimit) {
        indexed_transaction_set::index<descendant_score>::type::iterator it = mapTx.get<descendant_score>().begin();

        // We set the new mempool min fee to the feerate of the removed set, plus the
        // "minimum reasonable fee rate" (ie some value under which we consider txn
        // to have 0 fee). This way, we don't allow txn to enter mempool with feerate
        // equal to txn which were removed with no block in between.
        CFeeRate removed(it->GetModFeesWithDescendants(), it->GetSizeWithDescendants());
        removed += incrementalRelayFee;
        trackPackageRemoved(removed);
        maxFeeRateRemoved = std::max(maxFeeRateRemoved, removed);

        setEntries stage;
        CalculateDescendants(mapTx.project<0>(it), stage);
        nTxnRemoved += stage.size();

        std::vector<CTransaction> txn;
        if (pvNoSpendsRemaining) {
            txn.reserve(stage.size());
            for (txiter iter : stage)
                txn.push_back(iter->GetTx());
        }
        RemoveStaged(stage, false, MemPoolRemovalReason::SIZELIMIT);
        if (pvNoSpendsRemaining) {
            for (const CTransaction& tx : txn) {
                for (const CTxIn& txin : tx.vin) {
                    if (exists(txin.prevout.hash)) continue;
                    pvNoSpendsRemaining->push_back(txin.prevout);
                }
            }
        }
    }

    if (maxFeeRateRemoved > CFeeRate(0)) {
        LogPrint(BCLog::MEMPOOL, "Removed %u txn, rolling minimum fee bumped to %s\n", nTxnRemoved, maxFeeRateRemoved.ToString());
    }
}

bool CTxMemPool::TransactionWithinChainLimit(const uint256& txid, size_t chainLimit) const {
    LOCK(cs);
    auto it = mapTx.find(txid);
    return it == mapTx.end() || (it->GetCountWithAncestors() < chainLimit &&
       it->GetCountWithDescendants() < chainLimit);
}

SaltedTxidHasher::SaltedTxidHasher() : k0(GetRand(std::numeric_limits<uint64_t>::max())), k1(GetRand(std::numeric_limits<uint64_t>::max())) {}
