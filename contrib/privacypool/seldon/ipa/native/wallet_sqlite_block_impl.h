// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
// Included once from wallet.cpp in the optional Seldon v1 isolated testnet wallet.
#ifndef NEURAI_SELDON_WALLET_SQLITE_BLOCK_IMPL_H
#define NEURAI_SELDON_WALLET_SQLITE_BLOCK_IMPL_H

// Only handle the single-input Seldon v1 deposit shape. These OP_RETURN outputs
// cannot consume keypool entries or fund transactions later in this block.
// Returning false always precedes the first write or change to wallet state.
bool CWallet::SyncSQLiteDeposits(const CBlock& block, const CBlockIndex* index)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(cs_wallet);
    if (!index || !dbw->sqlite || !seldon_wallet::IsolatedWallet() || block.vtx.size() < 2 ||
        !block.vtx.front()->IsCoinBase()) return false;
    for (size_t i = 1; i < block.vtx.size(); ++i) {
        if (!seldon_wallet::Eligible(*block.vtx[i])) return false;
    }

    struct Entry {
        uint256 id;
        CWalletTx* row;
        CWalletTx* existing;
        CWalletTx* parent;
    };
    std::vector<Entry> entries;
    entries.reserve(block.vtx.size() - 1);
    decltype(mapWallet) staged;
    TxItems ordered;
    TxSpends spends;
    int64_t next = nOrderPosNext;
    // One receipt time for this notification. ComputeTimeSmart yields the
    // same time for each new entry in the same block at that receipt time.
    const unsigned int received = GetAdjustedTime();
    for (size_t i = 1; i < block.vtx.size(); ++i) {
        const auto& tx = block.vtx[i];
        const auto& id = tx->GetHash();
        const auto& input = tx->vin.front().prevout;
        const auto prior = mapWallet.find(id);
        const auto range = mapTxSpends.equal_range(input);
        for (auto it = range.first; it != range.second; ++it) {
            if (it->second != id) return false; // Normal conflict handling must run.
        }
        CWalletTx* existing = prior == mapWallet.end() ? nullptr : &prior->second;
        if (!existing && !IsMine(*tx) && !IsFromMe(*tx)) continue;
        if (existing && !existing->tx.Deferred() && existing->tx->HasWitness()) return false;
        auto [it, inserted] = staged.try_emplace(id, this, tx);
        if (!inserted) return false;
        auto& row = it->second;
        if (existing) {
            // Preserve mempool metadata and stable pointers in wtxOrdered.
            row = *existing;
            row.SetTx(tx);
        }
        row.SetMerkleBranch(index, i);
        if (!existing) {
            if (next < 0 || next == std::numeric_limits<int64_t>::max())
                throw std::runtime_error("Invalid SQLite wallet order counter");
            row.nTimeReceived = received;
            row.nOrderPos = next++;
            row.nTimeSmart = ComputeTimeSmart(row);
            ordered.emplace(row.nOrderPos, TxPair(&row, nullptr));
            spends.emplace(input, id);
        }
        const auto parent = mapWallet.find(input.hash);
        entries.push_back({id, &row, existing, parent == mapWallet.end() ? nullptr : &parent->second});
    }
    if (entries.empty()) return true;

    const auto start = std::chrono::steady_clock::now();
    CWalletDB batch(*dbw, "r+", false);
    if (!batch.TxnBegin()) throw std::runtime_error("SQLite deposit transaction unavailable");
    for (auto& entry : entries) {
        auto& row = *entry.row;
        if (!batch.WriteTx(row)) throw std::runtime_error("SQLite deposit write failed");
        // Prepare locators privately after serialization. No caller can read
        // through a locator before the entire transaction is durable.
        if (!entry.existing || !entry.existing->tx.Deferred()) {
            if (!row.tx.PrepareDeferred(dbw)) throw std::runtime_error("SQLite deposit locator failed");
        }
    }
    if (next != nOrderPosNext && !batch.WriteOrderPosNext(next))
        throw std::runtime_error("SQLite deposit order write failed");
    if (!batch.TxnCommit()) throw std::runtime_error("SQLite deposit commit failed");
    const auto elapsed = std::chrono::duration_cast<std::chrono::microseconds>(
        std::chrono::steady_clock::now() - start).count();

    // Node transfers preserve addresses. Previously known transactions stay
    // in place, including the locator of a previously confirmed deposit.
    mapWallet.merge(staged);
    wtxOrdered.merge(ordered);
    mapTxSpends.merge(spends);
    nOrderPosNext = next;
    for (const auto& entry : entries) {
        if (auto* existing = entry.existing) {
            existing->hashBlock = entry.row->hashBlock;
            existing->nIndex = entry.row->nIndex;
            if (!existing->tx.Deferred()) existing->tx = std::move(entry.row->tx);
            existing->MarkDirty();
        }
        if (entry.parent) entry.parent->MarkDirty();
    }
    LogPrintf("Seldon v1 SQLite batch height=%d rows=%u new=%u write_us=%d\n",
              index->nHeight, entries.size(), entries.size() - staged.size(), elapsed);
    // Callbacks can reenter the wallet. Pass stable IDs and never look up
    // transaction pointers once publication starts.
    for (const auto& entry : entries) NotifyWalletEntry(*this, entry.id, !entry.existing);
    return true;
}
#endif
