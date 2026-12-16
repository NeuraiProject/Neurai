// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
// Check a single frame against the index at its parent block.
#ifndef NEURAI_C8P1_HISTORY_H
#define NEURAI_C8P1_HISTORY_H
#include "index_recovery.h"
#include <consensus/validation.h>
#include <txmempool.h>
#include <validation.h>
#include <algorithm>

namespace c8p1 {

struct Frame {
    Bytes data{0, 0};
    size_t count{0};
    Accounting accounting;
    Work work;
    bool Add(const CTransaction& tx, const CCoinsViewCache* view, bool pending = false)
    {
        Bytes row;
        if (!Row(tx, row)) return false;
        if (row.empty()) return true;
        if (++count > MAX_ACTIONS) return false;
        if (!work.Add(row, true, pending)) return false;
        // Admission returns just the candidate's checkpoint. Reservations
        // for the other pending actions remain policy-only in both modes.
        if (!pending &&
            !accounting.Add(row.front(), tx.vout[0].nValue, row.front() == 3 ? tx.vout[1].nValue : 0)) return false;
        if (pending) {
            // Previously admitted at this tip. Only reservations participate
            // in the new candidate's policy checks. Never compress a block.
            const size_t fields = row[0] == 1 ? 2 : row[0] <= 3 ? 3 : 4;
            const size_t prefix = 9 + 32 * fields;
            if (row.size() < prefix) return false;
            row.resize(prefix);
        } else if (!BindInput(tx, view, row)) {
            return false;
        }
        WriteLE16(data.data(), count);
        data.push_back(row.size() & 255);
        data.push_back(row.size() >> 8);
        data.insert(data.end(), row.begin(), row.end());
        return true;
    }
    bool AddBlock(const CBlock& block, const CCoinsViewCache* view)
    {
        for (const auto& tx : block.vtx) if (!Add(*tx, view)) return false;
        return true;
    }
};

inline bool CheckHistory(CValidationState& state, const CBlockIndex* parent, const Frame& candidate)
{
    AssertLockHeld(cs_main);
    Update scratch;
    return scratch.Prepare(state, parent, candidate.data, candidate.work, candidate.accounting);
}

inline bool CheckBlock(CValidationState& state, const CBlockIndex* index, const CBlock& block, const CCoinsViewCache& view, Update& update)
{
    try {
        if (!ConfigMatches(*pblocktree)) return state.Error("c8p1-configuration-mismatch");
    } catch (const dbwrapper_error& e) {
        return ReadError(state, e);
    }
    if (!Enabled(index->nHeight)) return true;
    Frame candidate;
    if (!Settings().valid() || !candidate.AddBlock(block, &view))
        return state.Invalid(false, REJECT_INVALID, "bad-c8p1-format");
    return update.Prepare(state, index->pprev, candidate.data, candidate.work, candidate.accounting);
}

inline bool CheckAdmission(CValidationState& state, const CBlockIndex* parent,
                           CTxMemPool& pool, const CTransaction& tx, bool incremental)
{
    if (!parent || !Configured()) return true;
    Frame candidate;
    if (!candidate.Add(tx, pcoinsTip)) return state.Invalid(false, REJECT_INVALID, "bad-c8p1-format");
    if (!candidate.count) return true;
    // A wallet may resubmit the entire future chain during reindex. Never
    // reserve a tagged spend under the pre-activation input rules.
    if (!Enabled(parent->nHeight + 1))
        return state.Invalid(false, REJECT_NONSTANDARD, "c8p1-inactive");
    if (incremental) {
        PendingTotals next;
        {
            LOCK(pool.cs);
            if (Pending().Rows().size() >= MAX_ACTIONS)
                return state.Invalid(false, REJECT_INVALID, "bad-c8p1-pending");
            // Frame length and row length occupy the first four bytes.
            if (!Pending().Probe(candidate.work, candidate.data[4], ReadLE64(candidate.data.data() + 5), next))
                return state.Invalid(false, REJECT_INVALID, "bad-c8p1-history");
        }
        Update scratch;
        return scratch.Prepare(state, parent, candidate.data, candidate.work, candidate.accounting, true, &next);
    }
    {
        LOCK(pool.cs);
        for (const auto& entry : pool.mapTx) {
            if (!candidate.Add(entry.GetTx(), pcoinsTip, true)) return state.Invalid(false, REJECT_INVALID, "bad-c8p1-pending");
        }
    }
    Update scratch;
    return scratch.Prepare(state, parent, candidate.data, candidate.work, candidate.accounting, true);
}

inline bool CheckPending(CValidationState& state, const CBlockIndex* parent,
                         CTxMemPool& pool, const CTransaction& tx)
{
    const bool indexed = &pool == &mempool && Incremental();
    return CheckAdmission(state, parent, pool, tx, indexed);
}

// Nullifier conflicts need not spend any of the same transparent outpoints.
// Recheck pending proofs against the new parent after a connect or disconnect.
inline void Recheck(const CBlockIndex* tip, CTxMemPool& pool)
{
    if (!tip || !Configured()) return;
    AssertLockHeld(cs_main);
    const int height = tip->nHeight + 1;
    const bool active = Enabled(height);
    std::vector<CTransactionRef> pending, invalid;
    RecheckOptions options;
    {
        LOCK(pool.cs);
        auto inspect = [&](const CTransactionRef& ref) {
            const auto& tx = *ref;
            Bytes row;
            CAmount ignored = 0;
            if (!Row(tx, row)) {
                invalid.push_back(ref);
            } else if (!row.empty()) {
                // A disconnected parent can turn a confirmed fee or funding
                // input into a mempool input. Roots alone cannot detect this.
                if (!active || !pcoinsTip->HaveInputs(tx) ||
                    !CheckReserve(tx, *pcoinsTip, height, ignored))
                    invalid.push_back(ref);
                else
                    pending.push_back(ref);

            }
        };
        if (&pool == &mempool && Incremental()) {
            for (const auto& item : Pending().Rows()) inspect(item.second);
        } else {
            for (const auto& entry : pool.mapTx) inspect(entry.GetSharedTx());
        }
    }
    for (const auto& tx : invalid) pool.removeRecursive(*tx, MemPoolRemovalReason::REORG);
    Frame all;
    CValidationState batch;
    const bool built = std::all_of(pending.begin(), pending.end(),
        [&](const CTransactionRef& tx) { return all.Add(*tx, pcoinsTip); });
    Update scratch;
    scratch.recheck = &options;
    const bool ok = pending.empty() || (built &&
        scratch.Prepare(batch, tip, all.data, all.work, all.accounting));
    if (ok) return;
    for (const auto& tx : pending) {
        Frame frame;
        CValidationState state;
        if (!frame.Add(*tx, pcoinsTip) || !CheckHistory(state, tip, frame)) {
            pool.removeRecursive(*tx, MemPoolRemovalReason::REORG);
        }
    }
}
} // namespace c8p1
#endif
