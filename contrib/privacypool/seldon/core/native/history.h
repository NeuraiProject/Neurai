// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
// Check a single frame against the index at its parent block.
#ifndef NEURAI_SELDON_HISTORY_H
#define NEURAI_SELDON_HISTORY_H
#include "index_recovery.h"
#include <consensus/validation.h>
#include <txmempool.h>
#include <validation.h>
#include <algorithm>
#include <set>

namespace seldon {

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
            !accounting.Add(row.front(), tx.vout[0].nValue, row.front() == 3 ? tx.vout[1].nValue : 0, PoolFee(tx))) return false;
        if (pending) {
            // Previously admitted at this tip. Only reservations participate
            // in the new candidate's policy checks. Never compress a block.
            const size_t fields = row[0] == 1 ? 2 : row[0] <= 3 ? 3 : 4;
            const size_t prefix = 9 + 32 * fields;
            if (row.size() < prefix) return false;
            row.resize(prefix + 8);
            WriteLE64(row.data() + prefix, PoolFee(tx));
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
    if (!Enabled(index->nHeight)) return true;
    try {
        if (!ConfigMatches(*pblocktree)) return state.Error("seldon-configuration-mismatch");
    } catch (const dbwrapper_error& e) {
        return ReadError(state, e);
    }
    Frame candidate;
    if (!Settings().valid() || !candidate.AddBlock(block, &view))
        return state.Invalid(false, REJECT_INVALID, "bad-seldon-format");
    return update.Prepare(state, index->pprev, candidate.data, candidate.work, candidate.accounting);
}

inline bool CheckAdmission(CValidationState& state, const CBlockIndex* parent,
                           CTxMemPool& pool, const CTransaction& tx, CAmount fee, bool incremental)
{
    if (!parent || !Configured()) return true;
    Frame candidate;
    if (!candidate.Add(tx, pcoinsTip)) return state.Invalid(false, REJECT_INVALID, "bad-seldon-format");
    if (!candidate.count) return true;
    if (RecheckIncomplete()) return state.Error("seldon-pending-recheck");
    // A wallet may resubmit the entire future chain during reindex. Never
    // reserve a tagged spend under the pre-activation input rules.
    if (!Enabled(parent->nHeight + 1))
        return state.Invalid(false, REJECT_NONSTANDARD, "seldon-inactive");
    if (incremental) {
        PendingTotals next;
        {
            LOCK(pool.cs);
            // Frame length and row length occupy the first four bytes.
            if (!Pending().Probe(candidate.work, candidate.data[4], ReadLE64(candidate.data.data() + 5), PoolFee(tx), next))
                return state.Invalid(false, REJECT_INVALID, "bad-seldon-history");
        }
        if (next.units > PENDING_UNITS || next.count > PENDING_ACTIONS)
            return state.Invalid(false, REJECT_NONSTANDARD, "seldon-queue-full");
        if ((next.units > MAX_UNITS || next.count > MAX_ACTIONS) && fee < SECOND_QUOTE)
            return state.Invalid(false, REJECT_INSUFFICIENTFEE, "seldon-queue-fee");
        Update scratch;
        return scratch.Prepare(state, parent, candidate.data, candidate.work, candidate.accounting, true, &next);
    }
    {
        LOCK(pool.cs);
        for (const auto& entry : pool.mapTx) {
            if (!candidate.Add(entry.GetTx(), pcoinsTip, true)) return state.Invalid(false, REJECT_INVALID, "bad-seldon-pending");
        }
    }
    Update scratch;
    return scratch.Prepare(state, parent, candidate.data, candidate.work, candidate.accounting, true);
}

inline bool CheckPending(CValidationState& state, const CBlockIndex* parent,
                         CTxMemPool& pool, const CTransaction& tx, CAmount fee)
{
    const bool indexed = &pool == &mempool && Incremental();
    return CheckAdmission(state, parent, pool, tx, fee, indexed);
}

// Verify each pending frame against the same parent. A scratch checkpoint
// must never mature a pending note or produce an anchor for a later frame.
struct PendingAction {
    CTransactionRef tx;
    Work work;
    unsigned char kind;
    uint64_t amount;
    bool keep{true};
};

struct PendingFrame {
    Frame frame;
    size_t first{0};
};

// The last 257 bytes of a Seldon v1 checkpoint contain the root count and
// eight slots. This is only an isolation hint after a rejected frame.
// Confirm every proposed removal through the single-action verifier.
inline bool MissingAnchor(const Bytes& checkpoint, const Bytes& row)
{
    constexpr size_t window = 8;
    constexpr size_t pos = CHECKPOINT_SIZE - 1 - 32 * window;
    if (row.size() < 41 || row[0] == 1 || checkpoint.size() != CHECKPOINT_SIZE ||
        checkpoint[pos] > window) return false;
    for (size_t i = 0; i < checkpoint[pos]; ++i) {
        if (std::equal(row.begin() + 9, row.begin() + 41, checkpoint.begin() + pos + 1 + i * 32))
            return false;
    }
    return true;
}

inline bool RecheckPass(const CBlockIndex* tip, CTxMemPool& pool, bool retry) try
{
    if (!tip || !Configured()) return true;
    AssertLockHeld(cs_main);
    const auto start = GetTimeMicros();
    const int height = tip->nHeight + 1;
    const bool active = Enabled(height);
    std::vector<CTransactionRef> refs, invalid;
    {
        LOCK(pool.cs);
        if (&pool == &mempool && Incremental()) {
            for (const auto& item : Pending().Rows()) refs.push_back(item.second);
        } else {
            for (const auto& entry : pool.mapTx) {
                Bytes row;
                if (!Row(entry.GetTx(), row) || !row.empty()) refs.push_back(entry.GetSharedTx());
            }
        }
    }
    if (refs.empty()) return true;
    // Keep a stable partition across tips. No proof verification under pool.cs.
    std::sort(refs.begin(), refs.end(), [](const CTransactionRef& a, const CTransactionRef& b) {
        return a->GetHash() < b->GetHash();
    });
    Totals before;
    Record stored;
    if (Indexed(tip)) {
        if (!Verified().Covers(tip) || !Load(tip, stored) || !before.Read(stored.state)) {
            LogPrintf("Seldon v1 deferred local checkpoint check at height %d\n", height);
            return false;
        }
    }
    std::vector<PendingAction> actions;
    std::vector<PendingFrame> batches;
    size_t units = 0;
    for (const auto& ref : refs) {
        const auto& tx = *ref;
        Bytes row;
        Work work;
        if (!active || !Row(tx, row) || row.empty() || !work.Add(row, true, false) ||
            !pcoinsTip->HaveInputs(tx)) {
            invalid.push_back(ref);
            continue;
        }
        CAmount ignored = 0;
        const auto reserve = CheckReserve(tx, *pcoinsTip, height, ignored);
        if (reserve == Result::LocalError) {
            LogPrintf("Seldon v1 deferred local reserve check at height %d\n", height);
            return false;
        }
        if (reserve == Result::Invalid) {
            invalid.push_back(ref);
            continue;
        }
        if (batches.empty() || batches.back().frame.work.units + work.units > MAX_UNITS ||
            batches.back().frame.count >= MAX_ACTIONS)
            batches.push_back({Frame{}, actions.size()});
        if (!batches.back().frame.Add(tx, pcoinsTip)) {
            LogPrintf("Seldon v1 deferred local frame construction at height %d\n", height);
            return false;
        }
        units += work.units;
        actions.push_back({ref, std::move(work), row[0], ReadLE64(row.data() + 1)});
    }

    RecheckOptions options = retry ? RecheckOptions{0} : RecheckOptions{};
    size_t reused = 0, fallback = 0, isolated = 0, conflicts = 0, rebatch = 0;
    // The Rust adapter remembers one frame. Alternating the traversal lets
    // adjacent tips start with the previous final frame, without changing
    // the partition, the set of checked actions or reservation order.
    for (size_t step = 0; step < batches.size(); ++step) {
        const auto& batch = batches[height % 2 ? batches.size() - 1 - step : step];
        const auto& frame = batch.frame;
        CValidationState state;
        Update scratch;
        options.reused = 0;
        scratch.recheck = &options;
        if (scratch.Prepare(state, tip, frame.data, frame.work, frame.accounting)) {
            reused += options.reused;
            continue;
        }
        if (state.IsError()) {
            LogPrintf("Seldon v1 deferred local recheck at height %d\n", height);
            return false;
        }
        // A stale anchor or a confirmed identifier can reject a whole
        // frame. Isolate that context first, keeping the other proofs batched.
        const size_t end = batch.first + frame.count;
        bool changed = false;
        for (size_t i = batch.first; i < end; ++i) {
            auto& action = actions[i];
            bool conflict = false;
            for (const auto& id : action.work.checked) {
                CValidationState context;
                if (!Verified().Unused(context, tip, id)) {
                    if (context.IsError()) return false;
                    conflict = true;
                    break;
                }
            }
            if (!conflict) {
                Bytes row;
                if (action.kind == 1) continue;
                if (!Row(*action.tx, row)) return false;
                if (!MissingAnchor(stored.state, row)) continue;
            }
            Frame one;
            CValidationState single;
            if (!one.Add(*action.tx, pcoinsTip)) return false;
            if (CheckHistory(single, tip, one)) continue;
            if (!single.IsInvalid()) return false;
            action.keep = false;
            changed = true;
            ++isolated;
            if (conflict) ++conflicts;
        }
        if (changed) {
            Frame survivors;
            for (size_t i = batch.first; i < end; ++i)
                if (actions[i].keep && !survivors.Add(*actions[i].tx, pcoinsTip)) return false;
            if (!survivors.count) continue;
            CValidationState combined;
            rebatch += survivors.count;
            if (CheckHistory(combined, tip, survivors)) continue;
            if (!combined.IsInvalid()) return false;
        }
        // Unclassified failures retain the reference per-action path.
        for (size_t i = batch.first; i < end; ++i) {
            if (!actions[i].keep) continue;
            ++fallback;
            Frame one;
            CValidationState single;
            if (!one.Add(*actions[i].tx, pcoinsTip)) return false;
            actions[i].keep = CheckHistory(single, tip, one);
            if (!actions[i].keep && !single.IsInvalid()) return false;
        }
    }
    // Combine all reservations before removing anything. No batch can
    // spend pending outputs, replenish the pool or reset the identifier set.
    PendingTotals totals;
    std::set<Identifier> used;
    for (const auto& action : actions) {
        PendingTotals next = totals;
        next.Change(action.work, action.kind, action.amount, PoolFee(*action.tx), true);
        const auto& ids = action.work.checked;
        if (!action.keep || !next.Fits(before) || !Verified().Fits(tip, next.ids) ||
            std::any_of(ids.begin(), ids.end(), [&](const Identifier& id) { return used.count(id); })) {
            invalid.push_back(action.tx);
            continue;
        }
        totals = next;
        used.insert(ids.begin(), ids.end());
    }
    for (const auto& tx : invalid) pool.removeRecursive(*tx, MemPoolRemovalReason::REORG);
    LogPrint(BCLog::MEMPOOL, "Seldon v1 recheck height=%d mode=%d actions=%u units=%u frames=%u reused=%u fallback=%u removed=%u elapsed_us=%d isolated=%u conflicts=%u rebatch=%u retry=%d\n",
             height, options.mode, actions.size(), units, batches.size(), reused, fallback,
             invalid.size(), GetTimeMicros() - start, isolated, conflicts, rebatch, retry);
    return true;
} catch (const dbwrapper_error& e) {
    LogPrintf("Seldon v1 deferred local index read during recheck: %s\n", e.what());
    return false;
}

inline void Recheck(const CBlockIndex* tip, CTxMemPool& pool, bool scheduled = false)
{
    AssertLockHeld(cs_main);
    const bool retry = RecheckIncomplete();
    const bool incomplete = !RecheckPass(tip, pool, retry);
    auto& schedule = PendingRecheck();
    if (incomplete) {
        schedule.Defer(RecheckSchedule::Clock::now(), scheduled);
        LogPrint(BCLog::MEMPOOL, "Seldon v1 pending retry delay_s=%u\n", schedule.delay);
    } else {
        schedule = RecheckSchedule{};
    }
    if (incomplete != retry) {
        pool.AddTransactionsUpdated(1);
        LogPrintf("Seldon v1 pending recheck incomplete=%d\n", incomplete);
    }
}
} // namespace seldon
#endif
