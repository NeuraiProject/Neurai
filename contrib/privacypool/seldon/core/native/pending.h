// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
// Seldon v1 policy only. The block verifier never reads unconfirmed reservations.
#ifndef NEURAI_SELDON_PENDING_H
#define NEURAI_SELDON_PENDING_H

#include "accounting.h"
#include "reserve.h"
#include <array>
#include <txmempool.h>
#include <unordered_map>
#include <unordered_set>

namespace seldon {
inline bool Incremental()
{
    return Configured();
}

// The global pool's cs protects this mirror. It holds shared references
// only to tagged rows, bounded by the admission budget.
class PendingBook {
    std::array<std::unordered_set<uint256, SaltedTxidHasher>, 3> used;
    std::unordered_map<uint256, CTransactionRef, SaltedTxidHasher> rows;
    PendingTotals totals;

    void Change(const Work& work, const Bytes& row, uint64_t fee, bool add)
    {
        for (const auto& id : work.checked) {
            auto& domain = used[id.first - 0xe1];
            const bool changed = add ? domain.insert(id.second).second : domain.erase(id.second) == 1;
            assert(changed);
        }
        totals.Change(work, row[0], ReadLE64(row.data() + 1), fee, add);
    }

public:
    const auto& Rows() const { return rows; }

    bool Probe(const Work& work, unsigned char kind, uint64_t amount, uint64_t fee, PendingTotals& next) const
    {
        for (const auto& id : work.checked)
            if (used[id.first - 0xe1].count(id.second)) return false;
        next = totals;
        next.Change(work, kind, amount, fee, true);
        return true;
    }

    void Insert(const CTransactionRef& tx)
    {
        Bytes row;
        if (!Row(*tx, row) || row.empty()) return;
        Work work;
        const bool valid = work.Add(row, true, false);
        assert(valid && rows.size() < PENDING_ACTIONS);
        const bool inserted = rows.emplace(tx->GetHash(), tx).second;
        assert(inserted);
        Change(work, row, PoolFee(*tx), true);
    }

    void Remove(const uint256& hash)
    {
        const auto it = rows.find(hash);
        if (it == rows.end()) return;
        Bytes row;
        Work work;
        const bool valid = Row(*it->second, row) && work.Add(row, true, false);
        assert(valid);
        Change(work, row, PoolFee(*it->second), false);
        rows.erase(it);
    }

    void Clear()
    {
        rows.clear();
        for (auto& domain : used) domain.clear();
        totals = {};
    }
};

inline PendingBook& Pending()
{
    static PendingBook book;
    return book;
}
} // namespace seldon
#endif
