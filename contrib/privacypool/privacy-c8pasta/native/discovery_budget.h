// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
#ifndef NEURAI_C8P_DISCOVERY_BUDGET_H
#define NEURAI_C8P_DISCOVERY_BUDGET_H

#include <validation.h>
#include <wallet/walletdb.h>
#include <tuple>

namespace c8p {
// One active scan per wallet. Reconstruct the inventory from the database
// once per scan so interruptions and external restores need no cached counter.
// Prefer the active scope, then the earliest intervals shared by later forks.
class DiscoveryBudget {
    using Scope = CWalletDB::C8PBytes;
    using Key = std::tuple<bool, uint32_t, Scope>;
    static constexpr size_t MAX_ENTRIES = 65536;
    const uint64_t limit = uint64_t(gArgs.GetArg("-c8presumemb", 256)) << 20;
    std::map<Key, uint64_t> rows;
    uint64_t used{0};
    bool ready{false};

    static void CheckSpace(uint64_t bytes)
    {
        // Avoid the node-wide shutdown path for an optional wallet cache.
        // Leave headroom for database logs. The transaction can still fail.
        boost::system::error_code ec;
        const auto info = fs::space(GetDataDir(), ec);
        if (ec || info.available < nMinDiskSpace + 3 * bytes)
            throw JSONRPCError(RPC_DATABASE_ERROR, "C8P1 discovery needs more free disk space, free space and resume");
    }

    void Evict(CWalletDB& db)
    {
        auto last = std::prev(rows.end());
        const auto& [foreign, slot, scope] = last->first;
        CheckSpace(last->second);
        if (!db.EraseC8P(scope, CWalletDB::C8PRecord::Discovery, slot))
            throw JSONRPCError(RPC_DATABASE_ERROR, "C8P1 discovery eviction failed");
        used -= last->second;
        rows.erase(last);
    }

public:
    bool Ready() const { return ready; }
    uint64_t Used() const { return used; }

    void Open(CWalletDB& db, const Scope& active)
    {
        const bool ok = db.ForEachC8PDiscovery([&](Scope scope, uint32_t slot, uint64_t size) {
            if (rows.size() >= MAX_ENTRIES || scope.size() != active.size()) return false;
            used += size;
            return rows.emplace(Key{scope != active, slot, std::move(scope)}, size).second;
        });
        if (!ok) throw JSONRPCError(RPC_DATABASE_ERROR, "C8P1 discovery inventory unavailable");
        // Each removal is independently safe if a lower budget was requested.
        while (used > limit) Evict(db);
        ready = true;
    }

    bool Store(CWalletDB& db, const Scope& scope, uint32_t slot, const Scope& record)
    {
        const auto key = CWalletDB::C8PKey(scope, CWalletDB::C8PRecord::Discovery, slot);
        const uint64_t bytes = GetSerializeSize(key, SER_DISK, CLIENT_VERSION)
                             + GetSerializeSize(record, SER_DISK, CLIENT_VERSION);
        if (bytes > limit) return false;
        const Key id{false, slot, scope};
        const auto old = rows.find(id);
        const uint64_t replaced = old == rows.end() ? 0 : old->second;
        auto count = rows.size() + (old == rows.end());
        auto total = used - replaced + bytes;
        // Never cycle through a full cache on every archive window.
        size_t evict = 0;
        for (auto it = rows.rbegin(); total > limit || count > MAX_ENTRIES; ++it) {
            if (it == rows.rend() || it->first <= id) return false;
            total -= it->second;
            --count;
            ++evict;
        }
        CheckSpace(bytes);
        if (!db.TxnBegin())
            throw JSONRPCError(RPC_DATABASE_ERROR, "C8P1 discovery transaction unavailable");
        try {
            for (size_t i = 0; i < evict; ++i) Evict(db);
            if (!db.WriteC8P(scope, CWalletDB::C8PRecord::Discovery, record, slot))
                throw JSONRPCError(RPC_DATABASE_ERROR, "C8P1 discovery checkpoint write failed");
        } catch (...) {
            db.TxnAbort();
            throw;
        }
        if (!db.TxnCommit())
            throw JSONRPCError(RPC_DATABASE_ERROR, "C8P1 discovery checkpoint commit failed");
        rows[id] = bytes;
        used = total;
        return true;
    }
};
} // namespace c8p
#endif
