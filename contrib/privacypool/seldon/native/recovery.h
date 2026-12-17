// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
#ifndef NEURAI_SELDON_RECOVERY_H
#define NEURAI_SELDON_RECOVERY_H

#include <crypto/common.h>
#include <crypto/sha256.h>
#include <wallet/walletdb.h>
#include <algorithm>
#include <array>
#include <map>
#include <set>

namespace seldon_storage {
using Bytes = CWalletDB::SeldonBytes;
using Record = CWalletDB::SeldonRecord;
static constexpr uint32_t STRIPE = 16;

// Parity is untrusted. Only the authenticated directory or manifest can
// supply a record's identity, length and ciphertext digest.
struct Expected {
    uint32_t length;
    std::array<unsigned char, 32> digest;

    bool Matches(const Bytes& data) const
    {
        if (data.size() != length) return false;
        std::array<unsigned char, 32> actual;
        CSHA256().Write(data.data(), data.size()).Finalize(actual.data());
        return actual == digest;
    }
};

using Inventory = std::map<uint32_t, Expected>;
inline bool ParseInventory(Inventory& rows, const unsigned char* data, size_t size,
                           uint32_t limit, size_t maxBytes)
{
    if (size % 40 || size / 40 > limit) return false;
    for (size_t offset = 0; offset < size; offset += 40) {
        const auto id = ReadLE32(data + offset);
        const auto len = ReadLE32(data + offset + 4);
        if (id >= limit || len < 28 || len > maxBytes) return false;
        Expected item{len, {}};
        std::copy_n(data + offset + 8, 32, item.digest.begin());
        if (!rows.emplace(id, item).second) return false;
    }
    return true;
}

inline void Accumulate(Bytes& parity, const Bytes& record)
{
    if (parity.size() < record.size()) parity.resize(record.size());
    for (size_t i = 0; i < record.size(); ++i) parity[i] ^= record[i];
}

// Combine only committed unchanged records and the new encrypted batch.
// Never propagate a stale parity value into a new snapshot.
struct Protection {
    std::map<uint32_t, Bytes> groups;
    size_t written{0};

    template<typename Read>
    bool Prepare(const Inventory& prior, const std::vector<std::pair<uint32_t, Bytes>>& changes, Read read)
    {
        std::set<uint32_t> replaced;
        for (const auto& change : changes) {
            Accumulate(groups[change.first / STRIPE], change.second);
            replaced.insert(change.first);
        }
        for (const auto& row : prior) {
            auto group = groups.find(row.first / STRIPE);
            if (group == groups.end() || replaced.count(row.first)) continue;
            Bytes data;
            if (!read(row.first, data) || !row.second.Matches(data)) return false;
            Accumulate(group->second, data);
        }
        return true;
    }

    bool Write(CWalletDB& db, const Bytes& scope, Record kind)
    {
        for (const auto& group : groups) {
            if (!db.WriteSeldon(scope, kind, group.second, group.first)) return false;
            written += group.second.size();
        }
        return true;
    }
};

struct Recovery {
    struct Update {
        Record kind;
        uint32_t index;
        Bytes data;
    };
    std::vector<Update> updates;
    uint32_t damaged{0}, recoverable{0}, unprotected{0};
    size_t parityBytes{0};

    // Check an entire stripe before proposing any update. A second missing
    // record in the same stripe makes the whole repair request ineligible.
    template<typename Read>
    void Inspect(const Inventory& rows, Record kind, Record parityKind, Read read)
    {
        auto row = rows.begin();
        while (row != rows.end()) {
            const auto group = row->first / STRIPE;
            Bytes sum, parity;
            auto bad = rows.end();
            uint32_t failures = 0, width = 0;
            for (; row != rows.end() && row->first / STRIPE == group; ++row) {
                width = std::max(width, row->second.length);
                Bytes data;
                if (!read(kind, row->first, data) || !row->second.Matches(data)) {
                    bad = row;
                    ++failures;
                } else {
                    Accumulate(sum, data);
                }
            }
            damaged += failures;
            const bool available = read(parityKind, group, parity) && parity.size() == width;
            if (!failures) {
                if (!available || parity != sum) {
                    ++unprotected;
                    updates.push_back({parityKind, group, std::move(sum)});
                } else {
                    parityBytes += width;
                }
                continue;
            }
            if (!available || failures != 1) continue;
            Accumulate(parity, sum);
            const auto end = parity.begin() + bad->second.length;
            if (std::any_of(end, parity.end(), [](unsigned char b) { return b != 0; })) continue;
            parity.resize(bad->second.length);
            if (!bad->second.Matches(parity)) continue;
            parityBytes += width;
            ++recoverable;
            updates.push_back({kind, bad->first, std::move(parity)});
        }
    }

    bool Commit(CWalletDB& db, const Bytes& scope) const
    {
        if (damaged != recoverable) return false;
        if (updates.empty()) return true;
        if (!db.TxnBegin()) return false;
        for (const auto& change : updates) {
            if (!db.WriteSeldon(scope, change.kind, change.data, change.index)) {
                db.TxnAbort();
                return false;
            }
        }
        return db.TxnCommit();
    }
};
} // namespace seldon_storage
#endif
