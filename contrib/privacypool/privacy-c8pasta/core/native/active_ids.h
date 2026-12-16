// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
// A keyed tag locates candidate heights. Only full identifiers decide conflicts.
#ifndef NEURAI_C8P1_ACTIVE_IDS_H
#define NEURAI_C8P1_ACTIVE_IDS_H

#include <cassert>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <vector>

namespace c8p1 {
class ActiveIds {
    // One-based links. Entries in each bucket run from newest to oldest.
    // Power-of-two directory with a 4 MiB ceiling. Rollback never shrinks
    // it, so switching branches near a threshold cannot repeat the rebuild.
    static constexpr size_t MAX_BUCKETS = 1U << 20;
    uint32_t Bucket(uint64_t tag) const { return tag & (heads.size() - 1); }
    struct Entry {
        uint64_t tag;
        int height;
        uint32_t previous;
    };
    static_assert(sizeof(Entry) == 16);
    std::vector<uint32_t> heads;
    std::deque<Entry> rows;

    void Link(uint32_t pos)
    {
        Entry& row = rows[pos];
        assert(row.height > 0 && (!pos || rows[pos - 1].height <= row.height));
        uint32_t& head = heads[Bucket(row.tag)];
        row.previous = head;
        head = pos + 1;
    }

    void Grow(size_t required)
    {
        if (required <= heads.size() || heads.size() == MAX_BUCKETS) return;
        size_t buckets = 256;
        while (buckets < required && buckets < MAX_BUCKETS) buckets *= 2;
        heads.assign(buckets, 0);
        for (size_t i = 0; i < Size(); ++i) Link(i);
    }

public:
    ActiveIds() = default;
    ActiveIds(const ActiveIds&) = delete;
    ActiveIds& operator=(const ActiveIds&) = delete;
    ActiveIds(ActiveIds&&) = default;
    ActiveIds& operator=(ActiveIds&&) = default;

    size_t Size() const { return rows.size(); }

    bool Fits(size_t additional, uint64_t limit) const
    {
        if (limit > UINT32_MAX) limit = UINT32_MAX;
        return Size() <= limit && additional <= limit - Size();
    }

    // Only used on a private candidate during restore. The caller assigns
    // disjoint ranges by height, then fills them in database key order.
    void Allocate(uint32_t count)
    {
        assert(rows.empty() && heads.empty());
        rows.resize(count);
    }

    void Place(uint32_t pos, uint64_t tag, int height)
    {
        assert(pos < Size() && !rows[pos].height && height > 0);
        rows[pos] = {tag, height, 0};
    }

    void Finish()
    {
        assert(heads.empty());
        Grow(Size());
    }

    void Append(uint64_t tag, int height)
    {
        assert(Size() < UINT32_MAX);
        Grow(Size() + 1);
        rows.push_back({tag, height, 0});
        Link(Size() - 1);
    }

    // Several different identifiers can share a tag, even in one block.
    // Check each potential height once and never drop a colliding entry.
    template <typename Check>
    bool ForEachHeight(uint64_t tag, int through, Check check) const
    {
        if (heads.empty()) return true;
        int last = 0;
        for (uint32_t slot = heads[Bucket(tag)]; slot;) {
            const Entry& row = rows[slot - 1];
            if (row.tag == tag && row.height <= through && row.height != last) {
                if (!check(row.height)) return false;
                last = row.height;
            }
            slot = row.previous;
        }
        return true;
    }

    void Disconnect(int height)
    {
        assert(rows.empty() || rows.back().height <= height);
        while (!rows.empty() && rows.back().height == height) {
            uint32_t& head = heads[Bucket(rows.back().tag)];
            assert(head == Size());
            head = rows.back().previous;
            rows.pop_back();
        }
    }
};
} // namespace c8p1
#endif
