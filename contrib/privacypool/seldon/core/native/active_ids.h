// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
#ifndef NEURAI_SELDON_ACTIVE_IDS_H
#define NEURAI_SELDON_ACTIVE_IDS_H

#include "work.h"
#include <hash.h>
#include <random.h>
#include <map>
#include <memory>

namespace seldon {
// Derived under cs_main from the audited tip. A hit always requires a
// canonical occurrence lookup. Detaching a block never clears shared bits.
class ActiveIds {
public:
    // Only a small audit window may overlap filter construction.
    static constexpr size_t AUDIT_OVERLAP = 1U << 20;
private:
    static constexpr size_t SMALL = 8192;
    static constexpr size_t WORDS = (60U << 20) / sizeof(uint64_t);
    static constexpr size_t SLOTS = 1U << 14;
    struct Slot {
        Identifier id{};
        int height{0};
    };
    static_assert(WORDS*sizeof(uint64_t) + SLOTS*sizeof(Slot) + SMALL*192 + AUDIT_OVERLAP < (64U << 20));
    std::map<Identifier, int> small;
    std::unique_ptr<uint64_t[]> words;
    std::unique_ptr<Slot[]> recent;
    uint64_t n{0};
    uint64_t k0{GetRand(UINT64_MAX)}, k1{GetRand(UINT64_MAX)};

    template<bool insert> bool Probe(const Identifier& id, int& height) const
    {
        uint64_t a = SipHashUint256Extra(k0, k1, id.second, id.first);
        Slot& slot = recent[a % SLOTS];
        const uint64_t step = SipHashUint256Extra(k1, k0, id.second, id.first) | 1;
        for (int i = 0; i < 7; ++i, a += step) {
            const size_t bit = static_cast<size_t>((__uint128_t(a) * (WORDS * 64)) >> 64);
            const uint64_t mask = uint64_t(1) << (bit & 63);
            uint64_t& word = words[bit >> 6];
            if (insert) word |= mask;
            else if (!(word & mask)) return false;
        }
        if (insert) slot = {id, height};
        else if (slot.id == id) height = slot.height;
        return true;
    }

public:
    uint64_t Size() const { return n; }

    // Scan checks duplicates during restore. New blocks passed Prepare.
    bool Append(const Identifier& id, int height)
    {
        if (height <= 0) return false;
        if (!words && small.size() < SMALL) {
            if (!small.emplace(id, height).second) return false;
        } else {
            if (!words) {
                recent.reset(new Slot[SLOTS]());
                words.reset(new uint64_t[WORDS]());
                for (auto& item : small) Probe<true>(item.first, item.second);
                small.clear();
            }
            Probe<true>(id, height);
        }
        ++n;
        return true;
    }

    // A cached height allows a missing expected row to be reported locally.
    // On a cache miss the audited database is the sole source of exact hits.
    bool Maybe(const Identifier& id, int& expected) const
    {
        expected = 0;
        if (words) return Probe<false>(id, expected);
        auto it = small.find(id);
        if (it == small.end()) return false;
        expected = it->second;
        return true;
    }

    // ReadDisconnect verifies the exact occurrence and block digest first.
    bool Remove(const Identifier& id, int height)
    {
        int expected;
        if (!n || !Maybe(id, expected) || (expected && expected != height)) return false;
        if (!words) small.erase(id);
        else if (expected) recent[SipHashUint256Extra(k0, k1, id.second, id.first) % SLOTS].height = 0;
        --n;
        return true;
    }
};
} // namespace seldon
#endif
