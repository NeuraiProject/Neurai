// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
// Deterministic work for a Seldon v1 candidate. No cache discount.
#ifndef NEURAI_SELDON_WORK_H
#define NEURAI_SELDON_WORK_H

#include "ipa_profile.h"
#include <uint256.h>
#include <algorithm>
#include <chrono>
#include <utility>
#include <vector>

namespace seldon {
using Identifier = std::pair<unsigned char, uint256>;
static constexpr size_t MAX_ACTIONS = 256;
static constexpr size_t MAX_ROW = seldon_ipa::ROW[4];
static constexpr size_t MAX_UNITS = 256;
static constexpr size_t UNITS[] = {0, 1, 5, 5, 5, 9};
static constexpr size_t MAX_IDS_PER_ACTION = 3;
static constexpr size_t MAX_BLOCK_IDS = MAX_IDS_PER_ACTION * MAX_ACTIONS;
static constexpr size_t MAX_FRAME_BYTES = 2 + MAX_ACTIONS * (2 + MAX_ROW + 32);

// Policy state shared by admission, template selection and tip updates.
// All callers hold cs_main. Consensus and proof verification ignore it.
struct RecheckSchedule {
    using Clock = std::chrono::steady_clock;
    Clock::time_point next{};
    unsigned delay{0};

    bool Due(Clock::time_point now) const { return delay && now >= next; }
    void Defer(Clock::time_point now, bool scheduled)
    {
        // A tip change is a new opportunity. Only failures on the same
        // tip increase the wait, timed from the end of the last attempt.
        delay = scheduled && delay ? std::min(delay * 2, 30U) : 1U;
        next = now + std::chrono::seconds(delay);
    }
};

inline RecheckSchedule& PendingRecheck()
{
    static RecheckSchedule schedule;
    return schedule;
}

inline bool RecheckIncomplete() { return PendingRecheck().delay != 0; }

struct Work {
    size_t units{0};
    size_t proofs{0}, inputs{0}, commitments{0}, identifiers{0}, expanded{2};
    // In admission mode only the candidate's identifiers cross the FFI.
    std::vector<Identifier> checked;

    bool Add(const std::vector<unsigned char>& row, bool bound, bool reservation)
    {
        struct Shape {
            size_t length, inputs, outputs;
            unsigned char domain[4];
        };
        // A zero domain is an anchor, a public destination or an unused slot.
        static constexpr Shape table[] = {
            {}, {seldon_ipa::ROW[1], 4, 1, {1, 3}}, {seldon_ipa::ROW[2], 4, 1, {0, 2, 3}},
            {seldon_ipa::ROW[3], 5, 0, {0, 2}}, {seldon_ipa::ROW[4], 5, 2, {0, 2, 3, 3}}, {seldon_ipa::ROW[5], 5, 1, {0, 2, 2, 3}}
        };
        if (row.empty() || !row[0] || row[0] > 5 || proofs >= MAX_ACTIONS) return false;
        const auto& shape = table[row[0]];
        if (row.size() != shape.length || units + UNITS[row[0]] > MAX_UNITS) return false;
        units += UNITS[row[0]];
        ++proofs;
        inputs += shape.inputs;
        commitments += shape.outputs;
        expanded += 2 + shape.length + (bound ? 32 : 0);
        for (size_t slot = 0; slot < 4; ++slot) {
            const auto domain = shape.domain[slot];
            if (!domain) continue;
            ++identifiers;
            if (reservation) continue;
            uint256 value;
            std::copy_n(row.data() + 9 + 32 * slot, 32, value.begin());
            checked.emplace_back(0xe0 + domain, value);
        }
        return inputs <= 5 * MAX_ACTIONS && commitments <= 2 * MAX_ACTIONS &&
               identifiers <= MAX_BLOCK_IDS && expanded <= MAX_FRAME_BYTES;
    }

    bool Matches(const unsigned char* data, size_t size) const
    {
        if (size != 33 * checked.size()) return false;
        for (const auto& id : checked) {
            if (data[0] != id.first - 0xe0 || !std::equal(data + 1, data + 33, id.second.begin())) return false;
            data += 33;
        }
        return true;
    }
};
} // namespace seldon
#endif
