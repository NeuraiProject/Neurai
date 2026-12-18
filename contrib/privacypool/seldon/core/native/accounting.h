// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
// Independent monetary cross-check at the Seldon v1 boundary.
#ifndef NEURAI_SELDON_ACCOUNTING_H
#define NEURAI_SELDON_ACCOUNTING_H

#include "work.h"
#include <amount.h>
#include <crypto/common.h>
#include <vector>

namespace seldon {
static constexpr size_t CHECKPOINT_SIZE = 1373;

// Cumulative turnover can exceed 64 bits. The tree holds at most 2^32
// leaves, so every gross flow is bounded by 2^32 * MAX_MONEY.
struct Totals {
    uint64_t leaves{0}, spent{0}, balance{0};
    __uint128_t incoming{0}, outgoing{0};

    static __uint128_t ReadFlow(const unsigned char* p)
    {
        return ReadLE64(p) | (static_cast<__uint128_t>(ReadLE64(p + 8)) << 64);
    }

    // The FFI output can have typed identifiers after the state.
    bool Read(const std::vector<unsigned char>& bytes)
    {
        if (bytes.size() < CHECKPOINT_SIZE || memcmp(bytes.data(), seldon_ipa::STATE, 4) != 0) return false;
        const auto* p = bytes.data();
        leaves = ReadLE64(p + 4);
        spent = ReadLE64(p + 12);
        balance = ReadLE64(p + 20);
        incoming = ReadFlow(p + 28);
        outgoing = ReadFlow(p + 44);
        const auto limit = static_cast<__uint128_t>(MAX_MONEY);
        return leaves <= (uint64_t{1} << 32) && spent <= leaves &&
               balance <= limit && balance >= leaves - spent &&
               (balance == 0) == (leaves == spent) && (!leaves || incoming) &&
               incoming <= leaves * limit && outgoing <= spent * limit &&
               incoming == outgoing + balance;
    }

    // Startup has the typed identifiers, but no transaction amounts. Check
    // adjacent checkpoints against the effects possible for those counts.
    bool Follows(const Totals& parent, uint64_t funding, uint64_t consumed, uint64_t created) const
    {
        const uint64_t live = parent.leaves - parent.spent;
        if (leaves != parent.leaves + created || spent != parent.spent + consumed ||
            consumed > live || funding > created || created - funding > 2 * consumed ||
            incoming < parent.incoming || outgoing < parent.outgoing) return false;
        const auto deposits = incoming - parent.incoming;
        const auto payouts = outgoing - parent.outgoing;
        if (deposits < funding || deposits > static_cast<__uint128_t>(funding) * MAX_MONEY ||
            payouts > parent.balance || (!consumed && payouts)) return false;
        // With no new private outputs every spent note must be an exit.
        const uint64_t privateOutputs = created - funding;
        if (!privateOutputs && payouts < consumed) return false;
        const uint64_t minimum = live - consumed + privateOutputs;
        const auto retained = parent.balance - payouts;
        return retained >= minimum && (minimum || !retained);
    }
};

// Admission can reserve up to two blocks. Only payments at the second
// quote or above can enter the second block of pending work. Block rules never read it.
static constexpr size_t PENDING_UNITS = MAX_UNITS * 2;
static constexpr size_t PENDING_ACTIONS = MAX_ACTIONS * 2;
static constexpr CAmount SECOND_QUOTE = 20000000;

// Incremental policy counters. The block path always uses full rows.
struct PendingTotals {
    uint64_t units{0};
    uint64_t count{0}, ids{0}, leaves{0}, consumed{0}, exits{0}, splits{0}, joins{0};
    __uint128_t incoming{0}, outgoing{0};

    void Change(const Work& work, unsigned char kind, uint64_t amount, uint64_t fee, bool add)
    {
        auto update = [add](auto& value, uint64_t delta) {
            if (add) value += delta;
            else {
                assert(value >= delta);
                value -= delta;
            }
        };
        update(units, work.units);
        update(count, 1);
        update(ids, work.identifiers);
        update(leaves, work.commitments);
        update(consumed, kind == 1 ? 0 : kind == 5 ? 2 : 1);
        if (kind == 1) update(incoming, amount);
        if (kind == 3) {
            update(exits, 1);
            update(outgoing, amount);
        }
        update(outgoing, fee);
        if (kind == 4) update(splits, 1);
        if (kind == 5) update(joins, 1);
    }

    // Mirror State::pending_effects. A pending withdrawal cannot fund a
    // pending deposit, and a pending output cannot supply a missing input.
    bool Fits(const Totals& parent) const
    {
        const uint64_t live = parent.leaves - parent.spent;
        if (units > PENDING_UNITS || count > PENDING_ACTIONS || leaves + parent.leaves > (uint64_t{1} << 32) ||
            consumed > live || outgoing > parent.balance ||
            incoming + parent.balance > static_cast<__uint128_t>(MAX_MONEY)) return false;
        const uint64_t remaining = live - exits - joins;
        const auto retained = parent.balance - outgoing;
        return retained >= remaining + splits && (remaining || !retained);
    }
};

// Feed only the transparent outputs already checked by Row(). The Rust
// transition reads the amounts from the encoded actions independently.
class Accounting {
    uint64_t created{0}, consumed{0}, privateMinimum{0};
    __uint128_t deposits{0}, payouts{0}, peakIncrease{0};

public:
    bool Add(unsigned char tag, CAmount carrier, CAmount payout, uint64_t fee)
    {
        if (!MoneyRange(carrier) || !MoneyRange(payout) ||
            (carrier > 0) != (tag == 1) || (payout > 0) != (tag == 3)) return false;
        payouts += fee;
        switch (tag) {
        case 1:
            deposits += carrier;
            // A later withdrawal cannot repair an earlier out-of-range balance.
            if (deposits > payouts && deposits - payouts > peakIncrease)
                peakIncrease = deposits - payouts;
            ++created;
            break;
        case 2:
            ++consumed;
            ++created;
            ++privateMinimum;
            break;
        case 3:
            payouts += payout;
            ++consumed;
            break;
        case 4:
            ++consumed;
            created += 2;
            privateMinimum += 2;
            break;
        case 5:
            consumed += 2;
            ++created;
            ++privateMinimum;
            break;
        default:
            return false;
        }
        return true;
    }

    bool Matches(const std::vector<unsigned char>& parent, const std::vector<unsigned char>& result) const
    {
        Totals before, after;
        if ((!parent.empty() && !before.Read(parent)) || !after.Read(result)) return false;
        const uint64_t live = before.leaves - before.spent;
        if (consumed > live || payouts > before.balance || before.balance + peakIncrease > MAX_MONEY)
            return false;
        // Reserve one unit per untouched note plus the minimum needed
        // for each private action. A full exit must exhaust the old balance.
        const uint64_t minimum = live - consumed + privateMinimum;
        const auto retained = before.balance - payouts;
        if (retained < minimum || (minimum == 0 && retained != 0)) return false;
        return before.leaves + created == after.leaves &&
               before.spent + consumed == after.spent &&
               before.incoming + deposits == after.incoming &&
               before.outgoing + payouts == after.outgoing &&
               retained + deposits == after.balance;
    }
};
} // namespace seldon
#endif
