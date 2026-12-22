// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/licenses/MIT.
#ifndef NEURAI_CONSENSUS_POSITRONIC_H
#define NEURAI_CONSENSUS_POSITRONIC_H

#include <consensus/params.h>

namespace Consensus {

struct PositronicStatus {
    bool unified{true};
    int activationHeight;
    bool atTip{true};
    bool next{true};

    PositronicStatus(const Params& params, int tip) : activationHeight(params.nOptInFeaturesHeight)
    {
        for (const auto& rule : POSITRONIC_RULES) {
            const int height = params.*rule.height;
            unified &= height == activationHeight;
            atTip &= IsHeightActive(tip, height);
            next &= IsHeightActive(tip + 1, height);
        }
        if (!unified) activationHeight = NO_ACTIVATION_HEIGHT;
    }
};

} // namespace Consensus

#endif // NEURAI_CONSENSUS_POSITRONIC_H
