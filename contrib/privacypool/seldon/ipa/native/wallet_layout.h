// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
#ifndef NEURAI_SELDON_WALLET_LAYOUT_H
#define NEURAI_SELDON_WALLET_LAYOUT_H

#include "../../core/native/ipa_profile.h"
#include <chainparams.h>
#include <util.h>

namespace seldon_wallet {
inline bool IsolatedWallet()
{
    return gArgs.GetBoolArg("-seldonwallet", false) &&
           GetParams().NetworkIDString() == CBaseChainParams::TESTNET &&
           !gArgs.GetArg("-seldonprofile", "").empty();
}
} // namespace seldon_wallet
#endif
