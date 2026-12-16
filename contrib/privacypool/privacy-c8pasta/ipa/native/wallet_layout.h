// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
#ifndef NEURAI_C8C_WALLET_LAYOUT_H
#define NEURAI_C8C_WALLET_LAYOUT_H

#include "../../core/native/ipa_profile.h"
#include <chainparams.h>
#include <util.h>

namespace c8c {
inline bool IsolatedWallet()
{
    return gArgs.GetBoolArg("-c8cwallet", false) &&
           GetParams().NetworkIDString() == CBaseChainParams::TESTNET &&
           !gArgs.GetArg("-c8cprofile", "").empty();
}
} // namespace c8c
#endif
