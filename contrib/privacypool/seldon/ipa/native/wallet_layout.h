// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
#ifndef NEURAI_SELDON_WALLET_LAYOUT_H
#define NEURAI_SELDON_WALLET_LAYOUT_H

#include "../../core/native/ipa_profile.h"
#include <chainparams.h>
#include <util.h>

namespace seldon_wallet {
inline bool WalletEnabled()
{
    return gArgs.GetBoolArg("-seldonwallet", false) &&
           GetParams().GetConsensus().nSeldonHeight != Consensus::NO_ACTIVATION_HEIGHT;
}

// Public wallets retain the standard application ID, backup, recovery
// and encryption paths, even when Seldon RPCs are enabled.
inline bool IsolatedWallet()
{
#ifdef ENABLE_SELDON_LAB
    return WalletEnabled();
#else
    return false;
#endif
}
} // namespace seldon_wallet
#endif
