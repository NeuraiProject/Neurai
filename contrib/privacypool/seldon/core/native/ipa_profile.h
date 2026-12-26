// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
// Shared by the opt-in IPA verifier, signing wallet and history readers.
#ifndef NEURAI_SELDON_IPA_PROFILE_H
#define NEURAI_SELDON_IPA_PROFILE_H
#include <cstddef>

namespace seldon_ipa {
#ifndef ENABLE_SELDON
#error "Use the dedicated Seldon v1 build"
#endif
#ifdef ENABLE_SELDON_LAB
extern "C" int neurai_seldon_isolated_testnet();
// The Rust adapter's build check is independent of the public protocol version.
constexpr int LAB_ABI = 5;
#else
extern "C" int neurai_seldon_public_network();
constexpr int PUBLIC_ABI = 3;
constexpr char PUBLIC_PROFILE[] = "e468453a7ce3124840362e08179105522e863beec1622da0ad572583154837a2";
#endif
constexpr int PROTOCOL_VERSION = 1;

// Experimental audit profile. The SLD1 public marker is unchanged.
#define SELDON_MARKER "SLD1"
#define SELDON_ADDRESS_PREFIX "xsel"
constexpr std::size_t ADDRESS_LEN = sizeof(SELDON_ADDRESS_PREFIX) - 1 + 2 * (4 + 32 + 1252 + 8);
constexpr char STATE[] = "SLS1";
constexpr std::size_t ROW[] = {0, 3598, 5230, 2761, 6419, 5262};
constexpr unsigned char DEPOSIT[] = {SELDON_MARKER[0], SELDON_MARKER[1], SELDON_MARKER[2], SELDON_MARKER[3], 1};
static_assert(sizeof(SELDON_MARKER) == 5 && SELDON_MARKER[3] == '0' + PROTOCOL_VERSION);
} // namespace seldon_ipa
#endif
