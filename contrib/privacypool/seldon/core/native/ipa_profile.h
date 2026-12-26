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
constexpr int LAB_ABI = 4;
#else
extern "C" int neurai_seldon_public_network();
constexpr int PUBLIC_ABI = 2;
constexpr char PUBLIC_PROFILE[] = "f73c7cb9dd489949ec009b174446a114ef0baae13654684758b68378dbef5976";
#endif
constexpr int PROTOCOL_VERSION = 1;

// Wire and address identifiers are stable for Seldon v1.
#define SELDON_MARKER "SLD1"
#define SELDON_ADDRESS_PREFIX "xsel"
constexpr std::size_t ADDRESS_LEN = sizeof(SELDON_ADDRESS_PREFIX) - 1 + 2 * (4 + 32 + 1252 + 8);
constexpr char STATE[] = "SLS1";
constexpr std::size_t ROW[] = {0, 3598, 3854, 2697, 5043, 3950};
constexpr unsigned char DEPOSIT[] = {SELDON_MARKER[0], SELDON_MARKER[1], SELDON_MARKER[2], SELDON_MARKER[3], 1};
static_assert(sizeof(SELDON_MARKER) == 5 && SELDON_MARKER[3] == '0' + PROTOCOL_VERSION);
} // namespace seldon_ipa
#endif
