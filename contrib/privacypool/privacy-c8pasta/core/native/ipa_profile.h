// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
// Shared by the opt-in IPA verifier, signing wallet and history readers.
#ifndef NEURAI_IPA_PROFILE_H
#define NEURAI_IPA_PROFILE_H
#include <cstddef>

namespace c8ipa {
#ifndef ENABLE_C8P1
#error "Use the dedicated C8P1 build"
#endif
extern "C" int neurai_c8p1_isolated_testnet();
#define C8_IPA_MARKER "C8P1"
#define C8_IPA_PREFIX "xc8p1"
constexpr char STATE[] = "P1ST";
constexpr std::size_t ROW[] = {0, 3534, 3854, 2697, 5043, 3950};
constexpr unsigned char DEPOSIT[] = {'C', '8', C8_IPA_MARKER[2], '1', 1};
} // namespace c8ipa
#endif
