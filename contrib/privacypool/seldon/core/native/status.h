// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
#ifndef NEURAI_SELDON_STATUS_H
#define NEURAI_SELDON_STATUS_H
#include <cstddef>
#include <cstdint>
namespace seldon {
enum class Result { Valid, Invalid, LocalError };

inline Result ProofResult(int32_t code)
{
    if (code == 1) return Result::Valid;
    return code == 0 ? Result::Invalid : Result::LocalError;
}

inline Result TransitionResult(int32_t code, size_t checkpoint, size_t capacity)
{
    if (code == 0) return Result::Invalid;
    if (code < 0 || static_cast<size_t>(code) < checkpoint ||
        static_cast<size_t>(code) > capacity || (static_cast<size_t>(code) - checkpoint) % 33 != 0)
        return Result::LocalError;
    return Result::Valid;
}
}
#endif
