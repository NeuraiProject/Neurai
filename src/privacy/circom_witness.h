// Copyright (c) 2026 The Neurai developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef NEURAI_PRIVACY_CIRCOM_WITNESS_H
#define NEURAI_PRIVACY_CIRCOM_WITNESS_H

#include "support/allocators/zeroafterfree.h"

#include <array>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

class UniValue;

namespace privacy {

/** Field element as 32 little-endian bytes (canonical, below the circuit prime). */
using FieldLE = std::array<uint8_t, 32>;

/** One circuit input signal (possibly an array, flattened in row-major order). */
using InputFields = std::vector<FieldLE, zero_after_free_allocator<FieldLE>>;
using CircuitInput = std::pair<std::string, InputFields>;

/** Converts a JSON input object (as used by snarkjs: decimal strings, numbers and
 *  nested arrays) into flattened circuit inputs. */
bool ParseCircuitInputs(const UniValue& json, std::vector<CircuitInput>& out, std::string& error);

/** Native field operations require an exact, supported module digest even
 *  when explicitly requested. Interpreted is the differential test oracle. */
enum class WitnessMode { Automatic, Interpreted, Native };

/** Runs a circom 2 witness generator (.wasm) with the wasm3 interpreter.
 *  The result has one element per circuit wire, wire 0 being the constant 1. */
bool ComputeWitness(const std::vector<uint8_t>& wasm, const std::vector<CircuitInput>& inputs,
                    std::vector<FieldLE>& witness, std::string& error, WitnessMode mode = WitnessMode::Automatic);

} // namespace privacy

#endif // NEURAI_PRIVACY_CIRCOM_WITNESS_H
