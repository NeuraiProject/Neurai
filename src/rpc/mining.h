// Copyright (c) 2017 The Bitcoin Core developers
// Copyright (c) 2019-2022 The Ravencoin developers
// Copyright (c) 2023 The Neurai developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef NEURAI_RPC_MINING_H
#define NEURAI_RPC_MINING_H

#include "primitives/block.h"
#include "script/script.h"
#include "uint256.h"

#include <functional>

#include <univalue.h>

// Retain recent work on the current tip without unbounded block storage.
static constexpr size_t MAX_KAWPOW_BLOCK_TEMPLATES = 16;

static const bool DEFAULT_GENERATE = false;
static const int DEFAULT_GENERATE_THREADS = 1;

/** Decides whether one nonce of a generateBlocks template solves it, and sets
 *  mix_hash to the mix that evaluation produced (null outside KAWPOW). */
using GenerateBlockCheck = std::function<bool(const CBlockHeader& header, uint256& mix_hash)>;

/** The check generate and generatetoaddress use: full proof of work of the
 *  header against its own nBits. */
bool CheckGeneratedBlockPoW(const CBlockHeader& header, uint256& mix_hash);

/** Generate blocks (mine). Each template gets at most 0x10000 attempts before
 *  a fresh one is built; nMaxTries counts failed attempts across the call.
 *  Only unit tests replace check. */
UniValue generateBlocks(std::shared_ptr<CReserveScript> coinbaseScript, int nGenerate, uint64_t nMaxTries,
                        bool keepScript, const GenerateBlockCheck& check = CheckGeneratedBlockPoW);

UniValue getgenerate(const UniValue& params, bool fHelp);

/** Check bounds on a command line confirm target */
unsigned int ParseConfirmTarget(const UniValue& value);

#endif
