// Copyright (c) 2017 The Bitcoin Core developers
// Copyright (c) 2017-2020 The Neurai developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef NEURAI_RPC_BLOCKCHAIN_H
#define NEURAI_RPC_BLOCKCHAIN_H
#include <cstdint>
#include <map>
#include <string>

class CBlock;
class CBlockIndex;
class UniValue;

#ifdef ENABLE_SELDON
/** Confirmed pool balance in corbies at the UTXO snapshot. Requires cs_main. */
uint64_t GetSeldonBalance(const CBlockIndex* index);
#endif


// To be used by local rpc GPU mining only
extern std::map<std::string, CBlock> mapXNAKAWBlockTemplates;

/**
 * Get the difficulty of the net wrt to the given block index, or the chain tip if
 * not provided.
 *
 * @return A floating point number that is a multiple of the main net minimum
 * difficulty (4295032833 hashes).
 */
double GetDifficulty(const CBlockIndex* blockindex = nullptr);

/** Callback for when block tip changed. */
void RPCNotifyBlockChange(bool ibd, const CBlockIndex *);

/** Block description to JSON */
class CBlockUndo;
/** Block description to JSON. With blockUndo, each input also carries its spent output ("prevout"). */
UniValue blockToJSON(const CBlock& block, const CBlockIndex* blockindex, bool txDetails = false, const CBlockUndo* blockUndo = nullptr);
UniValue decodeblockToJSON(const CBlock& block);

/** Mempool information to JSON */
UniValue mempoolInfoToJSON();

/** Mempool to JSON */
UniValue mempoolToJSON(bool fVerbose = false);

/** Block header to JSON */
UniValue blockheaderToJSON(const CBlockIndex* blockindex);

#endif

