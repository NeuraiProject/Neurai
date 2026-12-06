// Copyright (c) 2026 The Neurai developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Index of DePIN reception keys (NKEM registrations, depinkem.h), kept with
// -pubkeyindex from the unified fork height on.
//
// Records are keyed by (dest_id, suite, txid) and carry the block they were
// mined in. They are never deleted: the registration of an address is the
// first valid one, in chain order, whose block is in the active chain, so a
// reorganisation needs no undo and the next registration in the active chain
// takes over when the first one leaves it. Every indexed block gets a marker,
// and startup indexes the active-chain blocks without one.

#ifndef NEURAI_DEPINKEMINDEX_H
#define NEURAI_DEPINKEMINDEX_H

#include "depinaddress.h"
#include "depinkem.h"
#include "serialize.h"
#include "uint256.h"

#include <univalue.h>

#include <set>
#include <string>
#include <vector>

class CBlock;
class CBlockIndex;
class CBlockUndo;
class CChainParams;

namespace depinkem {

/** Storage schema of the records; a change rebuilds the index. */
static constexpr uint8_t INDEX_SCHEMA = 1;

struct Registration {
    std::vector<unsigned char> destination; //!< dest_id
    uint8_t suite = DEPIN_KEM_SUITE;
    std::vector<unsigned char> ek;
    uint256 txid;
    uint256 blockHash;
    int32_t height = 0;
    uint32_t txIndex = 0;

    ADD_SERIALIZE_METHODS;
    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action)
    {
        READWRITE(destination);
        READWRITE(suite);
        READWRITE(ek);
        READWRITE(txid);
        READWRITE(blockHash);
        READWRITE(height);
        READWRITE(txIndex);
    }
};

/** First indexed height: the unified fork (1 on regtest). */
int IndexStartHeight(const CChainParams& chainparams);

/** Registrations of a connected block, from the block and its undo data. */
void BuildBlockRegistrations(const CBlock& block, const CBlockUndo& undo, const CBlockIndex* pindex,
                             std::vector<Registration>& out);

/** ConnectBlock (cs_main held): stores the registrations of a connected block
 *  and marks it indexed. `registered` receives the addresses that get their
 *  first registration in the active chain with this block. */
bool IndexConnectedBlock(const CBlock& block, const CBlockUndo& undo, const CBlockIndex* pindex,
                         std::set<std::string>* registered = nullptr);

/** Did the block carry registrations (so that disconnecting it may change the directory)? */
bool BlockHasRegistrations(const uint256& blockHash);

/** Startup, after the chain is loaded (takes cs_main): opens the index when
 *  -pubkeyindex is on, rebuilds it if its schema changed, and indexes the
 *  active-chain blocks it lacks. Returns false with `error` when the node must not start. */
bool InitIndex(const CChainParams& chainparams, std::string& error);

void ShutdownIndex();

/** Open and caught up with the chain. */
bool IsReady();

/** The registration of an address in the active chain: the first valid one (cs_main held). */
bool GetRegistration(const DepinRecipient& owner, Registration& out, uint8_t suite = DEPIN_KEM_SUITE);

/** The same, by address; false for anything that is not one of the three families. */
bool GetRegistration(const std::string& address, Registration& out, uint8_t suite = DEPIN_KEM_SUITE);

/** {suite, pubkey, key_id, height, blockhash, txid}, as getpubkey and the pool serve it */
UniValue RegistrationToJSON(const Registration& registration);

} // namespace depinkem

#endif // NEURAI_DEPINKEMINDEX_H
