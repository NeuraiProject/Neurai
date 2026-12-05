// Copyright (c) 2026 The Neurai developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// On-disk index of privacy-pool state threads (-privacypoolindex=<txid>:<vout>).
//
// getprivacypoolupdates hands out cursors and checks, on every call, that the
// state a cursor names descends from the pool birth. Without this index the
// node answers from a small in-memory cache or follows the thread again from
// birth for a bounded number of steps, so a long thread rejects cursors after
// a restart or once the cache is emptied.
//
// For the births the operator lists, the node records the sequence number of
// every state it has followed from that birth:
//
//     (birth, state) -> sequence
//
// A record is a fact about transactions. A state names the transaction that
// created it, and that transaction names the state it spent, back to birth. The
// record stays true whichever chain is active, so records are never deleted
// and a reorganisation needs no undo. The RPC uses a record only for a state
// whose transaction it has found in the active chain.
//
// Only listed births are recorded. Any AuthScript output can be queried as a
// birth, including every state of an existing thread, so recording whatever a
// caller names would let callers grow the database without bound.

#ifndef NEURAI_PRIVACYPOOLINDEX_H
#define NEURAI_PRIVACYPOOLINDEX_H

#include "primitives/transaction.h"
#include "serialize.h"
#include "uint256.h"

#include <string>
#include <vector>

namespace privacypoolindex {

/** A state of a thread and its distance from birth. */
struct Mark {
    int64_t sequence = -1;
    COutPoint point;

    bool IsNull() const { return sequence < 0; }

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action)
    {
        READWRITE(sequence);
        READWRITE(point);
    }
};

/** How far a thread has been followed. */
struct Progress {
    Mark last;           //!< every state from birth up to this one is recorded
    Mark buried;         //!< a recorded state too deep to be reorganised away, if any
    int32_t height = -1; //!< the thread was followed to its end as of this block
    uint256 hash;

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action)
    {
        READWRITE(last);
        READWRITE(buried);
        READWRITE(height);
        READWRITE(hash);
    }
};

/** Parses a birth written as "<txid>:<vout>". */
bool ParseBirth(const std::string& text, COutPoint& birth);

/** Registers the listed births and opens the database if there is any. */
bool Init(const std::vector<std::string>& births, std::string& error);
void Shutdown();

/** True when the states of this birth are kept on disk. */
bool Tracks(const COutPoint& birth);

bool ReadPosition(const COutPoint& birth, const COutPoint& point, int64_t& sequence);
bool ReadProgress(const COutPoint& birth, Progress& progress);

/** Records followed states and the progress reached, in one write. */
bool Write(const COutPoint& birth, const std::vector<Mark>& marks, const Progress& progress);

} // namespace privacypoolindex

#endif // NEURAI_PRIVACYPOOLINDEX_H
