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
// The index also keeps the compact row of each transition (privacypoolrows.h):
//
//     (birth, sequence) -> state created, confirming block, row
//
// A row is tied to the block that confirmed its transaction. After a
// reorganisation the same sequence can belong to another transaction, so a row
// is served only while its block is in the chain being read, and is written
// again when it is not.
//
// For each chunk of rows that was sealed (privacypoolrows.h) the index keeps
// the hashes of its two parts, the state of the pool before its first
// transition, the height of that transition and the block of its last one:
//
//     (birth, chunk) -> state hash, records hash, opening, first height, last block
//
// The rows of a sealed chunk are buried deeper than a node reorganises, so the
// chunk is built once. Its record holds while the block of its last transition
// is in the chain.
//
// Only listed births are recorded. Any AuthScript output can be queried as a
// birth, including every state of an existing thread, so recording whatever a
// caller names would let callers grow the database without bound.

#ifndef NEURAI_PRIVACYPOOLINDEX_H
#define NEURAI_PRIVACYPOOLINDEX_H

#include "primitives/transaction.h"
#include "serialize.h"
#include "uint256.h"

#include <memory>
#include <string>
#include <vector>

class CDBIterator;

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

/** The transition that created one state of a thread. */
struct Row {
    int64_t sequence = 0; //!< of the state created; kept in the key
    COutPoint state;
    int32_t height = 0;   //!< block that confirmed the transition
    uint256 block;
    std::vector<unsigned char> payload;

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action)
    {
        READWRITE(state);
        READWRITE(height);
        READWRITE(block);
        READWRITE(payload);
    }
};

/** A sealed chunk of rows. */
struct Chunk {
    uint256 state;                      //!< SHA-256 of its state part
    uint256 records;                    //!< SHA-256 of its records part
    std::vector<unsigned char> opening; //!< state of the pool before its first transition
    int32_t first = 0;                  //!< height of the block that confirmed its first transition
    int32_t height = 0;                 //!< block that confirmed its last transition
    uint256 block;

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action)
    {
        READWRITE(state);
        READWRITE(records);
        READWRITE(opening);
        READWRITE(first);
        READWRITE(height);
        READWRITE(block);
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

/** Records followed states, their rows and the progress reached, in one write. */
bool Write(const COutPoint& birth, const std::vector<Mark>& marks, const std::vector<Row>& rows, const Progress& progress);
bool WriteRow(const COutPoint& birth, const Row& row);

/** How many chunks of a thread were sealed. */
bool ReadSealed(const COutPoint& birth, uint32_t& chunks);
bool ReadChunk(const COutPoint& birth, uint32_t index, Chunk& chunk);
/** Records chunk `index` and that the thread has `index + 1` sealed chunks. */
bool WriteChunk(const COutPoint& birth, uint32_t index, const Chunk& chunk);

/** Reads the rows of one thread. Cheapest when asked for consecutive sequences. */
class RowReader
{
public:
    explicit RowReader(const COutPoint& birth);
    ~RowReader();
    bool Read(int64_t sequence, Row& row);

private:
    const COutPoint m_birth;
    std::unique_ptr<CDBIterator> m_rows;
    int64_t m_next = -1; //!< sequence the iterator is placed on
};

} // namespace privacypoolindex

#endif // NEURAI_PRIVACYPOOLINDEX_H
