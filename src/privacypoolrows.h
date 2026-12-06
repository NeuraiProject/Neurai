// Copyright (c) 2026 The Neurai developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Compact rows of a note pool's state thread.
//
// A transition of the XNA note pool (profile C7-XNA-TEST-v1) is a transaction
// of about 16.5 kB. A wallet that follows the pool needs little of it: the
// notes it spent (nullifiers), the notes it created (commitments), the root of
// the note tree after it, the encrypted record of each new note and the
// historical root it was proved against. A row holds that and nothing else, in
// 37 to 609 bytes:
//
//     form         1 byte    index in the list of forms below
//     root index   4 bytes   little-endian; absent in deposits
//     nullifiers   32 bytes each: none in deposits, two in J2, otherwise one
//     commitments  32 bytes each: one per created note, zero to three
//     note root    32 bytes  root of the note tree after the transition;
//                            present only when the transition creates notes
//     records      148 bytes each, one per commitment
//
// Forms: 0 D0, 1 D1, 2 T1, 3 T2, 4 T3, 5 W_partial_no_change,
// 6 W_partial_change, 7 W_full_no_change, 8 J2.
//
// The note root is the first value of the state opening that the transcript
// commits to after the transition. Every transition that creates notes adds it
// to the tree of historical roots, so a wallet that has the roots of the rows
// can build that tree without building the note tree once per transition. The
// node copies the bytes from the witness; it computes nothing.
//
// A published note record takes 230 bytes: version (1), view tag (1),
// ephemeral key (32) and a ChaCha20-Poly1305 ciphertext of 196. The first 65
// bytes of the plaintext are the same for every note of one pool (note
// version, domain and asset id) and the last 16 bytes of the ciphertext are
// the authentication tag. A row keeps the view tag, the ephemeral key and
// bytes 65 to 180 of the ciphertext. The wallet that finds a note recomputes
// its commitment, the key of its address (pk_d) and its ephemeral key: the
// first covers the note, the second the diversifier and the third the key in
// the record. A record that was altered is a note the wallet does not find.
//
// A row is derived from the witness that spends the state. Nothing here checks
// a proof or a contract: the transaction is confirmed, so consensus did. A
// witness that does not have the layout of this profile yields no row.
//
// Chunks.
//
// The rows of a thread are also packed in chunks of CHUNK_ROWS consecutive
// transitions. A chunk whose last transition is buried never changes, so it
// can be handed out as files by any server. A chunk has two parts, each named
// by its SHA-256. Integers are little-endian; the pool id and the txids are
// stored as serialized (the reverse of their hex form).
//
// The state part holds what every wallet keeps for as long as it follows the
// pool, and nothing that depends on where the transitions were confirmed:
//
//     magic      4 bytes    "NPS2"
//     layout     1 byte     length of the name of the row layout, then the name
//     pool id    32 bytes
//     index      4 bytes    chunk i holds the transitions i * rows + 1 to
//                           (i + 1) * rows
//     previous   32 bytes   SHA-256 of the state part of the chunk before;
//                           zeros in chunk 0
//     opening    145 bytes  state of the pool before the first transition of
//                           the chunk, as its transcript starts
//     rows       4 bytes
//
// and then, for each transition, its row without the records (form, root
// index, nullifiers, commitments and note root). The form fixes the length.
//
// The records part holds what a wallet reads once, to find its notes:
//
//     magic      4 bytes    "NPR2"
//     pool id    32 bytes
//     index      4 bytes
//     state      32 bytes   SHA-256 of the state part of the same chunk
//     rows       4 bytes
//
// and then, for each transition:
//
//     height     4 bytes    of the block that confirmed it
//     txid       32 bytes
//     count      1 byte     number of records
//     records    148 bytes each
//
// The same transitions confirmed at other heights give the same state part and
// another records part.

#ifndef NEURAI_PRIVACYPOOLROWS_H
#define NEURAI_PRIVACYPOOLROWS_H

#include "primitives/transaction.h"
#include "uint256.h"

#include <string>
#include <vector>

namespace privacypoolrows {

/** Name of the row layout, reported with every page of rows. */
extern const char* const FORMAT;

/** A state opening: roots and sizes of the four public trees, and the mode. */
constexpr size_t OPENING_BYTES = 145;

/** A note record as a row carries it. */
constexpr size_t RECORD_BYTES = 148;

/** Longest row: a T3, with three created notes. */
constexpr size_t MAX_ROW_BYTES = 1 + 4 + 32 + 3 * 32 + 32 + 3 * RECORD_BYTES;

/**
 * Reads the row of the transition whose input `input` spends the state.
 * Returns false, with the reason, when the witness does not have the layout.
 * When `opening` is given it receives the state the transition starts from.
 */
bool Extract(const CTransaction& tx, unsigned int input, std::vector<unsigned char>& row, std::string& error,
             std::vector<unsigned char>* opening = nullptr);

/** True when `row` has the length its form asks for. */
bool WellFormed(const std::vector<unsigned char>& row);

/** Transitions in a chunk. */
constexpr size_t CHUNK_ROWS = 1024;

/** One transition of a chunk. Its row must be well formed. */
struct ChunkRow {
    int32_t height;
    uint256 txid;
    std::vector<unsigned char> row;
};

/**
 * Serialises the state part of chunk `index` of a pool. `previous` is the
 * hash of the state part of the chunk before it, null for the first, and
 * `opening` the state before its first transition.
 */
std::vector<unsigned char> EncodeState(const uint256& pool, uint32_t index, const uint256& previous,
                                       const std::vector<unsigned char>& opening, const std::vector<ChunkRow>& rows);

/** Serialises the records part of chunk `index`. `state` is the hash of its state part. */
std::vector<unsigned char> EncodeRecords(const uint256& pool, uint32_t index, const uint256& state, const std::vector<ChunkRow>& rows);

/** SHA-256 of one part of a chunk, in the order the hash function gives it. */
uint256 ChunkHash(const std::vector<unsigned char>& part);

/** A hash as tools print it (sha256sum): the name a part is published under. */
std::string ChunkHashHex(const uint256& hash);

} // namespace privacypoolrows

#endif // NEURAI_PRIVACYPOOLROWS_H
