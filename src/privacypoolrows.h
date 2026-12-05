// Copyright (c) 2026 The Neurai developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Compact rows of a note pool's state thread.
//
// A transition of the XNA note pool (profile C7-XNA-TEST-v1) is a transaction
// of about 16.5 kB. A wallet that follows the pool needs little of it: the
// notes it spent (nullifiers), the notes it created (commitments), the
// encrypted record of each new note and the historical root it was proved
// against. A row holds that and nothing else, in 37 to 577 bytes:
//
//     form         1 byte    index in the list of forms below
//     root index   4 bytes   little-endian; absent in deposits
//     nullifiers   32 bytes each: none in deposits, two in J2, otherwise one
//     commitments  32 bytes each: one per created note, zero to three
//     records      148 bytes each, one per commitment
//
// Forms: 0 D0, 1 D1, 2 T1, 3 T2, 4 T3, 5 W_partial_no_change,
// 6 W_partial_change, 7 W_full_no_change, 8 J2.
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

#ifndef NEURAI_PRIVACYPOOLROWS_H
#define NEURAI_PRIVACYPOOLROWS_H

#include "primitives/transaction.h"

#include <string>
#include <vector>

namespace privacypoolrows {

/** Name of the row layout, reported with every page of rows. */
extern const char* const FORMAT;

/** Longest row: a T3, with three created notes. */
constexpr size_t MAX_ROW_BYTES = 1 + 4 + 32 + 3 * (32 + 148);

/**
 * Reads the row of the transition whose input `input` spends the state.
 * Returns false, with the reason, when the witness does not have the layout.
 */
bool Extract(const CTransaction& tx, unsigned int input, std::vector<unsigned char>& row, std::string& error);

} // namespace privacypoolrows

#endif // NEURAI_PRIVACYPOOLROWS_H
