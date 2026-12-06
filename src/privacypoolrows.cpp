// Copyright (c) 2026 The Neurai developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "privacypoolrows.h"

#include "crypto/sha256.h"
#include "utilstrencodings.h"

#include <algorithm>
#include <cassert>
#include <cstring>

namespace privacypoolrows {

const char* const FORMAT = "c7-compact-v2";

namespace {

using Bytes = std::vector<unsigned char>;

enum Form : unsigned char { D0, D1, T1, T2, T3, W_PARTIAL_NO_CHANGE, W_PARTIAL_CHANGE, W_FULL_NO_CHANGE, J2, FORMS };

const size_t FIELD = 32;
// Transcript of the public-tree transition: profile, form, the 145-byte state
// opening before and after, the nullifiers (one zero field in a deposit), the
// commitments, and then the tree paths. An opening starts with the root of the
// note tree.
const size_t OLD_OPENING = 2, NEW_OPENING = OLD_OPENING + OPENING_BYTES;
const size_t TRANSCRIPT_VALUES = NEW_OPENING + OPENING_BYTES;
const size_t TREE_PATH = 32 * FIELD;
const size_t TREE_INSERT = 2120;
const unsigned char PROFILE = 2, PROFILE_JOIN = 3;

const size_t PUBLICATION = 4096;
const size_t PUBLICATION_VALUES = 2 + FIELD; // version, note count and the nullifier
const size_t RECORD = 230;
const unsigned char RECORD_VERSION = 2;
// Record: version, view tag, ephemeral key, ciphertext.
const size_t RECORD_HEAD = 2 + FIELD;
const size_t KEPT_FROM = RECORD_HEAD + 65, KEPT_TO = RECORD_HEAD + 180;

// Witness of the state input: the MAST marker, five transcript pieces, proof
// and verifying key, the leaf arguments, the leaf script and its control block.
const size_t TRANSCRIPT_PIECES = 5;
const size_t LEAF_ARGUMENTS = 1 + TRANSCRIPT_PIECES + 2;
const size_t ITEMS_WITH_NOTES = LEAF_ARGUMENTS + 6; // publication halves, amount or root, prevouts
const size_t ITEMS_WITHOUT_NOTES = LEAF_ARGUMENTS + 5; // nullifier, root, prevouts

size_t Created(unsigned char form)
{
    switch (form) {
    case D0: case D1: case T1: case W_PARTIAL_CHANGE: case J2: return 1;
    case T2: return 2;
    case T3: return 3;
    default: return 0;
    }
}

size_t Spent(unsigned char form)
{
    return form == D0 || form == D1 ? 0 : form == J2 ? 2 : 1;
}

bool Fail(std::string& error, const char* why)
{
    error = why;
    return false;
}

bool Equal(const Bytes& a, size_t at, const Bytes& b, size_t bt, size_t size)
{
    return std::equal(a.begin() + at, a.begin() + at + size, b.begin() + bt);
}

bool Zero(const Bytes& data, size_t from, size_t to)
{
    return std::all_of(data.begin() + from, data.begin() + to, [](unsigned char b) { return b == 0; });
}

// Bytes of the state values of a row (everything before its records) and the
// number of its records. False when the row does not have the length of its form.
bool Layout(const Bytes& row, size_t& values, size_t& records)
{
    if (row.empty() || row[0] >= FORMS) return false;
    const size_t created = Created(row[0]), spent = Spent(row[0]);
    values = 1 + (spent ? 4 : 0) + FIELD * (spent + created) + (created ? FIELD : 0);
    records = created;
    return row.size() == values + RECORD_BYTES * created;
}

void Number(Bytes& out, uint64_t value, size_t bytes)
{
    for (size_t i = 0; i < bytes; ++i) out.push_back(value >> (8 * i));
}

} // namespace

bool WellFormed(const std::vector<unsigned char>& row)
{
    size_t values, records;
    return Layout(row, values, records);
}

bool Extract(const CTransaction& tx, unsigned int input, std::vector<unsigned char>& row, std::string& error, std::vector<unsigned char>* opening)
{
    if (input >= tx.vin.size()) return Fail(error, "state input missing");
    const auto& stack = tx.vin[input].scriptWitness.stack;
    if (stack.size() < ITEMS_WITHOUT_NOTES || stack[0] != Bytes{0x10}) return Fail(error, "state input is not a MAST spend");

    Bytes transcript;
    for (size_t i = 1; i <= TRANSCRIPT_PIECES; ++i) transcript.insert(transcript.end(), stack[i].begin(), stack[i].end());
    if (transcript.size() < TRANSCRIPT_VALUES) return Fail(error, "transcript length");
    const unsigned char form = transcript[1];
    if (form >= FORMS || transcript[0] != (form == J2 ? PROFILE_JOIN : PROFILE)) return Fail(error, "transcript profile or form");
    const size_t created = Created(form), spent = Spent(form);
    const size_t nullifiersAt = TRANSCRIPT_VALUES;
    const size_t commitmentsAt = nullifiersAt + FIELD * std::max<size_t>(spent, 1);
    const size_t pathsAt = commitmentsAt + FIELD * created;
    const size_t length = pathsAt + (spent ? 4 + TREE_PATH : 0) + TREE_INSERT * spent +
                          (TREE_PATH + TREE_INSERT) * created + (created ? TREE_PATH : 0);
    if (transcript.size() != length) return Fail(error, "transcript length");
    if (stack.size() != (created ? ITEMS_WITH_NOTES : ITEMS_WITHOUT_NOTES)) return Fail(error, "witness layout");

    std::vector<size_t> records; // offsets inside the publication
    Bytes publication;
    if (created) {
        publication = stack[LEAF_ARGUMENTS];
        publication.insert(publication.end(), stack[LEAF_ARGUMENTS + 1].begin(), stack[LEAF_ARGUMENTS + 1].end());
        if (publication.size() != PUBLICATION) return Fail(error, "publication length");
        size_t at; // of the commitments
        if (form == J2) {
            // 03 01, both nullifiers, the commitment, one record.
            if (publication[0] != PROFILE_JOIN || publication[1] != 1) return Fail(error, "publication header");
            if (!Equal(publication, 2, transcript, nullifiersAt, 2 * FIELD)) return Fail(error, "publication nullifiers");
            at = 2 + 2 * FIELD;
        } else {
            // 02, the note count, the nullifier (zero in a deposit), the commitments, the records.
            if (publication[0] != PROFILE || publication[1] != created) return Fail(error, "publication header");
            if (spent ? !Equal(publication, 2, transcript, nullifiersAt, FIELD) : !Zero(publication, 2, PUBLICATION_VALUES))
                return Fail(error, "publication nullifiers");
            at = PUBLICATION_VALUES;
        }
        if (!Equal(publication, at, transcript, commitmentsAt, FIELD * created)) return Fail(error, "publication commitments");
        const size_t first = at + FIELD * created;
        for (size_t i = 0; i < created; ++i) {
            records.push_back(first + RECORD * i);
            if (publication[records.back()] != RECORD_VERSION) return Fail(error, "record version");
        }
        if (!Zero(publication, first + RECORD * created, PUBLICATION)) return Fail(error, "publication padding");
    } else {
        const Bytes& nullifier = stack[LEAF_ARGUMENTS];
        if (nullifier.size() != FIELD || !Equal(nullifier, 0, transcript, nullifiersAt, FIELD)) return Fail(error, "nullifier argument");
    }

    row.clear();
    row.reserve(MAX_ROW_BYTES);
    row.push_back(form);
    // The root index is the first value after the commitments.
    if (spent) row.insert(row.end(), transcript.begin() + pathsAt, transcript.begin() + pathsAt + 4);
    row.insert(row.end(), transcript.begin() + nullifiersAt, transcript.begin() + nullifiersAt + FIELD * spent);
    row.insert(row.end(), transcript.begin() + commitmentsAt, transcript.begin() + pathsAt);
    // The root of the note tree after the transition, the first value of the new opening.
    if (created) row.insert(row.end(), transcript.begin() + NEW_OPENING, transcript.begin() + NEW_OPENING + FIELD);
    for (const size_t at : records) {
        row.insert(row.end(), publication.begin() + at + 1, publication.begin() + at + RECORD_HEAD);
        row.insert(row.end(), publication.begin() + at + KEPT_FROM, publication.begin() + at + KEPT_TO);
    }
    if (opening) opening->assign(transcript.begin() + OLD_OPENING, transcript.begin() + NEW_OPENING);
    return true;
}

std::vector<unsigned char> EncodeState(const uint256& pool, uint32_t index, const uint256& previous,
                                       const std::vector<unsigned char>& opening, const std::vector<ChunkRow>& rows)
{
    static const unsigned char MAGIC[4] = {'N', 'P', 'S', '2'};
    const size_t name = strlen(FORMAT);
    assert(name < 256 && opening.size() == OPENING_BYTES);
    Bytes out;
    out.reserve(sizeof(MAGIC) + 1 + name + 32 + 4 + 32 + OPENING_BYTES + 4 + rows.size() * (MAX_ROW_BYTES - 3 * RECORD_BYTES));
    out.insert(out.end(), MAGIC, MAGIC + sizeof(MAGIC));
    out.push_back(name);
    out.insert(out.end(), FORMAT, FORMAT + name);
    out.insert(out.end(), pool.begin(), pool.end());
    Number(out, index, 4);
    out.insert(out.end(), previous.begin(), previous.end());
    out.insert(out.end(), opening.begin(), opening.end());
    Number(out, rows.size(), 4);
    for (const ChunkRow& row : rows) {
        size_t values, records;
        const bool ok = Layout(row.row, values, records);
        assert(ok);
        out.insert(out.end(), row.row.begin(), row.row.begin() + values);
    }
    return out;
}

std::vector<unsigned char> EncodeRecords(const uint256& pool, uint32_t index, const uint256& state, const std::vector<ChunkRow>& rows)
{
    static const unsigned char MAGIC[4] = {'N', 'P', 'R', '2'};
    Bytes out;
    out.reserve(sizeof(MAGIC) + 32 + 4 + 32 + 4 + rows.size() * (4 + 32 + 1 + 3 * RECORD_BYTES));
    out.insert(out.end(), MAGIC, MAGIC + sizeof(MAGIC));
    out.insert(out.end(), pool.begin(), pool.end());
    Number(out, index, 4);
    out.insert(out.end(), state.begin(), state.end());
    Number(out, rows.size(), 4);
    for (const ChunkRow& row : rows) {
        size_t values, records;
        const bool ok = Layout(row.row, values, records);
        assert(ok && row.height >= 0);
        Number(out, row.height, 4);
        out.insert(out.end(), row.txid.begin(), row.txid.end());
        out.push_back(records);
        out.insert(out.end(), row.row.begin() + values, row.row.end());
    }
    return out;
}

uint256 ChunkHash(const std::vector<unsigned char>& part)
{
    uint256 hash;
    CSHA256().Write(part.data(), part.size()).Finalize(hash.begin());
    return hash;
}

std::string ChunkHashHex(const uint256& hash)
{
    return HexStr(hash.begin(), hash.end());
}

} // namespace privacypoolrows
