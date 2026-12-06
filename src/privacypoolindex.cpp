// Copyright (c) 2026 The Neurai developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "privacypoolindex.h"

#include "compat/endian.h"
#include "dbwrapper.h"
#include "fs.h"
#include "util.h"
#include "utilstrencodings.h"

#include <memory>
#include <set>
#include <utility>

namespace privacypoolindex {
namespace {

/** Storage schema of the records; a change empties the index. 3: rows of c7-compact-v2, chunks in two parts. */
const uint8_t INDEX_SCHEMA = 3;

const char DB_SCHEMA = 'V';
const char DB_POSITION = 'p'; // (birth, state) -> sequence
const char DB_ROW = 'r';      // (birth, sequence) -> Row
const char DB_PROGRESS = 't'; // birth -> Progress
const char DB_CHUNK = 'c';    // (birth, chunk) -> Chunk
const char DB_SEALED = 's';   // birth -> number of sealed chunks

const size_t INDEX_CACHE_BYTES = 4 << 20;

std::unique_ptr<CDBWrapper> g_db;
// Fixed once Init returns; RPC threads only read it.
std::set<COutPoint> g_births;

using PositionKey = std::pair<char, std::pair<COutPoint, COutPoint>>;

PositionKey KeyOf(const COutPoint& birth, const COutPoint& point)
{
    return std::make_pair(DB_POSITION, std::make_pair(birth, point));
}

using RowKey = std::pair<char, std::pair<COutPoint, uint64_t>>;

// The sequence is stored big-endian, so that the rows of a thread are in order.
RowKey KeyOf(const COutPoint& birth, int64_t sequence)
{
    return std::make_pair(DB_ROW, std::make_pair(birth, htobe64(static_cast<uint64_t>(sequence))));
}

using ChunkKey = std::pair<char, std::pair<COutPoint, uint32_t>>;

ChunkKey ChunkKeyOf(const COutPoint& birth, uint32_t index)
{
    return std::make_pair(DB_CHUNK, std::make_pair(birth, htobe32(index)));
}

fs::path IndexPath()
{
    return GetDataDir() / "indexes" / "privacypool";
}

} // namespace

bool ParseBirth(const std::string& text, COutPoint& birth)
{
    uint32_t vout;
    if (text.size() < 66 || text[64] != ':' || !IsHex(text.substr(0, 64)) || !ParseUInt32(text.substr(65), &vout))
        return false;
    birth = COutPoint(uint256S(text.substr(0, 64)), vout);
    return true;
}

bool Init(const std::vector<std::string>& births, std::string& error)
{
    Shutdown();
    for (const std::string& text : births) {
        COutPoint birth;
        if (!ParseBirth(text, birth)) {
            g_births.clear();
            error = strprintf(_("Invalid -privacypoolindex value '%s': expected <txid>:<vout>"), text);
            return false;
        }
        g_births.insert(birth);
    }
    if (g_births.empty())
        return true;

    try {
        g_db.reset(new CDBWrapper(IndexPath(), INDEX_CACHE_BYTES));
        uint8_t schema = 0;
        if (!g_db->Read(DB_SCHEMA, schema) || schema != INDEX_SCHEMA) {
            // The records can be followed again from the chain at any time.
            g_db.reset();
            g_db.reset(new CDBWrapper(IndexPath(), INDEX_CACHE_BYTES, false, true));
            if (!g_db->Write(DB_SCHEMA, INDEX_SCHEMA, true))
                throw dbwrapper_error("schema write failed");
        }
    } catch (const dbwrapper_error& e) {
        Shutdown();
        error = strprintf(_("Unable to open the privacy pool index (%s). It holds no unique data: delete %s to rebuild it."),
                          e.what(), IndexPath().string());
        return false;
    }
    for (const COutPoint& birth : g_births)
        LogPrintf("Privacy pool index: keeping the state thread born at %s:%u\n", birth.hash.GetHex(), birth.n);
    return true;
}

void Shutdown()
{
    g_db.reset();
    g_births.clear();
}

bool Tracks(const COutPoint& birth)
{
    return g_db && g_births.count(birth);
}

bool ReadPosition(const COutPoint& birth, const COutPoint& point, int64_t& sequence)
{
    return g_db && g_db->Read(KeyOf(birth, point), sequence);
}

bool ReadProgress(const COutPoint& birth, Progress& progress)
{
    return g_db && g_db->Read(std::make_pair(DB_PROGRESS, birth), progress);
}

bool Write(const COutPoint& birth, const std::vector<Mark>& marks, const std::vector<Row>& rows, const Progress& progress)
{
    if (!g_db)
        return false;
    CDBBatch batch(*g_db);
    for (const Mark& mark : marks)
        batch.Write(KeyOf(birth, mark.point), mark.sequence);
    for (const Row& row : rows)
        batch.Write(KeyOf(birth, row.sequence), row);
    batch.Write(std::make_pair(DB_PROGRESS, birth), progress);
    return g_db->WriteBatch(batch);
}

bool WriteRow(const COutPoint& birth, const Row& row)
{
    return g_db && g_db->Write(KeyOf(birth, row.sequence), row);
}

bool ReadSealed(const COutPoint& birth, uint32_t& chunks)
{
    return g_db && g_db->Read(std::make_pair(DB_SEALED, birth), chunks);
}

bool ReadChunk(const COutPoint& birth, uint32_t index, Chunk& chunk)
{
    return g_db && g_db->Read(ChunkKeyOf(birth, index), chunk);
}

bool WriteChunk(const COutPoint& birth, uint32_t index, const Chunk& chunk)
{
    if (!g_db)
        return false;
    CDBBatch batch(*g_db);
    batch.Write(ChunkKeyOf(birth, index), chunk);
    batch.Write(std::make_pair(DB_SEALED, birth), index + 1);
    return g_db->WriteBatch(batch);
}

RowReader::RowReader(const COutPoint& birth) : m_birth(birth) {}
RowReader::~RowReader() {}

bool RowReader::Read(int64_t sequence, Row& row)
{
    if (!g_db)
        return false;
    const RowKey wanted = KeyOf(m_birth, sequence);
    if (!m_rows)
        m_rows.reset(g_db->NewIterator());
    if (m_next != sequence)
        m_rows->Seek(wanted);
    m_next = -1;
    RowKey found;
    if (!m_rows->Valid() || !m_rows->GetKey(found) || found != wanted || !m_rows->GetValue(row))
        return false;
    row.sequence = sequence;
    m_rows->Next();
    m_next = sequence + 1;
    return true;
}

} // namespace privacypoolindex
