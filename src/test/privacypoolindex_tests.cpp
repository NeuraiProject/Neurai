// Copyright (c) 2026 The Neurai developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "privacypoolindex.h"

#include "dbwrapper.h"
#include "test/test_neurai.h"
#include "uint256.h"
#include "util.h"

#include <boost/test/unit_test.hpp>

#include <algorithm>

namespace {

const std::string TXID_A = "a2b016cd54fa1675ffd06deeb7cf3a7ac9541f83272a692449e343afa55af4b6";
const std::string TXID_B = "00000000000000000000000000000000000000000000000000000000000000b7";

COutPoint Point(const std::string& txid, uint32_t vout)
{
    return COutPoint(uint256S(txid), vout);
}

struct IndexSetup : public TestingSetup {
    ~IndexSetup() { privacypoolindex::Shutdown(); }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(privacypoolindex_tests, IndexSetup)

BOOST_AUTO_TEST_CASE(birth_is_txid_colon_vout)
{
    COutPoint birth;
    BOOST_CHECK(privacypoolindex::ParseBirth(TXID_A + ":3", birth));
    BOOST_CHECK(birth == Point(TXID_A, 3));
    BOOST_CHECK(privacypoolindex::ParseBirth(TXID_A + ":4294967295", birth));
    BOOST_CHECK_EQUAL(birth.n, 4294967295U);

    for (const std::string& bad : {std::string(), TXID_A, TXID_A + ":", TXID_A + ":-1", TXID_A + ":1x",
                                   TXID_A + ":4294967296", TXID_A + " :1", TXID_A.substr(1) + ":1",
                                   "z" + TXID_A.substr(1) + ":1", TXID_A + "0:1"})
        BOOST_CHECK_MESSAGE(!privacypoolindex::ParseBirth(bad, birth), bad);
}

BOOST_AUTO_TEST_CASE(nothing_is_kept_without_a_listed_birth)
{
    std::string error;
    BOOST_REQUIRE(privacypoolindex::Init({}, error));
    BOOST_CHECK(!privacypoolindex::Tracks(Point(TXID_A, 3)));
    BOOST_CHECK(!privacypoolindex::Write(Point(TXID_A, 3), {{1, Point(TXID_B, 0)}}, {}, privacypoolindex::Progress()));
    privacypoolindex::Row row;
    BOOST_CHECK(!privacypoolindex::WriteRow(Point(TXID_A, 3), row));
    BOOST_CHECK(!privacypoolindex::RowReader(Point(TXID_A, 3)).Read(1, row));

    BOOST_CHECK(!privacypoolindex::Init({TXID_A + ":3", "not-an-outpoint"}, error));
    BOOST_CHECK(error.find("not-an-outpoint") != std::string::npos);
    BOOST_CHECK(!privacypoolindex::Tracks(Point(TXID_A, 3)));
}

BOOST_AUTO_TEST_CASE(records_survive_a_restart_and_stay_apart_per_birth)
{
    const COutPoint poolA = Point(TXID_A, 3), poolB = Point(TXID_B, 0);
    const COutPoint state1 = Point(TXID_B, 1), state2 = Point(TXID_B, 2);
    // A spent thread without a successor is recorded with the highest output index.
    const COutPoint terminal = Point(TXID_B, 4294967295U);
    std::string error;
    BOOST_REQUIRE(privacypoolindex::Init({TXID_A + ":3", TXID_B + ":0"}, error));
    BOOST_CHECK(privacypoolindex::Tracks(poolA));
    BOOST_CHECK(privacypoolindex::Tracks(poolB));
    BOOST_CHECK(!privacypoolindex::Tracks(Point(TXID_A, 2)));

    int64_t sequence = -1;
    privacypoolindex::Progress progress;
    BOOST_CHECK(!privacypoolindex::ReadPosition(poolA, state1, sequence));
    BOOST_CHECK(!privacypoolindex::ReadProgress(poolA, progress));
    BOOST_CHECK(progress.last.IsNull() && progress.buried.IsNull() && progress.height == -1);

    progress.last = {3, terminal};
    progress.buried = {1, state1};
    progress.height = 1547;
    progress.hash = uint256S(TXID_A);
    BOOST_REQUIRE(privacypoolindex::Write(poolA, {{0, poolA}, {1, state1}, {2, state2}, {3, terminal}}, {}, progress));
    // The same state under another birth is a different record.
    BOOST_REQUIRE(privacypoolindex::Write(poolB, {{7, state1}}, {}, privacypoolindex::Progress()));

    privacypoolindex::Shutdown();
    BOOST_CHECK(!privacypoolindex::ReadPosition(poolA, state1, sequence));
    BOOST_REQUIRE(privacypoolindex::Init({TXID_A + ":3", TXID_B + ":0"}, error));

    BOOST_CHECK(privacypoolindex::ReadPosition(poolA, poolA, sequence) && sequence == 0);
    BOOST_CHECK(privacypoolindex::ReadPosition(poolA, state1, sequence) && sequence == 1);
    BOOST_CHECK(privacypoolindex::ReadPosition(poolA, state2, sequence) && sequence == 2);
    BOOST_CHECK(privacypoolindex::ReadPosition(poolA, terminal, sequence) && sequence == 3);
    BOOST_CHECK(privacypoolindex::ReadPosition(poolB, state1, sequence) && sequence == 7);
    BOOST_CHECK(!privacypoolindex::ReadPosition(poolB, state2, sequence));

    privacypoolindex::Progress stored;
    BOOST_REQUIRE(privacypoolindex::ReadProgress(poolA, stored));
    BOOST_CHECK(stored.last.sequence == 3 && stored.last.point == terminal);
    BOOST_CHECK(stored.buried.sequence == 1 && stored.buried.point == state1);
    BOOST_CHECK(stored.height == 1547 && stored.hash == uint256S(TXID_A));
    BOOST_REQUIRE(privacypoolindex::ReadProgress(poolB, stored));
    BOOST_CHECK(stored.last.IsNull() && stored.height == -1);
}

BOOST_AUTO_TEST_CASE(rows_are_read_back_in_order_per_birth)
{
    const COutPoint poolA = Point(TXID_A, 3), poolB = Point(TXID_B, 0);
    std::string error;
    BOOST_REQUIRE(privacypoolindex::Init({TXID_A + ":3", TXID_B + ":0"}, error));

    const auto row = [](int64_t sequence, unsigned char fill, size_t size) {
        privacypoolindex::Row out;
        out.sequence = sequence;
        out.state = Point(TXID_B, static_cast<uint32_t>(sequence));
        out.height = 1500 + static_cast<int32_t>(sequence);
        out.block = uint256S(TXID_A);
        out.payload.assign(size, fill);
        return out;
    };
    const auto same = [](const privacypoolindex::Row& a, const privacypoolindex::Row& b) {
        return a.sequence == b.sequence && a.state == b.state && a.height == b.height && a.block == b.block && a.payload == b.payload;
    };
    // Sequences on both sides of a byte boundary: the order on disk must be numeric.
    std::vector<privacypoolindex::Row> rows;
    for (const int64_t sequence : {1, 2, 3, 255, 256, 257, 65536}) rows.push_back(row(sequence, static_cast<unsigned char>(sequence), 37 + sequence % 5));
    BOOST_REQUIRE(privacypoolindex::Write(poolA, {}, rows, privacypoolindex::Progress()));
    BOOST_REQUIRE(privacypoolindex::WriteRow(poolB, row(2, 0xbb, 609)));

    privacypoolindex::Shutdown();
    BOOST_REQUIRE(privacypoolindex::Init({TXID_A + ":3", TXID_B + ":0"}, error));

    privacypoolindex::Row found;
    {
        privacypoolindex::RowReader reader(poolA);
        for (const privacypoolindex::Row& expected : rows) {
            BOOST_REQUIRE(reader.Read(expected.sequence, found));
            BOOST_CHECK(same(found, expected));
        }
        // Gaps, the end of the thread and going back.
        BOOST_CHECK(!reader.Read(4, found));
        BOOST_CHECK(!reader.Read(65537, found));
        BOOST_CHECK(!reader.Read(0, found));
        BOOST_REQUIRE(reader.Read(256, found));
        BOOST_CHECK(same(found, rows[4]));
        BOOST_REQUIRE(reader.Read(257, found));
        BOOST_CHECK(same(found, rows[5]));
        BOOST_REQUIRE(reader.Read(2, found));
        BOOST_CHECK(same(found, rows[1]));
    }
    {
        // The rows of another birth are not reached by reading on.
        privacypoolindex::RowReader reader(poolB);
        BOOST_CHECK(!reader.Read(1, found));
        BOOST_REQUIRE(reader.Read(2, found));
        BOOST_CHECK(same(found, row(2, 0xbb, 609)));
        BOOST_CHECK(!reader.Read(3, found));
    }
    // A row is replaced when its sequence is written again.
    BOOST_REQUIRE(privacypoolindex::WriteRow(poolA, row(2, 0xee, 213)));
    privacypoolindex::RowReader reader(poolA);
    BOOST_REQUIRE(reader.Read(2, found));
    BOOST_CHECK(same(found, row(2, 0xee, 213)));
    BOOST_REQUIRE(reader.Read(3, found));
    BOOST_CHECK(same(found, rows[2]));
}

BOOST_AUTO_TEST_CASE(sealed_chunks_are_counted_per_birth)
{
    const COutPoint poolA = Point(TXID_A, 3), poolB = Point(TXID_B, 0);
    std::string error;
    BOOST_REQUIRE(privacypoolindex::Init({TXID_A + ":3", TXID_B + ":0"}, error));

    const auto chunk = [](unsigned char fill, int32_t height) {
        privacypoolindex::Chunk out;
        std::fill(out.state.begin(), out.state.end(), fill);
        std::fill(out.records.begin(), out.records.end(), fill ^ 0x55);
        out.opening.assign(145, fill ^ 0x33);
        out.first = height - 40;
        out.height = height;
        out.block = uint256S(TXID_A);
        return out;
    };
    const auto same = [](const privacypoolindex::Chunk& a, const privacypoolindex::Chunk& b) {
        return a.state == b.state && a.records == b.records && a.opening == b.opening && a.first == b.first &&
               a.height == b.height && a.block == b.block;
    };
    uint32_t sealed = 77;
    privacypoolindex::Chunk found;
    BOOST_CHECK(!privacypoolindex::ReadSealed(poolA, sealed));
    BOOST_CHECK(!privacypoolindex::ReadChunk(poolA, 0, found));

    // Chunk indexes on both sides of a byte boundary.
    for (const uint32_t index : {0U, 1U, 255U, 256U}) BOOST_REQUIRE(privacypoolindex::WriteChunk(poolA, index, chunk(index & 0xff, 2000 + index)));
    BOOST_REQUIRE(privacypoolindex::WriteChunk(poolB, 0, chunk(0xbb, 9)));

    privacypoolindex::Shutdown();
    BOOST_CHECK(!privacypoolindex::ReadSealed(poolA, sealed));
    BOOST_REQUIRE(privacypoolindex::Init({TXID_A + ":3", TXID_B + ":0"}, error));

    BOOST_REQUIRE(privacypoolindex::ReadSealed(poolA, sealed));
    BOOST_CHECK_EQUAL(sealed, 257U);
    BOOST_REQUIRE(privacypoolindex::ReadSealed(poolB, sealed));
    BOOST_CHECK_EQUAL(sealed, 1U);
    for (const uint32_t index : {0U, 1U, 255U, 256U}) {
        BOOST_REQUIRE(privacypoolindex::ReadChunk(poolA, index, found));
        BOOST_CHECK(same(found, chunk(index & 0xff, 2000 + index)));
    }
    BOOST_CHECK(!privacypoolindex::ReadChunk(poolA, 2, found));
    BOOST_REQUIRE(privacypoolindex::ReadChunk(poolB, 0, found));
    BOOST_CHECK(same(found, chunk(0xbb, 9)));
    BOOST_CHECK(!privacypoolindex::ReadChunk(poolB, 1, found));

    // Sealing an earlier chunk again takes the count back to it: the later records stay but are not counted.
    BOOST_REQUIRE(privacypoolindex::WriteChunk(poolA, 1, chunk(0xee, 3000)));
    BOOST_REQUIRE(privacypoolindex::ReadSealed(poolA, sealed));
    BOOST_CHECK_EQUAL(sealed, 2U);
    BOOST_REQUIRE(privacypoolindex::ReadChunk(poolA, 1, found));
    BOOST_CHECK(same(found, chunk(0xee, 3000)));

    // Nothing is kept for a birth that is not listed.
    privacypoolindex::Shutdown();
    BOOST_REQUIRE(privacypoolindex::Init({}, error));
    BOOST_CHECK(!privacypoolindex::WriteChunk(poolA, 0, chunk(1, 1)));
    BOOST_CHECK(!privacypoolindex::ReadSealed(poolA, sealed));
}

BOOST_AUTO_TEST_CASE(an_index_of_another_schema_is_emptied)
{
    const COutPoint pool = Point(TXID_A, 3);
    std::string error;
    BOOST_REQUIRE(privacypoolindex::Init({TXID_A + ":3"}, error));
    privacypoolindex::Chunk chunk;
    chunk.opening.assign(145, 0x21);
    chunk.first = 7;
    BOOST_REQUIRE(privacypoolindex::WriteChunk(pool, 0, chunk));
    privacypoolindex::Shutdown();
    {
        // The schema of an earlier version, whose chunks had one part and whose rows had no note root.
        CDBWrapper db(GetDataDir() / "indexes" / "privacypool", 1 << 20);
        BOOST_REQUIRE(db.Write('V', uint8_t{2}, true));
    }
    BOOST_REQUIRE(privacypoolindex::Init({TXID_A + ":3"}, error));
    uint32_t sealed = 0;
    privacypoolindex::Chunk found;
    BOOST_CHECK(!privacypoolindex::ReadSealed(pool, sealed));
    BOOST_CHECK(!privacypoolindex::ReadChunk(pool, 0, found));
    // Written again, the records stay across a restart with the schema of this version.
    BOOST_REQUIRE(privacypoolindex::WriteChunk(pool, 0, chunk));
    privacypoolindex::Shutdown();
    BOOST_REQUIRE(privacypoolindex::Init({TXID_A + ":3"}, error));
    BOOST_REQUIRE(privacypoolindex::ReadChunk(pool, 0, found));
    BOOST_CHECK(found.opening == chunk.opening && found.first == 7);
    BOOST_CHECK(privacypoolindex::ReadSealed(pool, sealed) && sealed == 1);
}

BOOST_AUTO_TEST_SUITE_END()
