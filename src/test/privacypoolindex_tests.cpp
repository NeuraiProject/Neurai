// Copyright (c) 2026 The Neurai developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "privacypoolindex.h"

#include "test/test_neurai.h"
#include "uint256.h"

#include <boost/test/unit_test.hpp>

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
    BOOST_CHECK(!privacypoolindex::Write(Point(TXID_A, 3), {{1, Point(TXID_B, 0)}}, privacypoolindex::Progress()));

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
    BOOST_REQUIRE(privacypoolindex::Write(poolA, {{0, poolA}, {1, state1}, {2, state2}, {3, terminal}}, progress));
    // The same state under another birth is a different record.
    BOOST_REQUIRE(privacypoolindex::Write(poolB, {{7, state1}}, privacypoolindex::Progress()));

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

BOOST_AUTO_TEST_SUITE_END()
