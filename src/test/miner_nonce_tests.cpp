// Copyright (c) 2026 The Neurai developers
// Distributed under the MIT software license, see COPYING.

#include <arith_uint256.h>
#include <chainparams.h>
#include <hash.h>
#include <miner.h>
#include <pow.h>
#include <rpc/mining.h>
#include <test/epoch_context_cache_test_access.h>
#include <test/test_neurai.h>
#include <utiltime.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>
#include <algorithm>
#include <future>
#include <limits>
#include <vector>

namespace {
struct NonceSetup : BasicTestingSetup {
    const uint32_t savedActivation{nKAWPOWActivationTime};
    const BlockNetwork savedNetwork{bNetwork};
    NonceSetup() { bNetwork = BlockNetwork(); nKAWPOWActivationTime = 2000000000; }
    ~NonceSetup() { nKAWPOWActivationTime = savedActivation; bNetwork = savedNetwork; }
};

CBlockHeader Header(uint32_t time)
{
    CBlockHeader block;
    block.nVersion = 4;
    block.nTime = time;
    block.nHeight = 1;
    block.nBits = 0x207fffff;
    block.hashPrevBlock.SetHex("1234");
    block.hashMerkleRoot.SetHex("5678");
    return block;
}

void CheckSearch(CBlockHeader block, bool kawpow)
{
    const arith_uint256 target = arith_uint256().SetCompact(block.nBits);
    uint256 mix;
    // Start from a demonstrably unsuccessful nonce. A test starting from a
    // solution would pass even if the miner never advanced its nonce.
    unsigned int skip = 0;
    while (UintToArith256(block.GetHashFull(mix)) <= target && skip < 100) {
        ++block.nNonce; ++block.nNonce64; ++skip;
    }
    BOOST_REQUIRE_LT(skip, 100U);
    const CBlockHeader before = block;
    uint64_t hashes = 0;
    BOOST_REQUIRE(ScanBlockNonces(block, target, 64, hashes) == MiningScanResult::FOUND);
    BOOST_CHECK_GT(hashes, 1U);
    BOOST_CHECK_LE(hashes, 64U);
    BOOST_CHECK(UintToArith256(block.GetHashFull(mix)) <= target);
    BOOST_CHECK(block.mix_hash == mix);
    BOOST_CHECK(block.GetHash() == block.GetHashFull(mix));
    if (kawpow) {
        BOOST_CHECK_EQUAL(block.nNonce, before.nNonce);
        BOOST_CHECK_EQUAL(block.nNonce64, before.nNonce64 + hashes - 1);
        BOOST_CHECK(!block.mix_hash.IsNull());
    } else {
        BOOST_CHECK_EQUAL(block.nNonce64, before.nNonce64);
        BOOST_CHECK_EQUAL(block.nNonce, before.nNonce + hashes - 1);
    }
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(miner_nonce_tests, NonceSetup)

BOOST_AUTO_TEST_CASE(kawpow_search_changes_the_64_bit_nonce_and_saves_the_mix)
{
    CheckSearch(Header(nKAWPOWActivationTime), true);
}

BOOST_AUTO_TEST_CASE(legacy_search_preserves_the_64_bit_nonce)
{
    CheckSearch(Header(1500000000), false); // X16R
    CheckSearch(Header(1600000000), false); // X16Rv2
}

BOOST_AUTO_TEST_CASE(sha256_search_uses_32_bits_even_after_the_kawpow_timestamp)
{
    bNetwork.fSHA256Mining = true;
    CheckSearch(Header(nKAWPOWActivationTime), false);
}

BOOST_AUTO_TEST_CASE(bounded_search_resumes_without_repeating_work)
{
    for (bool kawpow : {false, true}) {
        CBlockHeader block = Header(kawpow ? nKAWPOWActivationTime : 1500000000);
        block.nNonce = 0xfffffffeU;
        block.nNonce64 = 0xfffffffeULL;
        block.mix_hash.SetHex("123");
        const uint256 previousMix = block.mix_hash;
        uint64_t hashes = 99;
        const arith_uint256 impossible(0);
        BOOST_CHECK(ScanBlockNonces(block, impossible, 0, hashes) == MiningScanResult::MORE);
        BOOST_CHECK_EQUAL(hashes, 0U);
        BOOST_CHECK_EQUAL(block.nNonce, 0xfffffffeU);
        BOOST_CHECK_EQUAL(block.nNonce64, 0xfffffffeULL);
        BOOST_CHECK(ScanBlockNonces(block, impossible, 1, hashes) == MiningScanResult::MORE);
        BOOST_CHECK_EQUAL(hashes, 1U);
        BOOST_CHECK_EQUAL(kawpow ? block.nNonce64 : block.nNonce, 0xffffffffULL);
        if (kawpow) {
            BOOST_CHECK(ScanBlockNonces(block, impossible, 2, hashes) == MiningScanResult::MORE);
            BOOST_CHECK_EQUAL(hashes, 2U);
            BOOST_CHECK_EQUAL(block.nNonce64, 0x100000001ULL);
            BOOST_CHECK_EQUAL(block.nNonce, 0xfffffffeU);
        } else {
            BOOST_CHECK(ScanBlockNonces(block, impossible, 2, hashes) == MiningScanResult::EXHAUSTED);
            BOOST_CHECK_EQUAL(hashes, 1U);
            BOOST_CHECK_EQUAL(block.nNonce, 0xffffffffU);
            BOOST_CHECK_EQUAL(block.nNonce64, 0xfffffffeULL);
        }
        BOOST_CHECK(block.mix_hash == previousMix);
    }
}

BOOST_AUTO_TEST_CASE(last_nonce_is_tried_once_without_wrapping)
{
    for (bool kawpow : {false, true}) {
        CBlockHeader block = Header(kawpow ? nKAWPOWActivationTime : 1500000000);
        block.nNonce = std::numeric_limits<uint32_t>::max();
        block.nNonce64 = std::numeric_limits<uint64_t>::max();
        uint64_t hashes = 0;
        BOOST_CHECK(ScanBlockNonces(block, arith_uint256(0), 2, hashes) == MiningScanResult::EXHAUSTED);
        BOOST_CHECK_EQUAL(hashes, 1U);
        BOOST_CHECK_EQUAL(block.nNonce, std::numeric_limits<uint32_t>::max());
        BOOST_CHECK_EQUAL(block.nNonce64, std::numeric_limits<uint64_t>::max());
        // Exhaustion must not discard a solution at the last nonce.
        const arith_uint256 easiest = ~arith_uint256(0);
        BOOST_REQUIRE(ScanBlockNonces(block, easiest, 2, hashes) == MiningScanResult::FOUND);
        BOOST_CHECK_EQUAL(hashes, 1U);
    }
}

BOOST_AUTO_TEST_CASE(interruption_is_checked_before_hashing)
{
    std::promise<void> ready, proceed;
    auto go = proceed.get_future();
    bool interrupted = false;
    uint64_t hashes = 99;
    CBlockHeader block = Header(nKAWPOWActivationTime);
    boost::thread worker([&] {
        ready.set_value();
        go.wait();
        try { ScanBlockNonces(block, arith_uint256(0), 1, hashes); }
        catch (const boost::thread_interrupted&) { interrupted = true; }
    });
    ready.get_future().wait();
    worker.interrupt();
    proceed.set_value();
    worker.join();
    BOOST_CHECK(interrupted);
    BOOST_CHECK_EQUAL(hashes, 0U);
    BOOST_CHECK_EQUAL(block.nNonce64, 0U);
}

BOOST_AUTO_TEST_CASE(local_hashing_errors_do_not_advance_the_nonce)
{
    EpochContextCacheTestAccess::FactoryOverride failure(KawpowValidationCache(), [](int) -> EpochContextCache::Context {
        throw std::bad_alloc();
    });
    CBlockHeader block = Header(nKAWPOWActivationTime);
    uint64_t hashes = 99;
    BOOST_CHECK_THROW(ScanBlockNonces(block, arith_uint256(0), 2, hashes), std::bad_alloc);
    BOOST_CHECK_EQUAL(hashes, 0U);
    BOOST_CHECK_EQUAL(block.nNonce64, 0U);
}

BOOST_AUTO_TEST_SUITE_END()

namespace {
// Batch size of generateBlocks: attempts on one template before a new one.
constexpr size_t BATCH = 0x10000;
// Fixed clock: with the parent and the coinbase script fixed too, every
// template below is deterministic, including whether a nonce solves it.
constexpr int64_t GENERATE_TIME = 1790000000;
// Merkle root of the first template on the mainnet genesis with this setup
// (coinbase script OP_TRUE, extranonce 1). Nonce64 65535 solves that template
// at GENERATE_TIME; checked as a precondition of the test that relies on it.
const char* const FIRST_TEMPLATE_MERKLE = "4109f0b0bae1076d4e27fd1faf5b1a947cf8d23e44ac70df43f8b6db64230726";

// generateBlocks on mainnet params: every template after the genesis is
// KAWPOW, and the first blocks use the maximum target.
struct GenerateSetup : TestingSetup {
    const BlockNetwork savedNetwork{bNetwork};
    std::shared_ptr<CReserveScript> script{std::make_shared<CReserveScript>()};
    GenerateSetup() : TestingSetup(CBaseChainParams::MAIN)
    {
        bNetwork = BlockNetwork();
        SetMockTime(GENERATE_TIME);
        script->reserveScript = CScript() << OP_TRUE;
    }
    ~GenerateSetup()
    {
        SetMockTime(0);
        bNetwork = savedNetwork;
    }
    // The first template generateBlocks builds on the current tip.
    CBlock Template() const
    {
        CBlock block = BlockAssembler(GetParams()).CreateNewBlock(script->reserveScript)->block;
        unsigned int extraNonce = 0;
        LOCK(cs_main);
        IncrementExtraNonce(&block, chainActive.Tip(), extraNonce);
        return block;
    }
};

// One evaluation seen by the check.
struct Attempt {
    uint256 merkle;
    uint32_t nonce;
    uint64_t nonce64;
};

// Records every evaluation. Evaluations listed in real (by 0-based index)
// run the real check and record its result; every other one fails without
// hashing.
struct Recorder {
    std::vector<Attempt> attempts;
    std::vector<size_t> real;
    std::vector<bool> solved;
    uint256 mix;
    GenerateBlockCheck Check()
    {
        return [this](const CBlockHeader& header, uint256& mix_hash) {
            const size_t index = attempts.size();
            attempts.push_back({header.hashMerkleRoot, header.nNonce, header.nNonce64});
            if (std::find(real.begin(), real.end(), index) == real.end()) return false;
            const bool found = CheckGeneratedBlockPoW(header, mix_hash);
            solved.push_back(found);
            mix = mix_hash;
            return found;
        };
    }
};

// Groups the attempts into templates (runs of one merkle root) and requires
// each to try nNonce64 = 0, 1, 2, ... with nNonce left at 0. Returns the
// number of attempts on each template, in order.
std::vector<size_t> Batches(const std::vector<Attempt>& attempts)
{
    std::vector<size_t> sizes;
    for (size_t i = 0; i < attempts.size(); ++i) {
        if (i == 0 || attempts[i].merkle != attempts[i - 1].merkle) sizes.push_back(0);
        if (attempts[i].nonce64 != sizes.back() || attempts[i].nonce != 0) {
            BOOST_ERROR("attempt " << i << " tried nonce64 " << attempts[i].nonce64 << " and nonce "
                        << attempts[i].nonce << ", expected nonce64 " << sizes.back() << " and nonce 0");
            return {};
        }
        ++sizes.back();
    }
    return sizes;
}

void CheckBatches(const std::vector<Attempt>& attempts, const std::vector<size_t>& expected)
{
    const auto sizes = Batches(attempts);
    BOOST_CHECK_EQUAL_COLLECTIONS(sizes.begin(), sizes.end(), expected.begin(), expected.end());
}

// The block hashes generateBlocks returned are the active chain above height
// 0, in order.
void CheckReturned(const UniValue& hashes, int height)
{
    BOOST_REQUIRE_EQUAL(chainActive.Height(), height);
    BOOST_REQUIRE_EQUAL(hashes.size(), size_t(height));
    for (int h = 1; h <= height; ++h)
        BOOST_CHECK_EQUAL(hashes[h - 1].get_str(), chainActive[h]->GetBlockHash().GetHex());
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(generate_batch_tests, GenerateSetup)

BOOST_AUTO_TEST_CASE(batch_ends_with_an_exact_budget)
{
    // 65536 failures with a budget of 65536: nonces 0 to 65535 of a single
    // template, then the call returns with nothing.
    Recorder recorder;
    const UniValue hashes = generateBlocks(script, 1, BATCH, false, recorder.Check());
    CheckReturned(hashes, 0);
    CheckBatches(recorder.attempts, {BATCH});
}

BOOST_AUTO_TEST_CASE(full_batch_moves_to_a_new_template)
{
    // One more unit of budget: the next attempt is nonce 0 of a second
    // template, with a new extranonce and merkle root. Nonce 65536 of the
    // first template is never evaluated.
    Recorder recorder;
    const UniValue hashes = generateBlocks(script, 1, BATCH + 1, false, recorder.Check());
    CheckReturned(hashes, 0);
    CheckBatches(recorder.attempts, {BATCH, 1});
    BOOST_REQUIRE_EQUAL(recorder.attempts.size(), BATCH + 1);
    BOOST_CHECK(recorder.attempts[BATCH].merkle != recorder.attempts[0].merkle);
}

BOOST_AUTO_TEST_CASE(solution_on_the_last_nonce_of_a_batch_is_submitted_once)
{
    // Preconditions on the test vector, apart from the batch logic.
    {
        CBlock block = Template();
        BOOST_REQUIRE_MESSAGE(block.hashMerkleRoot == uint256S(FIRST_TEMPLATE_MERKLE),
            "test vector: first template changed, merkle root " << block.hashMerkleRoot.GetHex());
        BOOST_REQUIRE_MESSAGE(block.nTime == GENERATE_TIME && block.nTime >= nKAWPOWActivationTime,
            "test vector: first template time " << block.nTime);
        block.nNonce64 = BATCH - 1;
        uint256 mix;
        BOOST_REQUIRE_MESSAGE(CheckGeneratedBlockPoW(block, mix),
            "test vector: nonce64 65535 does not solve the first template");
    }
    Recorder recorder;
    recorder.real = {BATCH - 1};
    const UniValue hashes = generateBlocks(script, 1, 2 * BATCH, false, recorder.Check());
    BOOST_REQUIRE(!recorder.attempts.empty());
    BOOST_CHECK(recorder.attempts[0].merkle == uint256S(FIRST_TEMPLATE_MERKLE));
    // Submitted once, with the nonce and mix of that evaluation, and no
    // further attempt on the template.
    CheckBatches(recorder.attempts, {BATCH});
    BOOST_CHECK(recorder.solved == std::vector<bool>{true});
    CheckReturned(hashes, 1);
    const CBlockIndex* tip = chainActive.Tip();
    BOOST_CHECK(tip->hashMerkleRoot == uint256S(FIRST_TEMPLATE_MERKLE));
    BOOST_CHECK_EQUAL(tip->nNonce64, BATCH - 1);
    BOOST_CHECK(!recorder.mix.IsNull());
    BOOST_CHECK(tip->mix_hash == recorder.mix);
}

BOOST_AUTO_TEST_CASE(real_kawpow_blocks_are_accepted_in_order)
{
    const UniValue hashes = generateBlocks(script, 2, 1000000, false);
    CheckReturned(hashes, 2);
    // Each block carries the nonce and mix that solve it.
    for (int h = 1; h <= 2; ++h) {
        const CBlockHeader header = chainActive[h]->GetBlockHeader();
        BOOST_CHECK(header.nTime >= nKAWPOWActivationTime);
        uint256 mix;
        BOOST_CHECK(CheckProofOfWork(header.GetHashFull(mix), header.nBits, GetParams().GetConsensus()));
        BOOST_CHECK(!mix.IsNull());
        BOOST_CHECK(mix == header.mix_hash);
    }
}

BOOST_AUTO_TEST_CASE(budget_counts_failures_across_the_call)
{
    {
        // No budget: the call returns before any hash.
        Recorder recorder;
        CheckReturned(generateBlocks(script, 1, 0, false, recorder.Check()), 0);
        BOOST_CHECK(recorder.attempts.empty());
    }
    {
        Recorder recorder;
        CheckReturned(generateBlocks(script, 1, 1, false, recorder.Check()), 0);
        CheckBatches(recorder.attempts, {1});
    }
    // Three blocks with a budget of 4: block 1 fails once and solves on its
    // second attempt (3 left), block 2 solves on its first (still 3), block 3
    // fails three times and exhausts it. The two blocks found are returned.
    // Counting attempts instead of failures would stop after 4 attempts.
    Recorder recorder;
    recorder.real = {1, 2};
    const UniValue hashes = generateBlocks(script, 3, 4, false, recorder.Check());
    BOOST_REQUIRE_MESSAGE(recorder.solved == (std::vector<bool>{true, true}),
        "test vector: a real check did not solve its template");
    CheckReturned(hashes, 2);
    CheckBatches(recorder.attempts, {2, 1, 3});
}

BOOST_AUTO_TEST_SUITE_END()
