// Copyright (c) 2014-2016 The Bitcoin Core developers
// Copyright (c) 2019-2022 The Ravencoin developers
// Copyright (c) 2023 The Neurai developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "arith_uint256.h"
#include "chainparams.h"
#include "validation.h"
#include "net.h"

#include "test/test_neurai.h"

#include <cmath>
#include <limits>
#include <utility>
#include <vector>

#include <boost/signals2/signal.hpp>
#include <boost/test/unit_test.hpp>

BOOST_FIXTURE_TEST_SUITE(main_tests, TestingSetup)

    // Pre-Positronic mainnet subsidy schedule (validation.cpp:GetBlockSubsidy):
    //   - heights  0.. 35 halvings: 50000 * 0.95^n  (continuous 5% micro-decay)
    //   - heights 36.. 71 halvings: flat 5000 XNA
    //   - heights 72..107 halvings: flat 4000 XNA
    //   - heights 108..143 halvings: flat 3000 XNA
    //   - heights 144..179 halvings: flat 2000 XNA
    //   - heights 180..215 halvings: flat 1000 XNA
    //   - heights 216..382 halvings: flat 500 XNA
    //   - heights >= 383 halvings: 0
    //
    // This is NOT the Bitcoin-style "halve every interval" schedule, so the
    // legacy halving test has been replaced with a Neurai-specific one.

    static CAmount ExpectedSubsidyByHalving(int halvings)
    {
        if (halvings >= 383) return 0;
        if (halvings >= 216) return 500  * COIN;
        if (halvings >= 180) return 1000 * COIN;
        if (halvings >= 144) return 2000 * COIN;
        if (halvings >= 108) return 3000 * COIN;
        if (halvings >= 72)  return 4000 * COIN;
        if (halvings >= 36)  return 5000 * COIN;
        // Continuous-decay region: 50000 * 0.95^halvings
        return static_cast<CAmount>(50000.0 * COIN * std::pow(0.95, halvings));
    }

    // Keep the legacy emission vectors independent of the release schedule.
    static std::unique_ptr<CChainParams> LegacyMainnet()
    {
        auto params = CreateChainParams(CBaseChainParams::MAIN);
        params->UpdateUnifiedForkHeight(Consensus::NO_ACTIVATION_HEIGHT);
        return params;
    }

    BOOST_AUTO_TEST_CASE(block_subsidy_test)
    {
        BOOST_TEST_MESSAGE("Running Block Subsidy Test");

        const auto chainParams = LegacyMainnet();
        const Consensus::Params& consensusParams = chainParams->GetConsensus();

        // Genesis reward matches the documented value (50000 XNA).
        BOOST_CHECK_EQUAL(GetBlockSubsidy(0, consensusParams), 50000 * COIN);

        // Subsidy is monotonically non-increasing.
        CAmount prev = GetBlockSubsidy(0, consensusParams);
        for (int halvings = 1; halvings < 400; halvings++)
        {
            int nHeight = halvings * consensusParams.nSubsidyHalvingInterval;
            CAmount nSubsidy = GetBlockSubsidy(nHeight, consensusParams);
            BOOST_CHECK(nSubsidy <= prev);
            BOOST_CHECK_EQUAL(nSubsidy, ExpectedSubsidyByHalving(halvings));
            prev = nSubsidy;
        }

        // Eventually reaches zero and stays there.
        BOOST_CHECK_EQUAL(GetBlockSubsidy(383 * consensusParams.nSubsidyHalvingInterval, consensusParams), 0);
        BOOST_CHECK_EQUAL(GetBlockSubsidy(1000 * consensusParams.nSubsidyHalvingInterval, consensusParams), 0);
    }

    BOOST_AUTO_TEST_CASE(subsidy_limit_test)
    {
        BOOST_TEST_MESSAGE("Running Subsidy Limit Test");

        // A per-transaction limit does not bound cumulative issuance.
        // Even the full legacy schedule exceeds 21 billion XNA.
        const auto chainParams = LegacyMainnet();
        CAmount nSum = 0;
        for (int nHeight = 0; nHeight < 14000000; nHeight += 1000)
        {
            CAmount nSubsidy = GetBlockSubsidy(nHeight, chainParams->GetConsensus());
            BOOST_CHECK(nSubsidy <= 50000 * COIN);
            BOOST_CHECK(MoneyRange(nSubsidy));
            nSum += nSubsidy * 1000;
        }
        // Exact sampled sum (step = 1000 blocks) under Neurai's custom schedule.
        // Computed offline; regenerate if the schedule ever changes.
        BOOST_CHECK_EQUAL(nSum, (int64_t)2112755667238737000ULL);
    }

    BOOST_AUTO_TEST_CASE(nip028_testnet_schedule)
    {
        // The reset testnet applies NIP-028 at the common activation height
        // (block 10): 30 s spacing, halved subsidy with a doubled halving
        // interval, and a 120-block reorg cap (60 minutes either way).
        const auto chainParams = CreateTemporaryChainParams(CBaseChainParams::TESTNET);
        const Consensus::Params& params = chainParams->GetConsensus();
        const int H = params.nOptInFeaturesHeight;
        BOOST_REQUIRE_EQUAL(H, 10);
        BOOST_REQUIRE_EQUAL(params.nBlockTimeReductionHeight, H);
        BOOST_CHECK(!IsBlockTimeReductionActive(H - 1, params));
        BOOST_CHECK(IsBlockTimeReductionActive(H, params));
        BOOST_CHECK_EQUAL(GetEffectivePowTargetSpacing(H - 1, params), 60);
        BOOST_CHECK_EQUAL(GetEffectivePowTargetSpacing(H, params), 30);
        BOOST_CHECK_EQUAL(GetEffectivePowTargetTimespan(H - 1, params), 2016 * 60);
        BOOST_CHECK_EQUAL(GetEffectivePowTargetTimespan(H, params), 2016 * 30);
        BOOST_CHECK_EQUAL(GetBlockSubsidy(H, params) * 2, GetBlockSubsidy(H - 1, params));
        // The next micro-halving comes 28,800 blocks later (~10 days at 30 s).
        BOOST_CHECK_EQUAL(GetBlockSubsidy(H + 28800 - 1, params), GetBlockSubsidy(H, params));
        BOOST_CHECK_EQUAL(GetBlockSubsidy(H + 28800, params), 23750 * COIN);
        BOOST_CHECK_EQUAL(GetBlockSubsidy(H + 108 * 28800, params), 1000 * COIN);
        BOOST_CHECK_EQUAL(GetBlockSubsidy(H + 144 * 28800, params), 500 * COIN);
        BOOST_CHECK_EQUAL(GetBlockSubsidy(H + 180 * 28800, params), 250 * COIN);
        BOOST_CHECK_EQUAL(GetBlockSubsidy(H + 216 * 28800, params), 125 * COIN);
        BOOST_CHECK_EQUAL(GetBlockSubsidy(H + 383 * 28800, params), 0);
        BOOST_CHECK_EQUAL(chainParams->MaxReorganizationDepth(H - 1), 60);
        BOOST_CHECK_EQUAL(chainParams->MaxReorganizationDepth(H), 120);
        // Regtest waits for an explicit override. Mainnet follows Positronic.
        BOOST_CHECK_EQUAL(CreateChainParams(CBaseChainParams::REGTEST)->GetConsensus().nBlockTimeReductionHeight,
                          Consensus::NO_ACTIVATION_HEIGHT);
        const auto mainnet = CreateChainParams(CBaseChainParams::MAIN);
        BOOST_CHECK_EQUAL(mainnet->GetConsensus().nBlockTimeReductionHeight, mainnet->GetConsensus().nOptInFeaturesHeight);
    }

    BOOST_AUTO_TEST_CASE(nip028_reorg_cap_counts_time_across_the_fork)
    {
        // B-11. The default reorg cap is 60 minutes on both sides of H: 60
        // blocks of 60 s below it, 120 of 30 s from it on. A reorg that
        // crosses H counts each disconnected block at the spacing it was
        // mined under, not at the cap of its first height.
        auto chainParams = CreateChainParams(CBaseChainParams::MAIN);
        const int H = 1900800;
        chainParams->UpdateUnifiedForkHeight(H);
        auto reaches = [&](int nFork, int nTip) { return chainParams->ReachesMaxReorganizationDepth(nFork, nTip); };
        // Entirely below or entirely above H: a plain block count.
        BOOST_CHECK(!reaches(H - 100, H - 100 + 58));
        BOOST_CHECK(reaches(H - 100, H - 100 + 59));
        BOOST_CHECK(!reaches(H, H + 118));
        BOOST_CHECK(reaches(H, H + 119));
        // Across H: 11 blocks below and 97 above is 59.5 minutes.
        BOOST_CHECK(!reaches(H - 11, H + 96));
        // 20 below and 80 above is 60 minutes, as is 1 below and 118 above.
        BOOST_CHECK(reaches(H - 20, H + 79));
        BOOST_CHECK(!reaches(H - 1, H + 116));
        BOOST_CHECK(reaches(H - 1, H + 117));
        // Not reached while the fork point is the tip's successor.
        BOOST_CHECK(!reaches(H + 5, H + 4));
        // A network without the fork keeps 60 blocks.
        auto legacy = LegacyMainnet();
        BOOST_CHECK(!legacy->ReachesMaxReorganizationDepth(H - 11, H + 47));
        BOOST_CHECK(legacy->ReachesMaxReorganizationDepth(H - 11, H + 48));
    }

    BOOST_AUTO_TEST_CASE(positronic_subsidy_phases)
    {
        constexpr int phase = 525600;
        constexpr int last = std::numeric_limits<int>::max();
        const auto mainnet = LegacyMainnet();
        const auto& params = mainnet->GetConsensus();
        BOOST_CHECK_EQUAL(GetBlockSubsidy(last, params), 0);
        BOOST_REQUIRE_EQUAL(phase * params.nPowTargetSpacingPost * 2, 365 * 86400);

        // Each phase starts relative to H, even within a legacy interval.
        for (const int H : {1900800, 1900801, 1915199, 2073600, 3110400}) {
            mainnet->UpdateUnifiedForkHeight(H);
            BOOST_CHECK_EQUAL(GetBlockSubsidy(H - 1, params),
                              ExpectedSubsidyByHalving((H - 1) / params.nSubsidyHalvingInterval));
            BOOST_CHECK_EQUAL(GetBlockSubsidy(H, params), 1000 * COIN);
            BOOST_CHECK_EQUAL(GetBlockSubsidy(H + phase - 1, params), 1000 * COIN);
            BOOST_CHECK_EQUAL(GetBlockSubsidy(H + phase, params), 700 * COIN);
            BOOST_CHECK_EQUAL(GetBlockSubsidy(H + 2 * phase - 1, params), 700 * COIN);
            BOOST_CHECK_EQUAL(GetBlockSubsidy(H + 2 * phase, params), 350 * COIN);
            BOOST_CHECK_EQUAL(GetBlockSubsidy(383 * params.nSubsidyHalvingInterval, params), 350 * COIN);
            BOOST_CHECK_EQUAL(GetBlockSubsidy(last, params), 350 * COIN);
        }

        // Do not add a phase to H in signed height arithmetic.
        mainnet->UpdateUnifiedForkHeight(last - 1);
        BOOST_CHECK_EQUAL(GetBlockSubsidy(last, params), 1000 * COIN);
    }

    BOOST_AUTO_TEST_CASE(positronic_regtest_issuance)
    {
        auto regtest = CreateChainParams(CBaseChainParams::REGTEST);
        const int H = 500;
        regtest->UpdateUnifiedForkHeight(H);
        const auto& params = regtest->GetConsensus();
        BOOST_CHECK_EQUAL(GetBlockSubsidy(H - 1, params), 50000 * COIN);
        CAmount first_year = 0, second_year = 0;
        for (int i = 0; i < 1051200; ++i) {
            first_year += GetBlockSubsidy(H + i, params);
            second_year += GetBlockSubsidy(H + 1051200 + i, params);
        }
        BOOST_CHECK_EQUAL(first_year, 893520000 * COIN);
        BOOST_CHECK_EQUAL(second_year, 367920000 * COIN);
    }

    BOOST_AUTO_TEST_CASE(testnet_genesis_nonce_reused)
    {
        // Without a selected block network, as here, the testnet params mine
        // their genesis nonce under X16R-family hashing. Building them again
        // reuses that nonce: the same block, and still the first nonce from 0
        // that meets the target, which is what mining again would find.
        const auto first = CreateChainParams(CBaseChainParams::TESTNET);
        const auto second = CreateChainParams(CBaseChainParams::TESTNET);
        const CBlock& genesis = first->GenesisBlock();
        BOOST_CHECK_EQUAL(second->GenesisBlock().nNonce, genesis.nNonce);
        BOOST_CHECK(second->GetConsensus().hashGenesisBlock == first->GetConsensus().hashGenesisBlock);
        BOOST_CHECK(first->GetConsensus().hashGenesisBlock == genesis.GetHash());
        const arith_uint256 target = arith_uint256().SetCompact(genesis.nBits);
        BOOST_CHECK(UintToArith256(genesis.GetHash()) <= target);
        CBlockHeader header = genesis.GetBlockHeader();
        for (header.nNonce = 0; header.nNonce < genesis.nNonce; ++header.nNonce) {
            if (UintToArith256(header.GetHash()) <= target) {
                BOOST_ERROR("nonce " << header.nNonce << " already meets the target");
                break;
            }
        }
    }

    BOOST_AUTO_TEST_CASE(mainnet_checkpoints_do_not_depend_on_construction_order)
    {
        // GetHash() picks the algorithm from the process-wide KAWPOW
        // activation time, which the mainnet params set themselves. The first
        // construction in a process finds it at 0 and a later one finds the
        // value the previous construction left. The canonical genesis and the
        // checkpoint table must come out the same either way.
        struct Restore {
            const uint32_t activation{nKAWPOWActivationTime};
            const BlockNetwork network{bNetwork};
            ~Restore() { nKAWPOWActivationTime = activation; bNetwork = network; }
        } restore;
        bNetwork = BlockNetwork(); // mainnet hashing, whatever earlier tests selected
        const uint256 genesis = uint256S("00000044d33c0c0ba019be5c0249730424a69cb4c222153322f68c6104484806");

        // Round 0: the first construction in a process (activation still 0).
        // Round 1: an unrelated value (0xFFFFFFFF, as testnet and regtest set).
        // Round 2: the value the mainnet params of round 1 left behind.
        std::vector<MapCheckpoints> tables;
        nKAWPOWActivationTime = 0;
        for (int round = 0; round < 3; ++round) {
            if (round == 1) nKAWPOWActivationTime = 0xFFFFFFFF;
            const auto params = CreateChainParams(CBaseChainParams::MAIN);
            BOOST_CHECK_EQUAL(nKAWPOWActivationTime, params->GenesisBlock().nTime + 1);
            BOOST_CHECK(params->GetConsensus().hashGenesisBlock == genesis);
            BOOST_CHECK(params->GenesisBlock().GetHash() == genesis);
            // The genesis is pinned by hashGenesisBlock; the table has no entry for it.
            BOOST_CHECK_EQUAL(params->Checkpoints().mapCheckpoints.count(0), 0U);
            tables.push_back(params->Checkpoints().mapCheckpoints);
        }
        BOOST_CHECK(tables[0] == tables[1]);
        BOOST_CHECK(tables[1] == tables[2]);
    }

    bool ReturnFalse()
    { return false; }

    bool ReturnTrue()
    { return true; }

    BOOST_AUTO_TEST_CASE(combiner_all_test)
    {
        BOOST_TEST_MESSAGE("Running Combiner All Test");

        boost::signals2::signal<bool(), CombinerAll> Test;
        BOOST_CHECK(Test());
        Test.connect(&ReturnFalse);
        BOOST_CHECK(!Test());
        Test.connect(&ReturnTrue);
        BOOST_CHECK(!Test());
        Test.disconnect(&ReturnFalse);
        BOOST_CHECK(Test());
        Test.disconnect(&ReturnTrue);
        BOOST_CHECK(Test());
    }

BOOST_AUTO_TEST_SUITE_END()
