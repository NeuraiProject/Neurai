// Copyright (c) 2026 The Neurai developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// NIP revision 010: the strict OP_XNA_ASSET rejection is gated by
// nXNAAssetStrictEnabled and, since the testnet reset plan (2026-09-26 v2), by
// the block height (nOptInFeaturesHeight). CheckTransaction has no context and
// always reproduces origin/main byte-for-byte; the strict rule is applied by
// Consensus::CheckXnaAssetStrictPlacement from its activation height.

#include "chainparams.h"
#include "consensus/tx_verify.h"
#include "consensus/validation.h"
#include "primitives/transaction.h"
#include "script/script.h"
#include "test/test_neurai.h"

#include <string>
#include <vector>

#include <boost/test/unit_test.hpp>

namespace {

// RAII guard: SelectParams mutates the global CChainParams; restore it so the
// switch does not leak into later test cases.
struct NetworkGuard {
    std::string previous;
    explicit NetworkGuard(const std::string& net) : previous(GetParams().NetworkIDString()) {
        SelectParams(net);
    }
    ~NetworkGuard() {
        // NetworkIDString() returns "main"/"test"/"regtest"; map back.
        if (previous == "main") SelectParams(CBaseChainParams::MAIN);
        else if (previous == "test") SelectParams(CBaseChainParams::TESTNET);
        else SelectParams(CBaseChainParams::REGTEST);
    }
};

// Build a minimal plain (non-coinbase, non-asset-issuance) tx carrying a
// single output whose scriptPubKey is exactly `spk`. It reaches the generic
// OP_XNA_ASSET check in CheckTransaction.
CMutableTransaction MakeTxWithOutput(const CScript& spk)
{
    CMutableTransaction mtx;
    mtx.nVersion = 2;
    CTxIn vin;
    vin.prevout.hash = uint256S("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    vin.prevout.n = 0; // non-null prevout
    mtx.vin.push_back(vin);
    mtx.vout.emplace_back(0, spk);
    return mtx;
}

// script that starts with OP_XNA_ASSET but is not a valid asset/null-asset
// script: OP_XNA_ASSET OP_TRUE (>= 2 bytes, avoids the standard.cpp OOB edge).
CScript XnaFirstUnparseable()
{
    return CScript() << OP_XNA_ASSET << OP_TRUE;
}

// P2PKH (25 bytes) followed by OP_XNA_ASSET at byte 25 + trailing byte: the
// opcode is in an "expected" position for the strict helper but NOT at byte 0,
// so origin/main (lenient) rejects it.
CScript P2pkhThenXnaAt25()
{
    std::vector<unsigned char> hash20(20, 0x11);
    CScript s;
    s << OP_DUP << OP_HASH160 << hash20 << OP_EQUALVERIFY << OP_CHECKSIG
      << OP_XNA_ASSET << OP_TRUE;
    return s;
}

// Verdict of the context-free check alone (CheckBlock/CheckTransaction).
std::string ContextFreeReason(const CScript& spk)
{
    const CTransaction tx(MakeTxWithOutput(spk));
    CValidationState state;
    bool ok = CheckTransaction(tx, state);
    return ok ? std::string() : state.GetRejectReason();
}

// Effective verdict for a block at `height`: the context-free check followed
// by the height-dependent strict rule, as ContextualCheckBlock and the mempool
// apply them.
std::string RejectReasonAtHeight(const CScript& spk, int height)
{
    const CTransaction tx(MakeTxWithOutput(spk));
    CValidationState state;
    if (!CheckTransaction(tx, state))
        return state.GetRejectReason();
    if (GetParams().GetConsensus().IsXnaAssetStrictActive(height) &&
        !Consensus::CheckXnaAssetStrictPlacement(tx, state))
        return state.GetRejectReason();
    return std::string();
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(xna_asset_gating_tests, BasicTestingSetup)

// Direct tests of the shared placement helper. Both consensus sites
// (CheckTransaction and Consensus::CheckTxAssets) route through this one
// function, so covering it here covers site 2 without building a coins/asset
// cache or forcing the sticky AreRestrictedAssetsDeployed() global.
BOOST_AUTO_TEST_CASE(placement_helper_strict_and_lenient)
{
    const CScript xnaFirst   = XnaFirstUnparseable();       // starts with 0xc0
    const CScript outOfPlace  = CScript() << OP_TRUE << OP_XNA_ASSET;
    const CScript p2pkhAt25   = P2pkhThenXnaAt25();          // 0xc0 at byte 25
    const CScript noXna       = CScript() << OP_DUP << OP_HASH160
                                          << std::vector<unsigned char>(20, 0x22)
                                          << OP_EQUALVERIFY << OP_CHECKSIG;

    // Lenient (origin/main): only a script starting with 0xc0 is accepted.
    BOOST_CHECK(CheckXnaAssetOutputPlacement(xnaFirst,  /*strict=*/false) == XnaAssetPlacement::Ok);
    BOOST_CHECK(CheckXnaAssetOutputPlacement(outOfPlace, false) == XnaAssetPlacement::NotInRightLocation);
    // The loosening trap: 0xc0 at byte 25 must NOT be accepted in lenient mode.
    BOOST_CHECK(CheckXnaAssetOutputPlacement(p2pkhAt25, false) == XnaAssetPlacement::NotInRightLocation);
    BOOST_CHECK(CheckXnaAssetOutputPlacement(noXna,     false) == XnaAssetPlacement::Ok);

    // Strict (testnet/regtest today): any unparseable 0xc0 script is rejected.
    BOOST_CHECK(CheckXnaAssetOutputPlacement(xnaFirst,  /*strict=*/true) == XnaAssetPlacement::BadAssetScript);
    BOOST_CHECK(CheckXnaAssetOutputPlacement(outOfPlace, true) == XnaAssetPlacement::NotInRightLocation);
    // byte-25 position is "expected" for the strict helper -> bad-asset-script
    BOOST_CHECK(CheckXnaAssetOutputPlacement(p2pkhAt25, true) == XnaAssetPlacement::BadAssetScript);
    BOOST_CHECK(CheckXnaAssetOutputPlacement(noXna,     true) == XnaAssetPlacement::Ok);
}

// Test 1: the core regression — 0xc0-first, unparseable.
BOOST_AUTO_TEST_CASE(xna_first_unparseable_gated_by_network)
{
    const CScript spk = XnaFirstUnparseable();
    // Sanity: the vector actually exercises the differential branch.
    BOOST_REQUIRE(!spk.IsAssetScript());
    BOOST_REQUIRE(!spk.IsNullAsset());

    {
        NetworkGuard g(CBaseChainParams::REGTEST); // strict from genesis
        // CheckBlock alone must not apply the height-dependent rule...
        BOOST_CHECK_EQUAL(ContextFreeReason(spk), std::string());
        // ...the contextual check does.
        BOOST_CHECK_EQUAL(RejectReasonAtHeight(spk, 1), "bad-txns-bad-asset-script");
    }
    {
        NetworkGuard g(CBaseChainParams::TESTNET); // strict from block 10
        BOOST_CHECK_EQUAL(ContextFreeReason(spk), std::string());
        BOOST_CHECK_EQUAL(RejectReasonAtHeight(spk, 9), std::string());
        BOOST_CHECK_EQUAL(RejectReasonAtHeight(spk, 10), "bad-txns-bad-asset-script");
        BOOST_CHECK_EQUAL(RejectReasonAtHeight(spk, 11), "bad-txns-bad-asset-script");
    }
    {
        NetworkGuard g(CBaseChainParams::MAIN); // strict off → origin/main accepts
        BOOST_CHECK_EQUAL(RejectReasonAtHeight(spk, 1), std::string());
        const int before = GetParams().GetConsensus().nOptInFeaturesHeight - 1;
        BOOST_CHECK_EQUAL(RejectReasonAtHeight(spk, before), std::string());
    }
}

// Test 2: 0xc0 out of position — rejected in BOTH modes (gating must not
// loosen this).
BOOST_AUTO_TEST_CASE(xna_out_of_position_rejected_both_modes)
{
    const CScript spk = CScript() << OP_TRUE << OP_XNA_ASSET;
    BOOST_REQUIRE(!spk.IsAssetScript());
    BOOST_REQUIRE(!spk.IsNullAsset());

    for (const auto& net : {CBaseChainParams::REGTEST, CBaseChainParams::TESTNET, CBaseChainParams::MAIN}) {
        NetworkGuard g(net);
        BOOST_CHECK_EQUAL(ContextFreeReason(spk), "bad-txns-op-xna-asset-not-in-right-script-location");
        BOOST_CHECK_EQUAL(RejectReasonAtHeight(spk, 9), "bad-txns-op-xna-asset-not-in-right-script-location");
        BOOST_CHECK_EQUAL(RejectReasonAtHeight(spk, 10), "bad-txns-op-xna-asset-not-in-right-script-location");
    }
}

// Test 3: the loosening trap — P2PKH + 0xc0 at byte 25. origin/main rejects it
// (script[0] != OP_XNA_ASSET); the lenient path must NOT accept it (which it
// would if it used HasAssetOpcodeInExpectedPosition). The context-free check
// rejects it on every network before the strict rule is reached, so the reject
// reason is the legacy one everywhere.
BOOST_AUTO_TEST_CASE(xna_p2pkh_at_byte25_not_loosened_on_mainnet)
{
    const CScript spk = P2pkhThenXnaAt25();
    BOOST_REQUIRE(!spk.IsAssetScript());
    BOOST_REQUIRE(!spk.IsNullAsset());

    for (const auto& net : {CBaseChainParams::MAIN, CBaseChainParams::TESTNET, CBaseChainParams::REGTEST}) {
        NetworkGuard g(net);
        BOOST_CHECK_EQUAL(ContextFreeReason(spk), "bad-txns-op-xna-asset-not-in-right-script-location");
        BOOST_CHECK_EQUAL(RejectReasonAtHeight(spk, 10), "bad-txns-op-xna-asset-not-in-right-script-location");
    }
}

// Test 4: a plain P2PKH output without OP_XNA_ASSET is accepted in both modes.
BOOST_AUTO_TEST_CASE(plain_output_accepted_both_modes)
{
    std::vector<unsigned char> hash20(20, 0x22);
    const CScript spk = CScript() << OP_DUP << OP_HASH160 << hash20 << OP_EQUALVERIFY << OP_CHECKSIG;
    BOOST_REQUIRE(!spk.IsAssetScript());

    for (const auto& net : {CBaseChainParams::REGTEST, CBaseChainParams::TESTNET, CBaseChainParams::MAIN}) {
        NetworkGuard g(net);
        BOOST_CHECK_EQUAL(RejectReasonAtHeight(spk, 9), std::string());
        BOOST_CHECK_EQUAL(RejectReasonAtHeight(spk, 10), std::string());
    }
}

BOOST_AUTO_TEST_SUITE_END()
