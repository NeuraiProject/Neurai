// Copyright (c) The Neurai developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <assets/assetdb.h>
#include <assets/assets.h>
#include <assets/restricteddb.h>
#include <base58.h>
#include <chainparams.h>
#include <consensus/tx_verify.h>
#include <consensus/validation.h>
#include <keystore.h>
#include <miner.h>
#include <pow.h>
#include <script/sign.h>
#include <util.h>
#include <utiltime.h>
#include <test/test_neurai.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>
#include <leveldb/iterator.h>
#include <random>

namespace {
constexpr int H = 500;
constexpr auto ADD = QualifierType::ADD_QUALIFIER;
constexpr auto REMOVE = QualifierType::REMOVE_QUALIFIER;
using Tags = std::set<QualifierPair>;
const std::vector<std::string> names{"#KYC", "#KYC/#SUB", "#KYC/#ALT", "#KYC/#LONGER", "#KYCX", "#OTHER/#ONE"};

struct QualifierSetup : TestChain100Setup {
    const bool savedIndex{fAssetIndex};
    const bool savedReindex{fReindex.load()};
    const int savedHeight{GetParams().GetConsensus().nQualifierRemoveExactHeight};
    QualifierSetup() { UpdateQualifierRemoveExactHeight(H); }
    ~QualifierSetup()
    {
        fAssetIndex = savedIndex;
        fReindex = savedReindex;
        UpdateQualifierRemoveExactHeight(savedHeight);
    }

    // Only the exact set is part of the model. Inheritance is recomputed on every query.
    void check(CAssetsCache& view, const Tags& expected, bool parent)
    {
        for (const std::string address : {"alice", "bob"}) {
            for (const auto& name : names) {
                bool exact = expected.count({name, address});
                bool effective = exact;
                for (const auto& row : expected) {
                    if (row.second == address && row.first.find(name + "/") == 0)
                        effective = true;
                }
                BOOST_CHECK_EQUAL(view.CheckForAddressExactQualifier(name, address, parent), exact);
                BOOST_CHECK_EQUAL(view.CheckForAddressQualifier(name, address, H-1, parent), effective);
            }
        }
    }

    void persist(const Tags& expected)
    {
        BOOST_REQUIRE(passets->DumpCacheToDatabase(uint256S("01")));
        for (const std::string address : {"alice", "bob"}) {
            for (const auto& name : names) {
                const bool present = expected.count({name, address});
                BOOST_CHECK_EQUAL(prestricteddb->ReadAddressQualifier(address, name), present);
                BOOST_CHECK_EQUAL(prestricteddb->ReadQualifierAddress(address, name), fAssetIndex && present);
            }
        }
        check(*passets, expected, false);
        check(*passets, expected, true);
    }
};
} // namespace

BOOST_FIXTURE_TEST_SUITE(qualifier_state_tests, QualifierSetup)

BOOST_AUTO_TEST_CASE(overlay_matches_exact_history)
{
    LOCK(cs_main);
    for (bool indexed : {false, true}) {
        fAssetIndex = indexed;
        std::mt19937 rng(211226);
        Tags expected;
        std::vector<Tags> history;
        for (int step = 0; step < 160; ++step) {
            BOOST_TEST_CONTEXT("seed=211226, indexed=" << indexed << ", step=" << step) {
                CAssetsCache local;
                Tags next = expected;
                if (!history.empty() && rng() % 3 == 0) {
                    next = history.back();
                    history.pop_back();
                    for (const auto& row : expected)
                        if (!next.count(row))
                            BOOST_REQUIRE(local.RemoveQualifierAddress(row.first, row.second, ADD));
                    for (const auto& row : next)
                        if (!expected.count(row))
                            BOOST_REQUIRE(local.RemoveQualifierAddress(row.first, row.second, REMOVE));
                } else {
                    history.push_back(expected);
                    for (int i = 0; i < 3; ++i) {
                        QualifierPair row{names[rng() % names.size()], rng() % 2 ? "alice" : "bob"};
                        const bool add = !next.erase(row);
                        if (add)
                            next.insert(row);
                        BOOST_REQUIRE(local.AddQualifierAddress(row.first, row.second, add ? ADD : REMOVE));
                    }
                }
                check(local, expected, true);
                check(local, next, false);
                CAssetsCache copy(local);
                check(copy, next, false);
                copy.ClearDirtyCache();
                check(copy, expected, false);
                BOOST_REQUIRE(local.Flush());
                expected = next;
                check(*passets, expected, false);
                check(*passets, expected, true);
                for (const auto& entry : passets->mapRootQualifierAddressesAdd) {
                    BOOST_CHECK(!entry.second.empty());
                    auto removed = passets->mapRootQualifierAddressesRemove.find(entry.first);
                    if (removed != passets->mapRootQualifierAddressesRemove.end())
                        for (const auto& name : entry.second)
                            BOOST_CHECK(!removed->second.count(name));
                }
                if (rng() % 4 == 0)
                    persist(expected);
            }
        }
        for (const auto& row : expected)
            BOOST_REQUIRE(passets->AddQualifierAddress(row.first, row.second, REMOVE));
        persist({});
    }
}

BOOST_AUTO_TEST_CASE(assignment_and_issue_heights)
{
    LOCK(cs_main);
    const auto issue = [](CAssetsCache& view, const std::string& name, int height) {
        BOOST_REQUIRE(view.AddNewAsset(CNewAsset(name, COIN), "owner", height, uint256S("11")));
    };
    issue(*passets, "#KYC", H-10);
    issue(*passets, "#KYC/#SUB", H-1);
    issue(*passets, "#KYC/#ALT", H);
    issue(*passets, "#KYC/#LONGER", H+1);
    BOOST_REQUIRE(passets->AddQualifierAddress("#KYC/#SUB", "alice", ADD));
    std::string error;
    for (int height : {H-2, H-1, H, H+1}) {
        BOOST_CHECK_EQUAL(passets->CheckForAddressQualifier("#KYC", "alice", height), height < H);
        BOOST_CHECK_EQUAL(passets->CheckForAddressQualifier("#KYC/#SUB", "alice", height), height < H);
        BOOST_CHECK(passets->CheckForAddressExactQualifier("#KYC/#SUB", "alice"));
        BOOST_CHECK_EQUAL(VerifyQualifierChange(*passets, {"#KYC", 0}, "alice", height, error), height < H);
        BOOST_CHECK_EQUAL(VerifyQualifierChange(*passets, {"#KYC", 1}, "alice", height, error), height >= H);
        BOOST_CHECK_EQUAL(VerifyQualifierChange(*passets, {"#KYC/#SUB", 1}, "bob", height, error), height < H);
        BOOST_CHECK_EQUAL(VerifyQualifierChange(*passets, {"#KYC/#SUB", 0}, "alice", height, error), height < H);
        BOOST_CHECK_EQUAL(ContextualCheckVerifierString(passets, height, "!KYC", "alice", error), height >= H);
    }
    BOOST_REQUIRE(passets->DumpCacheToDatabase(uint256S("02")));
    for (const std::string child : {"#KYC/#ALT", "#KYC/#LONGER"}) {
        CAssetsCache view;
        BOOST_REQUIRE(view.AddQualifierAddress(child, "alice", ADD));
        BOOST_CHECK(!view.CheckForAddressQualifier("#KYC", "alice", H+2, true));
        BOOST_CHECK(view.CheckForAddressQualifier("#KYC", "alice", H+2));
        BOOST_REQUIRE(view.Flush());
        BOOST_CHECK(!VerifyQualifierChange(*passets, {"#KYC", 0}, "alice", H+2, error));
        BOOST_CHECK_EQUAL(error, "bad-txns-null-data-removing-qualifier-when-not-assigned");
        BOOST_CHECK(!VerifyQualifierChange(*passets, {"#KYC", 1}, "alice", H+2, error));
        BOOST_CHECK_EQUAL(error, "bad-txns-null-data-add-qualifier-when-already-assigned");
        BOOST_REQUIRE(passets->RemoveQualifierAddress(child, "alice", ADD));
    }
    CAssetsCache other;
    other.setNewAssetsToRemove.emplace(CNewAsset("#KYC/#SUB", COIN), "owner", H-1, uint256S("11"));
    BOOST_CHECK_THROW(other.CheckForAddressQualifier("#KYC", "alice", H), dbwrapper_error);
    BOOST_CHECK(!other.CheckForAddressQualifier("#KYC", "alice", H, true));
    BOOST_CHECK(!VerifyQualifierChange(*passets, {"#KYC/#UNKNOWN", 1}, "bob", H, error));
    UpdateQualifierRemoveExactHeight(Consensus::NO_ACTIVATION_HEIGHT);
    BOOST_CHECK(passets->CheckForAddressQualifier("#KYC", "alice", H+1));
}

BOOST_AUTO_TEST_CASE(reindex_uses_actual_subqualifier_metadata)
{
    LOCK(cs_main);
    BOOST_REQUIRE(passets->AddNewAsset(CNewAsset("#KYC/#OLD", COIN), "owner", H-1, uint256S("11")));
    BOOST_REQUIRE(passets->AddNewAsset(CNewAsset("#KYC/#NEW", COIN), "owner", H, uint256S("12")));
    fReindex = true;
    std::string error;
    BOOST_CHECK(!VerifyQualifierChange(*passets, {"#KYC/#UNKNOWN", 1}, "bob", H, error));
    BOOST_CHECK_EQUAL(error, "bad-txns-null-data-unknown-subqualifier");
    BOOST_CHECK(!VerifyQualifierChange(*passets, {"#KYC/#OLD", 1}, "bob", H, error));
    BOOST_CHECK_EQUAL(error, "bad-txns-null-data-retired-subqualifier");
    BOOST_CHECK(VerifyQualifierChange(*passets, {"#KYC/#NEW", 1}, "bob", H, error));
    BOOST_REQUIRE(passets->AddQualifierAddress("#KYC/#UNKNOWN", "bob", ADD));
    BOOST_CHECK_THROW(passets->CheckForAddressQualifier("#KYC", "bob", H), dbwrapper_error);
}

BOOST_AUTO_TEST_CASE(undo_requires_complete_canonical_record)
{
    LOCK(cs_main);
    const auto block = uint256S("1234");
    const QualifierPair a{"#KYC", "alice"}, b{"#KYC", "bob"};
    const Tags expected{a, b};
    QualifierUndo undo;
    bool found;
    BOOST_CHECK(passetsdb->ReadQualifierUndo(block, expected, undo, found));
    BOOST_CHECK(!found);
    for (const QualifierUndo& invalid : std::vector<QualifierUndo>{
            {}, {{a, 1}}, {{a, 0}, {a, 1}}, {{a, 0}, {b, 2}}, {{a, 0}, {{"#KYC", "eve"}, 1}}}) {
        BOOST_REQUIRE(passetsdb->WriteQualifierUndo(block, invalid));
        BOOST_CHECK(!passetsdb->ReadQualifierUndo(block, expected, undo, found));
        BOOST_CHECK(found && undo.empty());
    }
    BOOST_REQUIRE(passetsdb->Write(std::make_pair('J', block), uint8_t{1}));
    BOOST_CHECK(!passetsdb->ReadQualifierUndo(block, expected, undo, found));
    BOOST_CHECK(found && undo.empty());
    const QualifierUndo rows{{a, 0}, {b, 1}};
    BOOST_REQUIRE(passetsdb->WriteQualifierUndo(block, rows));
    BOOST_CHECK(passetsdb->ReadQualifierUndo(block, expected, undo, found));
    BOOST_CHECK(found && undo == rows);
}

BOOST_AUTO_TEST_CASE(child_scan_range_and_read_errors)
{
    LOCK(cs_main);
    auto match = [](const std::string&) { return true; };
    CDBIterator empty(*prestricteddb, leveldb::NewEmptyIterator());
    BOOST_CHECK(!CRestrictedDB::HasMatchingChild(empty, "alice", "#KYC", match));
    CDBIterator failed(*prestricteddb, leveldb::NewErrorIterator(leveldb::Status::IOError("read failed")));
    BOOST_CHECK_THROW(CRestrictedDB::HasMatchingChild(failed, "alice", "#KYC", match), dbwrapper_error);

    for (int size : {0, 1, 50, 500}) {
        CRestrictedDB db(1 << 20, true, true);
        BOOST_REQUIRE(db.WriteAddressQualifier("aaa", "#KYC/#AAA"));
        BOOST_REQUIRE(db.WriteAddressQualifier("zzz", "#KYC/#ZZZ"));
        for (int i = 0; i < size; ++i)
            BOOST_REQUIRE(db.WriteAddressQualifier("mid", "#KYC/#X" + std::to_string(1000+i)));
        for (int stop : {1, size, size+1}) {
            int visited = 0;
            std::unique_ptr<CDBIterator> cursor(db.NewIterator());
            const bool hit = CRestrictedDB::HasMatchingChild(*cursor, "mid", "#KYC", [&](const std::string&) {
                return ++visited == stop;
            });
            BOOST_CHECK_EQUAL(hit, stop > 0 && stop <= size);
            BOOST_CHECK_EQUAL(visited, std::min(stop, size));
        }
    }
    // A length byte without the following string cannot prove absence.
    BOOST_REQUIRE(prestricteddb->Write(std::make_pair('T', std::make_pair(std::string("alice"), uint8_t{5})), 1));
    BOOST_CHECK_THROW(passets->HasQualifierChild("#KYC", "alice", H-1), dbwrapper_error);
}

BOOST_AUTO_TEST_CASE(legacy_mempool_reload_and_next_height)
{
    LOCK(cs_main);
    const auto& params = GetParams();
    const CKeyID owner = coinbaseKey.GetPubKey().GetID();
    const CScript pay = GetScriptForDestination(owner);
    const std::string address = EncodeDestination(owner);
    while (chainActive.Height() < H-2) {
        const int before = chainActive.Height();
        CreateAndProcessBlock({}, pay);
        BOOST_REQUIRE_EQUAL(chainActive.Height(), before+1);
    }
    BOOST_REQUIRE(AreRestrictedAssetsDeployed());
    const int64_t oldTime = GetMockTime();
    struct RestoreTime {
        int64_t saved;
        ~RestoreTime() { SetMockTime(saved); }
    } restore{oldTime};
    SetMockTime(chainActive.Tip()->GetBlockTime() + 1);

    // Independent confirmed inputs. Both test transactions pay a real fee.
    CBasicKeyStore keys;
    BOOST_REQUIRE(keys.AddKey(coinbaseKey));
    const auto fund = [&](const uint256& hash, CAmount amount, const CScript& script) {
        COutPoint out(hash, 0);
        pcoinsTip->AddCoin(out, Coin(CTxOut(amount, script), 10, false), false);
        return out;
    };
    CScript tagged = pay;
    CAssetTransfer("#KYC", COIN).ConstructTransaction(tagged, MarkerForNextBlockOutput());
    BOOST_REQUIRE(passets->AddNewAsset(CNewAsset("#KYC", COIN), address, 400, uint256S("11")));
    BOOST_REQUIRE(passets->AddNewAsset(CNewAsset("#KYC/#SUB", COIN), address, 401, uint256S("12")));
    BOOST_REQUIRE(passets->AddQualifierAddress("#KYC/#SUB", address, ADD));
    CScript command = GetScriptForNullAssetDataDestination(owner);
    CNullAssetTxData("#KYC", 0).ConstructTransaction(command);

    CMutableTransaction legacy, control;
    legacy.vin.emplace_back(fund(uint256S("2201"), COIN, pay));
    legacy.vin.emplace_back(fund(uint256S("2202"), 0, tagged));
    legacy.vout.emplace_back(COIN-CENT, pay);
    legacy.vout.emplace_back(0, tagged);
    legacy.vout.emplace_back(0, command);
    BOOST_REQUIRE(SignSignature(keys, pay, legacy, 0, COIN, SIGHASH_ALL));
    BOOST_REQUIRE(SignSignature(keys, tagged, legacy, 1, 0, SIGHASH_ALL));
    control.vin.emplace_back(fund(uint256S("2203"), COIN, pay));
    control.vout.emplace_back(COIN-CENT, pay);
    BOOST_REQUIRE(SignSignature(keys, pay, control, 0, COIN, SIGHASH_ALL));
    const auto id = legacy.GetHash();
    const auto other = control.GetHash();
    const auto pair = std::make_pair(address, std::string("#KYC"));
    {
        CValidationState state;
        BOOST_REQUIRE(!AcceptToMemoryPool(mempool, state, MakeTransactionRef(legacy), nullptr, false, 0));
        BOOST_REQUIRE_EQUAL(state.GetRejectReason(), "nonstandard-inherited-qualifier-removal");
        BOOST_CHECK_EQUAL(state.GetRejectCode(), REJECT_NONSTANDARD);
        int score = -1;
        BOOST_REQUIRE(state.IsInvalid(score));
        BOOST_CHECK_EQUAL(score, 0);
    }
    // Test a block independently of local policy. Force a cold child scan
    // and make one key undecodable in the memory-backed database only.
    BOOST_REQUIRE(passets->DumpCacheToDatabase(chainActive.Tip()->GetBlockHash()));
    {
        auto* tip = chainActive.Tip();
        CBlock candidate = BlockAssembler(params).CreateNewBlock(pay)->block;
        candidate.vtx.push_back(MakeTransactionRef(legacy));
        CMutableTransaction reward(*candidate.vtx[0]);
        reward.vout[0].nValue += CENT;
        reward.vout.resize(1);
        candidate.vtx[0] = MakeTransactionRef(reward);
        GenerateCoinbaseCommitment(candidate, tip, params.GetConsensus());
        unsigned int extra = 0;
        IncrementExtraNonce(&candidate, tip, extra);
        const auto malformed = std::make_pair('T', std::make_pair(address, uint8_t{1}));
        BOOST_REQUIRE(prestricteddb->Write(malformed, uint8_t{1}));
        CValidationState localError;
        BOOST_CHECK_THROW(TestBlockValidity(localError, params, candidate, tip, false, true), dbwrapper_error);
        BOOST_CHECK(!localError.IsInvalid());
        BOOST_CHECK(chainActive.Tip() == tip);
        BOOST_CHECK(!mapBlockIndex.count(candidate.GetHash()));
        BOOST_REQUIRE(prestricteddb->Erase(malformed));
        CValidationState retry;
        BOOST_REQUIRE_MESSAGE(TestBlockValidity(retry, params, candidate, tip, false, true), retry.GetRejectReason());
        QualifierUndo undo;
        bool found;
        BOOST_REQUIRE(passetsdb->ReadQualifierUndo(candidate.GetHash(), {{"#KYC", address}}, undo, found));
        BOOST_CHECK(!found); // TestBlockValidity never persists undo records.
    }
    const auto insertLegacy = [&] {
        LOCK(mempool.cs);
        mempool.addUnchecked(id, TestMemPoolEntryHelper().Time(GetTime()).Fee(CENT).FromTx(legacy));
        mempool.mapHashToAddressRemoveTag[id].insert(pair);
        mempool.mapAddressRemoveTag[pair].insert(id);
    };
    const auto checkControl = [&] {
        LOCK(mempool.cs);
        BOOST_REQUIRE(mempool.exists(other));
        BOOST_CHECK_EQUAL(mempool.size(), 1U);
        BOOST_CHECK(!mempool.exists(id));
        BOOST_CHECK(!mempool.mapAddressRemoveTag.count(pair));
        BOOST_CHECK(!mempool.mapHashToAddressRemoveTag.count(id));
    };
    insertLegacy();
    mempool.addUnchecked(other, TestMemPoolEntryHelper().Time(GetTime()).Fee(CENT).FromTx(control));
    BOOST_REQUIRE(DumpMempool());
    {
        CAutoFile file(fsbridge::fopen(GetDataDir() / "mempool.dat", "rb"), SER_DISK, CLIENT_VERSION);
        uint64_t version, count;
        file >> version >> count;
        BOOST_REQUIRE_EQUAL(count, 2U);
        std::set<uint256> saved;
        while (count--) {
            CTransactionRef tx;
            int64_t time, delta;
            file >> tx >> time >> delta;
            BOOST_CHECK_EQUAL(time, GetTime());
            saved.insert(tx->GetHash());
        }
        BOOST_REQUIRE(saved.count(id) && saved.count(other));
    }
    mempool.clear();
    BOOST_REQUIRE(LoadMempool());
    checkControl();

    // Build the empty candidate before injecting legacy entries. The actual
    // connection must clean the pool before assembling the next template.
    mempool.clear();
    auto empty = BlockAssembler(params).CreateNewBlock(pay);
    unsigned int nonce = 0;
    IncrementExtraNonce(&empty->block, chainActive.Tip(), nonce);
    uint256 mix;
    while (!CheckProofOfWork(empty->block.GetHashFull(mix), empty->block.nBits, params.GetConsensus())) {
        ++empty->block.nNonce;
        ++empty->block.nNonce64;
    }
    empty->block.mix_hash = mix;
    insertLegacy();
    CMutableTransaction child;
    child.vin.emplace_back(COutPoint(id, 0));
    child.vout.emplace_back(COIN-2*CENT, pay);
    BOOST_REQUIRE(SignSignature(keys, pay, child, 0, COIN-CENT, SIGHASH_ALL));
    mempool.addUnchecked(child.GetHash(), TestMemPoolEntryHelper().Time(GetTime()).Fee(CENT).FromTx(child));
    mempool.addUnchecked(other, TestMemPoolEntryHelper().Time(GetTime()).Fee(CENT).FromTx(control));
    BOOST_REQUIRE_EQUAL(mempool.size(), 3U);
    BOOST_REQUIRE(ProcessNewBlock(params, std::make_shared<const CBlock>(empty->block), true, nullptr));
    BOOST_REQUIRE_EQUAL(chainActive.Height(), H-1);
    checkControl();
    BOOST_CHECK(!mempool.exists(child.GetHash()));
    BOOST_REQUIRE(BlockAssembler(params).CreateNewBlock(pay));
    mempool.clear();
}

BOOST_AUTO_TEST_SUITE_END()
