// Copyright (c) 2026 The Neurai developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// C7 privacy pool notes (privacy/c7.h) against the vectors of the independent
// Python reference (contrib/privacypool/privacy-c7): published primitive vectors,
// instance derivation, every intermediate value of keys, addresses and
// records, both scanners, and the negative cases with their reason.

#include "crypto/public_tree_transition.h"
#include "hash.h"
#include "privacy/c6_scan.h"
#include "privacy/c6_wallet.h"
#include "privacy/c6_world.h"
#include "privacy/c7.h"
#include "privacy/publication.h"
#include "privacypoolrows.h"

#include "data/privacy_c7_vectors.json.h"
#include "test/test_neurai.h"
#include "utilstrencodings.h"

#include <boost/test/unit_test.hpp>
#include <univalue.h>

#include <algorithm>
#include <map>
#include <memory>
#include <set>
#include <string>

// privacy:: also has C6 types with the same names (Recipient, SealedNote).
using privacy::AeadSeal;
using privacy::Bytes;
using privacy::Bytes32;
using privacy::IsZero;
using privacy::NzkFamily;
using namespace privacy::c7;

namespace {

UniValue ReadVectors()
{
    UniValue v;
    const std::string s(json_tests::privacy_c7_vectors,
                        json_tests::privacy_c7_vectors + sizeof(json_tests::privacy_c7_vectors));
    BOOST_REQUIRE(v.read(s));
    return v;
}

Bytes FromHex(const UniValue& value) { return ParseHex(value.get_str()); }

template <typename T>
T Fixed(const UniValue& value)
{
    const Bytes bytes = FromHex(value);
    BOOST_REQUIRE_EQUAL(bytes.size(), T().size());
    T out;
    std::copy(bytes.begin(), bytes.end(), out.begin());
    return out;
}

/** Display-order (RPC) hash to internal byte order. */
Bytes32 Internal(const UniValue& value)
{
    Bytes32 out = Fixed<Bytes32>(value);
    std::reverse(out.begin(), out.end());
    return out;
}

template <typename T>
std::string HexOf(const T& data) { return HexStr(data.begin(), data.end()); }

NzkFamily Family(const std::string& name)
{
    if (name == "legacy") return NzkFamily::LEGACY;
    if (name == "ecdsa") return NzkFamily::ECDSA;
    BOOST_REQUIRE_EQUAL(name, "pq");
    return NzkFamily::PQ;
}

Instance VectorInstance(const UniValue& v)
{
    const UniValue& inst = find_value(v, "instance");
    return Instance{inst["hrp"].get_str(), Fixed<Bytes32>(inst["domain"]), Fixed<Bytes32>(inst["asset_id"])};
}

std::map<std::string, std::unique_ptr<Account>> VectorAccounts(const UniValue& v, const Instance& instance)
{
    std::map<std::string, std::unique_ptr<Account>> out;
    for (const UniValue& a : v["accounts"].getValues()) {
        const Bytes root = FromHex(a["R"]);
        BOOST_REQUIRE_EQUAL(root.size(), 64U);
        std::string reason;
        auto acc = Account::Create(root.data(), Family(a["family"].get_str()), a["account"].get_int(), instance, reason);
        BOOST_REQUIRE_MESSAGE(acc, reason);
        out[a["name"].get_str()] = std::move(acc);
    }
    return out;
}

/** "received", "owned" or the failure reason, as in the vectors. */
std::string ReceiveOutcome(const Bytes& record, const Bytes32& cm, const Account& account)
{
    ReceivedNote note;
    std::string reason;
    return ScanReceive(record, cm, account.View(), note, reason) ? "received" : reason;
}

std::string FullOutcome(const Bytes& record, const Bytes32& cm, const Account& account)
{
    OwnedNote note;
    std::string reason;
    return ScanFull(record, cm, account, note, reason) ? "owned" : reason;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(privacy_c7_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(pool_poseidon_work_by_form)
{
    // The transition, which OP_ZKVERIFY charges up front, and the hashes of the
    // leaf. D0, T2 and J2 are the work measured on testnet and regtest: 339 and
    // 701 for C7, 568 + 69 for a C6 join.
    const std::map<std::string, uint64_t> expected = {
        {"D0", 339}, {"D1", 339}, {"T1", 503}, {"T2", 701}, {"T3", 899},
        {"W_partial_no_change", 173}, {"W_partial_change", 504}, {"W_full_no_change", 173}, {"J2", 637}};
    for (const auto& [form, work] : expected) {
        uint64_t measured = 0;
        BOOST_CHECK(privacy::C6PoseidonWork(form, measured));
        BOOST_CHECK_MESSAGE(measured == work, form << ": " << measured << " != " << work);
    }
    uint64_t unknown = 0;
    BOOST_CHECK(!privacy::C6PoseidonWork("T4", unknown));
    size_t transition = 0;
    BOOST_CHECK(!neurai::public_tree::PortableTransitionWork(9, transition));
}

BOOST_AUTO_TEST_CASE(published_primitive_vectors)
{
    const UniValue rfc = find_value(ReadVectors(), "rfc");
    const UniValue& multiples = rfc["ristretto_multiples"];
    const Point base = Fixed<Point>(multiples[1]);
    for (size_t k = 0; k < multiples.size(); ++k) {
        const Point expected = Fixed<Point>(multiples[k]);
        BOOST_CHECK(IsValidPoint(expected));
        Scalar scalar{};
        scalar[0] = static_cast<uint8_t>(k);
        Point out;
        // The identity is a valid encoding but never a valid product.
        BOOST_CHECK_EQUAL(ScalarMult(scalar, base, out), k != 0);
        if (k) BOOST_CHECK_EQUAL(HexOf(out), multiples[k].get_str());
    }
    for (const UniValue& bad : rfc["ristretto_bad"].getValues()) {
        BOOST_CHECK_MESSAGE(!IsValidPoint(Fixed<Point>(bad)), bad.get_str());
    }
    for (const UniValue& map : rfc["ristretto_map"].getValues()) {
        const Bytes uniform = FromHex(map["uniform"]);
        BOOST_CHECK_EQUAL(HexOf(FromUniform(uniform.data())), map["point"].get_str());
    }
    const UniValue& xmd = rfc["xmd_sha512"];
    for (const UniValue& item : xmd["cases"].getValues()) {
        uint8_t out[32];
        BOOST_REQUIRE(ExpandMessageXmd(FromHex(item["msg"]), xmd["dst"].get_str(), out, sizeof(out)));
        BOOST_CHECK_EQUAL(HexStr(out, out + 32), item["out"].get_str());
    }
    size_t ff1Checked = 0;
    for (const UniValue& sample : rfc["ff1"].getValues()) {
        const Bytes key = FromHex(sample["key"]);
        if (key.size() != 32) continue; // C7 only uses AES-256 (NIST samples 7 to 9)
        Bytes32 key32;
        std::copy(key.begin(), key.end(), key32.begin());
        std::vector<uint32_t> digits, expected;
        for (const UniValue& d : sample["plaintext"].getValues()) digits.push_back(d.get_int());
        for (const UniValue& d : sample["ciphertext"].getValues()) expected.push_back(d.get_int());
        const std::vector<uint32_t> plain = digits;
        const uint32_t radix = sample["radix"].get_int();
        BOOST_REQUIRE(Ff1(key32, FromHex(sample["tweak"]), radix, digits, false));
        BOOST_CHECK(digits == expected);
        BOOST_REQUIRE(Ff1(key32, FromHex(sample["tweak"]), radix, digits, true));
        BOOST_CHECK(digits == plain);
        ++ff1Checked;
    }
    BOOST_CHECK_EQUAL(ff1Checked, 3U);
    const UniValue& aead = rfc["aead_rfc8439"];
    Bytes32 key = Fixed<Bytes32>(aead["key"]);
    const auto nonce = Fixed<std::array<uint8_t, 12>>(aead["nonce"]);
    const Bytes sealed = AeadSeal(key, nonce, FromHex(aead["aad"]), FromHex(aead["plaintext"]));
    BOOST_CHECK_EQUAL(HexStr(sealed), aead["sealed"].get_str());
}

BOOST_AUTO_TEST_CASE(blake2b_personalization_and_scalars)
{
    const UniValue v = ReadVectors();
    for (const std::string& name : v["constants"]["personalizations"].getKeys()) {
        const std::string want = v["constants"]["personalizations"][name].get_str();
        std::vector<uint8_t> out(want.size() / 2);
        Blake2b(name, nullptr, 0, out.data(), out.size());
        BOOST_CHECK_EQUAL(HexStr(out), want);
    }
    uint8_t wide[64] = {0};
    wide[0] = 1;
    BOOST_CHECK_EQUAL(HexOf(ToScalar(wide)), "01" + std::string(62, '0'));
    // l itself, little-endian, reduces to zero.
    const Bytes l = ParseHex("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");
    std::fill(wide, wide + 64, 0);
    std::copy(l.begin(), l.end(), wide);
    BOOST_CHECK(IsZero(ToScalar(wide)));
}

BOOST_AUTO_TEST_CASE(instance_derivation)
{
    const UniValue v = ReadVectors();
    const UniValue& inst = v["instance"];
    Bytes32 domain;
    BOOST_REQUIRE(PoolDomain(Internal(inst["genesis"]), Internal(inst["emission_txid"]), inst["emission_vout"].get_int(),
                             inst["identity"].get_str(), domain));
    BOOST_CHECK_EQUAL(HexOf(domain), inst["domain"].get_str());
    BOOST_CHECK_EQUAL(HexOf(XnaAssetId()), inst["asset_id"].get_str());
    BOOST_CHECK_EQUAL(HexOf(PoolContext(domain, XnaAssetId())), inst["ctx"].get_str());
    BOOST_CHECK_EQUAL(HexOf(InstanceTag(domain, XnaAssetId())), inst["instance_tag"].get_str());
    Bytes32 other;
    BOOST_REQUIRE(PoolDomain(Internal(inst["genesis"]), Internal(inst["emission_txid"]), inst["emission_vout"].get_int() + 1,
                             inst["identity"].get_str(), other));
    BOOST_CHECK(other != domain);
    for (const std::string& bad : {std::string(), std::string(65, 'A'), std::string("C7 TEST#POOL"),
                                   std::string("C7\xc3\x91#POOL")}) {
        BOOST_CHECK(!PoolDomain(domain, domain, 0, bad, other));
    }
}

BOOST_AUTO_TEST_CASE(keys_and_addresses)
{
    const UniValue v = ReadVectors();
    const Instance instance = VectorInstance(v);
    const auto accounts = VectorAccounts(v, instance);
    for (const UniValue& a : v["accounts"].getValues()) {
        const Account& acc = *accounts.at(a["name"].get_str());
        BOOST_CHECK_EQUAL(HexOf(acc.Prk()), a["prk"].get_str());
        BOOST_CHECK_EQUAL(HexStr(acc.Q()), a["Q"].get_str());
        Bytes info(acc.Q());
        const std::string label = "NeuraiZK/v3/ivk";
        info.insert(info.begin(), label.begin(), label.end());
        const Bytes32 seed = acc.Expand32(info);
        BOOST_CHECK_EQUAL(HexOf(seed), a["ivk_seed"].get_str());
        uint8_t wide[64];
        Blake2b("NeuraiZKv3_ivk", seed.data(), seed.size(), wide, sizeof(wide));
        BOOST_CHECK_EQUAL(HexStr(wide, wide + 64), a["ivk_wide"].get_str());
        BOOST_CHECK_EQUAL(HexOf(acc.Ivk()), a["ivk"].get_str());
        BOOST_CHECK_EQUAL(HexOf(acc.Dk()), a["dk"].get_str());
    }
    for (const UniValue& a : v["addresses"].getValues()) {
        const Account& acc = *accounts.at(a["account"].get_str());
        const uint32_t branch = a["branch"].get_int(), index = a["index"].get_int64();
        std::string reason;
        Bytes scope;
        BOOST_REQUIRE(acc.AddressScope(branch, index, scope, reason));
        BOOST_CHECK_EQUAL(HexStr(scope), a["p"].get_str());
        SpendKeys keys;
        BOOST_REQUIRE(acc.SpendKeysAt(branch, index, keys, reason));
        BOOST_CHECK_EQUAL(HexOf(keys.spendSecret), a["spend_secret"].get_str());
        BOOST_CHECK_EQUAL(HexOf(keys.nk), a["nk"].get_str());
        Address address;
        BOOST_REQUIRE_MESSAGE(acc.AddressAt(branch, index, address, reason), reason);
        BOOST_CHECK_EQUAL(HexOf(address.owner), a["owner"].get_str());
        BOOST_CHECK_EQUAL(HexOf(address.d), a["d"].get_str());
        BOOST_CHECK_EQUAL(HexOf(address.uniform), a["gd_uniform"].get_str());
        BOOST_CHECK_EQUAL(HexOf(address.gd), a["g_d"].get_str());
        BOOST_CHECK_EQUAL(HexOf(address.pkd), a["pk_d"].get_str());
        BOOST_CHECK_EQUAL(HexStr(address.payload), a["payload"].get_str());
        BOOST_CHECK_EQUAL(address.text, a["text"].get_str());
        uint64_t high;
        uint32_t low;
        IndexFromDiversifier(acc.Dk(), address.d, high, low);
        BOOST_CHECK_EQUAL((high << 32) | low, (uint64_t)a["j"].get_int64());
        Recipient parsed;
        BOOST_REQUIRE_MESSAGE(ParseAddress(address.text, instance, parsed, reason), reason);
        BOOST_CHECK(parsed.owner == address.owner && parsed.d == address.d && parsed.pkd == address.pkd);
    }
    for (const UniValue& bad : v["addresses_invalid"].getValues()) {
        Recipient parsed;
        std::string reason;
        BOOST_CHECK(!ParseAddress(bad["text"].get_str(), instance, parsed, reason));
        BOOST_CHECK_MESSAGE(reason == bad["reason"].get_str(), bad["name"].get_str() + ": " + reason);
    }
    const Account& a = *accounts.at("A");
    Address address;
    std::string reason;
    for (const auto& bad : std::vector<std::pair<uint32_t, uint32_t>>{{2, 0}, {0, 0x80000000}, {0xffffffff, 0}}) {
        BOOST_CHECK(!a.AddressAt(bad.first, bad.second, address, reason));
        BOOST_CHECK_EQUAL(reason, "index-out-of-range");
    }
    const uint8_t root[64] = {0};
    BOOST_CHECK(!Account::Create(root, NzkFamily::ECDSA, 0x80000000, instance, reason));
}

BOOST_AUTO_TEST_CASE(diversifier_roundtrip)
{
    Bytes32 dk{};
    dk[0] = 7;
    std::set<Diversifier> seen;
    for (uint64_t j : {uint64_t{0}, uint64_t{1}, uint64_t{0x7fffffff}, uint64_t{1} << 32, (uint64_t{1} << 33) - 1,
                       ~uint64_t{0}}) {
        const Diversifier d = DiversifierFromIndex(dk, j);
        uint64_t high;
        uint32_t low;
        IndexFromDiversifier(dk, d, high, low);
        BOOST_CHECK_EQUAL((high << 32) | low, j);
        seen.insert(d);
    }
    BOOST_CHECK_EQUAL(seen.size(), 6U);
}

BOOST_AUTO_TEST_CASE(notes_and_both_scanners)
{
    const UniValue v = ReadVectors();
    const Instance instance = VectorInstance(v);
    const auto accounts = VectorAccounts(v, instance);
    for (const UniValue& n : v["notes"].getValues()) {
        const UniValue& to = n["to"];
        const Account& acc = *accounts.at(to["account"].get_str());
        std::string reason;
        Address address;
        BOOST_REQUIRE(acc.AddressAt(to["branch"].get_int(), to["index"].get_int64(), address, reason));
        BOOST_CHECK_EQUAL(address.text, to["address"].get_str());
        SealedNote sealed;
        const uint64_t amount = std::stoull(n["amount"].get_str());
        BOOST_REQUIRE_MESSAGE(SealNote(address, amount, Fixed<Bytes32>(n["rho"]), instance, sealed, reason), reason);
        BOOST_CHECK_EQUAL(HexStr(sealed.note), n["note"].get_str());
        BOOST_CHECK_EQUAL(HexOf(sealed.cm), n["cm"].get_str());
        BOOST_CHECK_EQUAL(HexOf(sealed.esk), n["esk"].get_str());
        BOOST_CHECK_EQUAL(HexOf(sealed.epk), n["epk"].get_str());
        BOOST_CHECK_EQUAL(HexOf(sealed.shared), n["shared"].get_str());
        BOOST_CHECK_EQUAL(sealed.vtag, n["vtag"].get_int());
        BOOST_CHECK_EQUAL(HexOf(sealed.key), n["key"].get_str());
        BOOST_CHECK_EQUAL(HexStr(sealed.record), n["record"].get_str());

        const Bytes record = FromHex(n["record"]);
        const Bytes32 cm = Fixed<Bytes32>(n["cm"]);
        for (bool checkTag : {true, false}) {
            ReceivedNote received;
            BOOST_REQUIRE_MESSAGE(ScanReceive(record, cm, acc.View(), received, reason, checkTag), reason);
            BOOST_CHECK_EQUAL(received.branch, n["receive_scan"]["branch"].get_int());
            BOOST_CHECK_EQUAL(received.index, (uint32_t)n["receive_scan"]["index"].get_int64());
            BOOST_CHECK_EQUAL(received.amount, amount);
        }
        OwnedNote owned;
        BOOST_REQUIRE_MESSAGE(ScanFull(record, cm, acc, owned, reason), reason);
        BOOST_CHECK_EQUAL(HexOf(owned.nf), n["full_scan"]["nf"].get_str());
        // Another account never sees it.
        for (const auto& other : accounts) {
            if (other.second.get() == &acc) continue;
            const std::string outcome = ReceiveOutcome(record, cm, *other.second);
            BOOST_CHECK(outcome == "vtag-mismatch" || outcome == "aead-failed");
        }
    }
}

BOOST_AUTO_TEST_CASE(negatives_fail_for_the_expected_reason)
{
    const UniValue v = ReadVectors();
    const Instance instance = VectorInstance(v);
    const auto accounts = VectorAccounts(v, instance);
    const UniValue& negatives = v["negatives"];
    BOOST_CHECK_GE(negatives.size(), 22U);
    for (const UniValue& n : negatives.getValues()) {
        const Account& acc = *accounts.at(n["account"].get_str());
        const Bytes record = FromHex(n["record"]);
        const Bytes32 cm = Fixed<Bytes32>(n["cm"]);
        const std::string receive = ReceiveOutcome(record, cm, acc), full = FullOutcome(record, cm, acc);
        BOOST_CHECK_MESSAGE(receive == n["receive"].get_str(), n["name"].get_str() + " (receive-only): " + receive);
        BOOST_CHECK_MESSAGE(full == n["full"].get_str(), n["name"].get_str() + " (full): " + full);
    }
}

BOOST_AUTO_TEST_CASE(receive_only_scanner_never_claims_ownership)
{
    const UniValue v = ReadVectors();
    const Instance instance = VectorInstance(v);
    const auto accounts = VectorAccounts(v, instance);
    const Account& a = *accounts.at("A");
    const Account& b = *accounts.at("B");
    std::string reason;
    Address mine, theirs;
    BOOST_REQUIRE(a.AddressAt(0, 0, mine, reason));
    BOOST_REQUIRE(b.AddressAt(0, 0, theirs, reason));
    // A malicious sender encrypts to A's pk_d a note owned by B.
    Recipient forged = mine;
    forged.owner = theirs.owner;
    Bytes32 rho{};
    rho[0] = 42;
    SealedNote sealed;
    // The note carries B's owner and A's pk_d: the receive-only scanner lists it
    // as received (ownership unverified) and the full scanner rejects it.
    BOOST_REQUIRE(SealNote(forged, 10, rho, instance, sealed, reason));
    BOOST_CHECK_EQUAL(ReceiveOutcome(sealed.record, sealed.cm, a), "received");
    BOOST_CHECK_EQUAL(FullOutcome(sealed.record, sealed.cm, a), "owner-mismatch");
    BOOST_REQUIRE(SealNote(mine, 10, rho, instance, sealed, reason));
    BOOST_CHECK_EQUAL(FullOutcome(sealed.record, sealed.cm, a), "owned");
}

BOOST_AUTO_TEST_CASE(c7_publication_round_trip)
{
    const UniValue v = ReadVectors();
    std::vector<Bytes> records;
    std::vector<Bytes32> cms;
    for (const UniValue& n : v["notes"].getValues()) {
        records.push_back(FromHex(n["record"]));
        cms.push_back(Fixed<Bytes32>(n["cm"]));
    }
    Bytes32 nf{};
    nf[31] = 7;
    for (const auto& form : std::vector<std::pair<std::string, size_t>>{{"D0", 1}, {"T2", 2}, {"T3", 3}}) {
        privacy::Publication publication;
        publication.cms.assign(cms.begin(), cms.begin() + form.second);
        publication.records.assign(records.begin(), records.begin() + form.second);
        if (form.first != "D0") publication.nf = nf;
        Bytes blob;
        std::string error;
        BOOST_REQUIRE_MESSAGE(privacy::EncodePublication(form.first, publication, blob, error, privacy::RecordFormat::C7), error);
        BOOST_CHECK_EQUAL(blob.size(), privacy::PUBLICATION_SIZE);
        // Version byte of each record and zero padding after 34 + n * (32 + 230) bytes.
        for (size_t i = 0; i < form.second; ++i) BOOST_CHECK_EQUAL(blob[34 + 32 * form.second + 230 * i], 2);
        BOOST_CHECK(std::all_of(blob.begin() + 34 + 262 * form.second, blob.end(), [](uint8_t b) { return b == 0; }));
        privacy::Publication decoded;
        BOOST_REQUIRE(privacy::DecodePublication(form.first, blob, decoded, error, privacy::RecordFormat::C7));
        BOOST_CHECK(decoded.records == publication.records && decoded.cms == publication.cms);
        // The same blob is not a C6 publication.
        BOOST_CHECK(!privacy::DecodePublication(form.first, blob, decoded, error));
    }
}

BOOST_AUTO_TEST_CASE(c7_pool_account_recovers_notes)
{
    const UniValue v = ReadVectors();
    const Instance instance = VectorInstance(v);
    privacy::C6Config config;
    config.c7 = true;
    config.domain = instance.domain;
    config.assetId = instance.assetId;
    const UniValue& a = v["accounts"][0];
    BOOST_REQUIRE_EQUAL(a["name"].get_str(), "A");
    const Bytes root = FromHex(a["R"]);
    std::string error;
    auto pool = privacy::OpenPoolAccount(config, root.data(), NzkFamily::ECDSA, error);
    BOOST_REQUIRE_MESSAGE(pool, error);

    std::vector<privacy::C6Record> records;
    std::set<std::string> mine;
    for (const UniValue& n : v["notes"].getValues()) {
        privacy::C6Record record;
        record.cm = Fixed<Bytes32>(n["cm"]);
        record.record = FromHex(n["record"]);
        record.index = records.size();
        records.push_back(record);
        if (n["to"]["account"].get_str() == "A") mine.insert(n["full_scan"]["nf"].get_str());
    }
    pool->Update(records);
    std::set<std::string> found;
    for (const privacy::C6OwnedNote& note : pool->Notes()) {
        found.insert(HexOf(note.nf));
        Bytes32 spendSecret;
        privacy::Recipient changeTo;
        BOOST_REQUIRE_MESSAGE(pool->SpendKeysFor(note, spendSecret, changeTo, error), error);
        for (const UniValue& address : v["addresses"].getValues()) {
            if (address["account"].get_str() == "A" && address["branch"].get_int() == (int)note.chain &&
                address["index"].get_int64() == note.address) {
                BOOST_CHECK_EQUAL(HexOf(spendSecret), address["spend_secret"].get_str());
                BOOST_CHECK_EQUAL(HexOf(changeTo.viewPub), address["pk_d"].get_str());
                BOOST_CHECK_EQUAL(HexOf(changeTo.diversifier), address["d"].get_str());
            }
        }
    }
    BOOST_CHECK(found == mine);
    // Receiving index after the highest used one (A received at (0, 2^31 - 1)).
    privacy::Recipient parsed;
    BOOST_CHECK(pool->ReceiveAddress("tnzk").empty() || privacy::DecodePoolAddress(true, pool->ReceiveAddress("tnzk"), "tnzk",
                                                                                   instance.domain, instance.assetId, parsed, error));
    privacy::Recipient self;
    BOOST_REQUIRE(pool->SelfRecipient(self, error));
    BOOST_CHECK(self.v3);
    const std::string selfText = v["addresses"][2]["text"].get_str(); // A, branch 1, index 0
    BOOST_REQUIRE(privacy::DecodePoolAddress(true, selfText, "tnzk", instance.domain, instance.assetId, parsed, error));
    BOOST_CHECK(parsed.viewPub == self.viewPub && parsed.diversifier == self.diversifier && parsed.owner == self.owner);
    // A C7 address is not a C6 one, and the other way round.
    BOOST_CHECK(!privacy::DecodePoolAddress(false, selfText, "tnzk", instance.domain, instance.assetId, parsed, error));
    // Records replaced (reorg): recovery starts again.
    records.resize(2);
    pool->Update(records);
    BOOST_CHECK_EQUAL(pool->Notes().size(), 2U);
}

// The node cuts compact rows from pool transactions without the wallet library
// or the deployment (privacypoolrows.h). Here the wallet's world writes the
// transcript of every form, and the row must hold what the wallet's own parser
// reads from the same witness.
BOOST_AUTO_TEST_CASE(compact_rows_hold_what_the_wallet_parser_reads)
{
    // Leaf arguments as deploy_c7.py pins them; scripts and control blocks only have to differ.
    const std::vector<std::string> withNotes = {"tree0", "tree1", "tree2", "tree3", "tree4", "proof", "vk", "chunk1", "chunk2", "R", "prevouts"};
    const std::vector<std::string> withoutNotes = {"tree0", "tree1", "tree2", "tree3", "tree4", "proof", "vk", "nf", "R", "prevouts"};
    privacy::C6Config config;
    config.c7 = true;
    for (int i = 0; i < 9; ++i) {
        privacy::C6Leaf leaf;
        leaf.form = privacy::C6_FORMS[i];
        leaf.script = {0x51, static_cast<uint8_t>(i)};
        leaf.control = {1, static_cast<uint8_t>(i)};
        leaf.args = leaf.form.find("no_change") != std::string::npos ? withoutNotes : withNotes;
        if (leaf.form[0] == 'D') leaf.args[9] = "amount";
        config.leaves.push_back(leaf);
    }

    uint32_t counter = 0;
    // A nonzero canonical field element, different on every call.
    const auto field = [&]() {
        Bytes32 out;
        CSHA256().Write(reinterpret_cast<const unsigned char*>(&++counter), sizeof(counter)).Finalize(out.data());
        out[0] = out[31] = 0;
        return out;
    };
    const auto record = [&]() {
        Bytes out(RECORD_SIZE);
        for (size_t i = 0; i < out.size(); ++i) out[i] = static_cast<uint8_t>(31 * ++counter + i);
        out[0] = RECORD_VERSION;
        return out;
    };

    struct Step {
        std::string form;
        int64_t rootIndex;
    };
    // Every form, in an order the reserve mode allows. Then more transitions while the trees grow: each row
    // must carry the note root that the world computes, and each transcript start from the world's opening.
    const std::vector<Step> first = {{"D0", -1}, {"D1", -1}, {"T1", 0}, {"T2", 1}, {"T3", 2}, {"W_partial_no_change", 3},
                                     {"W_partial_change", 4}, {"J2", 0}, {"W_full_no_change", 5}};
    const std::vector<std::string> next = {"T2", "D1", "J2", "T1", "W_partial_change", "T3", "W_partial_no_change", "T2", "W_full_no_change"};
    privacy::C6World world;
    std::set<std::string> covered;
    for (size_t n = 0; n < 200; ++n) {
        Step step;
        if (n < first.size()) {
            step = first[n];
        } else {
            step.form = world.Mode() == 0 ? "D0" : next[n % next.size()];
            step.rootIndex = step.form[0] == 'D' ? -1 : static_cast<int64_t>((7 * n) % world.Roots().size());
        }
        const std::string form = step.form;
        const privacy::C6Leaf* leaf = config.Leaf(form);
        BOOST_REQUIRE(leaf);
        const bool deposit = form[0] == 'D', join = form == "J2";
        privacy::C6Event event;
        event.form = form;
        event.rootIndex = step.rootIndex;
        const size_t created = deposit || join || form == "W_partial_change" ? 1 : form[0] == 'T' ? form[1] - '0' : 0;
        for (size_t i = 0; i < (deposit ? 0 : join ? 2 : 1); ++i) event.nfs.push_back(field());
        std::vector<Bytes> records;
        for (size_t i = 0; i < created; ++i) {
            event.cms.push_back(field());
            records.push_back(record());
        }
        Bytes transcript;
        std::string error;
        const Bytes before = world.Opening();
        BOOST_REQUIRE_MESSAGE(world.Transition(event, transcript, error), form + ": " + error);
        const Bytes after = world.Opening();

        std::map<std::string, Bytes> args;
        for (size_t i = 0; i < 5; ++i) {
            const size_t from = std::min(transcript.size(), i * 3072), to = std::min(transcript.size(), (i + 1) * 3072);
            args["tree" + std::to_string(i)] = Bytes(transcript.begin() + from, transcript.begin() + to);
        }
        args["proof"] = Bytes(128, 7);
        args["vk"] = Bytes(300, 8);
        args["amount"] = Bytes(4, 9);
        args["prevouts"] = Bytes(72, 10);
        const Bytes32 root = field();
        args["R"] = Bytes(root.begin(), root.end());
        if (!event.nfs.empty()) args["nf"] = Bytes(event.nfs[0].begin(), event.nfs[0].end());
        if (created) {
            Bytes blob;
            if (join) {
                blob = {3, 1};
                for (const Bytes32& nf : event.nfs) blob.insert(blob.end(), nf.begin(), nf.end());
                blob.insert(blob.end(), event.cms[0].begin(), event.cms[0].end());
                blob.insert(blob.end(), records[0].begin(), records[0].end());
                blob.resize(privacy::PUBLICATION_SIZE);
            } else {
                privacy::Publication publication;
                publication.cms = event.cms;
                publication.records = records;
                if (!deposit) publication.nf = event.nfs[0];
                const std::string layout = deposit ? "D0" : form == "W_partial_change" ? "T1" : form;
                BOOST_REQUIRE_MESSAGE(privacy::EncodePublication(layout, publication, blob, error, privacy::RecordFormat::C7), error);
            }
            args["chunk1"] = Bytes(blob.begin(), blob.begin() + 2048);
            args["chunk2"] = Bytes(blob.begin() + 2048, blob.end());
        }
        CMutableTransaction mtx;
        mtx.nVersion = 3;
        mtx.vin.resize(1);
        auto& stack = mtx.vin[0].scriptWitness.stack;
        stack.push_back({0x10});
        for (const std::string& name : leaf->args) stack.push_back(args.at(name));
        stack.push_back(leaf->script);
        stack.push_back(leaf->control);
        const CTransaction tx(mtx);

        privacy::C6Event parsed;
        Bytes parsedTranscript;
        std::vector<Bytes> parsedRecords;
        Bytes32 parsedRoot{};
        BOOST_REQUIRE_MESSAGE(privacy::ParseC6Transition(config, tx, parsed, parsedTranscript, parsedRecords, parsedRoot, error), form + ": " + error);
        BOOST_CHECK(parsedTranscript == transcript && parsedRecords == records);

        Bytes expected = {static_cast<uint8_t>(privacy::C6FormIndex(parsed.form))};
        if (parsed.rootIndex >= 0)
            for (int i = 0; i < 4; ++i) expected.push_back(static_cast<uint8_t>(parsed.rootIndex >> (8 * i)));
        for (const Bytes32& nf : parsed.nfs) expected.insert(expected.end(), nf.begin(), nf.end());
        for (const Bytes32& cm : parsed.cms) expected.insert(expected.end(), cm.begin(), cm.end());
        // The root of the note tree after the transition, as the world computes it.
        if (!parsed.cms.empty()) expected.insert(expected.end(), after.begin(), after.begin() + 32);
        for (const Bytes& r : parsedRecords) {
            expected.insert(expected.end(), r.begin() + 1, r.begin() + 34);
            expected.insert(expected.end(), r.begin() + 34 + 65, r.begin() + 34 + 180);
        }
        Bytes row, opening;
        BOOST_REQUIRE_MESSAGE(privacypoolrows::Extract(tx, 0, row, error, &opening), form + ": " + error);
        BOOST_CHECK_MESSAGE(row == expected, form);
        BOOST_CHECK_MESSAGE(opening == before, form);
        if (!parsed.cms.empty()) {
            const Bytes32& root = world.Roots().back();
            BOOST_CHECK(std::equal(root.begin(), root.end(), row.end() - 148 * parsedRecords.size() - 32));
        }
        covered.insert(form);
    }
    BOOST_CHECK_EQUAL(covered.size(), 9U);
}

BOOST_AUTO_TEST_SUITE_END()
