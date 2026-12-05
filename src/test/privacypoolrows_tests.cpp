// Copyright (c) 2026 The Neurai developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Compact rows (privacypoolrows.h) against the vectors of the independent
// Python implementation (contrib/privacypool/privacy-c7/gen_compact_rows.py).
// Each vector gives the public values of a transition. The test places them in
// a witness with the layout of the pool contract and reads the row back.
// privacy_c7_tests.cpp checks the same reader against the wallet's own parser.
// The chunks of rows are compared with the chunks of the same vectors.

#include "privacypoolrows.h"

#include "data/privacy_pool_rows.json.h"
#include "primitives/transaction.h"
#include "test/test_neurai.h"
#include "utilstrencodings.h"

#include <boost/test/unit_test.hpp>
#include <univalue.h>

#include <cstring>
#include <functional>
#include <string>
#include <vector>

namespace {

using Bytes = std::vector<unsigned char>;
using Stack = std::vector<Bytes>;

const std::vector<std::string> FORMS = {"D0", "D1", "T1", "T2", "T3", "W_partial_no_change", "W_partial_change",
                                        "W_full_no_change", "J2"};

struct Transition {
    std::string form;
    bool spends = false;
    uint32_t rootIndex = 0;
    std::vector<Bytes> nullifiers, commitments, records;
    Bytes row;
};

std::vector<Bytes> HexList(const UniValue& list)
{
    std::vector<Bytes> out;
    for (const UniValue& item : list.getValues()) out.push_back(ParseHex(item.get_str()));
    return out;
}

std::vector<Transition> ReadVectors()
{
    UniValue v;
    const std::string s(json_tests::privacy_pool_rows, json_tests::privacy_pool_rows + sizeof(json_tests::privacy_pool_rows));
    BOOST_REQUIRE(v.read(s));
    BOOST_REQUIRE_EQUAL(v["format"].get_str(), privacypoolrows::FORMAT);
    std::vector<Transition> out;
    for (const UniValue& entry : v["rows"].getValues()) {
        Transition t;
        t.form = entry["form"].get_str();
        t.spends = !entry["root_index"].isNull();
        if (t.spends) t.rootIndex = static_cast<uint32_t>(entry["root_index"].get_int64());
        t.nullifiers = HexList(entry["nullifiers"]);
        t.commitments = HexList(entry["commitments"]);
        t.records = HexList(entry["records"]);
        t.row = ParseHex(entry["row"].get_str());
        out.push_back(t);
    }
    return out;
}

void Append(Bytes& to, const Bytes& from) { to.insert(to.end(), from.begin(), from.end()); }

// Witness of the state input: the public values where the contract puts them, zeros in the tree paths.
Stack Witness(const Transition& t)
{
    const size_t form = std::find(FORMS.begin(), FORMS.end(), t.form) - FORMS.begin();
    const bool join = t.form == "J2";
    Bytes transcript = {static_cast<unsigned char>(join ? 3 : 2), static_cast<unsigned char>(form)};
    transcript.resize(2 + 2 * 145); // the state opening before and after
    if (t.nullifiers.empty()) transcript.resize(transcript.size() + 32);
    for (const Bytes& nf : t.nullifiers) Append(transcript, nf);
    for (const Bytes& cm : t.commitments) Append(transcript, cm);
    if (t.spends) {
        for (int i = 0; i < 4; ++i) transcript.push_back(t.rootIndex >> (8 * i));
        transcript.resize(transcript.size() + 1024);
    }
    transcript.resize(transcript.size() + 2120 * t.nullifiers.size() + 3144 * t.commitments.size() + (t.commitments.empty() ? 0 : 1024));

    Stack stack = {{0x10}};
    for (size_t i = 0; i < 5; ++i) {
        const size_t from = std::min(transcript.size(), i * 3072), to = std::min(transcript.size(), (i + 1) * 3072);
        stack.emplace_back(transcript.begin() + from, transcript.begin() + to);
    }
    stack.push_back(Bytes(128, 0x70)); // proof
    stack.push_back(Bytes(40, 0x71));  // verifying key
    if (t.commitments.empty()) {
        stack.push_back(t.nullifiers[0]);
    } else {
        Bytes publication = join ? Bytes{3, 1} : Bytes{2, static_cast<unsigned char>(t.commitments.size())};
        if (t.nullifiers.empty()) publication.resize(publication.size() + 32);
        for (const Bytes& nf : t.nullifiers) Append(publication, nf);
        for (const Bytes& cm : t.commitments) Append(publication, cm);
        for (const Bytes& record : t.records) Append(publication, record);
        publication.resize(4096);
        stack.emplace_back(publication.begin(), publication.begin() + 2048);
        stack.emplace_back(publication.begin() + 2048, publication.end());
    }
    stack.push_back(Bytes(32, 0x72)); // amount or historical root
    stack.push_back(Bytes(36, 0x73)); // prevouts
    stack.push_back({0x51});          // leaf script
    stack.push_back({0x01});          // control block
    return stack;
}

CTransaction Spend(const Stack& stack, unsigned int input = 0)
{
    CMutableTransaction tx;
    tx.nVersion = 3;
    tx.vin.resize(input + 1);
    tx.vin[input].scriptWitness.stack = stack;
    return CTransaction(tx);
}

bool Reads(const Stack& stack, std::string& error)
{
    Bytes row;
    return privacypoolrows::Extract(Spend(stack), 0, row, error);
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(privacypoolrows_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(every_form_gives_the_row_of_the_vectors)
{
    const std::vector<Transition> vectors = ReadVectors();
    BOOST_REQUIRE_EQUAL(vectors.size(), FORMS.size());
    size_t longest = 0;
    for (size_t i = 0; i < vectors.size(); ++i) {
        const Transition& t = vectors[i];
        BOOST_REQUIRE_EQUAL(t.form, FORMS[i]);
        Bytes row;
        std::string error;
        // The state does not have to be the first input for the transport.
        BOOST_REQUIRE_MESSAGE(privacypoolrows::Extract(Spend(Witness(t), i % 2), i % 2, row, error), t.form + ": " + error);
        BOOST_CHECK_MESSAGE(row == t.row, t.form);
        BOOST_CHECK_EQUAL(row[0], i);
        longest = std::max(longest, row.size());
    }
    BOOST_CHECK_EQUAL(longest, privacypoolrows::MAX_ROW_BYTES);
}

BOOST_AUTO_TEST_CASE(a_witness_with_another_layout_gives_no_row)
{
    const std::vector<Transition> vectors = ReadVectors();
    const auto vector = [&](const std::string& form) {
        for (const Transition& t : vectors)
            if (t.form == form) return t;
        throw std::runtime_error("no vector for " + form);
    };
    // Changes one witness of a form and expects the reason of the refusal.
    const auto refused = [&](const std::string& form, const std::function<void(Stack&)>& change, const std::string& reason) {
        Stack stack = Witness(vector(form));
        std::string error;
        BOOST_REQUIRE_MESSAGE(Reads(stack, error), form + ": " + error);
        change(stack);
        BOOST_CHECK_MESSAGE(!Reads(stack, error), form + " accepted: " + reason);
        BOOST_CHECK_MESSAGE(error == reason, form + ": " + error + " instead of " + reason);
    };
    const size_t publication = 8, nullifierArgument = 8;

    Bytes row;
    std::string error;
    BOOST_CHECK(!privacypoolrows::Extract(Spend(Witness(vector("T1"))), 1, row, error));
    BOOST_CHECK_EQUAL(error, "state input missing");
    BOOST_CHECK(!privacypoolrows::Extract(Spend({}), 0, row, error));
    BOOST_CHECK_EQUAL(error, "state input is not a MAST spend");

    refused("T1", [](Stack& s) { s[0] = {0x00}; }, "state input is not a MAST spend");
    refused("T1", [](Stack& s) { s.resize(12); }, "state input is not a MAST spend");
    refused("D0", [](Stack& s) { s[1][1] = 9; }, "transcript profile or form");
    refused("D0", [](Stack& s) { s[1][0] = 3; }, "transcript profile or form");
    refused("J2", [](Stack& s) { s[1][0] = 2; }, "transcript profile or form");
    refused("T2", [](Stack& s) { s[1].resize(100); s[2].clear(); s[3].clear(); s[4].clear(); s[5].clear(); }, "transcript length");
    refused("T2", [](Stack& s) { s[5].push_back(0); }, "transcript length");
    refused("T2", [](Stack& s) { s[4].pop_back(); }, "transcript length");
    // A form byte that asks for another length.
    refused("T1", [](Stack& s) { s[1][1] = 3; }, "transcript length");
    refused("T1", [](Stack& s) { s.insert(s.begin() + 10, Bytes(1)); }, "witness layout");
    refused("W_full_no_change", [](Stack& s) { s.insert(s.begin() + 10, Bytes(1)); }, "witness layout");
    refused("T3", [&](Stack& s) { s[publication + 1].pop_back(); }, "publication length");
    refused("T3", [&](Stack& s) { s[publication][1] = 2; }, "publication header");
    refused("D1", [&](Stack& s) { s[publication][0] = 3; }, "publication header");
    refused("J2", [&](Stack& s) { s[publication][1] = 2; }, "publication header");
    refused("T1", [&](Stack& s) { s[publication][2 + 31] ^= 1; }, "publication nullifiers");
    refused("J2", [&](Stack& s) { s[publication][2 + 32] ^= 1; }, "publication nullifiers");
    refused("D0", [&](Stack& s) { s[publication][2 + 5] = 1; }, "publication nullifiers");
    refused("T3", [&](Stack& s) { s[publication][34 + 2 * 32] ^= 0x80; }, "publication commitments");
    refused("J2", [&](Stack& s) { s[publication][66] ^= 0x80; }, "publication commitments");
    refused("T2", [&](Stack& s) { s[publication][34 + 2 * 32 + 230] = 1; }, "record version");
    refused("J2", [&](Stack& s) { s[publication][98] = 1; }, "record version");
    refused("D0", [&](Stack& s) { s[publication][34 + 32 + 230] = 1; }, "publication padding");
    refused("T3", [&](Stack& s) { s[publication + 1].back() = 1; }, "publication padding");
    refused("W_partial_no_change", [&](Stack& s) { s[nullifierArgument][0] ^= 1; }, "nullifier argument");
    refused("W_full_no_change", [&](Stack& s) { s[nullifierArgument].push_back(0); }, "nullifier argument");
}

BOOST_AUTO_TEST_CASE(a_row_keeps_what_the_wallet_reads_of_a_record)
{
    for (const Transition& t : ReadVectors()) {
        size_t at = t.row.size() - 148 * t.records.size();
        BOOST_CHECK_EQUAL(at, 1 + (t.spends ? 4 : 0) + 32 * (t.nullifiers.size() + t.commitments.size()));
        for (const Bytes& record : t.records) {
            BOOST_REQUIRE_EQUAL(record.size(), 230U);
            // View tag and ephemeral key, then the ciphertext without the constant head and the tag.
            BOOST_CHECK(std::equal(record.begin() + 1, record.begin() + 34, t.row.begin() + at));
            BOOST_CHECK(std::equal(record.begin() + 34 + 65, record.begin() + 34 + 180, t.row.begin() + at + 33));
            at += 148;
        }
    }
}

BOOST_AUTO_TEST_CASE(a_chunk_has_the_bytes_of_the_vectors)
{
    UniValue v;
    BOOST_REQUIRE(v.read(std::string(json_tests::privacy_pool_rows, json_tests::privacy_pool_rows + sizeof(json_tests::privacy_pool_rows))));
    const std::vector<UniValue>& chunks = v["chunks"].getValues();
    BOOST_REQUIRE_EQUAL(chunks.size(), 2U);
    uint256 before; // the first chunk has none before it
    for (size_t i = 0; i < chunks.size(); ++i) {
        const UniValue& chunk = chunks[i];
        BOOST_REQUIRE_EQUAL(chunk["index"].get_int64(), static_cast<int64_t>(i));
        // The hash of a chunk is kept in the order SHA-256 gives it, as its hex is written.
        const Bytes previous = ParseHex(chunk["previous"].get_str());
        BOOST_REQUIRE_EQUAL(previous.size(), 32U);
        BOOST_CHECK(std::equal(previous.begin(), previous.end(), before.begin()));
        std::vector<privacypoolrows::ChunkRow> rows;
        for (const UniValue& row : chunk["rows"].getValues())
            rows.push_back({static_cast<int32_t>(row["height"].get_int64()), uint256S(row["txid"].get_str()), ParseHex(row["row"].get_str())});
        const Bytes data = privacypoolrows::EncodeChunk(uint256S(chunk["pool_id"].get_str()), i, before, rows);
        BOOST_CHECK_MESSAGE(data == ParseHex(chunk["chunk"].get_str()), "chunk " + std::to_string(i));
        before = privacypoolrows::ChunkHash(data);
        BOOST_CHECK_EQUAL(privacypoolrows::ChunkHashHex(before), chunk["hash"].get_str());
    }
    // A chunk says which one it follows: the same rows after another chunk are another chunk.
    const Bytes first = ParseHex(chunks[0]["chunk"].get_str());
    BOOST_CHECK(privacypoolrows::ChunkHash(first) != before);
    BOOST_CHECK(privacypoolrows::EncodeChunk(uint256S(chunks[0]["pool_id"].get_str()), 0, before, {}) !=
                privacypoolrows::EncodeChunk(uint256S(chunks[0]["pool_id"].get_str()), 0, uint256(), {}));
    BOOST_CHECK_EQUAL(privacypoolrows::EncodeChunk(uint256(), 0, uint256(), {}).size(), 4 + 1 + strlen(privacypoolrows::FORMAT) + 32 + 4 + 32 + 4);
}

BOOST_AUTO_TEST_SUITE_END()
