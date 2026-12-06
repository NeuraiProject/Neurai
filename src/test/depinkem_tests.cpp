// Copyright (c) 2026 The Neurai developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// DePIN PQ mode: HKDF-SHA512, ML-KEM-768, the receive/v1 derivation, the NKEM
// registration template and envelope format 4.

#include "crypto/hkdf_sha512.h"
#include "crypto/mlkem.h"
#include "depinkem.h"
#include "depinpq.h"
#include "base58.h"
#include "primitives/transaction.h"
#include "script/standard.h"
#include "streams.h"
#include "utilstrencodings.h"
#include "version.h"

#include "test/test_neurai.h"

#include <boost/test/unit_test.hpp>

namespace {

std::string Hex(const unsigned char* data, size_t size) { return HexStr(data, data + size); }

std::vector<unsigned char> Bytes(const std::string& hex) { return ParseHex(hex); }

// BIP39 seed of eleven "abandon" and "about", empty passphrase
const std::string SEED = "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4";
const std::string TESTNET = "000000c710413a4265a996d30c86043aedef6a563900f1bc43fea61d5b2dc77d";
const std::string MAINNET = "00000044d33c0c0ba019be5c0249730424a69cb4c222153322f68c6104484806";

struct ReceiveVector {
    std::string network, destination, kemSeed, keyHash;
};

// The ML-KEM-768 vectors of the Neurai BIP39 converter 0.5.6.8
// (tests/depin-recovery-v1.json), made with @noble/post-quantum
const ReceiveVector RECEIVE_VECTORS[] = {
    {TESTNET, "003a2d4145a4f098523b3e8127f1da87cfc55b8e79",
     "f8655d6abb0ca0737b716b6c454ac6e088f37f2daa4295a680bc3af64894951ea88710fa341bf91aadcecefca22c951e1c87fbb0dd7fc38846d68d542c95bc16",
     "4e7c3c3b223ce4c4bbb258c4bef05f76fd759096265ec2ca9b923d456f8794be"},
    {TESTNET, "037e0a2fd4f4733cec278b3248c3d95f58536a5da40c61e45717f86e63b55bd4c2",
     "c75f7c4157b605dae93d1e5ebad678f794f768ac1d1a51a6aafe50e322ea5cd110d116bf4b8519501103c9f84fb0e268ee7fda8504aef9c5982d997685d1ad76",
     "d96458e366d95d6acd52f5d5121854d0b6bc6352af71676f8b21d879e43b1a69"},
    {TESTNET, "02d04d33cc62544691323190e847a0c06b5c3f1ba6e68adc64adca0c30e3df1b1c",
     "3824a7be7ce9748d12992cf3e41b0a3fe0cd254e8eb81ddab05b60a43d0080c29da6fee909f36714634f689f61716e8f81248146f311d85d35d1550c5bfe8622",
     "13bb92e292e4db2cd313e6675cedae5f29d994d4d263adb00c032ea62209d68a"},
    {MAINNET, "005ff9831dfdb5ea42c03a849d0d9646269548efa9",
     "5fa2631777133df0f677384ae632b33dee9d1adfe24c5a42e79b93460077318306a80e2cce829ef911722444958fc7d15021eefa0ad36b4b59ceaf1ced5d404d",
     "ae7fbb9ec23ad791686b5bc417bd26f32f820c1fafeb98f4a5947f0bf5fb6f84"},
    {MAINNET, "03e45adcec978418212d6f1d8a7ccb2e0b7794558c89f3fa5d2d8939393b656663",
     "9bc8fa2ae2cc2fe47b338ac5e50c6baf8976778d14c636e2670e2650e6b6c5d00a0e75ceea1c69007bdf405ab40d9401ea7a0cd9b758d9f2520ca37c1c4de591",
     "f3ebb468c07959f4f227d68c3257deb3d663fe7996baeb5bc9f3ec3b714b1467"},
    {MAINNET, "02ad0d9ee4567199fddfdead67ebdf0dfd90d569be8a1defa675374c9dd7322f55",
     "d23b4f647583d03d1d4a95c7fbe77596de692c908c0cae27a2861d7c8e20834cef4a508fce11800f859665d044a04ae43d63b996e7b7b12a453e82e697e4da48",
     "f24afc6168bd30b1cda3cc6158481a5a598d68eebb52125ffe50c9fa77e48f40"},
};

std::vector<unsigned char> KeyFor(const std::string& destinationHex, SecureVector* dk = nullptr)
{
    const auto seed = Bytes(SEED);
    DepinRecipient destination;
    BOOST_REQUIRE(DepinRecipient::FromId(Bytes(destinationHex), destination));
    std::vector<unsigned char> ek;
    SecureVector secret;
    BOOST_REQUIRE(DepinDeriveReceiveKeys(seed.data(), seed.size(), Bytes(TESTNET), destination, ek, secret));
    if (dk) *dk = secret;
    return ek;
}

/** A registration of `spentScript`, valid unless changed by the test */
struct Registration {
    CTxOut spent;
    CMutableTransaction tx;
    explicit Registration(const CScript& spentScript, const std::vector<unsigned char>& ek, bool strict)
    {
        spent = CTxOut(100 * COIN, spentScript);
        tx.vin.resize(1);
        tx.vin[0].prevout = COutPoint(uint256S("01"), 0);
        std::vector<unsigned char> signature(71, 0x30);
        signature.back() = SIGHASH_ALL;
        const std::vector<unsigned char> pubkey(33, 0x02);
        if (strict) tx.vin[0].scriptWitness.stack = {{0x01}, signature, pubkey, {0x51}};
        else tx.vin[0].scriptSig = CScript() << signature << pubkey;
        tx.vout.emplace_back(99 * COIN, spentScript);
        tx.vout.emplace_back(0, BuildNkemScript(ek));
    }
    bool Check(std::vector<unsigned char>* key = nullptr, DepinRecipient* owner = nullptr) const
    {
        DepinRecipient who;
        std::vector<unsigned char> ek;
        const bool ok = CheckNkemRegistration(CTransaction(tx), spent, who, ek);
        if (key) *key = ek;
        if (owner) *owner = who;
        return ok;
    }
};

} // namespace

/** Regtest, with the strict families active for the address codec and the solver */
struct DepinKemSetup : BasicTestingSetup {
    CStrictAuthScriptContext strict{true};
    DepinKemSetup() : BasicTestingSetup(CBaseChainParams::REGTEST) {}
};

BOOST_FIXTURE_TEST_SUITE(depinkem_tests, DepinKemSetup)

BOOST_AUTO_TEST_CASE(hkdf_sha512_vectors)
{
    // Computed with Python's hmac and hashlib
    unsigned char out[200];
    std::vector<unsigned char> ikm(22), salt(13), info(10);
    for (size_t i = 0; i < ikm.size(); ++i) ikm[i] = i;
    for (size_t i = 0; i < salt.size(); ++i) salt[i] = i;
    for (size_t i = 0; i < info.size(); ++i) info[i] = 0xf0 + i;
    BOOST_REQUIRE(HKDF_SHA512(ikm.data(), ikm.size(), salt.data(), salt.size(), info.data(), info.size(), out, 42));
    BOOST_CHECK_EQUAL(Hex(out, 42), "8a642d880d39665d7d6957b7c15a53e681476094a9fc9d07e4c45e56f9a9ddf6a13fc9944c6e251bc1b1");
    BOOST_REQUIRE(HKDF_SHA512(ikm.data(), ikm.size(), nullptr, 0, nullptr, 0, out, 42));
    BOOST_CHECK_EQUAL(Hex(out, 42), "d6245492409835a9d6e096b0c789a008522ba4d06d61c76d4f064de38cef4355ab39d5ae07a3ae221d41");
    const std::string text = "neurai", s = "salt", i = "info";
    BOOST_REQUIRE(HKDF_SHA512(reinterpret_cast<const unsigned char*>(text.data()), text.size(),
                              reinterpret_cast<const unsigned char*>(s.data()), s.size(),
                              reinterpret_cast<const unsigned char*>(i.data()), i.size(), out, 200));
    BOOST_CHECK_EQUAL(Hex(out, 200), "b706fcd2a2fa458443a7b4464b9c878fa4e2af5b50cdd2ca09dc7d16ad0b99a929f121689259c6fce1d3cc522b004940a61a01c6e0b2e4fb64ee8302c6e1fff7ecf442bbb929e79275a4279b53d44fba9dbfeff88f893b0b3d7d089b06834bb40ec47a31a90698a1669dac5a01d067ac6356c51a1caced5b441bb35b2113a274ddc98d8c07ac4d045c5bfc5a74765ed02b09b846bcd5fd682e9d6e79836715ba44ce19f0dd848f44a16f638b13c3bd56467b0140978fe5ea4361ce17da4f3e1629ab533180e576ac");
    BOOST_CHECK(!HKDF_SHA512(ikm.data(), ikm.size(), nullptr, 0, nullptr, 0, out, 0));
    std::vector<unsigned char> big(HKDF_SHA512_MAX_OUTPUT + 1);
    BOOST_CHECK(!HKDF_SHA512(ikm.data(), ikm.size(), nullptr, 0, nullptr, 0, big.data(), big.size()));
}

BOOST_AUTO_TEST_CASE(mlkem768_round_trip_and_public_key_check)
{
    BOOST_CHECK(mlkem768::SanityCheck());
    unsigned char seed[64];
    for (size_t i = 0; i < sizeof(seed); ++i) seed[i] = 0x40 + i;
    std::vector<unsigned char> ek, ek2, ct, ct2;
    SecureVector dk, dk2, sent, sent2, received;
    BOOST_REQUIRE(mlkem768::KeyPairFromSeed(seed, ek, dk));
    BOOST_REQUIRE(mlkem768::KeyPairFromSeed(seed, ek2, dk2));
    BOOST_CHECK(ek == ek2 && dk == dk2);
    BOOST_CHECK_EQUAL(ek.size(), 1184U);
    BOOST_CHECK_EQUAL(dk.size(), 2400U);
    BOOST_CHECK(mlkem768::CheckPublicKey(ek));

    // Fresh randomness: two encapsulations differ, both open
    BOOST_REQUIRE(mlkem768::Encapsulate(ek, ct, sent));
    BOOST_REQUIRE(mlkem768::Encapsulate(ek, ct2, sent2));
    BOOST_CHECK(ct != ct2 && sent != sent2);
    BOOST_REQUIRE(mlkem768::Decapsulate(dk, ct, received));
    BOOST_CHECK(received == sent);

    // Deterministic encapsulation for vectors
    const unsigned char m[32] = {7};
    BOOST_REQUIRE(mlkem768::EncapsulateDerand(ek, m, ct, sent));
    BOOST_REQUIRE(mlkem768::EncapsulateDerand(ek, m, ct2, sent2));
    BOOST_CHECK(ct == ct2 && sent == sent2);

    // Implicit rejection: a changed ciphertext gives another secret, not an error
    ct[5] ^= 1;
    BOOST_REQUIRE(mlkem768::Decapsulate(dk, ct, received));
    BOOST_CHECK(received != sent);

    // FIPS 203 7.2: a coefficient of t at or above q, the wrong size
    std::vector<unsigned char> bad = ek;
    bad[0] = 0xff;
    bad[1] |= 0x0f; // first coefficient = 4095
    BOOST_CHECK(!mlkem768::CheckPublicKey(bad));
    BOOST_CHECK(!mlkem768::Encapsulate(bad, ct, sent));
    bad = ek;
    bad[1150] = 0xff; // the last coefficient of t: (b1 >> 4) | (b2 << 4)
    bad[1151] = 0xff;
    BOOST_CHECK(!mlkem768::CheckPublicKey(bad));
    bad = ek;
    bad.pop_back();
    BOOST_CHECK(!mlkem768::CheckPublicKey(bad));
    // rho is not checked
    bad = ek;
    bad[1183] ^= 0xff;
    BOOST_CHECK(mlkem768::CheckPublicKey(bad));
}

BOOST_AUTO_TEST_CASE(receive_v1_matches_the_converter)
{
    const auto seed = Bytes(SEED);
    for (const auto& vector : RECEIVE_VECTORS) {
        DepinRecipient destination;
        BOOST_REQUIRE(DepinRecipient::FromId(Bytes(vector.destination), destination));
        BOOST_CHECK_EQUAL(HexStr(destination.Id()), vector.destination);
        SecureVector kemSeed;
        BOOST_REQUIRE(DepinReceiveKemSeed(seed.data(), seed.size(), Bytes(vector.network), destination, kemSeed));
        BOOST_CHECK_EQUAL(Hex(kemSeed.data(), kemSeed.size()), vector.kemSeed);
        std::vector<unsigned char> ek;
        SecureVector dk;
        BOOST_REQUIRE(DepinDeriveReceiveKeys(seed.data(), seed.size(), Bytes(vector.network), destination, ek, dk));
        BOOST_CHECK_EQUAL(DepinKemKeyIdHex(ek), vector.keyHash);
    }
    // Another network, destination or suite gives another key
    DepinRecipient destination;
    BOOST_REQUIRE(DepinRecipient::FromId(Bytes(RECEIVE_VECTORS[0].destination), destination));
    SecureVector a, b, c;
    BOOST_REQUIRE(DepinReceiveKemSeed(seed.data(), seed.size(), Bytes(TESTNET), destination, a));
    BOOST_REQUIRE(DepinReceiveKemSeed(seed.data(), seed.size(), Bytes(MAINNET), destination, b));
    BOOST_REQUIRE(DepinReceiveKemSeed(seed.data(), seed.size(), Bytes(TESTNET), destination, c, DEPIN_KEM_SUITE_ML_KEM_1024));
    BOOST_CHECK(a != b && a != c);
    BOOST_CHECK(!DepinReceiveKemSeed(seed.data(), seed.size(), Bytes(TESTNET), destination, c, 9));
}

BOOST_AUTO_TEST_CASE(nkem_script_exact_form)
{
    const auto ek = KeyFor(RECEIVE_VECTORS[0].destination);
    const CScript script = BuildNkemScript(ek);
    BOOST_CHECK_EQUAL(script.size(), DEPIN_NKEM_SCRIPT_SIZE);
    BOOST_CHECK_EQUAL(HexStr(script.begin(), script.begin() + 10), "6a4da6044e4b454d0102");
    std::vector<unsigned char> parsed;
    BOOST_CHECK(ParseNkemScript(script, parsed));
    BOOST_CHECK(parsed == ek);
    // Version, suite, magic, length and key
    for (size_t position : {4, 8, 9}) {
        CScript changed = script;
        changed[position] ^= 0x01;
        BOOST_CHECK(!ParseNkemScript(changed, parsed));
    }
    BOOST_CHECK(!ParseNkemScript(BuildNkemScript(ek, DEPIN_KEM_SUITE_ML_KEM_1024), parsed));
    std::vector<unsigned char> badKey = ek;
    badKey[0] = 0xff;
    badKey[1] = 0xff;
    BOOST_CHECK(!ParseNkemScript(BuildNkemScript(badKey), parsed));
    std::vector<unsigned char> shortKey(ek.begin(), ek.end() - 1);
    BOOST_CHECK(!ParseNkemScript(BuildNkemScript(shortKey), parsed));
}

BOOST_AUTO_TEST_CASE(nkem_registration_rules)
{
    const auto ek = KeyFor(RECEIVE_VECTORS[0].destination);
    const CScript legacy = GetScriptForDestination(CKeyID(uint160(Bytes(RECEIVE_VECTORS[0].destination.substr(2)))));
    const WitnessStrictAuthScript pq(STRICT_AUTHSCRIPT_WITNESS_V2_PQ, uint256S("11"));
    const WitnessStrictAuthScript ecdsa(STRICT_AUTHSCRIPT_WITNESS_V3_ECDSA, uint256S("22"));

    std::vector<unsigned char> key;
    DepinRecipient owner;
    BOOST_CHECK(Registration(legacy, ek, false).Check(&key, &owner));
    BOOST_CHECK(key == ek);
    BOOST_CHECK_EQUAL(HexStr(owner.Id()), RECEIVE_VECTORS[0].destination);
    BOOST_CHECK(Registration(GetScriptForDestination(pq), ek, true).Check(&key, &owner));
    BOOST_CHECK(owner.IsPQ());
    BOOST_CHECK(Registration(GetScriptForDestination(ecdsa), ek, true).Check(&key, &owner));
    BOOST_CHECK_EQUAL(int(owner.Type()), int(DepinRecipient::TYPE_STRICT_ECDSA));

    // A strict spend needs its witness, a Legacy one its scriptSig
    BOOST_CHECK(!Registration(GetScriptForDestination(pq), ek, false).Check());
    BOOST_CHECK(!Registration(legacy, ek, true).Check());

    // Signature hash types other than SIGHASH_ALL
    for (int type : {int(SIGHASH_NONE), int(SIGHASH_SINGLE), int(SIGHASH_ALL | SIGHASH_ANYONECANPAY)}) {
        Registration r(legacy, ek, false);
        std::vector<unsigned char> signature(71, 0x30);
        signature.back() = type;
        r.tx.vin[0].scriptSig = CScript() << signature << std::vector<unsigned char>(33, 0x02);
        BOOST_CHECK(!r.Check());
        Registration s(GetScriptForDestination(pq), ek, true);
        s.tx.vin[0].scriptWitness.stack[1] = signature;
        BOOST_CHECK(!s.Check());
    }
    { // extra data in the scriptSig
        Registration r(legacy, ek, false);
        r.tx.vin[0].scriptSig << OP_DROP;
        BOOST_CHECK(!r.Check());
    }
    { // two inputs
        Registration r(legacy, ek, false);
        r.tx.vin.push_back(r.tx.vin[0]);
        BOOST_CHECK(!r.Check());
    }
    { // a third output
        Registration r(legacy, ek, false);
        r.tx.vout.emplace_back(1 * COIN, legacy);
        BOOST_CHECK(!r.Check());
    }
    { // back to another address
        Registration r(legacy, ek, false);
        r.tx.vout[0].scriptPubKey = GetScriptForDestination(CKeyID(uint160(Bytes(std::string(40, '3')))));
        BOOST_CHECK(!r.Check());
    }
    { // a payment from another address
        Registration r(legacy, ek, false);
        r.spent.scriptPubKey = GetScriptForDestination(CKeyID(uint160(Bytes(std::string(40, '4')))));
        BOOST_CHECK(!r.Check());
    }
    { // value in the data output
        Registration r(legacy, ek, false);
        r.tx.vout[1].nValue = 1;
        BOOST_CHECK(!r.Check());
    }
    { // the outputs swapped
        Registration r(legacy, ek, false);
        std::swap(r.tx.vout[0], r.tx.vout[1]);
        BOOST_CHECK(!r.Check());
    }
    { // a P2SH or AuthScript v1 address
        BOOST_CHECK(!Registration(GetScriptForDestination(CScriptID(CScript() << OP_TRUE)), ek, false).Check());
        BOOST_CHECK(!Registration(GetScriptForDestination(WitnessV1AuthScript(uint256S("55"))), ek, true).Check());
    }
    { // a spent output with an asset after the destination
        Registration r(legacy, ek, false);
        r.spent.scriptPubKey << OP_XNA_ASSET << std::vector<unsigned char>(20, 0x72) << OP_DROP;
        r.tx.vout[0].scriptPubKey = r.spent.scriptPubKey;
        BOOST_CHECK(!r.Check());
    }
}

BOOST_AUTO_TEST_CASE(destination_ids_and_format3_refuses_pq)
{
    for (const auto& vector : RECEIVE_VECTORS) {
        DepinRecipient recipient;
        BOOST_REQUIRE(DepinRecipient::FromId(Bytes(vector.destination), recipient));
        DepinRecipient again;
        // The classic mode does not take PQ addresses; the PQ mode does
        BOOST_CHECK_EQUAL(DepinRecipient::FromAddress(recipient.Address(), again), !recipient.IsPQ());
        BOOST_CHECK(DepinRecipient::FromAddress(recipient.Address(), again, /*allowPQ=*/true));
        BOOST_CHECK(again == recipient);
    }
    DepinRecipient none;
    BOOST_CHECK(!DepinRecipient::FromId(Bytes("01"), none));
    BOOST_CHECK(!DepinRecipient::FromId(Bytes("02" + std::string(40, '0')), none));
    BOOST_CHECK(!DepinRecipient::FromId(Bytes("04" + std::string(64, '0')), none));
    BOOST_CHECK(!DepinRecipient::FromId(Bytes("00" + std::string(64, '0')), none));

    // A format 3 envelope with a recipient of type 2 does not decode
    CDataStream stream(SER_NETWORK, PROTOCOL_VERSION);
    CKey ephemeral;
    ephemeral.MakeNewKey(true);
    const CPubKey key = ephemeral.GetPubKey();
    stream << uint8_t(0) << DEPIN_ENVELOPE_FORMAT << key << uint256() << std::vector<unsigned char>(40, 1);
    WriteCompactSize(stream, 1);
    DepinRecipient pq;
    BOOST_REQUIRE(DepinRecipient::FromId(Bytes(RECEIVE_VECTORS[2].destination), pq));
    stream << pq << std::vector<unsigned char>(DEPIN_WRAPPED_KEY_SIZE, 2);
    CECIESEncryptedMessage envelope;
    std::string error;
    BOOST_CHECK(!DecodeDepinECIES(std::vector<unsigned char>(stream.begin(), stream.end()), 1024, 20, envelope, error));
    BOOST_CHECK(error.find("unsupported DePIN recipient type") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(format4_envelope)
{
    std::map<DepinRecipient, std::vector<unsigned char>> keys;
    std::map<DepinRecipient, SecureVector> secrets;
    for (size_t i = 0; i < 3; ++i) {
        DepinRecipient recipient;
        BOOST_REQUIRE(DepinRecipient::FromId(Bytes(RECEIVE_VECTORS[i].destination), recipient));
        keys[recipient] = KeyFor(RECEIVE_VECTORS[i].destination, &secrets[recipient]);
    }
    const auto network = Bytes(TESTNET);
    const uint256 context = DepinMessageContextV4(network, "&TEST/GENERAL", "tSender", 1700000000, 2);
    CDepinKemEnvelope envelope;
    std::string error;
    BOOST_REQUIRE(DepinKemEncrypt("hello, post-quantum world", keys, context, envelope, error));
    BOOST_CHECK_EQUAL(envelope.entries.size(), 3U);

    CDataStream stream(SER_NETWORK, PROTOCOL_VERSION);
    stream << envelope;
    const std::vector<unsigned char> wire(stream.begin(), stream.end());
    BOOST_CHECK(IsDepinKemEnvelope(wire));
    BOOST_CHECK_EQUAL(HexStr(wire.begin(), wire.begin() + 3), "000402");
    // 3 + 32 + 1 + 53 + 1 + (1 + 21 + 1088 + 60) + 2 * (1 + 33 + 1088 + 60)
    BOOST_CHECK_EQUAL(wire.size(), 3U + 32 + 1 + 53 + 1 + 1170 + 2 * 1182);
    BOOST_CHECK(wire.size() <= DepinKemWireLimit(1024, 3));
    CDepinKemEnvelope decoded;
    BOOST_REQUIRE(DecodeDepinKemEnvelope(wire, 1024, 20, decoded, error));

    for (const auto& key : keys) {
        std::string text;
        DepinOpenFailure failure;
        BOOST_CHECK(DepinKemOpen(decoded, key.first, key.second, secrets[key.first], context, text, error, &failure));
        BOOST_CHECK_EQUAL(text, "hello, post-quantum world");
        // Under another header it does not open
        const uint256 other = DepinMessageContextV4(network, "&TEST/OTHER", "tSender", 1700000000, 2);
        BOOST_CHECK(!DepinKemOpen(decoded, key.first, key.second, secrets[key.first], other, text, error, &failure));
        BOOST_CHECK(IsDepinEnvelopeForged(failure));
    }

    // Not a recipient: no error of authenticity
    DepinRecipient stranger;
    BOOST_REQUIRE(DepinRecipient::FromId(Bytes(RECEIVE_VECTORS[3].destination), stranger));
    SecureVector strangerSecret;
    const auto strangerKey = KeyFor(RECEIVE_VECTORS[3].destination, &strangerSecret);
    std::string text;
    DepinOpenFailure failure;
    BOOST_CHECK(!DepinKemOpen(decoded, stranger, strangerKey, strangerSecret, context, text, error, &failure));
    BOOST_CHECK(failure == DepinOpenFailure::NOT_RECIPIENT);

    // An entry moved to another recipient, or opened with another key, does not open
    const DepinRecipient first = keys.begin()->first;
    CDepinKemEnvelope moved = decoded;
    moved.entries[stranger] = moved.entries[first];
    BOOST_CHECK(!DepinKemOpen(moved, stranger, strangerKey, strangerSecret, context, text, error, &failure));
    BOOST_CHECK(IsDepinEnvelopeForged(failure));

    // Changed commitment, payload or wrap
    CDepinKemEnvelope changed = decoded;
    changed.commitment = uint256S("99");
    BOOST_CHECK(!DepinKemOpen(changed, first, keys[first], secrets[first], context, text, error, &failure));
    BOOST_CHECK(IsDepinEnvelopeForged(failure));
    changed = decoded;
    changed.encryptedPayload[20] ^= 1;
    BOOST_CHECK(!DepinKemOpen(changed, first, keys[first], secrets[first], context, text, error, &failure));
    BOOST_CHECK(failure == DepinOpenFailure::DECRYPT);
    changed = decoded;
    changed.entries[first].wrapped[20] ^= 1;
    BOOST_CHECK(!DepinKemOpen(changed, first, keys[first], secrets[first], context, text, error, &failure));
    BOOST_CHECK(failure == DepinOpenFailure::UNWRAP);
    changed = decoded;
    changed.entries[first].kemCiphertext[20] ^= 1;
    BOOST_CHECK(!DepinKemOpen(changed, first, keys[first], secrets[first], context, text, error, &failure));
    BOOST_CHECK(failure == DepinOpenFailure::UNWRAP);

    // Strict decoding
    auto mutate = [&](size_t position, unsigned char value) {
        std::vector<unsigned char> bytes = wire;
        bytes[position] = value;
        return bytes;
    };
    BOOST_CHECK(!DecodeDepinKemEnvelope(mutate(1, 3), 1024, 20, decoded, error));     // format
    BOOST_CHECK(!DecodeDepinKemEnvelope(mutate(2, 1), 1024, 20, decoded, error));     // suite 512
    BOOST_CHECK(!DecodeDepinKemEnvelope(mutate(2, 3), 1024, 20, decoded, error));     // suite 1024
    std::vector<unsigned char> trailing = wire;
    trailing.push_back(0);
    BOOST_CHECK(!DecodeDepinKemEnvelope(trailing, 1024, 20, decoded, error));
    BOOST_CHECK(!DecodeDepinKemEnvelope(wire, 1024, 2, decoded, error));              // too many recipients
    BOOST_CHECK(!DecodeDepinKemEnvelope(wire, 10, 20, decoded, error));               // text over the limit
    DepinRecipient required = stranger;
    BOOST_CHECK(!DecodeDepinKemEnvelope(wire, 1024, 20, decoded, error, &required));
    { // entries out of order
        CDataStream s(SER_NETWORK, PROTOCOL_VERSION);
        s << uint8_t(0) << DEPIN_ENVELOPE_FORMAT_PQ << DEPIN_KEM_SUITE << envelope.commitment << envelope.encryptedPayload;
        WriteCompactSize(s, 2);
        auto it = envelope.entries.rbegin();
        for (int n = 0; n < 2; ++n, ++it) {
            s << it->first.Id();
            s.write(reinterpret_cast<const char*>(it->second.kemCiphertext.data()), 1088);
            s.write(reinterpret_cast<const char*>(it->second.wrapped.data()), 60);
        }
        BOOST_CHECK(!DecodeDepinKemEnvelope(std::vector<unsigned char>(s.begin(), s.end()), 1024, 20, decoded, error));
        BOOST_CHECK(error.find("duplicate or unordered") != std::string::npos);
    }
    { // no recipient
        CDataStream s(SER_NETWORK, PROTOCOL_VERSION);
        s << uint8_t(0) << DEPIN_ENVELOPE_FORMAT_PQ << DEPIN_KEM_SUITE << envelope.commitment << envelope.encryptedPayload;
        WriteCompactSize(s, 0);
        BOOST_CHECK(!DecodeDepinKemEnvelope(std::vector<unsigned char>(s.begin(), s.end()), 1024, 20, decoded, error));
    }
    { // a dest_id of type 2 with 21 bytes
        CDataStream s(SER_NETWORK, PROTOCOL_VERSION);
        s << uint8_t(0) << DEPIN_ENVELOPE_FORMAT_PQ << DEPIN_KEM_SUITE << envelope.commitment << envelope.encryptedPayload;
        WriteCompactSize(s, 1);
        std::vector<unsigned char> id(21, 0);
        id[0] = 2;
        s << id;
        s.write(reinterpret_cast<const char*>(envelope.entries.begin()->second.kemCiphertext.data()), 1088);
        s.write(reinterpret_cast<const char*>(envelope.entries.begin()->second.wrapped.data()), 60);
        BOOST_CHECK(!DecodeDepinKemEnvelope(std::vector<unsigned char>(s.begin(), s.end()), 1024, 20, decoded, error));
    }

    // Worst case of the PQ limits: 50 recipients, 10,240 bytes of text
    BOOST_CHECK(4100 + DepinKemWireLimit(10240, 50) <= MAX_DEPIN_MESSAGE_WIRE_BYTES_PQ);
}

BOOST_AUTO_TEST_CASE(rpc7_transport_keys)
{
    std::vector<unsigned char> ek;
    SecureVector dk;
    ek = KeyFor(RECEIVE_VECTORS[2].destination, &dk);
    std::vector<unsigned char> ct;
    SecureVector ss, opened;
    BOOST_REQUIRE(mlkem768::Encapsulate(ek, ct, ss));
    BOOST_REQUIRE(mlkem768::Decapsulate(dk, ct, opened));
    const std::string network(64, 'a'), instance(64, 'b'), keyId = DepinKemKeyIdHex(ek);
    const uint256 outer = DepinRpcOuterHash("depinchallenge", network, "tpool", instance, keyId, ct);
    // Every bound field changes it
    BOOST_CHECK(outer != DepinRpcOuterHash("depinreceiveseq", network, "tpool", instance, keyId, ct));
    BOOST_CHECK(outer != DepinRpcOuterHash("depinchallenge", network, "tpoo1", instance, keyId, ct));
    BOOST_CHECK(outer != DepinRpcOuterHash("depinchallenge", network, "tpool", std::string(64, 'c'), keyId, ct));
    std::vector<unsigned char> otherCt = ct;
    otherCt[0] ^= 1;
    BOOST_CHECK(outer != DepinRpcOuterHash("depinchallenge", network, "tpool", instance, keyId, otherCt));

    const SecureVector request = DepinRpcTransportKey(ss, outer, false);
    const SecureVector response = DepinRpcTransportKey(opened, outer, true);
    BOOST_CHECK(request != response);
    BOOST_CHECK(DepinRpcTransportKey(opened, outer, false) == request);
    const std::vector<unsigned char> aad(outer.begin(), outer.end());
    std::vector<unsigned char> sealed;
    BOOST_REQUIRE(DepinSeal(request, "{\"protocol\":7}", aad, sealed));
    std::string text;
    BOOST_CHECK(DepinUnseal(DepinRpcTransportKey(opened, outer, false), sealed, aad, text));
    BOOST_CHECK_EQUAL(text, "{\"protocol\":7}");
    BOOST_CHECK(!DepinUnseal(response, sealed, aad, text));
    std::vector<unsigned char> otherAad = aad;
    otherAad[0] ^= 1;
    BOOST_CHECK(!DepinUnseal(request, sealed, otherAad, text));
    sealed.back() ^= 1;
    BOOST_CHECK(!DepinUnseal(request, sealed, aad, text));
}

BOOST_AUTO_TEST_SUITE_END()
