//
// Created by ROSHii on 2019-06-01.
//

#include "base58.h"
#include "data/bip39_vectors.json.h"
#include "key.h"
#include "util.h"
#include "utilstrencodings.h"
#include "test/test_neurai.h"
#include "wallet/bip39.h"
#include "wallet/unicode_nfkd.h"
#include "wallet/wallet.h"
#include "wallet/walletdb.h"

#include <boost/locale/utf.hpp>
#include <boost/test/unit_test.hpp>

#include <univalue.h>

// In script_tests.cpp
extern UniValue read_json(const std::string& jsondata);

BOOST_FIXTURE_TEST_SUITE(bip39_tests, BasicTestingSetup)

// https://github.com/trezor/python-mnemonic/blob/b502451a33a440783926e04428115e0bed87d01f/vectors.json
BOOST_AUTO_TEST_CASE(recovery_word_spelling)
{
    BOOST_CHECK(CMnemonic::NormalizeWords("  Ábaco  acción   élève ") == "a\u0301baco accio\u0301n e\u0301le\u0300ve");
    BOOST_CHECK(CMnemonic::NormalizeWords("が\u3000ぽ") == "か\u3099 ほ\u309a");
    BOOST_CHECK(CMnemonic::NormalizeWords("각 가") == "\u1100\u1161\u11a8 \u1100\u1161");
    BOOST_CHECK(CMnemonic::NormalizeWords("\xff").empty());
    for (int lang = 0; lang < NUM_LANGUAGES_BIP39_SUPPORTED; ++lang) {
        const auto words = CMnemonic::FromData(SecureVector(32, 0), 32, lang);
        BOOST_CHECK(CMnemonic::NormalizeWords(words) == words);
    }
}

// Every character, against the unicodedata module of Python (Unicode 16):
//   h = hashlib.sha256()
//   for c in range(1, 0x110000):
//       if not 0xd800 <= c < 0xe000: h.update(unicodedata.normalize('NFKD', chr(c)).encode() + b'\n')
BOOST_AUTO_TEST_CASE(nfkd_of_every_character)
{
    CSHA256 hasher;
    for (uint32_t c = 1; c < 0x110000; ++c) {
        if (c >= 0xd800 && c < 0xe000) continue;
        SecureString text, normalized;
        boost::locale::utf::utf_traits<char>::encode(c, std::back_inserter(text));
        BOOST_REQUIRE(NormalizeNFKD(text, normalized));
        normalized += '\n';
        hasher.Write(reinterpret_cast<const unsigned char*>(normalized.data()), normalized.size());
    }
    unsigned char hash[CSHA256::OUTPUT_SIZE];
    hasher.Finalize(hash);
    BOOST_CHECK_EQUAL(HexStr(hash, hash + sizeof(hash)), "759c12617d46fea0257a9bc789ba01502bb741eaf5279102ce04d0fbf68e494d");
}

BOOST_AUTO_TEST_CASE(nfkd_texts)
{
    const auto nfkd = [](const char* text) {
        SecureString result;
        BOOST_CHECK(NormalizeNFKD(text, result));
        return result;
    };
    BOOST_CHECK(nfkd("") == "");
    BOOST_CHECK(nfkd("  Mi Frase 1  ") == "  Mi Frase 1  "); // spaces and capitals are significant
    BOOST_CHECK(nfkd("contrase\u00f1a") == "contrasen\u0303a");
    BOOST_CHECK(nfkd("contrasen\u0303a") == "contrasen\u0303a");
    BOOST_CHECK(nfkd("Cami\u00f3n 1\u00ba") == "Camio\u0301n 1o");
    BOOST_CHECK(nfkd("\uac01\uac00") == "\u1100\u1161\u11a8\u1100\u1161");
    // Marks of different classes are sorted (dot below, 220, before acute, 230); those of the same class keep their order.
    BOOST_CHECK(nfkd("a\u0301\u0323") == "a\u0323\u0301");
    BOOST_CHECK(nfkd("\u00e1\u0323") == "a\u0323\u0301");
    BOOST_CHECK(nfkd("a\u0301\u0308\u0323x\u0308\u0301") == "a\u0323\u0301\u0308x\u0308\u0301");
    BOOST_CHECK(nfkd("\u0301\u0323") == "\u0323\u0301"); // no base character

    for (const char* invalid : {"\xff", "contrase\xf1" "a", "a\xc3", "\xc0\x80", "\xed\xa0\x80", "\xf4\x90\x80\x80"}) {
        SecureString result = "previous";
        BOOST_CHECK(!NormalizeNFKD(invalid, result));
        BOOST_CHECK(result.empty());
    }
}

BOOST_AUTO_TEST_CASE(mnemonic_passphrase_normalization)
{
    const SecureString WORDS = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    // PBKDF2 of Python's hashlib over the NFKD form, and over the bytes of the composed form
    const std::string STANDARD = "6fd0ba74b72e066d3419ca13b6118786c49b5fe11f65370b12b0e572c598ab94b6c5be1acd6689b7ce3a13e60c18f02f058cd645296a739e92e806fb68741d02";
    const std::string LEGACY = "7b3199d04b257b10f42c60f7854c73ec765366e9291d1f47083cee814b5d08c03d8a39589a75ef7b0e87cf0edd6d7a7ccc0dff362446ae3b526d3b43a645f5c2";
    const auto check = [&](const char* passphrase, bool legacy, const char* stored, const std::string& expected) {
        CHDChain chain(nullptr);
        SecureVector seed;
        BOOST_REQUIRE(chain.SetMnemonic(WORDS, passphrase, seed, legacy));
        BOOST_CHECK_EQUAL(HexStr(seed), expected);
        BOOST_CHECK(SecureString(chain.vchMnemonicPassphrase.begin(), chain.vchMnemonicPassphrase.end()) == stored);
        BOOST_CHECK_EQUAL(LegacyPassphraseWarning(chain.vchMnemonicPassphrase).empty(), expected == STANDARD);
        // The stored texts always give back the stored seed (SQLite wallets check it).
        SecureVector again;
        CMnemonic::ToSeed(SecureString(chain.vchMnemonic.begin(), chain.vchMnemonic.end()),
                          SecureString(chain.vchMnemonicPassphrase.begin(), chain.vchMnemonicPassphrase.end()), again);
        BOOST_CHECK(again == seed);
    };
    const char* COMPOSED = "contrase\u00f1a";
    const char* DECOMPOSED = "contrasen\u0303a";
    check(COMPOSED, false, DECOMPOSED, STANDARD);
    check(DECOMPOSED, false, DECOMPOSED, STANDARD);
    check(DECOMPOSED, true, DECOMPOSED, STANDARD);
    check(COMPOSED, true, COMPOSED, LEGACY);

    // Without special characters both modes agree.
    SecureVector standard, legacy;
    BOOST_REQUIRE(CHDChain(nullptr).SetMnemonic(WORDS, " Test 0 ", standard));
    BOOST_REQUIRE(CHDChain(nullptr).SetMnemonic(WORDS, " Test 0 ", legacy, true));
    BOOST_CHECK(standard == legacy);

    // Bytes that are not UTF-8, such as "\u00f1" from an old Windows console, only restore old wallets.
    SecureVector seed;
    BOOST_CHECK_THROW(CHDChain(nullptr).SetMnemonic(WORDS, "contrase\xf1" "a", seed), std::invalid_argument);
    CHDChain old(nullptr);
    BOOST_CHECK(old.SetMnemonic(WORDS, "contrase\xf1" "a", seed, true));
    BOOST_CHECK(!LegacyPassphraseWarning(old.vchMnemonicPassphrase).empty());
    BOOST_CHECK(LegacyPassphraseWarning({}).empty());
}

BOOST_AUTO_TEST_CASE(bip39_vectors)
{
    UniValue tests = read_json(std::string(json_tests::bip39_vectors, json_tests::bip39_vectors + sizeof(json_tests::bip39_vectors)));

    for (unsigned int i = 0; i < tests.size(); i++) {
        // printf("%d\n", i);
        UniValue test = tests[i];
        std::string strTest = test.write();
        if (test.size() < 4) // Allow for extra stuff (useful for comments)
        {
            BOOST_ERROR("Bad test: " << strTest);
            continue;
        }

        std::vector<uint8_t> vData = ParseHex(test[0].get_str());
        SecureVector data(vData.begin(), vData.end());

        SecureString m = CMnemonic::FromData(data, data.size());
        std::string strMnemonic = test[1].get_str();
        SecureString mnemonic(strMnemonic.begin(), strMnemonic.end());

        // printf("%s\n%s\n", m.c_str(), mnemonic.c_str());
        BOOST_CHECK(m == mnemonic);
        BOOST_CHECK(CMnemonic::Check(mnemonic));

        SecureVector seed;
        SecureString passphrase("TREZOR");
        CMnemonic::ToSeed(mnemonic, passphrase, seed);
        // printf("seed: %s\n", HexStr(seed).c_str());
        BOOST_CHECK(HexStr(seed) == test[2].get_str());

        CExtKey key;
        CExtPubKey pubkey;

        key.SetSeed(&seed[0], 64);
        pubkey = key.Neuter();

        CNeuraiExtKey b58key;
        b58key.SetKey(key);
        // printf("CNeuraiExtKey: %s\n", b58key.ToString().c_str());
        BOOST_CHECK(b58key.ToString() == test[3].get_str());
    }
}

BOOST_AUTO_TEST_SUITE_END()