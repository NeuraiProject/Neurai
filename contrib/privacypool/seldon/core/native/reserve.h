// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
// Seldon v1 retains transparent funding only for deposits.
#ifndef NEURAI_SELDON_RESERVE_H
#define NEURAI_SELDON_RESERVE_H
#include "ipa_profile.h"
#include "status.h"
#include <chainparams.h>
#include <coins.h>
#include <crypto/common.h>
#include <crypto/sha256.h>
#include <util.h>
#include <utilstrencodings.h>
#include <array>
#include <vector>

extern "C" int32_t neurai_seldon_payout(const unsigned char*, size_t, const unsigned char*, size_t, uint8_t);

extern "C" int32_t neurai_seldon_profile(const unsigned char*, size_t);

namespace seldon {
using Bytes = std::vector<unsigned char>;
#ifdef ENABLE_SELDON_LAB
#define SELDON_NETWORK_LABEL "isolated testnet"
#else
#define SELDON_NETWORK_LABEL "network"
#endif

inline int ActivationHeight()
{
    const int height = GetParams().GetConsensus().nSeldonHeight;
    // Regtest -forkheight=0 starts with the first non-genesis block.
    return height == Consensus::NO_ACTIVATION_HEIGHT ? -1 : std::max(1, height);
}

struct Config {
#ifdef ENABLE_SELDON_LAB
    const std::string authKeys{gArgs.GetArg("-seldonprofile", "")};
    const char* ProfileDomain() const { return "Neurai/Seldon/testnet-lab/wire/v1"; }
#else
    const std::string authKeys{seldon_ipa::PUBLIC_PROFILE};
    const char* ProfileDomain() const { return "Neurai/Seldon/wire/v1"; }
#endif
    const char* Marker() const { return SELDON_MARKER; }
    const char* InputDomain() const { return "Neurai/Seldon/XNA/input/v1"; }
    static constexpr size_t maxRow = seldon_ipa::ROW[4], depositSize = seldon_ipa::ROW[1], withdrawalSize = seldon_ipa::ROW[3];
    const std::string& Keys() const { return authKeys; }
    bool valid() const { return authKeys.size() == 64 && IsHex(authKeys); }
};

inline const Config& Settings()
{
    static const Config config;
    return config;
}
inline bool Configured()
{
    return ActivationHeight() > 0;
}
inline bool Enabled(int height)
{
    return height > 0 && GetParams().GetConsensus().IsSeldonActive(height);
}

// The same transparent boundary applies in both directions. Match the entire
// script, without destination extraction (which also recognizes asset suffixes).
inline bool IsPoolScript(const CScript& script)
{
    return script.IsPayToScriptHash() ||
           (script.size() == 34 && script[1] == 32 &&
            (script[0] == OP_1 || script[0] == OP_2 || script[0] == OP_3));
}

// Use the candidate block height, not the current tip, for consensus checks.
inline bool IsActivePoolScript(const CScript& script, int height)
{
    if (!IsPoolScript(script)) return false;
    if (script.IsPayToScriptHash()) return true;
    const auto& consensus = GetParams().GetConsensus();
    return consensus.nSegwitEnabled && consensus.IsPQWitnessActive(height) &&
           (script[0] == OP_1 || consensus.IsStrictAuthScriptActive(height));
}

inline bool MatchesHash(const unsigned char* data, size_t size, const unsigned char* expected)
{
    std::array<unsigned char, 32> digest{};
    CSHA256().Write(data, size).Finalize(digest.data());
    return std::equal(digest.begin(), digest.end(), expected);
}

// Consensus for private spends and the wallet menu for deposits. The
// transparent deposit fee itself follows normal transaction accounting.
// Keep this set in sync with core/src/state.rs and the wallet RPC help.
inline bool FeeQuote(uint64_t fee)
{
    return fee == 10000000 || fee == 20000000 || fee == 40000000 ||
           fee == 80000000 || fee == 160000000;
}

// Only after Row() has validated the marker, shape and suffix.
inline uint64_t PoolFee(const CTransaction& tx)
{
    if (!IsSeldonSpend(tx)) return 0;
    const auto& script = tx.vout.front().scriptPubKey;
    return ReadLE64(script.data() + script.size() - 8);
}

// Empty row means ordinary transaction. Validate the public parts here too
// when reconstructing history from disk, including the actual funding point.
inline bool Row(const CTransaction& tx, Bytes& row)
{
    const std::string tag = Settings().Marker();
    row.clear();
    for (const auto& out : tx.vout) {
        const auto& script = out.scriptPubKey;
        if (script.empty() || script.front() != OP_RETURN) continue;
        auto cursor = script.begin() + 1;
        opcodetype op;
        Bytes data;
        if (!script.GetOp(cursor, op, data) || data.size() < tag.size()) continue;
        if (!std::equal(tag.begin(), tag.end(), data.begin())) {
#ifdef ENABLE_SELDON_LAB
            // Only the isolated lab ever issued these deposit envelopes.
            static constexpr char retired[][5] = {
                "C8P1", "C8P2", "C8C1", "C8N5", "C8CI", "C8DK", "C8N4", "C8R3", "C8B2"
            };
            for (const auto& marker : retired) {
                if (std::equal(data.begin(), data.begin() + 4, marker)) return false;
            }
#endif
            continue;
        }
        if (&out != &tx.vout.front() || tx.IsCoinBase() ||
            op != OP_PUSHDATA2 || cursor != script.end() || data.size() < 4 + 9 ||
            data.size() > 4 + Config::maxRow + 8) return false;
        row.assign(data.begin() + tag.size(), data.end());
    }
    if (row.empty()) return !IsSeldonSpend(tx);
    if (tx.HasRefInputs() || tx.nLockTime != 0) return false;
    if (row.front() == 1) {
        // Deposits spend a real coin. Its ordinary script rules validate the witness.
        if (tx.nVersion != 2 || tx.vin.size() != 1 || tx.vin[0].nSequence != CTxIn::SEQUENCE_FINAL)
            return false;
    } else {
        if (!IsSeldonSpend(tx) || tx.HasWitness() || tx.vout[0].nValue != 0 ||
            row.front() < 2 || row.front() > 5 || row.size() != seldon_ipa::ROW[row.front()] + 8 ||
            !FeeQuote(PoolFee(tx))) return false;
        row.resize(row.size() - 8);
    }
    const uint64_t value = ReadLE64(row.data() + 1);
    switch (row.front()) {
    case 1: {
        // In native mode the amount leaves the UTXO set through the
        // unspendable marker. It is an output for ordinary fee accounting.
        if (row.size() != Config::depositSize || tx.vin.size() != 1 || tx.vout.size() != 1U) return false;
        const auto& deposit = tx.vout.back();
        if (deposit.nValue <= 0 ||
            value != static_cast<uint64_t>(deposit.nValue)) return false;
        const auto& point = tx.vin[0].prevout;
        std::array<unsigned char, 36> prevout{};
        std::copy(point.hash.begin(), point.hash.end(), prevout.begin());
        WriteLE32(prevout.data() + 32, point.n);
        return MatchesHash(prevout.data(), prevout.size(), row.data() + 9);
    }
    case 3: {
        if (row.size() != Config::withdrawalSize || tx.vout.size() != 2) return false;
        const auto& pay = tx.vout[1];
        if (!IsPoolScript(pay.scriptPubKey) ||
            pay.nValue <= 0 || value != static_cast<uint64_t>(pay.nValue)) return false;
        return MatchesHash(pay.scriptPubKey.data(), pay.scriptPubKey.size(), row.data() + 73);
    }
    case 2:
    case 4:
    case 5:
        return value == 0 && tx.vout.size() == 1;
    default:
        return false;
    }
}

// Never read a binding from the carrier. Row() fixes the version, input
// count and all transparent outputs (including the exact payout script hash).
// Append the independently derived input context to the internal FFI row only.
inline bool BindInput(const CTransaction& tx, const CCoinsViewCache* view, Bytes& row)
{
    if (!view || row.empty()) return false;
    static const auto pool = [] {
        const auto bytes = ParseHex(Settings().Keys());
        std::array<unsigned char, 32> id{};
        CSHA256().Write(bytes.data(), bytes.size()).Finalize(id.data());
        return id;
    }();
    const auto& consensus = GetParams().GetConsensus();
    if (IsSeldonSpend(tx)) {
        static constexpr char spend[] = "Neurai/Seldon/XNA/spend/v1";
        unsigned char fields[13], fee[8], digest[32];
        WriteLE32(fields, ActivationHeight());
        WriteLE32(fields + 4, tx.nVersion);
        fields[8] = SELDON_SPEND_FLAG;
        WriteLE32(fields + 9, tx.nLockTime);
        WriteLE64(fee, PoolFee(tx));
        CSHA256().Write(reinterpret_cast<const unsigned char*>(spend), sizeof(spend) - 1)
            .Write(consensus.hashGenesisBlock.begin(), 32).Write(fields, 4)
            .Write(pool.data(), pool.size()).Write(fields + 4, 9).Write(fee, 8).Finalize(digest);
        row.insert(row.end(), fee, fee + 8);
        row.insert(row.end(), digest, digest + 24);
        return true;
    }
    if (tx.vin.size() != 1) return false;
    const auto& input = tx.vin.front();
    const auto& coin = view->AccessCoin(input.prevout);
    if (coin.IsSpent() || !MoneyRange(coin.out.nValue) || !IsPoolScript(coin.out.scriptPubKey)) return false;
    static const std::string domain = Settings().InputDomain();
    CSHA256 hash;
    hash.Write(reinterpret_cast<const unsigned char*>(domain.data()), domain.size());
    hash.Write(consensus.hashGenesisBlock.begin(), 32);
    unsigned char buf[8];
    const auto word = [&](uint32_t n) { WriteLE32(buf, n); hash.Write(buf, 4); };
    word(ActivationHeight());
    hash.Write(pool.data(), pool.size());
    word(tx.nVersion);
    hash.Write(input.prevout.hash.begin(), 32);
    word(input.prevout.n);
    word(input.nSequence);
    WriteLE64(buf, coin.out.nValue);
    hash.Write(buf, 8);
    hash.Write(coin.out.scriptPubKey.data(), coin.out.scriptPubKey.size());
    word(tx.nLockTime);
    const auto end = row.size();
    row.resize(end + 32);
    hash.Finalize(row.data() + end);
    return true;
}

inline Result CheckReserve(const CTransaction& tx, const CCoinsViewCache& inputs, int height, CAmount& valueIn)
{
    if (!Enabled(height)) return IsSeldonSpend(tx) ? Result::Invalid : Result::Valid;
    Bytes row;
    if (!Settings().valid()) return Result::LocalError;
    if (!Row(tx, row)) return Result::Invalid;
    if (row.empty()) return Result::Valid;
    if (row.front() == 1) {
        const auto& coin = inputs.AccessCoin(tx.vin[0].prevout);
        if (coin.IsSpent() || coin.nHeight >= static_cast<unsigned int>(height) ||
            !IsActivePoolScript(coin.out.scriptPubKey, height)) return Result::Invalid;
        return Result::Valid;
    }
    // Account for exactly one pool fee. Full parent-state verification
    // remains mandatory in CheckPending and CheckBlock before publication.
    if (valueIn != 0) return Result::Invalid;
    valueIn = static_cast<CAmount>(PoolFee(tx));
    if (row.front() != 3) return Result::Valid;
    if (!IsActivePoolScript(tx.vout[1].scriptPubKey, height)) return Result::Invalid;
    const auto& keys = Settings().Keys();
    const CAmount released = tx.vout[1].nValue;
    if (!MoneyRange(released) || valueIn > MAX_MONEY - released || !BindInput(tx, &inputs, row))
        return Result::Invalid;
    const auto verified = ProofResult(neurai_seldon_payout(
        reinterpret_cast<const unsigned char*>(keys.data()), keys.size(), row.data(), row.size(), true));
    if (verified != Result::Valid) return verified;
    valueIn += released;
    return Result::Valid;
}
} // namespace seldon
#endif
