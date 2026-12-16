// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
// Included once from wallet.cpp in the isolated daemon.
#ifndef NEURAI_C8C_WALLET_HISTORY_IMPL_H
#define NEURAI_C8C_WALLET_HISTORY_IMPL_H
#include "../../core/native/ipa_profile.h"
#include "wallet_history.h"
#include "wallet_record.h"
#include "wallet_layout.h"
#include <chainparams.h>
#include <crypto/common.h>
#include <util.h>
#include <wallet/wallet.h>
#include <algorithm>
#include <array>
#include <iterator>
#include <stdexcept>
#include <mutex>

namespace c8c {
namespace {
constexpr size_t SCRIPT_BYTES = c8ipa::ROW[1] + 8;

const std::string& RecordReader()
{
    static const std::string mode = gArgs.GetArg("-c8cwalletrecord", "standard");
    return mode;
}

// Only the no-witness, final, single-output deposit shape can use the
// metadata shortcuts. All other transactions retain ordinary ownership.
bool Eligible(const CTransaction& tx)
{
    if (tx.nVersion != 2 || tx.nLockTime != 0 || tx.vin.size() != 1 || tx.vout.size() != 1 ||
        tx.IsCoinBase() || tx.HasRefInputs() || tx.HasWitness() ||
        tx.vin[0].nSequence != CTxIn::SEQUENCE_FINAL) return false;
    const auto& out = tx.vout[0];
    const auto& script = out.scriptPubKey;
    const auto& marker = c8ipa::DEPOSIT;
    return out.nValue > 0 && MoneyRange(out.nValue) &&
           script.size() == SCRIPT_BYTES && script[0] == OP_RETURN && script[1] == OP_PUSHDATA2 &&
           ReadLE16(script.data() + 2) == script.size() - 4 &&
           std::equal(std::begin(marker), std::end(marker), script.data() + 4) &&
           ReadLE64(script.data() + 9) == static_cast<uint64_t>(out.nValue);
}
} // namespace

struct HistoryRef::Deposit {
    const std::weak_ptr<CWalletDBWrapper> database;
    const uint256 id;
    const COutPoint funding;
    std::array<unsigned char, 32> prefix;
    std::once_flag once;
    CTransactionRef pinned;

    Deposit(const std::shared_ptr<CWalletDBWrapper>& db, const CTransaction& tx)
        : database(db), id(tx.GetHash()), funding(tx.vin[0].prevout)
    {
        std::copy_n(tx.vout[0].scriptPubKey.begin(), prefix.size(), prefix.begin());
    }
};

bool HistoryRef::PrepareDeferred(const std::shared_ptr<CWalletDBWrapper>& database)
{
    if (!full || !Eligible(*full) || !IsolatedWallet() || !database || database->GetName().empty()) return false;
    deposit = std::make_shared<Deposit>(database, *full);
    full.reset();
    return true;
}

void HistoryRef::Defer(const std::shared_ptr<CWalletDBWrapper>& database)
{
    PrepareDeferred(database);
}

bool HistoryRef::MayMatch(const std::set<CScript>& watched) const
{
    if (watched.empty()) return false;
    // CScript orders by length and then bytes. The zero-padded lower
    // bound finds the first possible match for this fixed-length prefix.
    // Reuse a single search key per thread. No wallet data fills the tail.
    static thread_local CScript first;
    first.resize(SCRIPT_BYTES);
    const auto& prefix = deposit->prefix;
    std::copy(prefix.begin(), prefix.end(), first.begin());
    const auto it = watched.lower_bound(first);
    return it != watched.end() && it->size() == SCRIPT_BYTES &&
           std::equal(prefix.begin(), prefix.end(), it->begin());
}

const COutPoint& HistoryRef::Funding() const { return deposit->funding; }
const uint256& HistoryRef::Hash() const { return deposit ? deposit->id : full->GetHash(); }

CTransactionRef HistoryRef::Read() const
{
    if (!deposit) return full;
    const auto db = deposit->database.lock();
    if (!db) throw std::runtime_error(C8_IPA_MARKER " wallet database closed");
    const auto key = std::make_pair(std::string("tx"), deposit->id);
    CWalletTx saved;
    bool fallback = false;
    bool success;
#ifdef ENABLE_C8P1_SQLITE
    if (db->sqlite) {
        sql::Batch batch(*db->sqlite, false);
        success = batch.Read(key, saved);
    } else
#endif
    {
        WalletRecordReader reader(*db);
        if (RecordReader() == "buffer") {
            success = reader.ReadBuffered(key, saved, fallback);
        } else if (RecordReader() == "view") {
            success = reader.ReadView(key, saved);
        } else {
            success = reader.Read(key, saved);
        }
    }
    // Read the original record, including metadata, through the ordinary
    // deserializer. The txid commits to all bytes for this non-witness shape.
    if (!success || saved.GetHash() != deposit->id || !Eligible(*saved.tx) ||
        saved.tx->vin[0].prevout != deposit->funding) {
        throw std::runtime_error(C8_IPA_MARKER " wallet history unavailable or inconsistent");
    }
    return saved.tx.full;
}

// Match EncodeHexTx on the checked, non-witness deposit. Size the output
// once so the hot loop has no push_back or capacity checks.
std::string EncodeHistoryHex(const CTransaction& tx, int flags)
{
    CDataStream bytes(SER_NETWORK, PROTOCOL_VERSION | flags);
    bytes.reserve(SCRIPT_BYTES + 256);
    bytes << tx;
    static constexpr char digits[] = "0123456789abcdef";
    std::string hex(2 * bytes.size(), '\0');
    size_t i = 0;
    for (unsigned char byte : bytes) {
        hex[i++] = digits[byte >> 4];
        hex[i++] = digits[byte & 15];
    }
    return hex;
}

const CTransactionRef& HistoryRef::Pin() const
{
    if (!deposit) return full;
    std::call_once(deposit->once, [&] {
        deposit->pinned = Read();
    });
    return deposit->pinned;
}

void RescanRows::push_back(const CWalletTx& row)
{
    if (!row.hashUnset() && row.nIndex >= 0 && Eligible(*row.tx) && IsolatedWallet()) {
        deposits.push_back({row.GetHash(), row.mapValue, row.vOrderForm, row.nTimeReceived, row.nTimeSmart,
                            row.fFromMe, row.strFromAccount, row.nOrderPos});
    } else {
        full.push_back(row);
    }
}

} // namespace c8c

bool CWallet::UnwatchedDeposit(const c8c::HistoryRef& ref) const
{
    if (!ref.Deferred()) return false;
    {
        LOCK(cs_KeyStore);
        if (!ref.MayMatch(setWatchOnly)) return true;
    }
    // A prefix hit always needs the ordinary full watch-only check.
    return !HaveWatchOnly(ref.Read()->vout[0].scriptPubKey);
}
#endif
