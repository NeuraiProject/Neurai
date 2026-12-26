// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
// Included by rpc/privacypool.cpp. These operations need no spending wallet.
#ifndef NEURAI_SELDON_AUDIT_RPC_H
#define NEURAI_SELDON_AUDIT_RPC_H
#include "disclosure.h"
#include <core_io.h>
#include <init.h>
#include <mutex>
#include <chrono>

namespace seldon_audit {
using Clock = std::chrono::steady_clock;
struct Reader {
    SecureVector key;
    std::string address;
    Clock::time_point expires;
    bool Full() const { return key.front() == 2; }
};

static std::mutex guard;
// Construct after the secure allocator and destroy first, even if RPC
// shutdown is skipped. SecureVector releases memory through that allocator.
static std::map<std::string, Reader>& Readers()
{
    LockedPoolManager::Instance();
    static std::map<std::string, Reader> sessions;
    return sessions;
}

static void Clear()
{
    std::lock_guard<std::mutex> lock(guard);
    Readers().clear();
}

static void Expire()
{
    for (auto it = Readers().begin(); it != Readers().end();) {
        if (it->second.expires <= Clock::now()) it = Readers().erase(it);
        else ++it;
    }
}

static bool Active(const std::string& handle)
{
    std::lock_guard<std::mutex> lock(guard);
    Expire();
    return Readers().count(handle) != 0;
}

static UniValue Import(const JSONRPCRequest& request)
{
    const auto& p = request.params;
    if (request.fHelp || p.size() < 1 || p.size() > 2)
        throw std::runtime_error(
            "importprivateviewkey key ( expectedaddress )\n"
            "Import an incoming or audit key into a temporary read-only session on a test network.\n"
            "Compare the returned account address independently or supply the expected address.\n"
            "Returns handle, address, access and lifetime in seconds. Use a confidential local RPC channel.\n");
    Scope();
    const auto& encoded = p[0].get_str();
    const bool full = encoded.compare(0, 8, "xsaudit1") == 0;
    const size_t prefix = full ? 8 : 7;
    const UniValue invalid = JSONRPCError(RPC_INVALID_PARAMETER, "Invalid Seldon read key or network scope");
    if ((!full && encoded.compare(0, prefix, "xsview1") != 0) ||
        encoded.size() != prefix + (full ? 410 : 346)) throw invalid;
    SecureVector key((encoded.size() - prefix) / 2);
    for (size_t i = 0; i < key.size(); ++i) {
        const int hi = HexDigit(encoded[prefix + 2*i]), lo = HexDigit(encoded[prefix + 2*i + 1]);
        if (hi < 0 || lo < 0) throw invalid;
        key[i] = (hi << 4) | lo;
    }
    const auto dest = Call(ADDRESS, key);
    if (key.front() != (full ? 2 : 1) || dest.size() != ADDRESS_BYTES) throw invalid;
    const std::string address(dest.begin(), dest.end());
    if (p.size() == 2 && p[1].get_str() != address)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Read key does not match the expected Seldon address");
    const auto handle = GetRandHash().GetHex();
    {
        std::lock_guard<std::mutex> lock(guard);
        Expire();
        if (Readers().size() >= 16) throw JSONRPCError(RPC_MISC_ERROR, "Too many Seldon read sessions");
        Readers().emplace(handle, Reader{std::move(key), address, Clock::now() + std::chrono::minutes(15)});
    }
    UniValue out(UniValue::VOBJ);
    out.pushKV("handle", handle);
    out.pushKV("address", address);
    out.pushKV("access", full ? "audit" : "incoming");
    out.pushKV("expires_in", 900);
    return out;
}

static UniValue Forget(const JSONRPCRequest& request)
{
    if (request.fHelp || request.params.size() != 1)
        throw std::runtime_error("forgetprivateviewkey handle\nRemove a read session. Copies of the exported key remain usable.\n");
    std::lock_guard<std::mutex> lock(guard);
    Expire();
    return bool(Readers().erase(request.params[0].get_str()));
}

static UniValue Verify(const JSONRPCRequest& request)
{
    const auto& p = request.params;
    if (request.fHelp || p.size() != 5)
        throw std::runtime_error(
            "verifyprivatepaymentproof txid height destination amount proof\n"
            "Verify a confirmed Seldon private output and its encrypted delivery on the active test chain.\n"
            "Amount is in integer base units. This does not identify a payer or prove the origin of funds.\n");
    uint256 blockhash;
    const int height = Height(p[1]);
    const auto row = Payment(p[0], height, blockhash);
    const auto& addr = p[2].get_str();
    const auto& proof = p[4].get_str();
    int64_t amount;
    if (addr.size() != ADDRESS_BYTES || proof.size() != 64 || !IsHex(proof) ||
        (!p[3].isStr() && !p[3].isNum()) ||
        !ParseInt64(p[3].isNum() ? p[3].getValStr() : p[3].get_str(), &amount) || amount <= 0 || !MoneyRange(amount))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid Seldon proof, destination or amount");
    SecureVector input(addr.begin(), addr.end());
    const auto coins = ParseHex(proof);
    input.insert(input.end(), coins.begin(), coins.end());
    const auto clear = Call(VERIFY, input, row);
    UniValue out(UniValue::VOBJ);
    out.pushKV("valid", UniValue(clear.size() == 8 && ReadLE64(clear.data()) == uint64_t(amount)));
    out.pushKV("blockhash", blockhash.GetHex());
    out.pushKV("height", height);
    out.pushKV("output", 0);
    return out;
}

struct Receipt {
    uint256 txid;
    uint64_t amount;
    int slot;
};

// A range report still starts the matching pass at activation. Otherwise
// spending a note received before the requested period would be lost.
struct Report {
    std::map<uint256, Receipt> unspent;
    uint64_t balance{0}, opening{0};
    __uint128_t credited{0}, debited{0};
    size_t incomplete{0};
    UniValue events{UniValue::VARR};

    void Apply(const Reader& reader, const CTransaction& tx, int height, bool include)
    {
        seldon::Bytes row;
        if (!seldon::Row(tx, row))
            throw JSONRPCError(RPC_DATABASE_ERROR, "Cannot decode Seldon transaction");
        if (row.empty()) return;
        const auto fields = Call(INSPECT, reader.key, row);
        if (fields.empty() || fields[0] > 2)
            throw JSONRPCError(RPC_DATABASE_ERROR, "Cannot inspect Seldon transaction");
        const size_t offset = 1 + 41 * fields[0];
        const bool sent = fields.size() == offset + PAYMENT_BYTES;
        if (!sent && fields.size() != offset)
            throw JSONRPCError(RPC_INTERNAL_ERROR, "Bad Seldon inspection result");
        const auto id = tx.GetHash();
        UniValue inputs(UniValue::VARR), outputs(UniValue::VARR);
        uint64_t debit = 0, credit = 0, change = 0;
        const size_t count = row[0] == 1 ? 0 : row[0] == 5 ? 2 : 1;
        if (reader.Full()) {
            for (size_t i = 0; i < count; ++i) {
                // SLD1 public header: tag, amount, root, one or two nullifiers.
                uint256 nf;
                std::copy_n(row.begin() + 41 + 32*i, 32, nf.begin());
                auto match = unspent.find(nf);
                if (match == unspent.end()) continue;
                const auto& note = match->second;
                UniValue source(UniValue::VOBJ);
                source.pushKV("txid", note.txid.GetHex());
                source.pushKV("slot", note.slot);
                source.pushKV("amount", std::to_string(note.amount));
                inputs.push_back(source);
                debit += note.amount;
                unspent.erase(match);
            }
        }
        for (size_t i = 0; i < fields[0]; ++i) {
            const auto* data = fields.data() + 1 + 41*i;
            const uint64_t amount = ReadLE64(data + 1);
            if (reader.Full()) {
                uint256 nf;
                std::copy_n(data + 9, 32, nf.begin());
                if (unspent.size() >= 150000 || !unspent.emplace(nf, Receipt{id, amount, data[0]}).second)
                    throw JSONRPCError(RPC_MISC_ERROR, "Seldon audit note limit or duplicate receipt");
            }
            UniValue note(UniValue::VOBJ);
            note.pushKV("slot", int(data[0]));
            note.pushKV("amount", std::to_string(amount));
            outputs.push_back(note);
            credit += amount;
            if (data[0] == 1) change = amount;
        }
        if (!debit && !credit) return;
        if (reader.Full()) {
            if (balance < debit || credit > uint64_t(MAX_MONEY) - (balance - debit))
                throw JSONRPCError(RPC_DATABASE_ERROR, "Inconsistent Seldon account balance");
            balance = balance - debit + credit;
        }
        if (!include) return;
        if (events.size() >= 1000)
            throw JSONRPCError(RPC_MISC_ERROR, "Over 1000 Seldon events, request a narrower report interval");
        credited += credit;
        debited += debit;
        UniValue entry(UniValue::VOBJ);
        entry.pushKV("txid", id.GetHex());
        entry.pushKV("height", height);
        entry.pushKV("action", int(row[0]));
        entry.pushKV("receipts", outputs);
        if (debit) {
            entry.pushKV("spent_notes", inputs);
            entry.pushKV("pool_fee", std::to_string(seldon::PoolFee(tx)));
            if (row[0] == 3) {
                entry.pushKV("withdrawn", std::to_string(tx.vout[1].nValue));
                entry.pushKV("payout_script", HexStr(tx.vout[1].scriptPubKey));
            } else if (sent) {
                entry.pushKV("sent", std::to_string(ReadLE64(fields.data() + offset)));
                entry.pushKV("destination", std::string(fields.begin() + offset + 8, fields.end()));
            }
            // Custom senders can omit usable recovery data. Never invent
            // a destination or attribute a whole join to one known input.
            const auto paid = row[0] == 3 ? uint64_t(tx.vout[1].nValue) :
                              sent ? ReadLE64(fields.data() + offset) : 0;
            if (inputs.size() != count || !paid || (row[0] == 4 && !change) ||
                debit != paid + change + seldon::PoolFee(tx)) {
                ++incomplete;
                entry.pushKV("partial", UniValue(true));
            }
        }
        events.push_back(entry);
    }
};

static UniValue Scan(const JSONRPCRequest& request)
{
    const auto& p = request.params;
    const bool report = request.strMethod == "exportprivateauditreport";
    if (request.fHelp || p.size() < 1 || p.size() > 3)
        throw std::runtime_error(request.strMethod + " handle ( startheight endheight )\n"
            "Scan confirmed test-chain activity for one imported session. Heights are inclusive.\n"
            "Incoming keys show receipts including change. Audit keys additionally match spent notes.\n"
            "Returns JSON in integer base units, up to 1000 events. No files are written.\n");
    Scope();
    Reader reader;
    {
        std::lock_guard<std::mutex> lock(guard);
        Expire();
        auto it = Readers().find(p[0].get_str());
        if (it == Readers().end()) throw JSONRPCError(RPC_INVALID_PARAMETER, "Unknown or expired Seldon read session");
        reader = it->second;
    }
    if (report && !reader.Full()) throw JSONRPCError(RPC_INVALID_PARAMETER, "An audit key is required for a spend report");
    const int first = p.size() > 1 ? Height(p[1]) : seldon::ActivationHeight();
    int end;
    {
        LOCK(cs_main);
        end = p.size() > 2 ? Height(p[2]) : chainActive.Height();
    }
    if (first > end) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid Seldon report interval");
    const auto anchor = Anchor(end);
    Report data;
    seldon::Totals previous;
    uint256 parent;
    for (int h = seldon::ActivationHeight(); h <= end; ++h) {
        if (ShutdownRequested() || Clock::now() >= reader.expires)
            throw JSONRPCError(RPC_MISC_ERROR, "Seldon scan interrupted or session expired");
        if (h == first) data.opening = data.balance;
        seldon::Record record;
        seldon::Totals totals;
        {
            LOCK(cs_main);
            const auto* index = chainActive[h];
            if (!index || (!parent.IsNull() && index->pprev->GetBlockHash() != parent) ||
                !seldon::Verified().Covers(index) || !seldon::Load(index, record) || !totals.Read(record.state))
                throw JSONRPCError(RPC_DATABASE_ERROR, "Seldon checkpoint unavailable or chain changed");
            parent = index->GetBlockHash();
        }
        if (totals.leaves == previous.leaves && totals.spent == previous.spent) continue;
        previous = totals;
        CBlock block;
        Read(h, block);
        if (block.GetHash() != parent)
            throw JSONRPCError(RPC_DATABASE_ERROR, "Seldon chain changed during audit");
        for (const auto& tx : block.vtx) data.Apply(reader, *tx, h, h >= first);
    }
    if (!Active(p[0].get_str()))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Unknown or expired Seldon read session");
    if (parent != anchor || Anchor(end) != anchor)
        throw JSONRPCError(RPC_DATABASE_ERROR, "Seldon audit branch changed, repeat scan");
    UniValue out(UniValue::VOBJ);
    out.pushKV("format", report ? "seldon-audit-report-v1" : "seldon-scan-v1");
    out.pushKV("scope", "one_account_confirmed_only");
    out.pushKV("unit", "XNA_base_units");
    out.pushKV("genesis", GetParams().GetConsensus().hashGenesisBlock.GetHex());
    out.pushKV("profile", seldon::Settings().Keys());
    out.pushKV("activation_height", seldon::ActivationHeight());
    out.pushKV("address", reader.address);
    out.pushKV("access", reader.Full() ? "audit" : "incoming");
    out.pushKV("startheight", first);
    out.pushKV("endheight", end);
    out.pushKV("blockhash", anchor.GetHex());
    out.pushKV("received_including_change", SeldonAmount(data.credited));
    if (reader.Full()) {
        out.pushKV("opening_balance", std::to_string(data.opening));
        out.pushKV("spent_notes_total", SeldonAmount(data.debited));
        out.pushKV("closing_balance", std::to_string(data.balance));
        out.pushKV("partial_events", int(data.incomplete));
    }
    out.pushKV("events", data.events);
    return out;
}
} // namespace seldon_audit
#endif
