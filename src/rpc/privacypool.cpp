// Copyright (c) 2026 The Neurai developers
// Distributed under the MIT software license, see COPYING.

#include "rpc/server.h"
#include "rpc/blockchain.h"
#ifdef ENABLE_SELDON
#include <index.h>
#include <algorithm>
#include <univalue.h>

// Cumulative flows may exceed 64 bits. Use exact decimal base units for
// all three amounts so clients never need a floating-point conversion.
static std::string SeldonAmount(__uint128_t value)
{
    std::string digits;
    do {
        digits.push_back('0' + static_cast<int>(value % 10));
        value /= 10;
    } while (value);
    std::reverse(digits.begin(), digits.end());
    return digits;
}

static constexpr int SELDON_UPDATE_RANGE = 4096;

static seldon::Totals ReadSeldonTotals(const CBlockIndex* index)
{
    AssertLockHeld(cs_main);
    seldon::Totals totals;
    if (seldon::Indexed(index)) {
        if (!pblocktree || fReindex)
            throw JSONRPCError(RPC_IN_WARMUP, "Seldon v1 index is not ready");
        seldon::Record record;
        try {
            if (!seldon::Verified().Covers(index) || !seldon::Load(index, record) || !totals.Read(record.state))
                throw JSONRPCError(RPC_DATABASE_ERROR, "Seldon v1 checkpoint unavailable");
        } catch (const dbwrapper_error&) {
            throw JSONRPCError(RPC_DATABASE_ERROR, "Seldon v1 checkpoint read failed");
        }
    }
    return totals;
}

uint64_t GetSeldonBalance(const CBlockIndex* index)
{
    return ReadSeldonTotals(index).balance;
}

static UniValue getseldonstate(const JSONRPCRequest& request)
{
    if (request.fHelp || request.params.size() > 1)
        throw std::runtime_error(
            "getseldonstate ( \"profile\" )\n"
            "Read the confirmed Seldon v1 " SELDON_NETWORK_LABEL " pool at the active tip.\n"
            "The optional profile must match the configured verification key fingerprint.\n"
            "Returns protocol, version, profile, height, blockhash, active and the counts leaves and spent.\n"
            "updates_max_blocks is the inclusive range limit for getseldonupdates.\n"
            "Balance fields balance, deposited and outflow are decimal strings in base units. Outflow includes payouts and pool-paid fees.\n"
            "Pending actions are excluded. Before activation the counters and amounts are zero.\n");
    if (!seldon::Configured() || !seldon::Settings().valid())
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Seldon v1 " SELDON_NETWORK_LABEL " profile is not configured");
    const auto& profile = seldon::Settings().Keys();
    if (request.params.size() && (!request.params[0].isStr() || request.params[0].get_str() != profile))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Unsupported Seldon v1 profile");

    LOCK(cs_main);
    const CBlockIndex* tip = chainActive.Tip();
    if (!tip || !pblocktree || fReindex)
        throw JSONRPCError(RPC_IN_WARMUP, "Seldon v1 index is not ready");
    const bool active = seldon::Indexed(tip);
    const auto totals = ReadSeldonTotals(tip);
    UniValue out(UniValue::VOBJ);
    out.push_back(Pair("protocol", "Seldon"));
    out.push_back(Pair("version", seldon_ipa::PROTOCOL_VERSION));
    out.push_back(Pair("profile", profile));
    out.push_back(Pair("height", tip->nHeight));
    out.push_back(Pair("blockhash", tip->GetBlockHash().GetHex()));
    out.push_back(Pair("active", active));
    out.pushKV("updates_max_blocks", SELDON_UPDATE_RANGE);
    out.push_back(Pair("leaves", static_cast<int64_t>(totals.leaves)));
    out.push_back(Pair("spent", static_cast<int64_t>(totals.spent)));
    out.push_back(Pair("balance", SeldonAmount(totals.balance)));
    out.push_back(Pair("deposited", SeldonAmount(totals.incoming)));
    out.push_back(Pair("outflow", SeldonAmount(totals.outgoing)));
    return out;
}

#include <audit_rpc.h>

namespace {
// A page is bound to the active branch at the requested end. Recheck that
// anchor on each lookup and again after reading blocks outside cs_main.
struct SeldonUpdates {
    const int end;
    const uint256 anchor;
    seldon::Totals before;
    UniValue blocks{UniValue::VARR};
    int last;
    size_t bytes{0};

    SeldonUpdates(int first, int endIn)
        : end(endIn), anchor(seldon_audit::Anchor(end)), last(first - 1) {}

    uint256 Checkpoint(int h, seldon::Totals& totals) const
    {
        LOCK(cs_main);
        const auto* index = chainActive[h];
        if (!index || !chainActive[end] || chainActive[end]->GetBlockHash() != anchor)
            throw JSONRPCError(RPC_DATABASE_ERROR, "Seldon branch changed during scan");
        if (!pblocktree || fReindex || !seldon::Verified().Covers(chainActive[end]))
            throw JSONRPCError(RPC_IN_WARMUP, "Seldon index is not ready");
        if (seldon::Indexed(index)) {
            seldon::Record record;
            if (!seldon::Load(index, record) || !totals.Read(record.state))
                throw JSONRPCError(RPC_DATABASE_ERROR, "Seldon checkpoint unavailable");
        }
        return index->GetBlockHash();
    }

    // Both counts are cumulative. Equal endpoints prove the whole interval
    // is empty. Bisect only nonempty ranges and never split one block.
    bool Visit(int lo, int hi, const seldon::Totals& after, const uint256& hash)
    {
        if (ShutdownRequested())
            throw JSONRPCError(RPC_MISC_ERROR, "Seldon scan interrupted");
        if (after.leaves < before.leaves || after.spent < before.spent)
            throw JSONRPCError(RPC_DATABASE_ERROR, "Inconsistent Seldon counters");
        if (after.leaves == before.leaves && after.spent == before.spent) return true;
        if (lo < hi) {
            const int mid = lo + (hi - lo) / 2;
            seldon::Totals middle;
            const auto midway = Checkpoint(mid, middle);
            return Visit(lo, mid, middle, midway) && Visit(mid + 1, hi, after, hash);
        }
        CBlock block;
        seldon_audit::Read(hi, block);
        if (block.GetHash() != hash)
            throw JSONRPCError(RPC_DATABASE_ERROR, "Seldon block changed during scan");
        UniValue txs(UniValue::VARR);
        seldon::Bytes row;
        for (const auto& tx : block.vtx) {
            if (!seldon::Row(*tx, row))
                throw JSONRPCError(RPC_DATABASE_ERROR, "Invalid Seldon transaction in block");
            if (row.empty()) continue;
            UniValue entry(UniValue::VOBJ);
            const auto raw = EncodeHexTx(*tx);
            bytes += raw.size();
            entry.pushKV("txid", tx->GetHash().GetHex());
            entry.pushKV("hex", raw);
            txs.push_back(entry);
        }
        if (txs.empty())
            throw JSONRPCError(RPC_DATABASE_ERROR, "Missing Seldon transactions in block");
        UniValue change(UniValue::VOBJ);
        change.pushKV("height", hi);
        change.pushKV("hash", hash.GetHex());
        change.pushKV("previousblockhash", block.hashPrevBlock.GetHex());
        change.pushKV("tx", txs);
        blocks.push_back(change);
        before = after;
        last = hi;
        return bytes < 256 * 1024;
    }
};
} // namespace

static UniValue getseldonupdates(const JSONRPCRequest& request)
{
    const auto& p = request.params;
    if (request.fHelp || p.size() != 2)
        throw std::runtime_error(
            "getseldonupdates startheight endheight\n"
            "Public confirmed Seldon transactions for local scanning, in chain order. No keys required.\n"
            "Heights are inclusive from activation, at most 4096 per request. Empty blocks are omitted.\n"
            "Resume at returned endheight + 1. Dense pages stop early at a whole block boundary.\n"
            "Returns previousblockhash, blockhash, cumulative leaves and spent, and blocks with txid and hex.\n");
    if (!seldon::Configured() || !seldon::Settings().valid())
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Seldon is not scheduled");
    const int first = seldon_audit::Height(p[0]);
    const int end = seldon_audit::Height(p[1]);
    if (first > end || end - first >= SELDON_UPDATE_RANGE)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Expected 1 to 4096 consecutive Seldon heights");
    try {
        SeldonUpdates page(first, end);
        const auto parent = page.Checkpoint(first - 1, page.before);
        seldon::Totals totals;
        page.Checkpoint(end, totals);
        if (page.Visit(first, end, totals, page.anchor)) page.last = end;
        uint256 lastHash;
        {
            LOCK(cs_main);
            if (!chainActive[end] || chainActive[end]->GetBlockHash() != page.anchor)
                throw JSONRPCError(RPC_DATABASE_ERROR, "Seldon branch changed during scan");
            lastHash = chainActive[page.last]->GetBlockHash();
        }
        UniValue out(UniValue::VOBJ);
        out.pushKV("format", "seldon-updates-v1");
        out.pushKV("genesis", GetParams().GetConsensus().hashGenesisBlock.GetHex());
        out.pushKV("profile", seldon::Settings().Keys());
        out.pushKV("activation_height", seldon::ActivationHeight());
        out.pushKV("startheight", first);
        out.pushKV("endheight", page.last);
        out.pushKV("previousblockhash", parent.GetHex());
        out.pushKV("blockhash", lastHash.GetHex());
        out.pushKV("leaves", static_cast<int64_t>(page.before.leaves));
        out.pushKV("spent", static_cast<int64_t>(page.before.spent));
        out.pushKV("blocks", page.blocks);
        return out;
    } catch (const dbwrapper_error&) {
        throw JSONRPCError(RPC_DATABASE_ERROR, "Seldon checkpoint read failed");
    }
}

static const CRPCCommand commands[] = {
    { "blockchain", "importprivateviewkey", &seldon_audit::Import, {"key", "expectedaddress"} },
    { "blockchain", "forgetprivateviewkey", &seldon_audit::Forget, {"handle"} },
    { "blockchain", "scanprivateaudit", &seldon_audit::Scan, {"handle", "startheight", "endheight"} },
    { "blockchain", "exportprivateauditreport", &seldon_audit::Scan, {"handle", "startheight", "endheight"} },
    { "blockchain", "verifyprivatepaymentproof", &seldon_audit::Verify, {"txid", "height", "destination", "amount", "proof"} },
    { "blockchain", "getseldonstate", &getseldonstate, {"profile"} },
    { "blockchain", "getseldonupdates", &getseldonupdates, {"startheight", "endheight"} },
};
#endif

void RegisterPrivacyPoolRPCCommands(CRPCTable& table)
{
#ifdef ENABLE_SELDON
    RPCServer::OnStopped(&seldon_audit::Clear);
    for (const auto& command : commands) table.appendCommand(command.name, &command);
#else
    (void)table;
#endif
}
