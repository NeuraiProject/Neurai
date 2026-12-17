// Copyright (c) 2026 The Neurai developers
// Distributed under the MIT software license, see COPYING.

#include "rpc/server.h"
#ifdef ENABLE_C8P1
#include <index.h>
#include <algorithm>
#include <univalue.h>

// Cumulative flows may exceed 64 bits. Use exact decimal base units for
// all three amounts so clients never need a floating-point conversion.
static std::string C8Amount(__uint128_t value)
{
    std::string digits;
    do {
        digits.push_back('0' + static_cast<int>(value % 10));
        value /= 10;
    } while (value);
    std::reverse(digits.begin(), digits.end());
    return digits;
}

static UniValue getc8cstate(const JSONRPCRequest& request)
{
    if (request.fHelp || request.params.size() > 1)
        throw std::runtime_error(
            "getc8cstate ( \"profile\" )\n"
            "Read the confirmed " C8_IPA_MARKER " " C8C_NETWORK_LABEL " pool at the active tip.\n"
            "The optional profile must match the configured verification key fingerprint.\n"
            "Amounts are decimal strings in base units. Outflow includes payouts and pool-paid fees. Excludes pending actions.\n");
    if (!c8p1::Configured() || !c8p1::Settings().valid())
        throw JSONRPCError(RPC_INVALID_PARAMETER, C8_IPA_MARKER " " C8C_NETWORK_LABEL " profile is not configured");
    const auto& profile = c8p1::Settings().Keys();
    if (request.params.size() && (!request.params[0].isStr() || request.params[0].get_str() != profile))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Unsupported " C8_IPA_MARKER " profile");

    LOCK(cs_main);
    const CBlockIndex* tip = chainActive.Tip();
    if (!tip || !pblocktree || fReindex)
        throw JSONRPCError(RPC_IN_WARMUP, C8_IPA_MARKER " index is not ready");
    const bool active = c8p1::Indexed(tip);
    c8p1::Totals totals;
    if (active) {
        c8p1::Record record;
        try {
            if (!c8p1::Verified().Covers(tip) || !c8p1::Load(tip, record) || !totals.Read(record.state))
                throw JSONRPCError(RPC_DATABASE_ERROR, C8_IPA_MARKER " checkpoint unavailable");
        } catch (const dbwrapper_error&) {
            throw JSONRPCError(RPC_DATABASE_ERROR, C8_IPA_MARKER " checkpoint read failed");
        }
    }
    UniValue out(UniValue::VOBJ);
    out.push_back(Pair("profile", profile));
    out.push_back(Pair("height", tip->nHeight));
    out.push_back(Pair("blockhash", tip->GetBlockHash().GetHex()));
    out.push_back(Pair("active", active));
    out.push_back(Pair("leaves", static_cast<int64_t>(totals.leaves)));
    out.push_back(Pair("spent", static_cast<int64_t>(totals.spent)));
    out.push_back(Pair("balance", C8Amount(totals.balance)));
    out.push_back(Pair("deposited", C8Amount(totals.incoming)));
    out.push_back(Pair("outflow", C8Amount(totals.outgoing)));
    return out;
}

static const CRPCCommand commands[] = {
    { "blockchain", "getc8cstate", &getc8cstate, {"profile"} },
};
#endif

void RegisterPrivacyPoolRPCCommands(CRPCTable& table)
{
#ifdef ENABLE_C8P1
    for (const auto& command : commands) table.appendCommand(command.name, &command);
#else
    (void)table;
#endif
}
