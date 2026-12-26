// Copyright (c) 2026 The Neurai developers
// Distributed under the MIT software license, see COPYING.

#include "rpc/server.h"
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

static UniValue getseldonstate(const JSONRPCRequest& request)
{
    if (request.fHelp || request.params.size() > 1)
        throw std::runtime_error(
            "getseldonstate ( \"profile\" )\n"
            "Read the confirmed Seldon v1 " SELDON_NETWORK_LABEL " pool at the active tip.\n"
            "The optional profile must match the configured verification key fingerprint.\n"
            "Returns protocol, version, profile, height, blockhash, active and the counts leaves and spent.\n"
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
    seldon::Totals totals;
    if (active) {
        seldon::Record record;
        try {
            if (!seldon::Verified().Covers(tip) || !seldon::Load(tip, record) || !totals.Read(record.state))
                throw JSONRPCError(RPC_DATABASE_ERROR, "Seldon v1 checkpoint unavailable");
        } catch (const dbwrapper_error&) {
            throw JSONRPCError(RPC_DATABASE_ERROR, "Seldon v1 checkpoint read failed");
        }
    }
    UniValue out(UniValue::VOBJ);
    out.push_back(Pair("protocol", "Seldon"));
    out.push_back(Pair("version", seldon_ipa::PROTOCOL_VERSION));
    out.push_back(Pair("profile", profile));
    out.push_back(Pair("height", tip->nHeight));
    out.push_back(Pair("blockhash", tip->GetBlockHash().GetHex()));
    out.push_back(Pair("active", active));
    out.push_back(Pair("leaves", static_cast<int64_t>(totals.leaves)));
    out.push_back(Pair("spent", static_cast<int64_t>(totals.spent)));
    out.push_back(Pair("balance", SeldonAmount(totals.balance)));
    out.push_back(Pair("deposited", SeldonAmount(totals.incoming)));
    out.push_back(Pair("outflow", SeldonAmount(totals.outgoing)));
    return out;
}

#include <audit_rpc.h>

static const CRPCCommand commands[] = {
    { "blockchain", "importprivateviewkey", &seldon_audit::Import, {"key", "expectedaddress"} },
    { "blockchain", "forgetprivateviewkey", &seldon_audit::Forget, {"handle"} },
    { "blockchain", "scanprivateaudit", &seldon_audit::Scan, {"handle", "startheight", "endheight"} },
    { "blockchain", "exportprivateauditreport", &seldon_audit::Scan, {"handle", "startheight", "endheight"} },
    { "blockchain", "verifyprivatepaymentproof", &seldon_audit::Verify, {"txid", "height", "destination", "amount", "proof"} },
    { "blockchain", "getseldonstate", &getseldonstate, {"profile"} },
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
