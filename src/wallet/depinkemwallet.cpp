// Copyright (c) 2026 The Neurai developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "wallet/depinkemwallet.h"

#include "base58.h"
#include "chainparams.h"
#include "consensus/validation.h"
#include "core_io.h"
#include "depinecies.h"
#include "depinkem.h"
#include "depinkemindex.h"
#include "depinmsgpool.h"
#include "net.h"
#include "policy/feerate.h"
#include "policy/fees.h"
#include "policy/policy.h"
#include "rpc/server.h"
#include "txmempool.h"
#include "utilmoneystr.h"
#include "utilstrencodings.h"
#include "validation.h"
#include "wallet/coincontrol.h"
#include "wallet/fees.h"
#include "wallet/rpcwallet.h"
#include "wallet/wallet.h"

#include <univalue.h>

namespace {

const char* const TWELVE_WORDS_WARNING =
    "This wallet comes from a 12-word mnemonic: its keys, this reception key included, have at most 128 bits "
    "of security. Move the funds to a new 24-word wallet for full protection.";

DepinRecipient Owner(const std::string& address)
{
    DepinRecipient owner;
    if (!DepinRecipient::FromAddress(address, owner, /*allowPQ=*/true))
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY,
                           "Address must be a canonical Legacy P2PKH, strict PQ or strict ECDSA address");
    return owner;
}

void RequireIndex()
{
    if (!fPubKeyIndex)
        throw JSONRPCError(RPC_MISC_ERROR, DepinMissingPubKeyIndexMessage("KEM index not ready."));
    if (!depinkem::IsReady())
        throw JSONRPCError(RPC_MISC_ERROR, "KEM index not ready");
}

/** The state of the address in the wallet and on chain (cs_main and cs_wallet held, unlocked) */
UniValue Describe(CWallet& wallet, const std::string& address, const DepinRecipient& owner,
                  const std::vector<unsigned char>& ek, std::string& state)
{
    UniValue result(UniValue::VOBJ);
    result.pushKV("address", address);
    result.pushKV("suite", DepinKemSuiteName(DEPIN_KEM_SUITE));
    result.pushKV("key_id", DepinKemKeyIdHex(ek));
    result.pushKV("pubkey", HexStr(ek));

    depinkem::Registration registration;
    uint256 pending;
    if (depinkem::GetRegistration(owner, registration)) {
        state = registration.ek == ek ? "confirmed" : "mismatch";
        result.pushKV("registration", depinkem::RegistrationToJSON(registration));
    } else if (FindPendingDepinKemRegistration(wallet, owner, pending)) {
        state = "pending";
        result.pushKV("pending_txid", pending.GetHex());
    } else {
        state = "none";
    }
    result.pushKV("state", state);
    if (state == "mismatch")
        result.pushKV("warning_mismatch", "The registered key is not the one this wallet derives: it cannot read "
                                          "the messages sent to this address. Use another address for the PQ chat.");
    const size_t words = GetDepinWalletMnemonicWords(wallet);
    result.pushKV("mnemonic_words", int64_t(words));
    if (words && words < 24) result.pushKV("warning", TWELVE_WORDS_WARNING);
    return result;
}

UniValue depinkeminfo(const JSONRPCRequest& request)
{
    CWallet* const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) return NullUniValue;
    if (request.fHelp || request.params.size() != 1)
        throw std::runtime_error(
            "depinkeminfo \"address\"\n"
            "\nThe DePIN reception key (ML-KEM-768) of a wallet address and the state of its registration.\n"
            "The key is derived from the wallet seed, the network and the address (doc/depin-pq-mode.md).\n"
            "\nArguments:\n"
            "1. \"address\"   (string, required) A Legacy, strict PQ or strict ECDSA address of this wallet\n"
            "\nResult:\n"
            "{\n"
            "  \"address\": \"...\",\n"
            "  \"suite\": \"ML-KEM-768\",\n"
            "  \"key_id\": \"hex\",          (string) SHA256 of the key this wallet derives\n"
            "  \"pubkey\": \"hex\",          (string) The key this wallet derives\n"
            "  \"registration\": {...},    (object, if any) The registration in the active chain\n"
            "  \"pending_txid\": \"hex\",    (string, if any) An unconfirmed registration sent by this wallet\n"
            "  \"state\": \"none|pending|confirmed|mismatch\",\n"
            "  \"mnemonic_words\": n,\n"
            "  \"warning\": \"...\"          (string, if any)\n"
            "}\n"
            "\nExamples:\n" +
            HelpExampleCli("depinkeminfo", "\"taddress\"") + HelpExampleRpc("depinkeminfo", "\"taddress\""));

    const std::string address = request.params[0].get_str();
    const DepinRecipient owner = Owner(address);
    LOCK2(cs_main, pwallet->cs_wallet);
    EnsureWalletIsUnlocked(pwallet);
    RequireIndex();
    std::vector<unsigned char> ek;
    SecureVector dk;
    std::string error, state;
    if (!GetDepinWalletKemKeys(*pwallet, address, ek, dk, error)) throw JSONRPCError(RPC_WALLET_ERROR, error);
    return Describe(*pwallet, address, owner, ek, state);
}

UniValue depinpublishkemkey(const JSONRPCRequest& request)
{
    CWallet* const pwallet = GetWalletForJSONRPCRequest(request);
    if (!EnsureWalletIsAvailable(pwallet, request.fHelp)) return NullUniValue;
    if (request.fHelp || request.params.size() < 1 || request.params.size() > 2)
        throw std::runtime_error(
            "depinpublishkemkey \"address\" ( fee_rate )\n"
            "\nPublish the DePIN reception key (ML-KEM-768) of a wallet address with a self-send: one input of\n"
            "plain XNA of the address, the rest back to it and the key in a data output (NKEM). Senders encrypt\n"
            "messages of the PQ mode to this key. Nothing is sent if the address already has a confirmed or a\n"
            "pending registration: an address has one key for life.\n"
            "The transaction also reveals the signing key of the address and links it publicly to DePIN.\n"
            "\nArguments:\n"
            "1. \"address\"    (string, required) A Legacy, strict PQ or strict ECDSA address of this wallet,\n"
            "                 with an unspent output of plain XNA that covers the fee\n"
            "2. fee_rate     (numeric, optional) Fee rate in " + CURRENCY_UNIT + "/kB; the wallet estimate by default\n"
            "\nResult: the object of depinkeminfo, with \"sent\": true|false and, when sent, \"txid\" and \"fee\".\n"
            "\nExamples:\n" +
            HelpExampleCli("depinpublishkemkey", "\"taddress\"") + HelpExampleRpc("depinpublishkemkey", "\"taddress\""));

    const std::string address = request.params[0].get_str();
    const DepinRecipient owner = Owner(address);
    CFeeRate feeRate;
    const bool explicitRate = request.params.size() > 1 && !request.params[1].isNull();
    if (explicitRate) {
        feeRate = CFeeRate(AmountFromValue(request.params[1]));
        if (feeRate < ::minRelayTxFee) throw JSONRPCError(RPC_INVALID_PARAMETER, "fee_rate is below the minimum relay fee");
    }

    LOCK2(cs_main, pwallet->cs_wallet);
    EnsureWalletIsUnlocked(pwallet);
    RequireIndex();
    const int start = depinkem::IndexStartHeight(GetParams());
    if (chainActive.Height() + 1 < start)
        throw JSONRPCError(RPC_MISC_ERROR, strprintf("Reception keys are registered from block %d on", start));

    std::vector<unsigned char> ek;
    SecureVector dk;
    std::string error, state;
    if (!GetDepinWalletKemKeys(*pwallet, address, ek, dk, error)) throw JSONRPCError(RPC_WALLET_ERROR, error);
    UniValue result = Describe(*pwallet, address, owner, ek, state);
    if (state != "none") {
        result.pushKV("sent", false);
        return result;
    }

    // One unspent output of plain XNA of the address: its script is exactly
    // the one of the destination, so it carries no asset
    const CScript script = GetScriptForDestination(DecodeDestination(address));
    std::vector<COutput> coins;
    pwallet->AvailableCoins(coins, true, nullptr, 1, MAX_MONEY, MAX_MONEY, 0, 0, 9999999);
    const COutput* chosen = nullptr;
    for (const auto& coin : coins) {
        const CTxOut& out = coin.tx->tx->vout[coin.i];
        if (!coin.fSpendable || out.scriptPubKey != script) continue;
        if (!chosen || out.nValue > chosen->tx->tx->vout[chosen->i].nValue) chosen = &coin;
    }
    if (!chosen) throw JSONRPCError(RPC_WALLET_INSUFFICIENT_FUNDS, "The address has no spendable output of plain XNA");
    const CTxOut& spent = chosen->tx->tx->vout[chosen->i];

    CMutableTransaction mtx;
    mtx.vin.emplace_back(COutPoint(chosen->tx->GetHash(), chosen->i));
    mtx.vout.emplace_back(spent.nValue, script);
    mtx.vout.emplace_back(0, BuildNkemScript(ek));
    if (!pwallet->SignTransaction(mtx)) throw JSONRPCError(RPC_WALLET_ERROR, "Signing the registration failed");
    // A secp256k1 signature can be one byte longer the second time
    const unsigned int vsize = GetVirtualTransactionSize(CTransaction(mtx)) + 2;
    CAmount fee;
    if (explicitRate) {
        fee = feeRate.GetFee(vsize);
    } else {
        CCoinControl control;
        fee = GetMinimumFee(vsize, control, ::mempool, ::feeEstimator, nullptr);
    }
    mtx.vout[0].nValue = spent.nValue - fee;
    if (mtx.vout[0].nValue <= 0 || IsDust(mtx.vout[0], ::dustRelayFee))
        throw JSONRPCError(RPC_WALLET_INSUFFICIENT_FUNDS,
                           strprintf("The largest output of the address (%s) does not cover the fee (%s)",
                                     FormatMoney(spent.nValue), FormatMoney(fee)));
    for (auto& in : mtx.vin) { in.scriptSig.clear(); in.scriptWitness.SetNull(); }
    if (!pwallet->SignTransaction(mtx)) throw JSONRPCError(RPC_WALLET_ERROR, "Signing the registration failed");

    // The node indexes only what passes these rules: check before sending
    DepinRecipient who;
    std::vector<unsigned char> sent;
    std::string reason;
    if (!CheckNkemRegistration(CTransaction(mtx), spent, who, sent, &reason) || !(who == owner) || sent != ek)
        throw JSONRPCError(RPC_INTERNAL_ERROR, "The registration does not follow the NKEM template: " + reason);

    CWalletTx wtx;
    wtx.fTimeReceivedIsTxTime = true;
    wtx.BindWallet(pwallet);
    wtx.SetTx(MakeTransactionRef(std::move(mtx)));
    CReserveKey reservekey(pwallet);
    CValidationState validation;
    if (!pwallet->CommitTransaction(wtx, reservekey, g_connman.get(), validation))
        throw JSONRPCError(RPC_WALLET_ERROR, "The registration was rejected: " + FormatStateMessage(validation));

    result = Describe(*pwallet, address, owner, ek, state);
    result.pushKV("sent", true);
    result.pushKV("txid", wtx.GetHash().GetHex());
    result.pushKV("fee", ValueFromAmount(fee));
    return result;
}

} // namespace

bool GetDepinWalletKemKeys(CWallet& wallet, const std::string& address, std::vector<unsigned char>& ek,
                           SecureVector& dk, std::string& error)
{
    AssertLockHeld(wallet.cs_wallet);
    DepinRecipient owner;
    if (!DepinRecipient::FromAddress(address, owner, /*allowPQ=*/true)) {
        error = "Address must be a canonical Legacy P2PKH, strict PQ or strict ECDSA address";
        return false;
    }
    if (wallet.IsLocked()) {
        error = "The wallet is locked";
        return false;
    }
    if (!wallet.IsBip44Enabled()) {
        error = "Reception keys are derived from a BIP39 mnemonic: this wallet has none";
        return false;
    }
    CKeyID keyId;
    if (!GetDepinKeyID(wallet, address, keyId, /*allowPQ=*/true) || !wallet.HaveKey(keyId)) {
        error = "The address is not of this wallet";
        return false;
    }
    // Only keys of the HD seed: an imported key would derive a reception key
    // that the mnemonic does not restore
    const auto meta = wallet.mapKeyMetadata.find(CTxDestination(keyId));
    if (meta == wallet.mapKeyMetadata.end() || meta->second.hdKeypath.empty() || meta->second.hdKeypath == "s" ||
        meta->second.hd_seed_id != wallet.GetHDChain().seed_id) {
        error = "Only addresses derived from the wallet seed can have a reception key (imported keys cannot)";
        return false;
    }
    uint256 hash;
    SecureVector words, passphrase, seed;
    wallet.GetBip39Data(hash, words, passphrase, seed);
    if (seed.size() != 64) {
        error = "The BIP39 seed of the wallet is not available";
        return false;
    }
    if (!DepinDeriveReceiveKeys(seed.data(), seed.size(), DepinNetworkId(), owner, ek, dk)) {
        error = "Deriving the reception key failed";
        return false;
    }
    return true;
}

size_t GetDepinWalletMnemonicWords(CWallet& wallet)
{
    uint256 hash;
    SecureVector words, passphrase, seed;
    wallet.GetBip39Data(hash, words, passphrase, seed);
    size_t count = 0;
    bool inside = false;
    for (unsigned char c : words) {
        const bool space = c == ' ' || c == '\t' || c == '\n';
        if (!space && !inside) ++count;
        inside = !space;
    }
    return count;
}

bool FindPendingDepinKemRegistration(CWallet& wallet, const DepinRecipient& owner, uint256& txid)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(wallet.cs_wallet);
    for (const auto& item : wallet.mapWallet) {
        const CWalletTx& wtx = item.second;
        if (!HasNkemOutput(*wtx.tx) || wtx.tx->vin.size() != 1 || wtx.GetDepthInMainChain() != 0 || !wtx.InMempool())
            continue;
        const auto previous = wallet.mapWallet.find(wtx.tx->vin[0].prevout.hash);
        if (previous == wallet.mapWallet.end() || wtx.tx->vin[0].prevout.n >= previous->second.tx->vout.size()) continue;
        DepinRecipient who;
        std::vector<unsigned char> ek;
        if (CheckNkemRegistration(*wtx.tx, previous->second.tx->vout[wtx.tx->vin[0].prevout.n], who, ek) && who == owner) {
            txid = wtx.GetHash();
            return true;
        }
    }
    return false;
}

void RegisterDepinKemWalletRPCCommands(CRPCTable& table)
{
    static const CRPCCommand commands[] = {
        {"depin messaging", "depinkeminfo", &depinkeminfo, {"address"}},
        {"depin messaging", "depinpublishkemkey", &depinpublishkemkey, {"address", "fee_rate"}},
    };
    for (const auto& command : commands) table.appendCommand(command.name, &command);
}
