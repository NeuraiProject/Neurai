// Copyright (c) 2016 The Bitcoin Core developers
// Copyright (c) 2019-2022 The Ravencoin developers
// Copyright (c) 2023 The Neurai developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef NEURAI_WALLET_RPCWALLET_H
#define NEURAI_WALLET_RPCWALLET_H

#include <string>
#ifdef ENABLE_SELDON
#include <cstdint>
#include <optional>
#endif

class CRPCTable;
class CWallet;
class JSONRPCRequest;

void RegisterWalletRPCCommands(CRPCTable &t);
void RegisterSilentPaymentsRPCCommands(CRPCTable &t);

/**
 * Figures out what wallet, if any, to use for a JSONRPCRequest.
 *
 * @param[in] request JSONRPCRequest that wishes to access a wallet
 * @return nullptr if no wallet should be used, or a pointer to the CWallet
 */
CWallet *GetWalletForJSONRPCRequest(const JSONRPCRequest& request);

std::string HelpRequiringPassphrase(CWallet *);
void EnsureWalletIsUnlocked(CWallet *);
bool EnsureWalletIsAvailable(CWallet *, bool avoidException);

#ifdef ENABLE_SELDON
struct SeldonAddress {
    uint32_t index;
    uint32_t count;
    std::string text;
};

// Only an explicit request with no index reserves a new receiving account.
SeldonAddress GetSeldonAddress(CWallet& wallet, std::optional<uint32_t> existing);
bool IsValidSeldonAddress(const std::string& address);
#endif

#endif //NEURAI_WALLET_RPCWALLET_H
