// Copyright (c) 2026 The Neurai developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef NEURAI_WALLET_DEPINKEMWALLET_H
#define NEURAI_WALLET_DEPINKEMWALLET_H

#include "depinaddress.h"
#include "support/allocators/secure.h"
#include "uint256.h"

#include <string>
#include <vector>

class CRPCTable;
class CWallet;

/**
 * DePIN reception keys of the wallet's own addresses (PQ mode, receive/v1 in
 * doc/depin-pq-mode.md). The key pair of an address is derived from the BIP39
 * seed of the wallet, the network and the address, and never stored: callers
 * wipe `dk` when done (SecureVector does it on destruction).
 */

/** The key pair of `address`, an address of the wallet derived from its HD
 *  seed (not imported). Needs cs_wallet and an unlocked BIP44 wallet. */
bool GetDepinWalletKemKeys(CWallet& wallet, const std::string& address, std::vector<unsigned char>& ek,
                           SecureVector& dk, std::string& error);

/** Number of words of the wallet mnemonic, 0 if unknown (needs cs_wallet, unlocked). */
size_t GetDepinWalletMnemonicWords(CWallet& wallet);

/** A registration of `owner` sent by this wallet and still unconfirmed (cs_main and cs_wallet held). */
bool FindPendingDepinKemRegistration(CWallet& wallet, const DepinRecipient& owner, uint256& txid);

void RegisterDepinKemWalletRPCCommands(CRPCTable& table);

#endif // NEURAI_WALLET_DEPINKEMWALLET_H
