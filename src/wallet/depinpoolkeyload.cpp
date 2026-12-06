// Copyright (c) 2026 The Neurai developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "wallet/depinpoolkeyload.h"

#include "base58.h"
#include "chainparams.h"
#include "depinaddress.h"
#include "depinecies.h"
#include "depinkem.h"
#include "depinpoolkey.h"
#include "tinyformat.h"
#include "validation.h" // cs_main
#include "wallet/wallet.h"

bool DeriveDepinPoolKeys(CWallet* pwallet, CKey& privKey, CPubKey& pubkey,
                         std::string& derivationPath, std::string& error)
{
    const uint32_t BIP32_HARDENED_KEY_LIMIT = 0x80000000;

    if (!pwallet) {
        error = "Wallet is not available";
        return false;
    }

    LOCK2(cs_main, pwallet->cs_wallet);

    if (pwallet->IsLocked()) {
        error = "Wallet is locked";
        return false;
    }

    const CHDChain& hdChain = pwallet->GetHDChain();
    if (!hdChain.IsBip44()) {
        error = "Wallet does not use BIP44";
        return false;
    }

    CExtKey masterKey;
    CExtKey purposeKey;      // m/44'
    CExtKey coinTypeKey;     // m/44'/coin'
    CExtKey accountKey;      // m/44'/coin'/200'
    CExtKey changeKey;       // m/44'/coin'/200'/change
    CExtKey addressKey;      // m/44'/coin'/200'/change/0

    {
        uint256 hash;
        SecureVector vchWords;
        SecureVector vchPassphrase;
        SecureVector vchSeed;

        pwallet->GetBip39Data(hash, vchWords, vchPassphrase, vchSeed);

        if (vchSeed.empty()) {
            error = "HD seed not available";
            return false;
        }

        masterKey.SetSeed(vchSeed.data(), vchSeed.size());
    }

    const bool isTestnet = (GetParams().NetworkIDString() == CBaseChainParams::TESTNET);
    const uint32_t changeIndex = isTestnet ? 1 : 0;
    // Coin type: canonical Neurai SLIP-44 value (1900) on mainnet, 1 on
    // testnet/regtest - the same convention as the PQ and strict ECDSA trees.
    // Not GetParams().ExtCoinType(): that is the node's historical legacy
    // BIP44 coin type (0 on mainnet), kept only for existing legacy wallets.
    const uint32_t coinType = (GetParams().NetworkIDString() == CBaseChainParams::MAIN) ? 1900 : 1;
    derivationPath = strprintf("m/44'/%d'/200'/%d/0", coinType, changeIndex);

    try {
        masterKey.Derive(purposeKey, 44 | BIP32_HARDENED_KEY_LIMIT);
        purposeKey.Derive(coinTypeKey, coinType | BIP32_HARDENED_KEY_LIMIT);
        coinTypeKey.Derive(accountKey, 200 | BIP32_HARDENED_KEY_LIMIT);
        accountKey.Derive(changeKey, changeIndex);
        changeKey.Derive(addressKey, 0);
    } catch (const std::exception& e) {
        error = strprintf("Failed to derive key: %s", e.what());
        return false;
    }

    privKey = addressKey.key;
    pubkey = privKey.GetPubKey();
    if (!pubkey.IsValid()) {
        error = "Derived public key is invalid";
        return false;
    }

    return true;
}

CWallet* SelectDepinServiceWallet(const std::string& requestedName, std::string& error)
{
    if (vpwallets.empty()) {
        error = "DePIN service requires a wallet (none loaded; is -disablewallet set?)";
        return nullptr;
    }
    if (requestedName.empty()) {
        if (vpwallets.size() == 1) {
            return vpwallets[0];
        }
        error = "DePIN service wallet is ambiguous; set -depinwallet=<file> to one of the loaded wallets";
        return nullptr;
    }
    for (CWallet* pwallet : vpwallets) {
        if (pwallet->GetName() == requestedName) {
            return pwallet;
        }
    }
    error = strprintf("-depinwallet='%s' is not a loaded wallet", requestedName);
    return nullptr;
}

bool LoadDepinPoolKey(CWallet* pwallet, std::string& error)
{
    if (!pwallet) {
        error = "DePIN service requires a wallet";
        return false;
    }
    if (!pwallet->IsBip44Enabled()) {
        error = strprintf("DePIN service requires a BIP44 wallet (wallet '%s' is not)", pwallet->GetName());
        return false;
    }
    if (pwallet->IsPQEnabled()) {
        error = strprintf("DePIN service requires a legacy (non-PQ) wallet (wallet '%s' is post-quantum)",
                          pwallet->GetName());
        return false;
    }
    if (pwallet->IsCrypted()) {
        // The key signs every response for as long as the node runs, so it is
        // hot anyway; a passphrase in the configuration would protect nothing.
        // Use a dedicated wallet that holds no funds instead.
        error = strprintf("DePIN service wallet must not be encrypted (wallet '%s' is)", pwallet->GetName());
        return false;
    }
    CKey key;
    CPubKey pubkey;
    std::string derivationPath;
    if (!DeriveDepinPoolKeys(pwallet, key, pubkey, derivationPath, error)) {
        return false;
    }

    SetDepinPoolKey(key, pwallet->GetName());
    return true;
}

bool DeriveDepinPoolIdentityPQ(CWallet* pwallet, uint32_t slot, CKey& signingKey, std::string& address,
                               std::vector<unsigned char>& kemPublicKey, SecureVector& kemSecretKey,
                               std::string& derivationPath, std::string& error)
{
    const uint32_t BIP32_HARDENED_KEY_LIMIT = 0x80000000;
    if (!pwallet) {
        error = "Wallet is not available";
        return false;
    }
    if (slot >= BIP32_HARDENED_KEY_LIMIT) {
        error = "The identity slot must be below 2^31";
        return false;
    }
    LOCK2(cs_main, pwallet->cs_wallet);
    if (pwallet->IsLocked()) {
        error = "Wallet is locked";
        return false;
    }
    uint256 hash;
    SecureVector words, passphrase, seed;
    pwallet->GetBip39Data(hash, words, passphrase, seed);
    if (seed.size() != 64) {
        error = "The BIP39 seed of the wallet is not available";
        return false;
    }

    // m_pq/100'/C'/200'/0'/slot': account 200, as the classic pool key
    const uint32_t coinType = (GetParams().NetworkIDString() == CBaseChainParams::MAIN) ? 1900 : 1;
    derivationPath = strprintf("m_pq/100'/%d'/200'/0'/%d'", coinType, slot);
    CExtKeyPQ master, purpose, coin, account, chain, leaf;
    master.SetSeed(seed.data(), seed.size());
    if (!master.Derive(purpose, 100 | BIP32_HARDENED_KEY_LIMIT) ||
        !purpose.Derive(coin, coinType | BIP32_HARDENED_KEY_LIMIT) ||
        !coin.Derive(account, 200 | BIP32_HARDENED_KEY_LIMIT) ||
        !account.Derive(chain, 0 | BIP32_HARDENED_KEY_LIMIT) ||
        !chain.Derive(leaf, slot | BIP32_HARDENED_KEY_LIMIT)) {
        error = "PQ key derivation failed";
        return false;
    }
    signingKey = leaf.GetKey();
    const CPubKey pubkey = signingKey.GetPubKey();
    WitnessStrictAuthScript destination;
    DepinRecipient pool;
    if (!signingKey.IsValid() || !pubkey.IsPQ() || !GetStrictAuthScriptDestinationForPubKey(pubkey, destination) ||
        !DepinRecipient::FromDestination(destination, pool, /*allowPQ=*/true)) {
        error = "The derived key has no strict PQ address";
        return false;
    }
    address = EncodeDestination(destination);
    if (!DepinDeriveReceiveKeys(seed.data(), seed.size(), DepinNetworkId(), pool, kemPublicKey, kemSecretKey)) {
        error = "Deriving the transport key failed";
        return false;
    }
    return true;
}

bool LoadDepinPoolIdentityPQ(CWallet* pwallet, uint32_t slot, std::string& error)
{
    if (!pwallet) {
        error = "DePIN service requires a wallet";
        return false;
    }
    if (!pwallet->IsBip44Enabled()) {
        error = strprintf("The DePIN PQ mode requires an HD wallet with a BIP39 mnemonic (wallet '%s' has none)",
                          pwallet->GetName());
        return false;
    }
    if (!pwallet->IsPQEnabled()) {
        error = strprintf("The DePIN PQ mode requires a PQ wallet (wallet '%s' is not); "
                          "use -depinmode=classic with this wallet", pwallet->GetName());
        return false;
    }
    if (pwallet->IsCrypted()) {
        error = strprintf("DePIN service wallet must not be encrypted (wallet '%s' is)", pwallet->GetName());
        return false;
    }
    CKey key;
    std::string address, path;
    std::vector<unsigned char> ek;
    SecureVector dk;
    if (!DeriveDepinPoolIdentityPQ(pwallet, slot, key, address, ek, dk, path, error)) return false;
    SetDepinPoolIdentityPQ(key, address, slot, ek, dk, pwallet->GetName(), path);
    return true;
}
