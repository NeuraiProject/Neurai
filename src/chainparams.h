// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2016 The Bitcoin Core developers
// Copyright (c) 2017-2020 The Neurai developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef NEURAI_CHAINPARAMS_H
#define NEURAI_CHAINPARAMS_H

#include "chainparamsbase.h"
#include "consensus/params.h"
#include "primitives/block.h"
#include "protocol.h"

#include <algorithm>
#include <array>
#include <functional>
#include <cstdint>
#include <memory>
#include <vector>

struct CDNSSeedData {
    std::string host;
    bool supportsServiceBitsFiltering;
    CDNSSeedData(const std::string &strHost, bool supportsServiceBitsFilteringIn) : host(strHost), supportsServiceBitsFiltering(supportsServiceBitsFilteringIn) {}
};

struct SeedSpec6 {
    uint8_t addr[16];
    uint16_t port;
};

typedef std::map<int, uint256> MapCheckpoints;

struct CCheckpointData {
    MapCheckpoints mapCheckpoints;
};

struct ChainTxData {
    int64_t nTime;
    int64_t nTxCount;
    double dTxRate;
};

/**
 * CChainParams defines various tweakable parameters of a given instance of the
 * Neurai system. There are three: the main network on which people trade goods
 * and services, the public test network which gets reset from time to time and
 * a regression test mode which is intended for private networks only. It has
 * minimal difficulty to ensure that blocks can be found instantly.
 */
class CChainParams
{
public:
    enum Base58Type {
        PUBKEY_ADDRESS,
        SCRIPT_ADDRESS,
        SECRET_KEY,
        EXT_PUBLIC_KEY,
        EXT_SECRET_KEY,
        EXT_PQ_SECRET_KEY,

        MAX_BASE58_TYPES
    };

    const Consensus::Params& GetConsensus() const { return consensus; }
    const CMessageHeader::MessageStartChars& MessageStart() const { return pchMessageStart; }
    int GetDefaultPort() const { return nDefaultPort; }

    bool MiningRequiresPeers() const {return fMiningRequiresPeers; }
    const CBlock& GenesisBlock() const { return genesis; }
    /** Default value for -checkmempool and -checkblockindex argument */
    bool DefaultConsistencyChecks() const { return fDefaultConsistencyChecks; }
    /** Policy: Filter transactions that do not match well-defined patterns */
    bool RequireStandard() const { return fRequireStandard; }
    uint64_t PruneAfterHeight() const { return nPruneAfterHeight; }
    /** Make miner stop after a block is found. In RPC, don't return until nGenProcLimit blocks are generated */
    bool MineBlocksOnDemand() const { return fMineBlocksOnDemand; }
    /** Return the BIP70 network string (main, test or regtest) */
    std::string NetworkIDString() const { return strNetworkID; }
    const std::vector<CDNSSeedData>& DNSSeeds() const { return vSeeds; }
    const std::vector<unsigned char>& Base58Prefix(Base58Type type) const { return base58Prefixes[type]; }
    const std::string& Bech32HRP() const { return strBech32HRP; }
    /** Canonical HRP for generic AuthScript v1 contracts. */
    const std::string& Bech32HRPAuthScript() const { return strBech32HRPAuthScript; }
    /** HRP of the strict PQ family (witness v2). Witness v3 uses Bech32HRP(). */
    const std::string& Bech32HRPStrictPQ() const { return strBech32HRPStrictPQ; }
    int ExtCoinType() const { return nExtCoinType; }
    const std::vector<SeedSpec6>& FixedSeeds() const { return vFixedSeeds; }
    const CCheckpointData& Checkpoints() const { return checkpointData; }
    const std::vector<uint256>& HeaderAnchors() const { return headerAnchors; }
    const ChainTxData& TxData() const { return chainTxData; }
    void UpdateVersionBitsParameters(Consensus::DeploymentPos d, int64_t nStartTime, int64_t nTimeout);
    void UpdateAssetMarkerNip040Height(int nHeight);
    void UpdateDepinTransferStateHeight(int nHeight);
    void UpdateStrictAuthScriptHeight(int nHeight);
    void UpdateZKVerifyHeight(int nHeight) { consensus.nZKVerifyHeight = nHeight; }
    void UpdateZKPublicTreeHeight(int nHeight) { consensus.nZKPublicTreeHeight = nHeight; }
    void UpdateZKPortableTreeHeight(int nHeight) { consensus.nZKPortableTreeHeight = nHeight; }
    void UpdatePoseidonWorkHeight(int nHeight) { consensus.nPoseidonWorkHeight = nHeight; }
    void UpdateAuthScriptBudgetHeight(int nHeight) { consensus.nAuthScriptBudgetHeight = nHeight; }
    void UpdateAssetMessageHeight(int nHeight) { consensus.nAssetMessageHeight = nHeight; }
    void UpdateInputFieldHeight(int nHeight) { consensus.nInputFieldHeight = nHeight; }
    void UpdateAuthScriptTreeHeight(int nHeight) { consensus.nAuthScriptTreeHeight = nHeight; }
    void UpdateMerklePoseidonHeight(int nHeight) { consensus.nMerklePoseidonHeight = nHeight; }
    void UpdateAssetAuthHeight(int nHeight) { consensus.nAssetAuthHeight = nHeight; }
    void UpdateTxHashHeight(int nHeight) { consensus.nTxHashHeight = nHeight; }
    void UpdateNoRbfHeight(int nHeight) { consensus.nNoRbfHeight = nHeight; }
    void UpdateConsensusCleanupHeight(int nHeight) { consensus.nConsensusCleanupHeight = nHeight; }
    void UpdateQualifierRemoveExactHeight(int nHeight) { consensus.nQualifierRemoveExactHeight = nHeight; }
    void UpdateSignatureOpcodesHeight(int nHeight) { consensus.nSignatureOpcodesHeight = nHeight; }
    void UpdateOptInFeaturesHeight(int nHeight) { consensus.nOptInFeaturesHeight = nHeight; }
    void UpdateBlockTimeReductionHeight(int nHeight) { consensus.nBlockTimeReductionHeight = nHeight; }
    /** Unified fork: move every activation height of the fork to nHeight.
     *  Mainnet takes its heights from here (POSITRONIC_HEIGHT), so this is
     *  the one list of what the fork activates. */
    void UpdateUnifiedForkHeight(int nHeight);
    void UpdateSeldonHeight(int height) { consensus.nSeldonHeight = height; }
    void UpdateProtocolVersion(int nVersion) { nProtocolVersion = nVersion; }
    void TurnOffSegwit();
    void TurnOffCSV();
    void TurnOffBIP34();
    void TurnOffBIP65();
    void TurnOffBIP66();
    bool BIP34();
    bool BIP65();
    bool BIP66();
    bool CSVEnabled() const;

    /** XNA Start **/
    const CAmount& IssueAssetBurnAmount() const { return nIssueAssetBurnAmount; }
    const CAmount& ReissueAssetBurnAmount() const { return nReissueAssetBurnAmount; }
    const CAmount& IssueSubAssetBurnAmount() const { return nIssueSubAssetBurnAmount; }
    const CAmount& IssueUniqueAssetBurnAmount() const { return nIssueUniqueAssetBurnAmount; }
    const CAmount& IssueMsgChannelAssetBurnAmount() const { return nIssueMsgChannelAssetBurnAmount; }
    const CAmount& IssueQualifierAssetBurnAmount() const { return nIssueQualifierAssetBurnAmount; }
    const CAmount& IssueSubQualifierAssetBurnAmount() const { return nIssueSubQualifierAssetBurnAmount; }
    const CAmount& IssueRestrictedAssetBurnAmount() const { return nIssueRestrictedAssetBurnAmount; }
    const CAmount& AddNullQualifierTagBurnAmount() const { return nAddNullQualifierTagBurnAmount; }

    const std::string& IssueAssetBurnAddress() const { return strIssueAssetBurnAddress; }
    const std::string& ReissueAssetBurnAddress() const { return strReissueAssetBurnAddress; }
    const std::string& IssueSubAssetBurnAddress() const { return strIssueSubAssetBurnAddress; }
    const std::string& IssueUniqueAssetBurnAddress() const { return strIssueUniqueAssetBurnAddress; }
    const std::string& IssueMsgChannelAssetBurnAddress() const { return strIssueMsgChannelAssetBurnAddress; }
    const std::string& IssueQualifierAssetBurnAddress() const { return strIssueQualifierAssetBurnAddress; }
    const std::string& IssueSubQualifierAssetBurnAddress() const { return strIssueSubQualifierAssetBurnAddress; }
    const std::string& IssueRestrictedAssetBurnAddress() const { return strIssueRestrictedAssetBurnAddress; }
    const std::string& AddNullQualifierTagBurnAddress() const { return strAddNullQualifierTagBurnAddress; }
    const std::string& GlobalBurnAddress() const { return strGlobalBurnAddress; }

    // Several burn purposes can share the same destination.
    std::array<std::reference_wrapper<const std::string>, 10> BurnAddresses() const
    {
        return {strIssueAssetBurnAddress, strReissueAssetBurnAddress,
                strIssueSubAssetBurnAddress, strIssueUniqueAssetBurnAddress,
                strIssueMsgChannelAssetBurnAddress, strIssueQualifierAssetBurnAddress,
                strIssueSubQualifierAssetBurnAddress, strIssueRestrictedAssetBurnAddress,
                strAddNullQualifierTagBurnAddress, strGlobalBurnAddress};
    }

    bool IsBurnAddress(const std::string& address) const
    {
        for (const std::string& burn : BurnAddresses()) {
            if (address == burn) return true;
        }
        return false;
    }

    unsigned int DGWActivationBlock() const { return nDGWActivationBlock; }
    unsigned int MessagingActivationBlock() const { return nMessagingActivationBlock; }
    unsigned int RestrictedActivationBlock() const { return nRestrictedActivationBlock; }

    /** NIP-028: height-aware reorg cap. Returns nMaxReorganizationDepthPost
     *  at and after consensus.nBlockTimeReductionHeight, otherwise
     *  the legacy nMaxReorganizationDepth. On chains that did not opt
     *  in, both values are equal so the function is a no-op. */
    int MaxReorganizationDepth(int nHeight) const {
        return consensus.IsBlockTimeReductionActive(nHeight)
            ? nMaxReorganizationDepthPost
            : nMaxReorganizationDepth;
    }
    /** NIP-028: whether disconnecting the active chain from nForkHeight up to
     *  nTipHeight reaches the default reorg cap. The cap is the same span of
     *  time on both sides of the activation height (60 blocks of 60 s, 120 of
     *  30 s), so a reorg that crosses it counts each disconnected block at the
     *  spacing it was mined under, not at the cap of its first height. */
    bool ReachesMaxReorganizationDepth(int nForkHeight, int nTipHeight) const {
        if (!consensus.IsBlockTimeReductionActive(nTipHeight))
            return int64_t{nTipHeight} - nForkHeight + 1 >= nMaxReorganizationDepth;
        const int nActivation = consensus.nBlockTimeReductionHeight;
        const int64_t nPre = std::max(0, std::min(nTipHeight, nActivation - 1) - nForkHeight + 1);
        const int64_t nPost = std::max(0, nTipHeight - std::max(nForkHeight, nActivation) + 1);
        return nPre * nMaxReorganizationDepthPost + nPost * nMaxReorganizationDepth >=
               int64_t{nMaxReorganizationDepth} * nMaxReorganizationDepthPost;
    }
    int MinReorganizationPeers() const { return nMinReorganizationPeers; }
    /** Protocol version announced in the version handshake. */
    int ProtocolVersion() const { return nProtocolVersion; }
    /** Peers announcing a lower protocol version are refused at handshake. */
    int MinPeerProtocolVersion() const { return nMinPeerProtocolVersion; }
    /** From the NIP-028 height on the tip, peers announcing a lower protocol
     *  version are refused at handshake and dropped from the connected set. */
    int ForkMinPeerProtocolVersion() const { return nForkMinPeerProtocolVersion; }
    bool IsForkPeerFloorActive(int height) const;
    int MinReorganizationAge() const { return nMinReorganizationAge; }

    int GetAssetActivationHeight() const { return nAssetActivationHeight; }
    /** XNA End **/

protected:
    CChainParams() {}

    Consensus::Params consensus;
    CMessageHeader::MessageStartChars pchMessageStart;
    int nDefaultPort;
    uint64_t nPruneAfterHeight;
    std::vector<CDNSSeedData> vSeeds;
    std::vector<unsigned char> base58Prefixes[MAX_BASE58_TYPES];
    std::string strBech32HRP;
    std::string strBech32HRPStrictPQ;
    std::string strBech32HRPAuthScript;
    int nExtCoinType;
    std::string strNetworkID;
    CBlock genesis;
    std::vector<SeedSpec6> vFixedSeeds;
    // Defaults for networks that do not set them (regtest left
    // fMiningRequiresPeers uninitialized: undefined value, UBSan report).
    bool fDefaultConsistencyChecks = false;
    bool fRequireStandard = false;
    bool fMineBlocksOnDemand = false;
    bool fMiningRequiresPeers = false;
    CCheckpointData checkpointData;
    std::vector<uint256> headerAnchors;
    ChainTxData chainTxData;

    /** XNA Start **/
    // Burn Amounts
    CAmount nIssueAssetBurnAmount;
    CAmount nReissueAssetBurnAmount;
    CAmount nIssueSubAssetBurnAmount;
    CAmount nIssueUniqueAssetBurnAmount;
    CAmount nIssueMsgChannelAssetBurnAmount;
    CAmount nIssueQualifierAssetBurnAmount;
    CAmount nIssueSubQualifierAssetBurnAmount;
    CAmount nIssueRestrictedAssetBurnAmount;
    CAmount nAddNullQualifierTagBurnAmount;

    // Burn Addresses
    std::string strIssueAssetBurnAddress;
    std::string strReissueAssetBurnAddress;
    std::string strIssueSubAssetBurnAddress;
    std::string strIssueUniqueAssetBurnAddress;
    std::string strIssueMsgChannelAssetBurnAddress;
    std::string strIssueQualifierAssetBurnAddress;
    std::string strIssueSubQualifierAssetBurnAddress;
    std::string strIssueRestrictedAssetBurnAddress;
    std::string strAddNullQualifierTagBurnAddress;

    // Global Burn Address
    std::string strGlobalBurnAddress;

    unsigned int nDGWActivationBlock;
    unsigned int nMessagingActivationBlock;
    unsigned int nRestrictedActivationBlock;

    int nMaxReorganizationDepth;
    int nMaxReorganizationDepthPost;   // NIP-028
    int nMinReorganizationPeers;
    int nMinReorganizationAge;

    int nProtocolVersion;
    int nMinPeerProtocolVersion;
    int nForkMinPeerProtocolVersion;

    int nAssetActivationHeight;

    uint32_t nKAAAWWWPOWActivationTime;
    /** XNA End **/
};

/**
 * Creates and returns a std::unique_ptr<CChainParams> of the chosen chain.
 * @returns a CChainParams* of the chosen chain.
 * @throws a std::runtime_error if the chain is not supported.
 */
std::unique_ptr<CChainParams> CreateChainParams(const std::string& chain);

/** Startup only, before worker threads. Temporary network lookup without
 *  changing the selected chain or the process-wide header hashing mode. */
std::unique_ptr<CChainParams> CreateTemporaryChainParams(const std::string& chain);

/**
 * Return the currently selected parameters. This won't change after app
 * startup, except for unit tests.
 */
const CChainParams &GetParams();

/**
 * Sets the params returned by Params() to those for the given BIP70 chain name.
 * @throws std::runtime_error when the chain is not supported.
 */
void SelectParams(const std::string& chain, bool fForceBlockNetwork = false);

/**
 * Allows modifying the Version Bits regtest parameters.
 */
void UpdateVersionBitsParameters(Consensus::DeploymentPos d, int64_t nStartTime, int64_t nTimeout);

/**
 * NIP-040 (regtest/tests only): override the asset marker fork height.
 * Regtest defaults to height 1 (xna-native), so functional tests exercise
 * the new format by default; the migration functional test moves the
 * frontier with -nip040height and unit tests call this directly.
 */
void UpdateAssetMarkerNip040Height(int nHeight);

/**
 * DEPIN transfer state (regtest/tests only): override the activation height of
 * the OPEN / CLOSE / SEAL operations. Regtest defaults to height 1; the
 * functional test moves the frontier with -depinstateheight and unit tests
 * call this directly.
 */
void UpdateDepinTransferStateHeight(int nHeight);

/** Regtest only: move the strict AuthScript (witness v2/v3) activation height. */
void UpdateStrictAuthScriptHeight(int nHeight);
void UpdateSignatureOpcodesHeight(int nHeight);
void UpdateOptInFeaturesHeight(int nHeight);
/** Regtest only: schedule NIP-028 (block-time reduction) at this height. */
void UpdateBlockTimeReductionHeight(int nHeight);
void UpdateAuthScriptBudgetHeight(int nHeight);
void UpdateZKVerifyHeight(int nHeight);
void UpdateZKPublicTreeHeight(int nHeight);
void UpdateZKPortableTreeHeight(int nHeight);
void UpdatePoseidonWorkHeight(int nHeight);
void UpdateAssetMessageHeight(int nHeight);
void UpdateInputFieldHeight(int nHeight);
void UpdateAuthScriptTreeHeight(int nHeight);
void UpdateMerklePoseidonHeight(int nHeight);
/** Regtest only: move the NIP-054 OP_CHECKASSETAUTH activation height. */
void UpdateAssetAuthHeight(int nHeight);
void UpdateTxHashHeight(int nHeight);
/** Regtest only: move the no-RBF sequence rule activation height. */
void UpdateNoRbfHeight(int nHeight);
/** Regtest only: move the consensus cleanup (BIP-54 port) activation height. */
void UpdateConsensusCleanupHeight(int nHeight);
void UpdateQualifierRemoveExactHeight(int nHeight);
/** Regtest only: move every activation height of the unified fork to nHeight,
 *  as mainnet will activate them (-forkheight). */
void UpdateUnifiedForkHeight(int nHeight);
/** Regtest and isolated laboratory overrides only. */
void UpdateSeldonHeight(int height);
/** Regtest only: announce another protocol version (-announceversion), so a
 *  node can play one that has not upgraded. */
void UpdateProtocolVersion(int nVersion);

void TurnOffSegwit();

void TurnOffBIP34();

void TurnOffBIP65();

void TurnOffBIP66();

void TurnOffCSV();

/**
 * NIP-026: static chain identifier exposed by OP_CHAINCONTEXT(0x03).
 * Covenants hard-code these integers, so the mapping is consensus.
 * Adding a new network (e.g. signet) requires a new integer here and
 * a coordinated upgrade — unknown networks panic to prevent silent
 * misclassification.
 */
inline uint8_t GetChainIdForParams(const CChainParams& params)
{
    const std::string& id = params.NetworkIDString();
    if (id == CBaseChainParams::MAIN)    return 0;
    if (id == CBaseChainParams::TESTNET) return 1;
    if (id == CBaseChainParams::REGTEST) return 2;
    throw std::runtime_error("GetChainIdForParams: unknown network " + id);
}

#endif // NEURAI_CHAINPARAMS_H
