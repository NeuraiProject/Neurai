// Copyright (c) 2010 Satoshi Nakamoto
// Copyright (c) 2009-2016 The Bitcoin Core developers
// Copyright (c) 2023 The Neurai developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "chainparams.h"
#include "chainparamsanchors.h"
#include "header_anchors.h"
#include "consensus/merkle.h"

#include "tinyformat.h"
#include "util.h"
#include "utilstrencodings.h"
#include "version.h"
#include "arith_uint256.h"

#include <assert.h>
#include <limits>
#include <map>
#include <mutex>
#include "chainparamsseeds.h"

//TODO: Take these out
extern double algoHashTotal[16];
extern int algoHashHits[16];


static CBlock CreateGenesisBlock(const char* pszTimestamp, const CScript& genesisOutputScript, uint32_t nTime, uint32_t nNonce, uint32_t nBits, int32_t nVersion, const CAmount& genesisReward)
{
    CMutableTransaction txNew;
    txNew.nVersion = 1;
    txNew.vin.resize(1);
    txNew.vout.resize(1);
    txNew.vin[0].scriptSig = CScript() << CScriptNum(0) << 486604799 << CScriptNum(4) << std::vector<unsigned char>((const unsigned char*)pszTimestamp, (const unsigned char*)pszTimestamp + strlen(pszTimestamp));
    txNew.vout[0].nValue = genesisReward;
    txNew.vout[0].scriptPubKey = genesisOutputScript;

    CBlock genesis;
    genesis.nTime    = nTime;
    genesis.nBits    = nBits;
    genesis.nNonce   = nNonce;
    genesis.nVersion = nVersion;
    genesis.vtx.push_back(MakeTransactionRef(std::move(txNew)));
    genesis.hashPrevBlock.SetNull();
    genesis.hashMerkleRoot = BlockMerkleRoot(genesis);
    return genesis;
}

static CBlock CreateGenesisBlock(uint32_t nTime, uint32_t nNonce, uint32_t nBits, int32_t nVersion, const CAmount& genesisReward)
{
    const char* pszTimestamp = "Fortune 16/April/2023  Elon Musk agrees A.I. will hit people like an asteroid";
    const CScript genesisOutputScript = CScript() << ParseHex("04678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5f") << OP_CHECKSIG;
    return CreateGenesisBlock(pszTimestamp, genesisOutputScript, nTime, nNonce, nBits, nVersion, genesisReward);
}

void CChainParams::UpdateVersionBitsParameters(Consensus::DeploymentPos d, int64_t nStartTime, int64_t nTimeout)
{
    consensus.vDeployments[d].nStartTime = nStartTime;
    consensus.vDeployments[d].nTimeout = nTimeout;
}

void CChainParams::UpdateAssetMarkerNip040Height(int nHeight)
{
    consensus.nAssetMarkerNip040Height = nHeight;
}

void CChainParams::UpdateStrictAuthScriptHeight(int nHeight)
{
    consensus.nStrictAuthScriptHeight = nHeight;
}

void CChainParams::UpdateDepinTransferStateHeight(int nHeight)
{
    consensus.nDepinTransferStateHeight = nHeight;
}

void CChainParams::UpdateUnifiedForkHeight(int nHeight)
{
    for (const auto height : Consensus::UNIFIED_FORK_HEIGHTS) {
        consensus.*height = nHeight;
    }
}

void CChainParams::TurnOffSegwit() {
	consensus.nSegwitEnabled = false;
}

void CChainParams::TurnOffCSV() {
	consensus.nCSVEnabled = false;
}

void CChainParams::TurnOffBIP34() {
	consensus.nBIP34Enabled = false;
}

void CChainParams::TurnOffBIP65() {
	consensus.nBIP65Enabled = false;
}

void CChainParams::TurnOffBIP66() {
	consensus.nBIP66Enabled = false;
}

bool CChainParams::BIP34() {
	return consensus.nBIP34Enabled;
}

bool CChainParams::BIP65() {
	return consensus.nBIP34Enabled;
}

bool CChainParams::BIP66() {
	return consensus.nBIP34Enabled;
}

bool CChainParams::CSVEnabled() const{
	return consensus.nCSVEnabled;
}


/**
 * Main network
 */
/**
 * What makes a good checkpoint block?
 * + Is surrounded by blocks with reasonable timestamps
 *   (no blocks before with a timestamp after, none after with
 *    timestamp before)
 * + Contains no strange transactions
 */

class CMainParams : public CChainParams {
public:
    CMainParams() {
         strNetworkID = "main";
        consensus.nSubsidyHalvingInterval = 14400;  // Micro halving every 14400 blocks
        consensus.nBIP34Enabled = true;
        consensus.nBIP65Enabled = true;
        consensus.nBIP66Enabled = true;
        consensus.nSegwitEnabled = true;
        consensus.nCSVEnabled = true;
        // Unified fork: mainnet adopts at once every rule that testnet and
        // regtest already run. Each switch below is scheduled and each
        // activation height is MAINNET_FORK_HEIGHT, so setting the fork means
        // changing this one constant. Until then it is INT_MAX and no block
        // applies any of them (fork_parity_tests checks both properties).
        static constexpr int MAINNET_FORK_HEIGHT = std::numeric_limits<int>::max();
        UpdateUnifiedForkHeight(MAINNET_FORK_HEIGHT); // every activation height of the fork
        consensus.nPQWitnessEnabled = true; // PQ (ML-DSA-44) AuthScript
        consensus.nCATEnabled = true;  // OP_CAT (BIP 347)
        consensus.nCTVEnabled = true;  // OP_CTV (BIP 119)
        consensus.nCSFSEnabled = true; // gated by nSignatureOpcodesHeight
        consensus.nTXFIELDEnabled = true; // OP_TXFIELD (NOP7)
        consensus.nSPLITEnabled = true;   // OP_SPLIT (NOP8)
        consensus.nREVERSEBYTESEnabled = true; // OP_REVERSEBYTES
        consensus.nOUTPUTVALUEEnabled = true; // OP_OUTPUTVALUE
        consensus.nOUTPUTSCRIPTEnabled = true; // OP_OUTPUTSCRIPT
        consensus.nOUTPUTASSETFIELDEnabled = true; // OP_OUTPUTASSETFIELD
        consensus.nINPUTASSETFIELDEnabled = true; // OP_INPUTASSETFIELD
        consensus.n64BitIntegersEnabled = true; // 64-bit arithmetic
        consensus.nTXLOCKTIMEEnabled = true; // OP_TXLOCKTIME
        consensus.nINPUTOUTPUTCOUNTEnabled = true; // OP_INPUTCOUNT/OP_OUTPUTCOUNT
        consensus.nREFINPUTSEnabled = true; // NIP-014: tx v3 + vrefin
        consensus.nOUTPUTAUTHCOMMITMENTEnabled = true; // NIP-023: OP_OUTPUTAUTHCOMMITMENT
        consensus.nINPUTVALUEEnabled = true; // NIP-024: OP_INPUTVALUE
        consensus.nCHAINCONTEXTEnabled = true; // NIP-026: OP_CHAINCONTEXT
        consensus.nXNAAssetStrictEnabled = true; // NIP revision 010: strict OP_XNA_ASSET rule; origin/main rule below the fork height
        consensus.nAssetRip5ActivationByHeightEnabled = false; // NIP revision 004: mainnet uses VersionBits (origin/main), not the height-10 shortcut
        // NIP-028: block-time reduction (60s -> 30s) and coupled subsidy
        // halving, with the same post-activation values as testnet.
        consensus.nPowTargetSpacingPost       = 30;
        consensus.nPowTargetTimespanPost      = 2016 * 30;
        consensus.nSubsidyHalvingIntervalPost = 28800;
        consensus.nKeccakBlake2bEnabled       = true;         // NIP-030
        consensus.nMerkleInclusionEnabled     = true;         // NIP-031
        consensus.nModernHashesEnabled        = true;         // NIP-034a
        consensus.nPoseidonEnabled            = true;         // NIP-036
        consensus.nEd25519Enabled             = true;         // NIP-035: gated by nSignatureOpcodesHeight
        consensus.nP256Enabled                = true;         // NIP-060: gated by nSignatureOpcodesHeight
        consensus.nCheckSigAddEnabled         = true;         // NIP-039: gated by nSignatureOpcodesHeight
        consensus.powLimit = uint256S("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
        consensus.kawpowLimit = uint256S("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"); // Estimated starting diff for first 180 kawpow blocks
        consensus.nPowTargetTimespan = 2016 * 60; // 1.4 days
        consensus.nPowTargetSpacing = 1 * 60;
        consensus.fPowAllowMinDifficultyBlocks = false;
        consensus.fPowNoRetargeting = false;
        consensus.nRuleChangeActivationThreshold = 1000;
        consensus.nMinerConfirmationWindow = 2016;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].bit = 28;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nStartTime = 1684274400;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nTimeout = 1704063599; // Sun Dec 31 2023 22:59:59 GMT+0000
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nOverrideRuleChangeActivationThreshold = 108;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nOverrideMinerConfirmationWindow = 144;
        consensus.vDeployments[Consensus::DEPLOYMENT_ASSETS].bit = 6;
        consensus.vDeployments[Consensus::DEPLOYMENT_ASSETS].nStartTime = 1684274400;
        consensus.vDeployments[Consensus::DEPLOYMENT_ASSETS].nTimeout = 1704063599; // Sun Dec 31 2023 22:59:59 GMT+0000
        consensus.vDeployments[Consensus::DEPLOYMENT_ASSETS].nOverrideRuleChangeActivationThreshold = 108;
        consensus.vDeployments[Consensus::DEPLOYMENT_ASSETS].nOverrideMinerConfirmationWindow = 144;
        consensus.vDeployments[Consensus::DEPLOYMENT_MSG_REST_ASSETS].bit = 7; 
        consensus.vDeployments[Consensus::DEPLOYMENT_MSG_REST_ASSETS].nStartTime = 1684274400; 
        consensus.vDeployments[Consensus::DEPLOYMENT_MSG_REST_ASSETS].nTimeout = 1704063599; // Sun Dec 31 2023 22:59:59 GMT+0000
        consensus.vDeployments[Consensus::DEPLOYMENT_MSG_REST_ASSETS].nOverrideRuleChangeActivationThreshold = 108;
        consensus.vDeployments[Consensus::DEPLOYMENT_MSG_REST_ASSETS].nOverrideMinerConfirmationWindow = 144;
        consensus.vDeployments[Consensus::DEPLOYMENT_TRANSFER_SCRIPT_SIZE].bit = 8;
        consensus.vDeployments[Consensus::DEPLOYMENT_TRANSFER_SCRIPT_SIZE].nStartTime = 1684274400;
        consensus.vDeployments[Consensus::DEPLOYMENT_TRANSFER_SCRIPT_SIZE].nTimeout = 1704063599; // Sun Dec 31 2023 22:59:59 GMT+0000
        consensus.vDeployments[Consensus::DEPLOYMENT_TRANSFER_SCRIPT_SIZE].nOverrideRuleChangeActivationThreshold = 208;
        consensus.vDeployments[Consensus::DEPLOYMENT_TRANSFER_SCRIPT_SIZE].nOverrideMinerConfirmationWindow = 288;
        consensus.vDeployments[Consensus::DEPLOYMENT_ENFORCE_VALUE].bit = 9;
        consensus.vDeployments[Consensus::DEPLOYMENT_ENFORCE_VALUE].nStartTime = 1684274400;
        consensus.vDeployments[Consensus::DEPLOYMENT_ENFORCE_VALUE].nTimeout = 1704063599; // Sun Dec 31 2023 22:59:59 GMT+0000
        consensus.vDeployments[Consensus::DEPLOYMENT_ENFORCE_VALUE].nOverrideRuleChangeActivationThreshold = 108;
        consensus.vDeployments[Consensus::DEPLOYMENT_ENFORCE_VALUE].nOverrideMinerConfirmationWindow = 144;
        consensus.vDeployments[Consensus::DEPLOYMENT_COINBASE_ASSETS].bit = 10;
        consensus.vDeployments[Consensus::DEPLOYMENT_COINBASE_ASSETS].nStartTime = 1684274400;
        consensus.vDeployments[Consensus::DEPLOYMENT_COINBASE_ASSETS].nTimeout = 1704063599; // Sun Dec 31 2023 22:59:59 GMT+0000
        consensus.vDeployments[Consensus::DEPLOYMENT_COINBASE_ASSETS].nOverrideRuleChangeActivationThreshold = 400;
        consensus.vDeployments[Consensus::DEPLOYMENT_COINBASE_ASSETS].nOverrideMinerConfirmationWindow = 500;


        uint32_t nGenesisTime = 1681720840;

        // The best chain should have at least this much work
        consensus.nMinimumChainWork = uint256S("0x00000000000000000000000000000000000000000000000489ec36f3606a69da"); // block 1816500

        // By default assume that the signatures in ancestors of this block are valid.
        consensus.defaultAssumeValid = uint256S("0x00000000000dbfc94f2f79806e254bb9c364382f066cf1dc41b73d5bde8c86ac"); // Verified mainnet block 1816500

        /**
         * The message start string is designed to be unlikely to occur in normal data.
         * The characters are rarely used upper ASCII, not valid as UTF-8, and produce
         * a large 32-bit integer with any alignment.
         */
        pchMessageStart[0] = 0x4e; // N
        pchMessageStart[1] = 0x45; // E
        pchMessageStart[2] = 0x55; // U
        pchMessageStart[3] = 0x52; // R
        nDefaultPort = 19000;
        nPruneAfterHeight = 100000;

        // KAWPOW from the block after the genesis on. Must be set BEFORE any
        // block hash below is computed: GetHash() picks the algorithm from the
        // process-wide nKAWPOWActivationTime, which still holds 0 (KAWPOW for
        // every header) the first time a process builds these params.
        nKAAAWWWPOWActivationTime = nGenesisTime + 1;
        nKAWPOWActivationTime = nKAAAWWWPOWActivationTime;

        genesis = CreateGenesisBlock(nGenesisTime, 7131026, 0x1e00ffff, 4, 50000 * COIN);

        consensus.hashGenesisBlock = genesis.GetX16RHash();

        assert(consensus.hashGenesisBlock == uint256S("00000044d33c0c0ba019be5c0249730424a69cb4c222153322f68c6104484806"));
        assert(genesis.hashMerkleRoot == uint256S("4b28bf93d960cd83d1889757381d5a587208464e9075bdc0739151fbe15f5951"));

        vSeeds.emplace_back("dns.neurai.org", false);
        vSeeds.emplace_back("neurai.satopool.com", false);
        vSeeds.emplace_back("seed1.neurai.org", false);
        vSeeds.emplace_back("seed2.neurai.org", false);
        vSeeds.emplace_back("seed3.neurai.org", false);
        vSeeds.emplace_back("neurai-ipv6.neuraiexplorer.com", false);
        vSeeds.emplace_back("neurai-ipv4.neuraiexplorer.com", false);
        vSeeds.emplace_back("main-seed.neurai.top", false);
        vSeeds.emplace_back("node.neurai.org", false);

        base58Prefixes[PUBKEY_ADDRESS] = std::vector<unsigned char>(1,53); //N
        base58Prefixes[SCRIPT_ADDRESS] = std::vector<unsigned char>(1,117);
        base58Prefixes[SECRET_KEY] =     std::vector<unsigned char>(1,128);
        base58Prefixes[EXT_PUBLIC_KEY]    = {0x04, 0x88, 0xB2, 0x1E};
        base58Prefixes[EXT_SECRET_KEY]    = {0x04, 0x88, 0xAD, 0xE4};
        base58Prefixes[EXT_PQ_SECRET_KEY] = {0x04, 0x88, 0xAC, 0x24}; // xpqp... (mainnet)
        strBech32HRP = "nq";
        strBech32HRPAuthScript = "nc";
        strBech32HRPStrictPQ = "pq";

        // Neurai BIP44 cointype in mainnet is '0'
        nExtCoinType = 0;

        vFixedSeeds = std::vector<SeedSpec6>(pnSeed6_main, pnSeed6_main + ARRAYLEN(pnSeed6_main));

        fDefaultConsistencyChecks = false;
        fRequireStandard = true;
        fMineBlocksOnDemand = false;
        fMiningRequiresPeers = true;
   
	checkpointData = (CCheckpointData) {
            {
                // No height-0 entry. The genesis is already pinned by
                // hashGenesisBlock, no fork can be older than it, and a
                // recognised genesis checkpoint would only narrow the block
                // index PoW audit (RevalidateBlockIndexPoW) to height 0.
                { 1000, uint256S("0x000002f94d6d13b28e16b63d31fc1ec8e239c24d984f016832ffd77d1d942be7")},
                { 5000, uint256S("0x00000002c8e014859dcf88659b68bc8e7446f9f768b7ad58345abb0c5728baef")},
                { 10000, uint256S("0x00000001189e35e795f531f86ded4adef83962035e602181355c935734bbf169")},
                { 20000, uint256S("0x00000005883ce924be51c43b617ead2f156c1882c6644e1c3a4f41e7d2c24d3c")},
                { 27000, uint256S("0x00000000ab0d7c1f1e2d8ad3f195474c616e95b7a5d12b20916d0f5a63135cb7")},
                { 37000, uint256S("0x0000000069fcc1a9e0f405afc967ca432271439288d58aa1db7103ef370ca3ff")},
                { 43000, uint256S("0x00000002397ff101430416d3366690b15cf81e9e7ae6d4b44100b24a09f106c8")},
                { 55300, uint256S("0x000000004680b6917faa6c2bb21c5339a1c4b5275aa3e0dd6c19ddfe5e8ec463")},
                { 58150, uint256S("0x00000000155b81afb6ac20009e45eb98c9810fb4dd5501e9f636c7951ae5f768")},
                { 61000, uint256S("0x0000000002441c4a83360da932cfd929048d52ba752464ad793191ef85f956cc")},
                { 70100, uint256S("0x00000000000a431aa2f41657f5b46e3c86fc0489aeba6ea2550054b46ca8c5d1")},
                { 158000, uint256S("0x0000000000024416ff91d4102b2d3b7302929283ad42192e2f09a8539a4cf343")},
                { 190000, uint256S("0x0000000000011d26a3cfdd8cbe23fc223722c82969b86d0a6282bf62558097bd")},
                { 216000, uint256S("0x000000000001d989bfce030064cf3693621922cb2425ac6477ae8779600a4261")},
                { 235000, uint256S("0x00000000000148a02dfe4d476bec0e15edb8aba16aa5bbc250d39f9feec94083")},
                { 304000, uint256S("0x000000000001b89a5b02d73f9835199d64e1fac2f276bc7b8783eaa3d8ab2d30")},
                { 432000, uint256S("0x000000000001ce8ae0ee5a9a629ac8434a7e2ed371112a1737dadc5a7ae5b200")},
	            { 1180000, uint256S("0x00000000000b01a49d709ff53ab480765cff9136bbd7237be66fd6ef079faa19")},
                { 1330000, uint256S("0x00000000000e22514b7645a6901c97cf91e227fc9615a536f69ae4e1e53a9785")},
                // Consensus decision (v1.0.6, KAWPOW header-height fix): upgraded nodes
                // reject any fork below this block that does not connect to it. Must be
                // coordinated and announced. Historical checkpoint; header-height equality has a separate activation.
                { 1733712, uint256S("0x000000000065bd9be24a1328484cc1904c5d6f8bc8986088bb1f84c26bed6897")},
                // Independently verified mainnet reference for the maintenance release.
                { 1816500, uint256S("0x00000000000dbfc94f2f79806e254bb9c364382f066cf1dc41b73d5bde8c86ac")}
            }
        };

        // Independently verified mainnet header anchors. Test networks remain
        // empty; see contrib/devtools/header-anchors.md for the update process.
        static_assert(HeaderAnchorData::INTERVAL == HEADER_ANCHOR_INTERVAL, "anchor interval mismatch");
        headerAnchors.reserve(sizeof(HeaderAnchorData::MAINNET) / sizeof(HeaderAnchorData::MAINNET[0]));
        for (const char* hash : HeaderAnchorData::MAINNET) headerAnchors.push_back(uint256S(hash));

        chainTxData = ChainTxData{
            1791563969, // * UNIX timestamp of last known number of transactions
            2439721,    // * total number of transactions between genesis and that timestamp
                        //   (the tx=... number in the SetBestChain debug.log lines)
            0.01839593356496156 // * estimated transactions per second from the preceding 10080 blocks
        };

        /** XNA Start **/
        // Burn Amounts
        nIssueAssetBurnAmount = 1000 * COIN;
        nReissueAssetBurnAmount = 200 * COIN;
        nIssueSubAssetBurnAmount = 200 * COIN;
        nIssueUniqueAssetBurnAmount = 10 * COIN;
        nIssueMsgChannelAssetBurnAmount = 200 * COIN;
        nIssueQualifierAssetBurnAmount = 2000 * COIN;
        nIssueSubQualifierAssetBurnAmount = 200 * COIN;
        nIssueRestrictedAssetBurnAmount = 3000 * COIN;
        nAddNullQualifierTagBurnAmount = .2 * COIN;
        
        //Global Burn Address
        strGlobalBurnAddress = "NbURNXXXXXXXXXXXXXXXXXXXXXXXT65Gdr";

        // Burn Addresses
        strIssueAssetBurnAddress = "NbURNXXXXXXXXXXXXXXXXXXXXXXXT65Gdr";
        strReissueAssetBurnAddress = "NXReissueAssetXXXXXXXXXXXXXXWLe4Ao";
        strIssueSubAssetBurnAddress = "NXissueSubAssetXXXXXXXXXXXXXX6B2JF";
        strIssueUniqueAssetBurnAddress = "NXissueUniqueAssetXXXXXXXXXXUBzP4Z";
        strIssueMsgChannelAssetBurnAddress = "NXissueMsgChanneLAssetXXXXXXTUzrtJ";
        strIssueQualifierAssetBurnAddress = "NXissueQuaLifierXXXXXXXXXXXXWurNcU";
        strIssueSubQualifierAssetBurnAddress = "NXissueSubQuaLifierXXXXXXXXXV71vM3";
        strIssueRestrictedAssetBurnAddress = "NXissueRestrictedXXXXXXXXXXXWpXx4H";
        strAddNullQualifierTagBurnAddress = "NXaddTagBurnXXXXXXXXXXXXXXXXWucUTr";

        // DGW Activation
        nDGWActivationBlock = 1;

        // NIP-028: 60 blocks x 60s before the block-time reduction and
        // 120 blocks x 30s from it on: 60 minutes either way.
        nMaxReorganizationDepth = 60;
        nMaxReorganizationDepthPost = 120;
        nMinReorganizationPeers = 6;
        nMinReorganizationAge = 60 * 60 * 12; // 12 hours
        // Announced before the fork so upgraded nodes can be counted; required
        // from it, which leaves out 1.0.7 and 2.0 builds without the fork height.
        nProtocolVersion = UNIFIED_FORK_VERSION;
        nMinPeerProtocolVersion = MIN_PEER_PROTO_VERSION;
        nForkMinPeerProtocolVersion = UNIFIED_FORK_VERSION;

        nAssetActivationHeight = 10; // Asset activated block height
        nMessagingActivationBlock = 10; // Messaging activated block height
        nRestrictedActivationBlock = 10; // Restricted activated block height

        // The KAWPOW activation time itself is set before the genesis above.
        // First height at which a KAWPOW header's declared nHeight must match the
        // contextual chain height (see ContextualCheckBlockHeader, "bad-blk-height").
        // Production activation of the mandatory soft fork, coordinated ~2026-08-16
        // (Sunday). Shared with the asset-overflow rule below (single activation).
        // Must match origin/main (546780b): these rules are already live on mainnet.
        consensus.nKAWPOWHeaderHeightCheckActivation = 1739500;
        // Asset transfer overflow / range enforcement in CheckTxAssets. Same
        // production activation height as the KAWPOW header-height fix (~2026-08-16).
        consensus.nAssetTransferOverflowCheckActivation = 1739500;
    }
};

/**
 * Testnet (v7)
 */
class CTestNetParams : public CChainParams {
public:
    CTestNetParams() {
        strNetworkID = "test";
        consensus.nSubsidyHalvingInterval = 14400;  // Micro halving every 14400 blocks
        consensus.nCoinbaseMaturity = COINBASE_MATURITY_TESTNET;
        consensus.nBIP34Enabled = true;
        consensus.nBIP65Enabled = true;
        consensus.nBIP66Enabled = true;
        consensus.nSegwitEnabled = true;
        consensus.nCSVEnabled = true;
        // Testnet reset (plan 2026-09-26 v2): blocks 1-9 run the rules that
        // predate the new NIPs and block 10 is the first block that applies
        // all of them. Assets/RIP5 and the v1.0.6 fixes are not part of that
        // set: they are active from genesis.
        static constexpr int TESTNET_FEATURES_HEIGHT = 10;
        consensus.nOptInFeaturesHeight = TESTNET_FEATURES_HEIGHT; // every opt-in switch below applies from this height
        consensus.nPQWitnessEnabled = true; // PQ (ML-DSA-44) AuthScript, from nOptInFeaturesHeight
        consensus.nStrictAuthScriptHeight = TESTNET_FEATURES_HEIGHT; // strict AuthScript families (witness v2/v3) and NIP-041
        consensus.nCATEnabled = true;  // OP_CAT (BIP 347) active on testnet
        consensus.nCTVEnabled = true;  // OP_CTV (BIP 119) active on testnet
        consensus.nCSFSEnabled = true;  // OP_CHECKSIGFROMSTACK
        consensus.nSignatureOpcodesHeight = TESTNET_FEATURES_HEIGHT; // CSFS, Ed25519, CHECKSIGADD
        consensus.nZKVerifyHeight = TESTNET_FEATURES_HEIGHT;
        consensus.nZKPublicTreeHeight = TESTNET_FEATURES_HEIGHT; // C5 profile-2 public transitions; TEST nodes must upgrade before spending C5
        consensus.nZKPortableTreeHeight = TESTNET_FEATURES_HEIGHT; // C6 profile-3 portable transitions
        consensus.nPoseidonWorkHeight = TESTNET_FEATURES_HEIGHT;
        consensus.nAuthScriptBudgetHeight = TESTNET_FEATURES_HEIGHT; // NIP-046
        consensus.nAssetMessageHeight = TESTNET_FEATURES_HEIGHT; // NIP-043
        consensus.nInputFieldHeight = TESTNET_FEATURES_HEIGHT; // NIP-043
        consensus.nAuthScriptTreeHeight = TESTNET_FEATURES_HEIGHT; // NIP-044
        consensus.nMerklePoseidonHeight = TESTNET_FEATURES_HEIGHT; // NIP-043
        consensus.nAssetAuthHeight = TESTNET_FEATURES_HEIGHT; // NIP-054
        consensus.nTxHashHeight = TESTNET_FEATURES_HEIGHT; // NIP-042
        consensus.nTXFIELDEnabled = true; // OP_TXFIELD (NOP7) active on testnet
        consensus.nSPLITEnabled = true;   // OP_SPLIT (NOP8) active on testnet
        consensus.nREVERSEBYTESEnabled = true; // OP_REVERSEBYTES active on testnet
        consensus.nOUTPUTVALUEEnabled = true; // OP_OUTPUTVALUE active on testnet
        consensus.nOUTPUTSCRIPTEnabled = true; // OP_OUTPUTSCRIPT active on testnet
        consensus.nOUTPUTASSETFIELDEnabled = true; // OP_OUTPUTASSETFIELD active on testnet
        consensus.nINPUTASSETFIELDEnabled = true; // OP_INPUTASSETFIELD active on testnet
        consensus.n64BitIntegersEnabled = true; // 64-bit arithmetic active on testnet
        consensus.nTXLOCKTIMEEnabled = true; // OP_TXLOCKTIME active on testnet
        consensus.nINPUTOUTPUTCOUNTEnabled = true; // OP_INPUTCOUNT/OP_OUTPUTCOUNT active on testnet
        consensus.nREFINPUTSEnabled = true; // NIP-014: tx v3 + vrefin active on testnet
        consensus.nOUTPUTAUTHCOMMITMENTEnabled = true; // NIP-023: OP_OUTPUTAUTHCOMMITMENT active on testnet
        consensus.nINPUTVALUEEnabled = true; // NIP-024: OP_INPUTVALUE active on testnet
        consensus.nCHAINCONTEXTEnabled = true; // NIP-026: OP_CHAINCONTEXT active on testnet
        consensus.nXNAAssetStrictEnabled = true; // NIP revision 010: strict OP_XNA_ASSET rule is de-facto consensus on testnet
        consensus.nAssetMarkerNip040Height = TESTNET_FEATURES_HEIGHT; // NIP-040: rvn->xna marker migration; blocks 1-9 carry rvn and rvn UTXOs migrate on spend, which rehearses the future mainnet migration
        consensus.nDepinTransferStateHeight = TESTNET_FEATURES_HEIGHT; // DEPIN transfer state (OPEN/CLOSE/SEAL)
        consensus.nNoRbfHeight = TESTNET_FEATURES_HEIGHT; // No-RBF sequence rule; retroactive on the running testnet, which never used BIP 125 signals
        // Consensus cleanup (BIP-54 port): a future height on the running
        // testnet, so the activation is crossed while mining.
        static constexpr int TESTNET_CONSENSUS_CLEANUP_HEIGHT = 100000;
        consensus.nConsensusCleanupHeight = TESTNET_CONSENSUS_CLEANUP_HEIGHT;
        consensus.nAssetRip5ActivationByHeightEnabled = true; // NIP revision 004: testnet activates assets/RIP5 by height (1)
        consensus.nAssetsActiveFromGenesis = true; // assets, RIP5 and asset VersionBits deployments: pure rule from genesis, no tip-based latch
        // NIP-028: block-time reduction (60s -> 30s) and coupled subsidy
        // halving, from the same height as every other new rule. The halving
        // interval is doubled so the wall-clock micro-halving cadence
        // (~10 days) is preserved across the spacing change.
        consensus.nBlockTimeReductionHeight   = TESTNET_FEATURES_HEIGHT;
        consensus.nPowTargetSpacingPost       = 30;
        consensus.nPowTargetTimespanPost      = 2016 * 30;
        consensus.nSubsidyHalvingIntervalPost = 28800;
        consensus.nKeccakBlake2bEnabled       = true;         // NIP-030: from nOptInFeaturesHeight
        consensus.nMerkleInclusionEnabled     = true;         // NIP-031: from nOptInFeaturesHeight
        consensus.nModernHashesEnabled        = true;         // NIP-034a: from nOptInFeaturesHeight
        consensus.nPoseidonEnabled            = true;         // NIP-036: from nOptInFeaturesHeight
        consensus.nEd25519Enabled             = true;         // NIP-035: from nOptInFeaturesHeight
        consensus.nP256Enabled                = true;         // NIP-060: from nOptInFeaturesHeight and nSignatureOpcodesHeight
        consensus.nCheckSigAddEnabled         = true;         // NIP-039: from nOptInFeaturesHeight
        consensus.powLimit = uint256S("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
        consensus.kawpowLimit = uint256S("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"); // Estimated starting diff for first 180 kawpow blocks
        consensus.nPowTargetTimespan = 2016 * 60; // 1.4 days
        consensus.nPowTargetSpacing = 1 * 60;
        consensus.fPowAllowMinDifficultyBlocks = true;
        consensus.fPowNoRetargeting = false;
        consensus.nRuleChangeActivationThreshold = 1000; // Approx 80% of 2016
        consensus.nMinerConfirmationWindow = 2016; // nPowTargetTimespan / nPowTargetSpacing
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].bit = 28;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nStartTime = 0;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nTimeout = 1893452400;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nOverrideRuleChangeActivationThreshold = 108;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nOverrideMinerConfirmationWindow = 144;
        consensus.vDeployments[Consensus::DEPLOYMENT_ASSETS].bit = 6;
        consensus.vDeployments[Consensus::DEPLOYMENT_ASSETS].nStartTime = 0;
        consensus.vDeployments[Consensus::DEPLOYMENT_ASSETS].nTimeout = 1893452400;
        consensus.vDeployments[Consensus::DEPLOYMENT_ASSETS].nOverrideRuleChangeActivationThreshold = 108;
        consensus.vDeployments[Consensus::DEPLOYMENT_ASSETS].nOverrideMinerConfirmationWindow = 144;
        consensus.vDeployments[Consensus::DEPLOYMENT_MSG_REST_ASSETS].bit = 7; 
        consensus.vDeployments[Consensus::DEPLOYMENT_MSG_REST_ASSETS].nStartTime = 0; 
        consensus.vDeployments[Consensus::DEPLOYMENT_MSG_REST_ASSETS].nTimeout = 1893452400; //	Mon Dec 31 2029 23:00:00 GMT+0000
        consensus.vDeployments[Consensus::DEPLOYMENT_MSG_REST_ASSETS].nOverrideRuleChangeActivationThreshold = 108;
        consensus.vDeployments[Consensus::DEPLOYMENT_MSG_REST_ASSETS].nOverrideMinerConfirmationWindow = 144;
        consensus.vDeployments[Consensus::DEPLOYMENT_TRANSFER_SCRIPT_SIZE].bit = 8;
        consensus.vDeployments[Consensus::DEPLOYMENT_TRANSFER_SCRIPT_SIZE].nStartTime = 0;
        consensus.vDeployments[Consensus::DEPLOYMENT_TRANSFER_SCRIPT_SIZE].nTimeout = 1893452400;
        consensus.vDeployments[Consensus::DEPLOYMENT_TRANSFER_SCRIPT_SIZE].nOverrideRuleChangeActivationThreshold = 208;
        consensus.vDeployments[Consensus::DEPLOYMENT_TRANSFER_SCRIPT_SIZE].nOverrideMinerConfirmationWindow = 288;
        consensus.vDeployments[Consensus::DEPLOYMENT_ENFORCE_VALUE].bit = 9;
        consensus.vDeployments[Consensus::DEPLOYMENT_ENFORCE_VALUE].nStartTime = 0;
        consensus.vDeployments[Consensus::DEPLOYMENT_ENFORCE_VALUE].nTimeout = 1893452400;
        consensus.vDeployments[Consensus::DEPLOYMENT_ENFORCE_VALUE].nOverrideRuleChangeActivationThreshold = 108;
        consensus.vDeployments[Consensus::DEPLOYMENT_ENFORCE_VALUE].nOverrideMinerConfirmationWindow = 144;
        consensus.vDeployments[Consensus::DEPLOYMENT_COINBASE_ASSETS].bit = 10;
        consensus.vDeployments[Consensus::DEPLOYMENT_COINBASE_ASSETS].nStartTime = 0;
        consensus.vDeployments[Consensus::DEPLOYMENT_COINBASE_ASSETS].nTimeout = 1893452400;
        consensus.vDeployments[Consensus::DEPLOYMENT_COINBASE_ASSETS].nOverrideRuleChangeActivationThreshold = 400;
        consensus.vDeployments[Consensus::DEPLOYMENT_COINBASE_ASSETS].nOverrideMinerConfirmationWindow = 500;

        // The best chain should have at least this much work.
        consensus.nMinimumChainWork = uint256S("0x00");

        // By default assume that the signatures in ancestors of this block are valid.
        consensus.defaultAssumeValid = uint256S("0x00");


        pchMessageStart[0] = 0x52; // R
        pchMessageStart[1] = 0x55; // U
        pchMessageStart[2] = 0x45; // E
        pchMessageStart[3] = 0x4e; // N
        nDefaultPort = 19100;
        nPruneAfterHeight = 1000;

        // SHA256 testnet: KAWPOW never activates — keeps Bitcoin-style 4-byte nNonce format
        // Must be set BEFORE the genesis hash below is computed
        nKAAAWWWPOWActivationTime = 0xFFFFFFFF;
        nKAWPOWActivationTime = nKAAAWWWPOWActivationTime;

        // Genesis of the reset testnet (2026-11-05): fixed time, nonce and hash,
        // same coinbase as before. Every node starts from this block.
        static const uint32_t TESTNET_GENESIS_TIME = 1793836800; // 2026-11-05 00:00:00 UTC
        static const uint32_t TESTNET_GENESIS_NONCE = 2915850;
        static const char* TESTNET_GENESIS_HASH = "000000c710413a4265a996d30c86043aedef6a563900f1bc43fea61d5b2dc77d";

        uint32_t nGenesisTime = TESTNET_GENESIS_TIME;
        genesis = CreateGenesisBlock(nGenesisTime, TESTNET_GENESIS_NONCE, 0x1e00ffff, 2, 50000 * COIN);
        // Block hashes follow the process-wide block network (bNetwork, see
        // finding #17): SHA256d in a process running as testnet (neuraid and
        // neurai-qt select it) or regtest, which is the network's hash and is
        // pinned here. Processes that build these params without selecting a
        // block network (unit-test fixtures, neurai-tx) hash with the X16R
        // family; they mine a nonce valid under their own hashing so the
        // genesis stays self-consistent there.
        if (bNetwork.fSHA256Mining) {
            consensus.hashGenesisBlock = genesis.GetHash();
            assert(consensus.hashGenesisBlock == uint256S(TESTNET_GENESIS_HASH));
        } else {
            // Mining from nonce 0 takes about 2^24 hashes, and these params are
            // built again on every SelectParams(TESTNET): unit tests do it
            // dozens of times. The nonce found is remembered per hashing setup,
            // told apart by the hash of the header at nonce 0, so the result
            // is the same as mining again.
            static std::mutex cs_mined_nonces;
            static std::map<uint256, uint32_t> mined_nonces;
            arith_uint256 hashTarget = arith_uint256().SetCompact(genesis.nBits);
            genesis.nNonce = 0;
            const uint256 hashAtNonceZero = genesis.GetHash();
            {
                std::lock_guard<std::mutex> lock(cs_mined_nonces);
                auto mined = mined_nonces.find(hashAtNonceZero);
                if (mined != mined_nonces.end()) {
                    genesis.nNonce = mined->second;
                } else {
                    while (UintToArith256(genesis.GetHash()) > hashTarget) {
                        ++genesis.nNonce;
                    }
                    mined_nonces.emplace(hashAtNonceZero, genesis.nNonce);
                }
            }
            consensus.hashGenesisBlock = genesis.GetHash();
        }

        assert(genesis.hashMerkleRoot == uint256S("4b28bf93d960cd83d1889757381d5a587208464e9075bdc0739151fbe15f5951"));

        vFixedSeeds.clear();
        vSeeds.clear();

        vSeeds.emplace_back("testnet1.neurai.org", false);
        vSeeds.emplace_back("testnet2.neurai.org", false);
        vSeeds.emplace_back("testnet3.neurai.org", false);
        vSeeds.emplace_back("seed-testnet.neurai.org", false);
        vSeeds.emplace_back("testnet.neurai.top", false);

        base58Prefixes[PUBKEY_ADDRESS] = std::vector<unsigned char>(1,127); //t
        base58Prefixes[SCRIPT_ADDRESS] = std::vector<unsigned char>(1,196);
        base58Prefixes[SECRET_KEY] =     std::vector<unsigned char>(1,239);
        base58Prefixes[EXT_PUBLIC_KEY]    = {0x04, 0x35, 0x87, 0xCF};
        base58Prefixes[EXT_SECRET_KEY]    = {0x04, 0x35, 0x83, 0x94};
        base58Prefixes[EXT_PQ_SECRET_KEY] = {0x04, 0x35, 0x81, 0xD5}; // tpqp... (testnet)
        strBech32HRP = "tnq";
        strBech32HRPAuthScript = "tnc";
        strBech32HRPStrictPQ = "tpq";

        // Neurai BIP44 cointype in testnet
        nExtCoinType = 1;

        vFixedSeeds = std::vector<SeedSpec6>(pnSeed6_test, pnSeed6_test + ARRAYLEN(pnSeed6_test));

        fDefaultConsistencyChecks = false;
        fRequireStandard = false;
        fMineBlocksOnDemand = false;
        fMiningRequiresPeers = true;

        checkpointData = (CCheckpointData) {
            {
              {0, genesis.GetHash()}
            }
        };

        chainTxData = ChainTxData{
            nGenesisTime, // * UNIX timestamp of last known number of transactions
            0,          // * total number of transactions between genesis and that timestamp
                        //   (the tx=... number in the SetBestChain debug.log lines)
            0           // * estimated number of transactions per second after that timestamp
        };

        /** XNA Start **/
        // Burn Amounts
        nIssueAssetBurnAmount = 1000 * COIN;
        nReissueAssetBurnAmount = 200 * COIN;
        nIssueSubAssetBurnAmount = 200 * COIN;
        nIssueUniqueAssetBurnAmount = 10 * COIN;
        nIssueMsgChannelAssetBurnAmount = 200 * COIN;
        nIssueQualifierAssetBurnAmount = 2000 * COIN;
        nIssueSubQualifierAssetBurnAmount = 200 * COIN;
        nIssueRestrictedAssetBurnAmount = 3000 * COIN;
        nAddNullQualifierTagBurnAmount = .2 * COIN;

        //Global Burn Address
        strGlobalBurnAddress = "tBURNXXXXXXXXXXXXXXXXXXXXXXXVZLroy";

        // Burn Addresses 
        strIssueAssetBurnAddress = strGlobalBurnAddress;
        strReissueAssetBurnAddress = "tAssetXXXXXXXXXXXXXXXXXXXXXXas6pz8";
        strIssueSubAssetBurnAddress = "tSubAssetXXXXXXXXXXXXXXXXXXXXGTvF4";
        strIssueUniqueAssetBurnAddress = "tUniqueAssetXXXXXXXXXXXXXXXXVCgpLs";
        strIssueMsgChannelAssetBurnAddress = "tMsgChanneLAssetXXXXXXXXXXXXVsJoya";
        strIssueQualifierAssetBurnAddress = "tQuaLifierXXXXXXXXXXXXXXXXXXT5czoV";
        strIssueSubQualifierAssetBurnAddress = "tSubQuaLifierXXXXXXXXXXXXXXXW5MmGk";
        strIssueRestrictedAssetBurnAddress = "tRestrictedXXXXXXXXXXXXXXXXXVyPBEK";
        strAddNullQualifierTagBurnAddress = "tTagBurnXXXXXXXXXXXXXXXXXXXXYm6pxA";

        // DGW Activation
        nDGWActivationBlock = 1;

        // NIP-028: 60 blocks x 60s before the block-time reduction and
        // 120 blocks x 30s from it on: 60 minutes either way.
        nMaxReorganizationDepth     = 60;
        nMaxReorganizationDepthPost = 120;
        nMinReorganizationPeers = 6;
        nMinReorganizationAge = 60 * 60 * 12; // 12 hours
        // The mainnet fork version, required from the first handshake: it
        // separates the reset testnet from nodes of the previous one, which
        // share the "RUEN" message start and announce protocol 70030.
        nProtocolVersion = UNIFIED_FORK_VERSION;
        nMinPeerProtocolVersion = UNIFIED_FORK_VERSION;
        nForkMinPeerProtocolVersion = UNIFIED_FORK_VERSION;

        nAssetActivationHeight = 1; // Asset activated block height
        nMessagingActivationBlock = 1; // Messaging activated block height
        nRestrictedActivationBlock = 1; // Restricted activated block height

        // KAWPOW header-height rule (origin/main d741868): enforced from height 0 for
        // parity with mainnet's code path, but inert here: testnet is SHA256d
        // (nKAWPOWActivationTime = 0xFFFFFFFF), so no header ever takes the KAWPOW
        // checkpoint shortcut the rule protects.
        consensus.nKAWPOWHeaderHeightCheckActivation = 0;
        // Asset transfer overflow/range enforcement (origin/main 9568f3b) active from
        // height 0 (parity with regtest). The rule applies retroactively on the live
        // testnet chain, so before setting 0 the whole history was replayed with the
        // rule enforced: full -reindex + sync to tip 346486
        // (000022ada50f5b1414eacbb832cdc7bfafded59769beae95ceee1f101c96490a, 2026-08-19)
        // with zero asset-amount rejections. See
        // NIP/190826-port-main-kawpow-height-asset-overflow.md, 3.2.1 / 7.2.
        consensus.nAssetTransferOverflowCheckActivation = 0;

        /** XNA End **/
    }
};

/**
 * Regression test
 */
class CRegTestParams : public CChainParams {
public:
    CRegTestParams() {
        strNetworkID = "regtest";
        consensus.nSubsidyHalvingInterval = 14400;  // Micro halving every 14400 blocks
        consensus.nBIP34Enabled = true;
        consensus.nBIP65Enabled = true;
        consensus.nBIP66Enabled = true;
        consensus.nSegwitEnabled = true;
        consensus.nCSVEnabled = true;
        consensus.nOptInFeaturesHeight = 0; // opt-in switches active from genesis; activation tests move it via -optinfeaturesheight
        consensus.nPQWitnessEnabled = true; // PQ (ML-DSA-44) active on regtest
        consensus.nStrictAuthScriptHeight = 0; // strict AuthScript families (witness v2/v3) active from genesis on regtest; activation tests move it via -strictauthscriptheight
        consensus.nCATEnabled = true;  // OP_CAT (BIP 347) active on regtest
        consensus.nCTVEnabled = true;  // OP_CTV (BIP 119) active on regtest
        consensus.nCSFSEnabled = true;  // OP_CHECKSIGFROMSTACK active on regtest
        consensus.nZKVerifyHeight = 0;
        consensus.nZKPublicTreeHeight = 0;
        consensus.nZKPortableTreeHeight = 0;
        consensus.nPoseidonWorkHeight = 0;
        consensus.nAuthScriptBudgetHeight = 0; // NIP-046: regtest
        consensus.nAssetMessageHeight = 0; // NIP-043: regtest
        consensus.nInputFieldHeight = 0; // NIP-043: regtest
        consensus.nAuthScriptTreeHeight = 0; // NIP-044: reset testnet / regtest only
        consensus.nMerklePoseidonHeight = 0; // NIP-043: regtest
        consensus.nAssetAuthHeight = 0; // NIP-054: regtest; tests move it via -assetauthheight
        consensus.nTxHashHeight = 0; // NIP-042: active by default on regtest
        consensus.nTXFIELDEnabled = true; // OP_TXFIELD (NOP7) active on regtest
        consensus.nSPLITEnabled = true;   // OP_SPLIT (NOP8) active on regtest
        consensus.nREVERSEBYTESEnabled = true; // OP_REVERSEBYTES active on regtest
        consensus.nOUTPUTVALUEEnabled = true; // OP_OUTPUTVALUE active on regtest
        consensus.nOUTPUTSCRIPTEnabled = true; // OP_OUTPUTSCRIPT active on regtest
        consensus.nOUTPUTASSETFIELDEnabled = true; // OP_OUTPUTASSETFIELD active on regtest
        consensus.nINPUTASSETFIELDEnabled = true; // OP_INPUTASSETFIELD active on regtest
        consensus.n64BitIntegersEnabled = true; // 64-bit arithmetic active on regtest
        consensus.nTXLOCKTIMEEnabled = true; // OP_TXLOCKTIME active on regtest
        consensus.nINPUTOUTPUTCOUNTEnabled = true; // OP_INPUTCOUNT/OP_OUTPUTCOUNT active on regtest
        consensus.nREFINPUTSEnabled = true; // NIP-014: tx v3 + vrefin active on regtest
        consensus.nOUTPUTAUTHCOMMITMENTEnabled = true; // NIP-023: OP_OUTPUTAUTHCOMMITMENT active on regtest
        consensus.nINPUTVALUEEnabled = true; // NIP-024: OP_INPUTVALUE active on regtest
        consensus.nCHAINCONTEXTEnabled = true; // NIP-026: OP_CHAINCONTEXT active on regtest
        consensus.nXNAAssetStrictEnabled = true; // NIP revision 010: strict OP_XNA_ASSET rule active on regtest
        consensus.nAssetMarkerNip040Height = 1; // NIP-040: active from block 1 so functional tests run xna-native; frontier tests move it via -nip040height / UpdateAssetMarkerNip040Height
        consensus.nDepinTransferStateHeight = 1; // DEPIN transfer state active from block 1; frontier tests move it via -depinstateheight / UpdateDepinTransferStateHeight
        consensus.nNoRbfHeight = 0; // No-RBF sequence rule active from genesis; frontier tests move it via -rbfbanheight / UpdateNoRbfHeight
        consensus.nConsensusCleanupHeight = 0; // Consensus cleanup (BIP-54 port) active from genesis; frontier tests move it via -consensuscleanupheight / UpdateConsensusCleanupHeight
        consensus.nAssetRip5ActivationByHeightEnabled = true; // regtest activates assets/RIP5 by height (1), parity with testnet
        // nAssetsActiveFromGenesis stays false: unit tests exercise the paths
        // before asset/messaging activation on regtest. The reorg-to-genesis
        // rehearsal of the reset testnet runs with the real -testnet params.
        // NIP-028: not active on regtest by default; -blocktimereductionheight
        // schedules it. The Post values match testnet so that rehearsal
        // crosses the same transition.
        consensus.nBlockTimeReductionHeight   = std::numeric_limits<int>::max();
        consensus.nPowTargetSpacingPost       = 30;
        consensus.nPowTargetTimespanPost      = 2016 * 30;
        consensus.nSubsidyHalvingIntervalPost = 28800;
        consensus.nKeccakBlake2bEnabled       = true;         // NIP-030: active on regtest from genesis
        consensus.nMerkleInclusionEnabled     = true;         // NIP-031: active on regtest from genesis
        consensus.nModernHashesEnabled        = true;         // NIP-034a: active on regtest from genesis
        consensus.nPoseidonEnabled            = true;         // NIP-036: active on regtest from genesis
        consensus.nEd25519Enabled             = true;         // NIP-035: active on regtest from genesis
        consensus.nP256Enabled                = true;         // NIP-060: active on regtest from genesis
        consensus.nCheckSigAddEnabled         = true;         // NIP-039: active on regtest from genesis
        consensus.powLimit = uint256S("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
        consensus.kawpowLimit = uint256S("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"); // Estimated starting diff for first 180 kawpow blocks
        consensus.nPowTargetTimespan = 2016 * 60; // 1.4 days
        consensus.nPowTargetSpacing = 1 * 60;
        // Standard regtest convention (Bitcoin/Ravencoin): both flags on, so
        // DarkGravityWave takes its dedicated min-difficulty branch and the
        // 180-block window is never evaluated. With the previous values,
        // mining past nDGWActivationBlock ran the real retarget over a
        // window of near-powLimit targets, whose arithmetic overflows
        // arith_uint256 (see pow.cpp DarkGravityWave) and made difficulty
        // oscillate wildly.
        consensus.fPowAllowMinDifficultyBlocks = true;
        consensus.fPowNoRetargeting = true;
        consensus.nRuleChangeActivationThreshold = 1000;
        consensus.nMinerConfirmationWindow = 2016;
        // Regtest BIP9 timeouts extended to 2030 (testnet parity), separate
        // from any NIP: the previous value (1704063599, Dec 2023) is in the
        // past, so on a fresh regtest chain every deployment reaches FAILED
        // under the real clock and asset activation is impossible without
        // mocktime. Regtest chains are ephemeral; no deployed state changes.
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].bit = 28;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nStartTime = 0;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nTimeout = 1893452400;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nOverrideRuleChangeActivationThreshold = 108;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nOverrideMinerConfirmationWindow = 144;
        consensus.vDeployments[Consensus::DEPLOYMENT_ASSETS].bit = 6;
        consensus.vDeployments[Consensus::DEPLOYMENT_ASSETS].nStartTime = 0;
        consensus.vDeployments[Consensus::DEPLOYMENT_ASSETS].nTimeout = 1893452400;
        consensus.vDeployments[Consensus::DEPLOYMENT_ASSETS].nOverrideRuleChangeActivationThreshold = 108;
        consensus.vDeployments[Consensus::DEPLOYMENT_ASSETS].nOverrideMinerConfirmationWindow = 144;
        consensus.vDeployments[Consensus::DEPLOYMENT_MSG_REST_ASSETS].bit = 7; 
        consensus.vDeployments[Consensus::DEPLOYMENT_MSG_REST_ASSETS].nStartTime = 0; 
        consensus.vDeployments[Consensus::DEPLOYMENT_MSG_REST_ASSETS].nTimeout = 1893452400; // Tue Dec 31 2029 23:00:00 GMT+0000
        consensus.vDeployments[Consensus::DEPLOYMENT_MSG_REST_ASSETS].nOverrideRuleChangeActivationThreshold = 108;
        consensus.vDeployments[Consensus::DEPLOYMENT_MSG_REST_ASSETS].nOverrideMinerConfirmationWindow = 144;
        consensus.vDeployments[Consensus::DEPLOYMENT_TRANSFER_SCRIPT_SIZE].bit = 8;
        consensus.vDeployments[Consensus::DEPLOYMENT_TRANSFER_SCRIPT_SIZE].nStartTime = 0;
        consensus.vDeployments[Consensus::DEPLOYMENT_TRANSFER_SCRIPT_SIZE].nTimeout = 1893452400;
        consensus.vDeployments[Consensus::DEPLOYMENT_TRANSFER_SCRIPT_SIZE].nOverrideRuleChangeActivationThreshold = 208;
        consensus.vDeployments[Consensus::DEPLOYMENT_TRANSFER_SCRIPT_SIZE].nOverrideMinerConfirmationWindow = 288;
        consensus.vDeployments[Consensus::DEPLOYMENT_ENFORCE_VALUE].bit = 9;
        consensus.vDeployments[Consensus::DEPLOYMENT_ENFORCE_VALUE].nStartTime = 0;
        consensus.vDeployments[Consensus::DEPLOYMENT_ENFORCE_VALUE].nTimeout = 1893452400;
        consensus.vDeployments[Consensus::DEPLOYMENT_ENFORCE_VALUE].nOverrideRuleChangeActivationThreshold = 108;
        consensus.vDeployments[Consensus::DEPLOYMENT_ENFORCE_VALUE].nOverrideMinerConfirmationWindow = 144;
        consensus.vDeployments[Consensus::DEPLOYMENT_COINBASE_ASSETS].bit = 10;
        consensus.vDeployments[Consensus::DEPLOYMENT_COINBASE_ASSETS].nStartTime = 0;
        consensus.vDeployments[Consensus::DEPLOYMENT_COINBASE_ASSETS].nTimeout = 1893452400;
        consensus.vDeployments[Consensus::DEPLOYMENT_COINBASE_ASSETS].nOverrideRuleChangeActivationThreshold = 400;
        consensus.vDeployments[Consensus::DEPLOYMENT_COINBASE_ASSETS].nOverrideMinerConfirmationWindow = 500;


        // The best chain should have at least this much work.
        consensus.nMinimumChainWork = uint256S("0x00");

        // By default assume that the signatures in ancestors of this block are valid.
        consensus.defaultAssumeValid = uint256S("0x00");

        pchMessageStart[0] = 0x52; // R
        pchMessageStart[1] = 0x55; // U
        pchMessageStart[2] = 0x45; // E
        pchMessageStart[3] = 0x4e; // N
        nDefaultPort = 19200;
        nPruneAfterHeight = 1000;

        // SHA256 regtest: KAWPOW never activates — keeps Bitcoin-style 4-byte nNonce format
        // Must be set BEFORE the genesis hash below is computed
        nKAAAWWWPOWActivationTime = 0xFFFFFFFF;
        nKAWPOWActivationTime = nKAAAWWWPOWActivationTime;

        uint32_t nGenesisTime = 1681720840;

        // Auto-mine genesis with SHA256d (deterministic, instant with 0x207fffff)
        genesis = CreateGenesisBlock(nGenesisTime, 0, 0x207fffff, 2, 50000 * COIN);
        {
            arith_uint256 hashTarget = arith_uint256().SetCompact(genesis.nBits);
            while (UintToArith256(genesis.GetHash()) > hashTarget) {
                ++genesis.nNonce;
            }
        }
        consensus.hashGenesisBlock = genesis.GetHash();

        assert(genesis.hashMerkleRoot == uint256S("4b28bf93d960cd83d1889757381d5a587208464e9075bdc0739151fbe15f5951"));

        vFixedSeeds.clear(); //!< Regtest mode doesn't have any fixed seeds.
        vSeeds.clear();      //!< Regtest mode doesn't have any DNS seeds.

        fDefaultConsistencyChecks = true;
        fRequireStandard = false;
        fMineBlocksOnDemand = true;

        checkpointData = (CCheckpointData) {
            {
            }
        };

        chainTxData = ChainTxData{
            0,
            0,
            0
        };

        base58Prefixes[PUBKEY_ADDRESS] = std::vector<unsigned char>(1,127); //t
        base58Prefixes[SCRIPT_ADDRESS] = std::vector<unsigned char>(1,196);
        base58Prefixes[SECRET_KEY] =     std::vector<unsigned char>(1,239);
        base58Prefixes[EXT_PUBLIC_KEY]    = {0x04, 0x35, 0x87, 0xCF};
        base58Prefixes[EXT_SECRET_KEY]    = {0x04, 0x35, 0x83, 0x94};
        base58Prefixes[EXT_PQ_SECRET_KEY] = {0x04, 0x35, 0x81, 0xD5}; // tpqp... (regtest)
        strBech32HRP = "tnq";
        strBech32HRPAuthScript = "tnc";
        strBech32HRPStrictPQ = "tpq";

        // Neurai BIP44 cointype in regtest
        nExtCoinType = 1;

        /** XNA Start **/
        // Burn Amounts
        nIssueAssetBurnAmount = 1000 * COIN;
        nReissueAssetBurnAmount = 200 * COIN;
        nIssueSubAssetBurnAmount = 200 * COIN;
        nIssueUniqueAssetBurnAmount = 10 * COIN;
        nIssueMsgChannelAssetBurnAmount = 200 * COIN;
        nIssueQualifierAssetBurnAmount = 2000 * COIN;
        nIssueSubQualifierAssetBurnAmount = 200 * COIN;
        nIssueRestrictedAssetBurnAmount = 3000 * COIN;
        nAddNullQualifierTagBurnAmount = .2 * COIN;

        //Global Burn Address
        strGlobalBurnAddress = "tBURNXXXXXXXXXXXXXXXXXXXXXXXVZLroy";

        // Burn Addresses
        strIssueAssetBurnAddress = strGlobalBurnAddress;
        strReissueAssetBurnAddress = strGlobalBurnAddress;
        strIssueSubAssetBurnAddress = strGlobalBurnAddress;
        strIssueUniqueAssetBurnAddress = strGlobalBurnAddress;
        strIssueMsgChannelAssetBurnAddress = strGlobalBurnAddress;
        strIssueQualifierAssetBurnAddress = strGlobalBurnAddress;
        strIssueSubQualifierAssetBurnAddress = strGlobalBurnAddress;
        strIssueRestrictedAssetBurnAddress = strGlobalBurnAddress;
        strAddNullQualifierTagBurnAddress = strGlobalBurnAddress;

        // DGW Activation
        nDGWActivationBlock = 200;

        nMaxReorganizationDepth = 60;
        nMaxReorganizationDepthPost = 120; // NIP-028 (only with -blocktimereductionheight), as testnet
        nMinReorganizationPeers = 4;
        nMinReorganizationAge = 60 * 60 * 12;
        // Announces and, from the fork height, requires the mainnet fork
        // version, so -forkheight rehearses the mainnet peer split. Before it
        // the minimum stays low, so P2P tests with older versions connect.
        nProtocolVersion = UNIFIED_FORK_VERSION;
        nMinPeerProtocolVersion = MIN_PEER_PROTO_VERSION;
        nForkMinPeerProtocolVersion = UNIFIED_FORK_VERSION;

        nAssetActivationHeight = 1; // Asset activated block height (parity with testnet)
        nMessagingActivationBlock = 1; // Messaging activated block height
        nRestrictedActivationBlock = 1; // Restricted activated block height

        // KAWPOW header-height rule (origin/main d741868): enforced from height 0, but
        // inert here: regtest is SHA256d (nKAWPOWActivationTime = 0xFFFFFFFF).
        consensus.nKAWPOWHeaderHeightCheckActivation = 0;
        // Asset transfer overflow/range enforcement (origin/main 9568f3b) active from
        // height 0 on regtest: no history to validate, and honest tests never build
        // transfers above MAX_MONEY.
        consensus.nAssetTransferOverflowCheckActivation = 0;

        /** XNA End **/
    }
};

static std::unique_ptr<CChainParams> globalChainParams;

const CChainParams &GetParams() {
    assert(globalChainParams);
    return *globalChainParams;
}

std::unique_ptr<CChainParams> CreateChainParams(const std::string& chain)
{
    if (chain == CBaseChainParams::MAIN)
        return std::unique_ptr<CChainParams>(new CMainParams());
    else if (chain == CBaseChainParams::TESTNET)
        return std::unique_ptr<CChainParams>(new CTestNetParams());
    else if (chain == CBaseChainParams::REGTEST)
        return std::unique_ptr<CChainParams>(new CRegTestParams());
    throw std::runtime_error(strprintf("%s: Unknown chain %s.", __func__, chain));
}

void SelectParams(const std::string& network, bool fForceBlockNetwork)
{
    SelectBaseParams(network);
    if (fForceBlockNetwork) {
        bNetwork.SetNetwork(network);
    }
    globalChainParams = CreateChainParams(network);
    // Process-wide default of the strict AuthScript activation context, used
    // by code with no block context (wallet, RPC). Validation refreshes it on
    // every tip change; until a chain is loaded it reflects the first block.
    SetSignatureOpcodeCandidateHeight(0);
    SetStrictAuthScriptActiveDefault(globalChainParams->GetConsensus().IsStrictAuthScriptActive(0));
}

void UpdateVersionBitsParameters(Consensus::DeploymentPos d, int64_t nStartTime, int64_t nTimeout)
{
    globalChainParams->UpdateVersionBitsParameters(d, nStartTime, nTimeout);
}

void UpdateAssetMarkerNip040Height(int nHeight)
{
    globalChainParams->UpdateAssetMarkerNip040Height(nHeight);
}

void UpdateStrictAuthScriptHeight(int nHeight)
{
    globalChainParams->UpdateStrictAuthScriptHeight(nHeight);
    SetStrictAuthScriptActiveDefault(globalChainParams->GetConsensus().IsStrictAuthScriptActive(0));
}

void UpdateDepinTransferStateHeight(int nHeight)
{
    globalChainParams->UpdateDepinTransferStateHeight(nHeight);
}

void UpdateUnifiedForkHeight(int nHeight)
{
    globalChainParams->UpdateUnifiedForkHeight(nHeight);
    SetStrictAuthScriptActiveDefault(globalChainParams->GetConsensus().IsStrictAuthScriptActive(0));
}

void UpdateProtocolVersion(int nVersion)
{
    globalChainParams->UpdateProtocolVersion(nVersion);
}

void TurnOffSegwit(){
	globalChainParams->TurnOffSegwit();
}

void TurnOffCSV() {
	globalChainParams->TurnOffCSV();
}

void TurnOffBIP34() {
	globalChainParams->TurnOffBIP34();
}

void TurnOffBIP65() {
	globalChainParams->TurnOffBIP65();
}

void TurnOffBIP66() {
	globalChainParams->TurnOffBIP66();
}

void UpdateSignatureOpcodesHeight(int nHeight)
{
    globalChainParams->UpdateSignatureOpcodesHeight(nHeight);
}

void UpdateOptInFeaturesHeight(int nHeight)
{
    globalChainParams->UpdateOptInFeaturesHeight(nHeight);
}

void UpdateBlockTimeReductionHeight(int nHeight)
{
    globalChainParams->UpdateBlockTimeReductionHeight(nHeight);
}

void UpdateAssetMessageHeight(int nHeight)
{
    globalChainParams->UpdateAssetMessageHeight(nHeight);
}

void UpdateInputFieldHeight(int nHeight)
{
    globalChainParams->UpdateInputFieldHeight(nHeight);
}

void UpdateMerklePoseidonHeight(int nHeight)
{
    globalChainParams->UpdateMerklePoseidonHeight(nHeight);
}

void UpdateAssetAuthHeight(int nHeight)
{
    globalChainParams->UpdateAssetAuthHeight(nHeight);
}

void UpdateTxHashHeight(int nHeight)
{
    globalChainParams->UpdateTxHashHeight(nHeight);
}

void UpdateNoRbfHeight(int nHeight)
{
    globalChainParams->UpdateNoRbfHeight(nHeight);
}

void UpdateConsensusCleanupHeight(int nHeight)
{
    globalChainParams->UpdateConsensusCleanupHeight(nHeight);
}

void UpdateAuthScriptTreeHeight(int nHeight)
{
    globalChainParams->UpdateAuthScriptTreeHeight(nHeight);
}

void UpdateAuthScriptBudgetHeight(int nHeight)
{
    globalChainParams->UpdateAuthScriptBudgetHeight(nHeight);
}

void UpdateZKVerifyHeight(int nHeight)
{
    globalChainParams->UpdateZKVerifyHeight(nHeight);
}

void UpdateZKPublicTreeHeight(int nHeight)
{
    globalChainParams->UpdateZKPublicTreeHeight(nHeight);
}

void UpdateZKPortableTreeHeight(int nHeight)
{
    globalChainParams->UpdateZKPortableTreeHeight(nHeight);
}

void UpdatePoseidonWorkHeight(int nHeight)
{
    globalChainParams->UpdatePoseidonWorkHeight(nHeight);
}
