// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2016 The Bitcoin Core developers
// Copyright (c) 2017-2021 The Neurai developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef NEURAI_CONSENSUS_PARAMS_H
#define NEURAI_CONSENSUS_PARAMS_H

#include "consensus/consensus.h"
#include "uint256.h"
#include <map>
#include <limits>
#include <string>

namespace Consensus {

/** INT_MAX denotes an unscheduled activation, even at the boundary itself. */
inline constexpr int NO_ACTIVATION_HEIGHT = std::numeric_limits<int>::max();

constexpr bool IsHeightActive(int height, int activation)
{
    return activation != NO_ACTIVATION_HEIGHT && height >= activation;
}

enum DeploymentPos
{
    DEPLOYMENT_TESTDUMMY,
    DEPLOYMENT_ASSETS, // Deployment of RIP2
    DEPLOYMENT_MSG_REST_ASSETS, // Delpoyment of RIP5 and Restricted assets
    DEPLOYMENT_TRANSFER_SCRIPT_SIZE,
    DEPLOYMENT_ENFORCE_VALUE,
    DEPLOYMENT_COINBASE_ASSETS,
    // DEPLOYMENT_CSV, // Deployment of BIP68, BIP112, and BIP113.
//    DEPLOYMENT_SEGWIT, // Deployment of BIP141, BIP143, and BIP147.
    // NOTE: Also add new deployments to VersionBitsDeploymentInfo in versionbits.cpp
    MAX_VERSION_BITS_DEPLOYMENTS
};

/**
 * Struct for each individual consensus rule change using BIP9.
 */
struct BIP9Deployment {
    /** Bit position to select the particular bit in nVersion. */
    int bit;
    /** Start MedianTime for version bits miner confirmation. Can be a date in the past */
    int64_t nStartTime;
    /** Timeout/expiry MedianTime for the deployment attempt. */
    int64_t nTimeout;
    /** Use to override the confirmation window on a specific BIP */
    uint32_t nOverrideMinerConfirmationWindow;
    /** Use to override the the activation threshold on a specific BIP */
    uint32_t nOverrideRuleChangeActivationThreshold;
};

/**
 * Parameters that influence chain consensus.
 */
struct Params {
    uint256 hashGenesisBlock;
    int nSubsidyHalvingInterval;
    /** Blocks a coinbase output waits before it can be spent: COINBASE_MATURITY
     *  on mainnet and regtest, COINBASE_MATURITY_TESTNET on testnet. */
    int nCoinbaseMaturity{COINBASE_MATURITY};
    /** Block height and hash at which BIP34 becomes active */
    bool nBIP34Enabled;
    bool nBIP65Enabled;
    bool nBIP66Enabled;
    // uint256 BIP34Hash;
    /** Block height at which BIP65 becomes active */
    // int BIP65Height;
    /** Block height at which BIP66 becomes active */
    // int BIP66Height;
    /**
     * Minimum blocks including miner confirmation of the total of 2016 blocks in a retargeting period,
     * (nPowTargetTimespan / nPowTargetSpacing) which is also used for BIP9 deployments.
     * Examples: 1916 for 95%, 1512 for testchains.
     */
    uint32_t nRuleChangeActivationThreshold;
    uint32_t nMinerConfirmationWindow;
    BIP9Deployment vDeployments[MAX_VERSION_BITS_DEPLOYMENTS];
    /** Proof of work parameters */
    uint256 powLimit;
    uint256 kawpowLimit;
    bool fPowAllowMinDifficultyBlocks;
    bool fPowNoRetargeting;
    int64_t nPowTargetSpacing;
    int64_t nPowTargetTimespan;
    int64_t DifficultyAdjustmentInterval() const { return nPowTargetTimespan / nPowTargetSpacing; }
    uint256 nMinimumChainWork;
    uint256 defaultAssumeValid;
    bool nSegwitEnabled;
    bool nCSVEnabled;
    /** First block height at which a KAWPOW header's declared nHeight must match
     *  the contextual chain height (pindexPrev->nHeight + 1). Blocks at or above
     *  this height are rejected with "bad-blk-height" if the two disagree.
     *  Comparison uses >=, so this is the first enforced height. The rule only
     *  applies to KAWPOW headers (nTime >= nKAWPOWActivationTime), so it is inert
     *  on SHA256d chains (testnet/regtest). Use std::numeric_limits<int>::max()
     *  to leave the rule unscheduled on a network. Ported from origin/main
     *  d741868/e81ad45 (v1.0.6 KAWPOW header-height fix). */
    int nKAWPOWHeaderHeightCheckActivation;
    /** First block height at which asset transfer amounts (inputs and outputs) are
     *  enforced to be within [0, MAX_MONEY] with a checked sum per asset, closing the
     *  int64 overflow / negative-amount inflation vector in CheckTxAssets. Comparison
     *  uses >= (see IsAssetTransferOverflowActive). std::numeric_limits<int>::max()
     *  is the "not scheduled" sentinel and is explicitly inactive, like
     *  nAssetMarkerNip040Height. Ported from origin/main 9568f3b. */
    int nAssetTransferOverflowCheckActivation;
    /** Enable post-quantum (ML-DSA-44) witness v1 verification.
     *  true on every network; applied from nOptInFeaturesHeight. */
    bool nPQWitnessEnabled;
    /** Activation height shared by the opt-in feature switches of a network:
     *  nPQWitnessEnabled, the opcode switches applied by ApplyConsensusOptIns
     *  (nCATEnabled ... nCheckSigAddEnabled), nREFINPUTSEnabled and
     *  nXNAAssetStrictEnabled. A switch only states that the network schedules
     *  the feature; a block at height h applies it when the switch is true and
     *  h >= nOptInFeaturesHeight. Mempool, mining and wallet evaluate the
     *  height of the next block. 0 on regtest (override with
     *  -optinfeaturesheight); POSITRONIC_HEIGHT on mainnet, which sets every
     *  switch and every activation height of the unified fork from that one
     *  constant (INT_MAX until the fork is scheduled). */
    int nOptInFeaturesHeight{std::numeric_limits<int>::max()};
    bool IsOptInHeightActive(int height) const { return IsHeightActive(height, nOptInFeaturesHeight); }
    bool IsOptInActive(bool fEnabled, int nHeight) const { return fEnabled && IsOptInHeightActive(nHeight); }
    /** The network has given the switch an activation height. Code with no
     *  block height (address decoding, per-tip cache upkeep) uses it to tell a
     *  scheduled feature from one that no block can ever apply. */
    bool IsOptInScheduled(bool fEnabled) const { return fEnabled && nOptInFeaturesHeight != NO_ACTIVATION_HEIGHT; }
    bool IsPQWitnessActive(int nHeight) const { return IsOptInActive(nPQWitnessEnabled, nHeight); }
    bool IsRefInputsActive(int nHeight) const { return IsOptInActive(nREFINPUTSEnabled, nHeight); }
    bool IsXnaAssetStrictActive(int nHeight) const { return IsOptInActive(nXNAAssetStrictEnabled, nHeight); }
    /** Activation height of the strict AuthScript families: witness v2 (PQ,
     *  fixed OP_TRUE template) and witness v3 (compressed ECDSA, fixed OP_TRUE
     *  template). Blocks at or above this height enforce the strict spending
     *  rules and recognise OP_2/OP_3-prefixed asset scripts; below it every
     *  rule behaves exactly as before these versions existed.
     *  The same activation context gates DEPIN assets and asset names longer
     *  than 31 characters (AreDepinAssetsActiveInContext).
     *  0 on regtest (override with -strictauthscriptheight); block 10 on the
     *  reset testnet; POSITRONIC_HEIGHT on mainnet. */
    int nStrictAuthScriptHeight;
    bool IsStrictAuthScriptActive(int nHeight) const { return IsHeightActive(nHeight, nStrictAuthScriptHeight); }
    /** Enable OP_CAT (BIP 347) - stack element concatenation.
     *  true on every network; applied from nOptInFeaturesHeight. */
    bool nCATEnabled;
    /** Enable OP_CHECKTEMPLATEVERIFY (BIP 119) - transaction template verification.
     *  true on every network; applied from nOptInFeaturesHeight. */
    bool nCTVEnabled;
    // Common height gate for CSFS, Ed25519, P-256 and CHECKSIGADD. Individual
    // capability switches remain available; validation always supplies height.
    int nSignatureOpcodesHeight{0};
    bool IsSignatureOpcodesActive(int height) const { return IsHeightActive(height, nSignatureOpcodesHeight); }
    /** Enable OP_CHECKSIGFROMSTACK - verify signature against arbitrary message.
     *  true on every network; it applies only from nOptInFeaturesHeight and
     *  nSignatureOpcodesHeight, both POSITRONIC_HEIGHT on mainnet. */
    bool nCSFSEnabled;
    /** NIP-042: independent activation of the tagged TXHASH format. */
    int nTxHashHeight{std::numeric_limits<int>::max()};
    bool IsTxHashActive(int height) const { return IsHeightActive(height, nTxHashHeight); }
    // NIP-016 (OP_ZKVERIFY): independent activation, unscheduled unless set
    // for the network.
    int nZKVerifyHeight{std::numeric_limits<int>::max()};
    bool IsZKVerifyActive(int height) const { return IsHeightActive(height, nZKVerifyHeight); }
    // C5 profile 2: block 10 on the reset testnet, 0 on regtest
    // (-zkpublictreeheight), POSITRONIC_HEIGHT on mainnet.
    int nZKPublicTreeHeight{std::numeric_limits<int>::max()};
    bool IsZKPublicTreeActive(int height) const { return IsHeightActive(height, nZKPublicTreeHeight); }
    // C6 profile 3: block 10 on the reset testnet, 0 on regtest
    // (-zkportabletreeheight), POSITRONIC_HEIGHT on mainnet.
    int nZKPortableTreeHeight{std::numeric_limits<int>::max()};
    bool IsZKPortableTreeActive(int height) const { return IsHeightActive(height, nZKPortableTreeHeight); }
    int nPoseidonWorkHeight{std::numeric_limits<int>::max()};
    bool IsPoseidonWorkActive(int height) const { return IsHeightActive(height, nPoseidonWorkHeight); }
    int nAuthScriptBudgetHeight{std::numeric_limits<int>::max()};
    bool IsAuthScriptBudgetActive(int height) const { return IsHeightActive(height, nAuthScriptBudgetHeight); }
    int nAssetMessageHeight{std::numeric_limits<int>::max()};
    bool IsAssetMessageActive(int height) const { return IsHeightActive(height, nAssetMessageHeight); }
    // NIP-043: independent activation, unscheduled unless set for the network.
    int nInputFieldHeight{std::numeric_limits<int>::max()};
    bool IsInputFieldActive(int height) const { return IsHeightActive(height, nInputFieldHeight); }
    // NIP-044: independent activation, unscheduled unless set for the network.
    int nAuthScriptTreeHeight{std::numeric_limits<int>::max()};
    bool IsAuthScriptTreeActive(int height) const { return IsHeightActive(height, nAuthScriptTreeHeight); }
    int nMerklePoseidonHeight{std::numeric_limits<int>::max()};
    bool IsMerklePoseidonActive(int height) const { return IsHeightActive(height, nMerklePoseidonHeight); }
    // NIP-054: OP_CHECKASSETAUTH, independent activation, unscheduled unless
    // set for the network.
    int nAssetAuthHeight{std::numeric_limits<int>::max()};
    bool IsAssetAuthActive(int height) const { return IsHeightActive(height, nAssetAuthHeight); }
    /** Enable OP_TXFIELD (NOP7) - push raw bytes of spent output fields to stack.
     *  Required for recursive DEX covenants. true on every network; applied from nOptInFeaturesHeight. */
    bool nTXFIELDEnabled;
    /** Enable OP_SPLIT (NOP8) - split a byte array into two parts at a given position.
     *  Inverse of OP_CAT. true on every network; applied from nOptInFeaturesHeight. */
    bool nSPLITEnabled;
    /** Enable OP_REVERSEBYTES - reverse the top stack item in place.
     *  true on every network; applied from nOptInFeaturesHeight. */
    bool nREVERSEBYTESEnabled;
    /** Enable OP_OUTPUTVALUE - push the amount of a selected output as raw
     *  8-byte little-endian data. true on every network; applied from
     *  nOptInFeaturesHeight. */
    bool nOUTPUTVALUEEnabled;
    /** Enable OP_OUTPUTSCRIPT - push the scriptPubKey of a selected output
     *  as raw bytes. true on every network; applied from nOptInFeaturesHeight. */
    bool nOUTPUTSCRIPTEnabled;
    /** Enable OP_OUTPUTASSETFIELD - read asset payload fields from a selected
     *  output by selector. true on every network; applied from nOptInFeaturesHeight. */
    bool nOUTPUTASSETFIELDEnabled;
    /** Enable OP_INPUTASSETFIELD - read asset payload fields from a selected
     *  prevout referenced by an input. true on every network; applied from nOptInFeaturesHeight. */
    bool nINPUTASSETFIELDEnabled;
    /** Enable 64-bit arithmetic and OP_MUL/OP_DIV/OP_MOD. true on every
     *  network; applied from nOptInFeaturesHeight. */
    bool n64BitIntegersEnabled;
    /** Enable OP_TXLOCKTIME - push transaction nLockTime as raw 4-byte
     *  little-endian data. true on every network; applied from nOptInFeaturesHeight. */
    bool nTXLOCKTIMEEnabled;
    /** Enable OP_INPUTCOUNT / OP_OUTPUTCOUNT - push transaction input/output
     *  count onto the stack. true on every network; applied from nOptInFeaturesHeight. */
    bool nINPUTOUTPUTCOUNTEnabled;
    /** NIP-014: Enable transaction v3 with reference inputs (vrefin) and
     *  OP_REFINPUT* opcodes. true on every network; applied from nOptInFeaturesHeight. */
    bool nREFINPUTSEnabled;
    /** NIP-023: Enable OP_OUTPUTAUTHCOMMITMENT - push the 32-byte AuthScript v1
     *  commitment of a selected output's scriptPubKey. Symmetric to
     *  TXFIELD_SPENT_AUTHCOMMITMENT for inputs. true on every network;
     *  applied from nOptInFeaturesHeight. */
    bool nOUTPUTAUTHCOMMITMENTEnabled;
    /** NIP-024: Enable OP_INPUTVALUE - push the XNA satoshi value of a selected
     *  input's prevout. Symmetric to OP_OUTPUTVALUE. true on every network;
     *  applied from nOptInFeaturesHeight. */
    bool nINPUTVALUEEnabled;
    /** NIP-026: Enable OP_CHAINCONTEXT (selectors HEIGHT, MTP, CHAIN_ID).
     *  true on every network; applied from nOptInFeaturesHeight.
     *  ApplyConsensusOptIns co-sets SCRIPT_VERIFY_64BIT_INTEGERS whenever
     *  this is true — MTP after 2038 does not fit in a 4-byte CScriptNum. */
    bool nCHAINCONTEXTEnabled;
    /** Strict rejection of outputs that contain OP_XNA_ASSET but are not a
     *  valid asset/null-asset script. The legacy (origin/main) rule accepts
     *  such an output when its script *starts* with OP_XNA_ASSET; the strict
     *  rule rejects it outright. Enabling this retroactively would fork mainnet
     *  history, so like every switch it applies only from nOptInFeaturesHeight
     *  (the unified fork on mainnet; already consensus on testnet/regtest).
     *  See NIP/revision/010. */
    bool nXNAAssetStrictEnabled;
    /** NIP-040: height at which the asset marker migrates from "rvn" to
     *  "xna". Below this height ordinary asset outputs must carry the legacy
     *  "rvn" marker and "xna" outputs are invalid; at and above it the rule
     *  inverts. Inputs are never affected: legacy UTXOs stay spendable
     *  forever. POSITRONIC_HEIGHT on mainnet (INT_MAX, explicitly inactive,
     *  until the unified fork is scheduled). See NIP/040. */
    int nAssetMarkerNip040Height;
    /** DEPIN transfer state: height at which the OPEN / CLOSE / SEAL
     *  operations on DEPIN assets ("&NAME") become valid. Below this height
     *  every DEPIN state operation is rejected and DEPIN assets stay
     *  soulbound (CLOSED). POSITRONIC_HEIGHT on mainnet (INT_MAX until the
     *  unified fork is scheduled). See NIP/plan-nodo-depin-estado-transferencia.md. */
    int nDepinTransferStateHeight;
    /** No-RBF sequence rule: from this height every input of a non-coinbase
     *  transaction must use sequence 0xffffffff, 0xfffffffe or, in a
     *  transaction of version 2 or higher, a BIP 68 relative lock (see
     *  CTxIn::IsNoRbfSequenceAllowed). Values that only signal BIP 125
     *  replaceability make the transaction invalid. Block 10 of the reset
     *  testnet, 0 on regtest (override with -rbfbanheight), POSITRONIC_HEIGHT
     *  on mainnet. */
    int nNoRbfHeight{std::numeric_limits<int>::max()};
    bool IsNoRbfActive(int nHeight) const { return IsHeightActive(nHeight, nNoRbfHeight); }
    /** Consensus cleanup (Neurai port of BIP-54). From this height:
     *  - a block timestamp may not be more than MAX_BLOCK_TIME_REGRESSION
     *    seconds earlier than its parent's, nor earlier than the first block of
     *    the retarget window it closes (GetConsensusCleanupMinimumTime);
     *  - a non-coinbase transaction may not carry more than
     *    MAX_TX_LEGACY_SIGOPS potentially executed legacy signature operations;
     *  - a transaction may not serialize to exactly 64 bytes without witness.
     *  A future height on testnet, 0 on regtest (override with
     *  -consensuscleanupheight), POSITRONIC_HEIGHT on mainnet. */
    int nConsensusCleanupHeight{std::numeric_limits<int>::max()};
    bool IsConsensusCleanupActive(int nHeight) const { return IsHeightActive(nHeight, nConsensusCleanupHeight); }

    // Exact root removals and the issuance cutoff for subqualifier authority share one boundary.
    int nQualifierRemoveExactHeight{NO_ACTIVATION_HEIGHT};
    bool IsQualifierRemoveExactActive(int nHeight) const { return IsHeightActive(nHeight, nQualifierRemoveExactHeight); }
    /** Enable the height-based shortcut in AreAssetsDeployed()/IsRip5Active()
     *  (assets/RIP5 active once the tip reaches nAssetActivationHeight /
     *  nMessagingActivationBlock). This is meant for fresh test networks. On
     *  mainnet it must be false so those functions depend solely on VersionBits,
     *  exactly like origin/main — the shortcut with mainnet height 10 would
     *  activate assets on historical blocks that predate the real deployment and
     *  break IBD. true on testnet; true on regtest too but inert there (its
     *  heights are 0, so the shortcut's `> 0` guard skips it → VersionBits).
     *  See NIP/revision/004. */
    bool nAssetRip5ActivationByHeightEnabled;
    /** Assets, RIP5 (messaging and restricted assets) and the asset
     *  VersionBits deployments (transfer script size, enforced values,
     *  coinbase assets) are active from the genesis block as a pure rule:
     *  the activation functions return true without looking at the chain
     *  tip and without writing their cached state. Meant for fresh test
     *  networks, where a reorg can reach the genesis block and a cached,
     *  tip-based activation would make early blocks validate differently
     *  depending on the history of the process. true on the reset testnet;
     *  false on mainnet, which keeps VersionBits exactly like origin/main, and
     *  on regtest, whose unit tests exercise the pre-activation paths. */
    bool nAssetsActiveFromGenesis{false};
    /** NIP-028: activation height for the block-time reduction
     *  (60s → 30s) and coupled subsidy halving. Block 10 of the reset
     *  testnet, POSITRONIC_HEIGHT on mainnet, INT_MAX (disabled) on
     *  regtest by default. At and after this height the chain consensus
     *  rules use:
     *    - nPowTargetSpacingPost           (= 30 on testnet)
     *    - nPowTargetTimespanPost          (= 2016 * 30 on testnet)
     *    - nSubsidyHalvingIntervalPost     (= 28800, doubled so the
     *      wall-clock halving cadence ~10 days is preserved across the
     *      spacing change)
     *    - GetBlockSubsidy()               halved at this height; from the
     *      3000 XNA tranche on, half the reward of the tranche below
     *      (1000, 500, 250, 125)
     *    - block.nVersion                  must carry VERSIONBITS_FLAG_NIP028 */
    int     nBlockTimeReductionHeight;
    bool IsBlockTimeReductionActive(int height) const { return IsHeightActive(height, nBlockTimeReductionHeight); }
    int64_t nPowTargetSpacingPost;
    int64_t nPowTargetTimespanPost;
    int     nSubsidyHalvingIntervalPost;
    /** NIP-030: enable OP_KECCAK256 (0xba) and OP_BLAKE2B (0xbb)
     *  hash opcodes. Both occupy previously unassigned slots
     *  (`bad-opcode` pre-NIP-030); activation is a hard-fork
     *  relative to the pre-NIP-030 rules. true on testnet/regtest,
     *  applied from nOptInFeaturesHeight (block 10 of the reset
     *  testnet, genesis on regtest, POSITRONIC_HEIGHT on mainnet). */
    bool nKeccakBlake2bEnabled;
    /** NIP-031: enable OP_CHECKMERKLEINCLUSION (0xc1) — native
     *  Merkle inclusion verification with a tree-scheme selector
     *  (BITCOIN_NEURAI / SHA256_PLAIN / KECCAK256_PLAIN /
     *  BLAKE2B_PLAIN). Slot 0xc1 was previously unassigned
     *  (`bad-opcode`); activation is a hard-fork. Co-extends the
     *  per-element stack cap to MAX_PQ_SCRIPT_ELEMENT_SIZE (3072 B)
     *  and the MAX_STACK_BYTES gate. true on testnet/regtest,
     *  applied from nOptInFeaturesHeight (block 10 of the reset
     *  testnet, genesis on regtest, POSITRONIC_HEIGHT on mainnet). */
    bool nMerkleInclusionEnabled;
    /** NIP-034a: enable OP_BLAKE3 (0xc8), OP_SHA3_256 (0xca) and
     *  OP_SHA512 (0xcb) hash opcodes. All three slots were
     *  previously unassigned (`bad-opcode`); activation is a
     *  hard-fork. OP_POSEIDON (0xc9) is intentionally NOT covered
     *  by this flag; it has its own switch (NIP-036, below).
     *  true on testnet/regtest, applied from nOptInFeaturesHeight
     *  (block 10 of the reset testnet, genesis on regtest,
     *  POSITRONIC_HEIGHT on mainnet). */
    bool nModernHashesEnabled;

    /** NIP-036: enable OP_POSEIDON (0xc9), the SNARK-friendly
     *  Poseidon hash over the BN254 scalar field. Slot was
     *  previously unassigned (`bad-opcode`); activation is a
     *  hard-fork. true on testnet/regtest, applied from
     *  nOptInFeaturesHeight (block 10 of the reset testnet, genesis
     *  on regtest, POSITRONIC_HEIGHT on mainnet). */
    bool nPoseidonEnabled;

    /** NIP-035: enable OP_CHECKSIG_ED25519 (0xdd), the strict-profile
     *  RFC 8032 PureEd25519 signature verifier. Slot was previously
     *  unassigned (`bad-opcode`); activation is a hard-fork. true on
     *  every network; it applies only from nOptInFeaturesHeight and
     *  nSignatureOpcodesHeight (block 10 of the reset testnet, genesis on
     *  regtest, POSITRONIC_HEIGHT on mainnet). Activation also widens the
     *  large-witness standardness gate so messages > 80 B can be relayed. */
    bool nEd25519Enabled;

    /** NIP-060: enable OP_CHECKSIG_P256 (0xe0), the strict-profile ECDSA
     *  P-256 / SHA-256 verifier. Slot was previously unassigned
     *  (`bad-opcode`); activation is a hard fork. true on every network; it
     *  applies only from nOptInFeaturesHeight and nSignatureOpcodesHeight
     *  (block 10 of the reset testnet, genesis on regtest, POSITRONIC_HEIGHT
     *  on mainnet), like OP_CHECKSIG_ED25519. */
    bool nP256Enabled;

    /** NIP-039: enable OP_CHECKSIGADD (0xde), a generic signature
     *  accumulator compatible with legacy and PQ CPubKey encodings.
     *  Slot was previously unassigned (`bad-opcode`); activation is
     *  a hard-fork. true on every network; it applies only from
     *  nOptInFeaturesHeight and nSignatureOpcodesHeight (block 10 of the
     *  reset testnet, genesis on regtest, POSITRONIC_HEIGHT on mainnet).
     *  Activation also widens the per-element script cap and the
     *  large-witness standardness gate so PQ-sized signatures and pubkeys
     *  can flow through. */
    bool nCheckSigAddEnabled;

    // A public testnet with an existing Positronic history schedules this separately.
    int nSeldonHeight{NO_ACTIVATION_HEIGHT};
    bool IsSeldonActive(int height) const { return IsHeightActive(height, nSeldonHeight); }
};

struct PositronicRule {
    const char* name; // stable getblockchaininfo key
    int Params::*height;
};

/** Every activation height of Positronic. Mainnet sets all of them to
 *  POSITRONIC_HEIGHT and regtest -forkheight moves them together
 *  (CChainParams::UpdateUnifiedForkHeight); the mempool forgives rejections
 *  near any of them (IsNearForkActivation). */
inline constexpr PositronicRule POSITRONIC_RULES[] = {
    {"opt_in_features", &Params::nOptInFeaturesHeight},           // every opt-in switch
    {"strict_authscript", &Params::nStrictAuthScriptHeight},      // strict AuthScript families (witness v2/v3), NIP-041, DEPIN assets and long asset names
    {"signature_opcodes", &Params::nSignatureOpcodesHeight},      // CSFS, Ed25519, CHECKSIGADD, P-256 (NIP-060)
    {"txhash", &Params::nTxHashHeight},                           // NIP-042
    {"zk_verify", &Params::nZKVerifyHeight},                      // NIP-016
    {"zk_public_tree", &Params::nZKPublicTreeHeight},             // C5 profile-2 public transitions
    {"zk_portable_tree", &Params::nZKPortableTreeHeight},         // C6 profile-3 portable transitions
    {"poseidon_work", &Params::nPoseidonWorkHeight},
    {"authscript_budget", &Params::nAuthScriptBudgetHeight},      // NIP-046
    {"asset_message", &Params::nAssetMessageHeight},              // NIP-043
    {"input_field", &Params::nInputFieldHeight},                  // NIP-043
    {"authscript_tree", &Params::nAuthScriptTreeHeight},          // NIP-044
    {"merkle_poseidon", &Params::nMerklePoseidonHeight},          // NIP-043
    {"asset_auth", &Params::nAssetAuthHeight},                    // NIP-054
    {"asset_marker", &Params::nAssetMarkerNip040Height},          // NIP-040: rvn->xna marker migration
    {"depin_transfer_state", &Params::nDepinTransferStateHeight}, // DEPIN transfer state (OPEN/CLOSE/SEAL)
    {"no_rbf", &Params::nNoRbfHeight},                            // no-RBF sequence rule
    {"qualifier_remove_exact", &Params::nQualifierRemoveExactHeight},
    {"consensus_cleanup", &Params::nConsensusCleanupHeight},      // BIP-54 port: block time, legacy sigops, 64-byte transactions
#ifdef ENABLE_SELDON
    {"seldon_v1", &Params::nSeldonHeight},
#endif
    {"block_time_reduction", &Params::nBlockTimeReductionHeight}, // NIP-028: block-time reduction and subsidy halving
};
} // namespace Consensus

#endif // NEURAI_CONSENSUS_PARAMS_H
