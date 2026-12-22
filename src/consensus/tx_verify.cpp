// Copyright (c) 2017-2017 The Bitcoin Core developers
// Copyright (c) 2017-2021 The Neurai developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <assets/assets.h>
#include <script/standard.h>
#include <util.h>
#include <validation.h>
#include "tx_verify.h"
#include "chainparams.h"

#include "consensus.h"
#include "primitives/transaction.h"
#include "script/interpreter.h"
#include "validation.h"
#include <cmath>
#include <wallet/wallet.h>
#include <base58.h>
#include <tinyformat.h>

// TODO remove the following dependencies
#include "chain.h"
#include "coins.h"
#include "txmempool.h"
#include "utilmoneystr.h"

#ifdef ENABLE_SELDON
#include <reserve.h>
#include <work.h>
#endif

namespace {

bool HasAssetOpcodeInExpectedPosition(const CScript& scriptPubKey)
{
    if (scriptPubKey.empty()) {
        return false;
    }

    // Null/restricted asset metadata scripts start directly with OP_XNA_ASSET.
    if (scriptPubKey[0] == OP_XNA_ASSET) {
        return true;
    }

    // Legacy asset spendable script: P2PKH prefix + OP_XNA_ASSET ...
    if (scriptPubKey.size() > 25 &&
        scriptPubKey[0] == OP_DUP &&
        scriptPubKey[1] == OP_HASH160 &&
        scriptPubKey[2] == 0x14 &&
        scriptPubKey[23] == OP_EQUALVERIFY &&
        scriptPubKey[24] == OP_CHECKSIG &&
        scriptPubKey[25] == OP_XNA_ASSET) {
        return true;
    }

    // AuthScript asset spendable script: OP_1 <32-byte-commitment> + OP_XNA_ASSET ...
    if (scriptPubKey.size() > 34 &&
        scriptPubKey[0] == OP_1 &&
        scriptPubKey[1] == 0x20 &&
        scriptPubKey[34] == OP_XNA_ASSET) {
        return true;
    }

    // Strict AuthScript asset spendable script: OP_2 / OP_3 <32-byte-commitment>
    // + OP_XNA_ASSET ... Only once the strict families are active on this
    // chain: before that these shapes stay rejected exactly as today.
    if (scriptPubKey.size() > 34 &&
        (scriptPubKey[0] == OP_2 || scriptPubKey[0] == OP_3) &&
        scriptPubKey[1] == 0x20 &&
        scriptPubKey[34] == OP_XNA_ASSET &&
        IsStrictAuthScriptActiveInContext()) {
        return true;
    }

    return false;
}

} // namespace

// Shared OP_XNA_ASSET placement rule for the two consensus sites (see NIP
// revision 010). Kept out of the anonymous namespace so it is unit-testable.
XnaAssetPlacement CheckXnaAssetOutputPlacement(const CScript& scriptPubKey, bool strict)
{
    if (!scriptPubKey.Find(OP_XNA_ASSET))
        return XnaAssetPlacement::Ok;

    if (strict) {
        // Post-fork / testnet / regtest: any unparseable script containing
        // OP_XNA_ASSET is rejected.
        if (!HasAssetOpcodeInExpectedPosition(scriptPubKey))
            return XnaAssetPlacement::NotInRightLocation;
        return XnaAssetPlacement::BadAssetScript;
    }

    // Legacy (origin/main), byte-for-byte: a script *starting* with
    // OP_XNA_ASSET is accepted even if unparseable; the opcode anywhere else is
    // rejected. Do NOT use HasAssetOpcodeInExpectedPosition here — it also
    // accepts the byte-25/34 positions, which origin/main rejected.
    if (scriptPubKey.empty() || scriptPubKey[0] != OP_XNA_ASSET)
        return XnaAssetPlacement::NotInRightLocation;
    return XnaAssetPlacement::Ok;
}

bool Consensus::CheckXnaAssetStrictPlacement(const CTransaction& tx, CValidationState& state)
{
    // CheckTransaction applies the placement rule only to transactions that
    // are not asset issuances; issuances are verified by their own rules.
    if (tx.IsNewAsset() || tx.IsReissueAsset() || tx.IsNewUniqueAsset() ||
        tx.IsNewMsgChannelAsset() || tx.IsNewQualifierAsset() || tx.IsNewRestrictedAsset())
        return true;

    for (const auto& out : tx.vout) {
        int nType;
        bool fIsOwner;
        if (out.scriptPubKey.IsAssetScript(nType, fIsOwner) || out.scriptPubKey.IsNullAsset())
            continue;
        switch (CheckXnaAssetOutputPlacement(out.scriptPubKey, /*strict=*/true)) {
            case XnaAssetPlacement::NotInRightLocation:
                return state.DoS(100, false, REJECT_INVALID, "bad-txns-op-xna-asset-not-in-right-script-location");
            case XnaAssetPlacement::BadAssetScript:
                return state.DoS(100, false, REJECT_INVALID, "bad-txns-bad-asset-script");
            case XnaAssetPlacement::Ok:
                break;
        }
    }
    return true;
}

bool Consensus::CheckNoRbfSequences(const CTransaction& tx, CValidationState& state)
{
    // The coinbase input has no previous output and BIP 68 does not apply to
    // it; pool software fills its sequence freely.
    if (tx.IsCoinBase())
        return true;

    for (size_t i = 0; i < tx.vin.size(); ++i) {
        const uint32_t nSequence = tx.vin[i].nSequence;
        if (!CTxIn::IsNoRbfSequenceAllowed(tx.nVersion, nSequence)) {
            return state.DoS(100, false, REJECT_INVALID, "bad-txns-rbf-sequence", false,
                             strprintf("input %u has sequence 0x%08x, which only signals replaceability", i, nSequence),
                             tx.GetHash());
        }
    }
    return true;
}

namespace {

bool GetAssetMetadataFromNewAssetTx(const CTransaction& tx, const std::string& assetName, CNewAsset& asset)
{
    for (const auto& txout : tx.vout) {
        int nType = 0;
        bool fIsOwner = false;
        if (!txout.scriptPubKey.IsAssetScript(nType, fIsOwner) || nType != TX_NEW_ASSET || fIsOwner) {
            continue;
        }

        std::string address;
        if (AssetFromScript(txout.scriptPubKey, asset, address) && asset.strName == assetName) {
            return true;
        }

        if (MsgChannelAssetFromScript(txout.scriptPubKey, asset, address) && asset.strName == assetName) {
            return true;
        }

        if (QualifierAssetFromScript(txout.scriptPubKey, asset, address) && asset.strName == assetName) {
            return true;
        }

        if (RestrictedAssetFromScript(txout.scriptPubKey, asset, address) && asset.strName == assetName) {
            return true;
        }
    }

    return false;
}

bool GetAssetMetadataForTransfer(CAssetsCache* assetCache, const CTransaction& tx, const CCoinsViewCache& inputs, const std::string& assetName, CNewAsset& asset, bool fUnconfirmedAssets)
{
    if (assetCache && assetCache->GetAssetMetaDataIfExists(assetName, asset)) {
        return true;
    }

    // A block knows only the assets of the chain and of its earlier
    // transactions, as in 1.0.7. The lookups below serve mempool chains on an
    // unconfirmed issuance; in a block they would let a coinbase asset output
    // from before the coinbase-assets deployment, which no issuance
    // registered, be transferred, and the verdict would depend on the mempool.
    if (!fUnconfirmedAssets) {
        return false;
    }

    for (const auto& txin : tx.vin) {
        const Coin& coin = inputs.AccessCoin(txin.prevout);
        if (coin.IsSpent()) {
            continue;
        }

        int inputType = 0;
        bool fInputIsOwner = false;
        const CStrictAuthScriptContext inputContext(coin.StrictAssetContext());
        if (!coin.out.scriptPubKey.IsAssetScript(inputType, fInputIsOwner) || inputType != TX_NEW_ASSET || fInputIsOwner) {
            continue;
        }

        std::string inputAddress;
        if (AssetFromScript(coin.out.scriptPubKey, asset, inputAddress) && asset.strName == assetName) {
            return true;
        }
    }

    if (mempool.mapAssetToHash.count(assetName)) {
        const CTransactionRef issueTx = mempool.get(mempool.mapAssetToHash.at(assetName));
        if (issueTx && GetAssetMetadataFromNewAssetTx(*issueTx, assetName, asset)) {
            return true;
        }
    }

    return false;
}

} // namespace

bool IsFinalTx(const CTransaction &tx, int nBlockHeight, int64_t nBlockTime)
{
    if (tx.nLockTime == 0)
        return true;
    if ((int64_t)tx.nLockTime < ((int64_t)tx.nLockTime < LOCKTIME_THRESHOLD ? (int64_t)nBlockHeight : nBlockTime))
        return true;
    for (const auto& txin : tx.vin) {
        if (!(txin.nSequence == CTxIn::SEQUENCE_FINAL))
            return false;
    }
    return true;
}

std::pair<int, int64_t> CalculateSequenceLocks(const CTransaction &tx, int flags, std::vector<int>* prevHeights, const CBlockIndex& block)
{
    assert(prevHeights->size() == tx.vin.size());

    // Will be set to the equivalent height- and time-based nLockTime
    // values that would be necessary to satisfy all relative lock-
    // time constraints given our view of block chain history.
    // The semantics of nLockTime are the last invalid height/time, so
    // use -1 to have the effect of any height or time being valid.
    int nMinHeight = -1;
    int64_t nMinTime = -1;

    // tx.nVersion is signed integer so requires cast to unsigned otherwise
    // we would be doing a signed comparison and half the range of nVersion
    // wouldn't support BIP 68.
    bool fEnforceBIP68 = static_cast<uint32_t>(tx.nVersion) >= 2
                      && flags & LOCKTIME_VERIFY_SEQUENCE;

    // Do not enforce sequence numbers as a relative lock time
    // unless we have been instructed to
    if (!fEnforceBIP68) {
        return std::make_pair(nMinHeight, nMinTime);
    }

    for (size_t txinIndex = 0; txinIndex < tx.vin.size(); txinIndex++) {
        const CTxIn& txin = tx.vin[txinIndex];

        // Sequence numbers with the most significant bit set are not
        // treated as relative lock-times, nor are they given any
        // consensus-enforced meaning at this point.
        if (txin.nSequence & CTxIn::SEQUENCE_LOCKTIME_DISABLE_FLAG) {
            // The height of this input is not relevant for sequence locks
            (*prevHeights)[txinIndex] = 0;
            continue;
        }

        int nCoinHeight = (*prevHeights)[txinIndex];

        if (txin.nSequence & CTxIn::SEQUENCE_LOCKTIME_TYPE_FLAG) {
            int64_t nCoinTime = block.GetAncestor(std::max(nCoinHeight-1, 0))->GetMedianTimePast();
            // NOTE: Subtract 1 to maintain nLockTime semantics
            // BIP 68 relative lock times have the semantics of calculating
            // the first block or time at which the transaction would be
            // valid. When calculating the effective block time or height
            // for the entire transaction, we switch to using the
            // semantics of nLockTime which is the last invalid block
            // time or height.  Thus we subtract 1 from the calculated
            // time or height.

            // Time-based relative lock-times are measured from the
            // smallest allowed timestamp of the block containing the
            // txout being spent, which is the median time past of the
            // block prior.
            nMinTime = std::max(nMinTime, nCoinTime + (int64_t)((txin.nSequence & CTxIn::SEQUENCE_LOCKTIME_MASK) << CTxIn::SEQUENCE_LOCKTIME_GRANULARITY) - 1);
        } else {
            nMinHeight = std::max(nMinHeight, nCoinHeight + (int)(txin.nSequence & CTxIn::SEQUENCE_LOCKTIME_MASK) - 1);
        }
    }

    return std::make_pair(nMinHeight, nMinTime);
}

bool EvaluateSequenceLocks(const CBlockIndex& block, std::pair<int, int64_t> lockPair)
{
    assert(block.pprev);
    int64_t nBlockTime = block.pprev->GetMedianTimePast();
    if (lockPair.first >= block.nHeight || lockPair.second >= nBlockTime)
        return false;

    return true;
}

bool SequenceLocks(const CTransaction &tx, int flags, std::vector<int>* prevHeights, const CBlockIndex& block)
{
    return EvaluateSequenceLocks(block, CalculateSequenceLocks(tx, flags, prevHeights, block));
}

unsigned int GetLegacySigOpCount(const CTransaction& tx, const OptionalSigOpCosts& optional)
{
    unsigned int nSigOps = 0;
    for (const auto& txin : tx.vin)
    {
        nSigOps += txin.scriptSig.GetSigOpCount(false, optional);
    }
    for (const auto& txout : tx.vout)
    {
        nSigOps += txout.scriptPubKey.GetSigOpCount(false, optional);
    }
    return nSigOps;
}

unsigned int GetP2SHSigOpCount(const CTransaction& tx, const CCoinsViewCache& inputs, const OptionalSigOpCosts& optional)
{
    if (tx.IsCoinBase())
        return 0;

    unsigned int nSigOps = 0;
    for (unsigned int i = 0; i < tx.vin.size(); i++)
    {
        const Coin& coin = inputs.AccessCoin(tx.vin[i].prevout);
        assert(!coin.IsSpent());
        const CTxOut &prevout = coin.out;
        if (prevout.scriptPubKey.IsPayToScriptHash())
            nSigOps += prevout.scriptPubKey.GetSigOpCount(tx.vin[i].scriptSig, optional);
    }
    return nSigOps;
}

int64_t GetTransactionSigOpCost(const CTransaction& tx, const CCoinsViewCache& inputs, script_verify_flags flags)
{
    const OptionalSigOpCosts optional = GetOptionalSigOpCosts(flags);
    int64_t nSigOps = GetLegacySigOpCount(tx, optional) * WITNESS_SCALE_FACTOR;

    if (tx.IsCoinBase())
        return nSigOps;

    if (flags & SCRIPT_VERIFY_P2SH) {
        nSigOps += GetP2SHSigOpCount(tx, inputs, optional) * WITNESS_SCALE_FACTOR;
    }

    for (unsigned int i = 0; i < tx.vin.size(); i++)
    {
        const Coin& coin = inputs.AccessCoin(tx.vin[i].prevout);
        assert(!coin.IsSpent());
        const CTxOut &prevout = coin.out;
        if (optional.Any()) {
            // A bare output may predate activation of these signature opcodes.
            // Charge its top-level optional signature instructions when spent as well; the
            // creation-time legacy scan alone cannot bound this block's work.
            // P2SH/witness programs contain no top-level optional signature instructions;
            // their revealed scripts are counted by their respective paths.
            nSigOps += (prevout.scriptPubKey.GetSigOpCount(true, optional) -
                        prevout.scriptPubKey.GetSigOpCount(true)) * WITNESS_SCALE_FACTOR;
        }
        nSigOps += CountWitnessSigOps(tx.vin[i].scriptSig, prevout.scriptPubKey, &tx.vin[i].scriptWitness, flags);
    }
    return nSigOps;
}

int64_t GetTransactionWitnessSigOpCost(const CTransaction& tx, const CCoinsViewCache& inputs, script_verify_flags flags)
{
    if (tx.IsCoinBase()) return 0;
    int64_t nSigOps = 0;
    for (const CTxIn& txin : tx.vin) {
        const Coin& coin = inputs.AccessCoin(txin.prevout);
        assert(!coin.IsSpent());
        nSigOps += CountWitnessSigOps(txin.scriptSig, coin.out.scriptPubKey, &txin.scriptWitness, flags);
    }
    return nSigOps;
}

unsigned int GetLegacyExecutedSigOpCount(const CTransaction& tx, const CCoinsViewCache& inputs, script_verify_flags flags)
{
    if (tx.IsCoinBase())
        return 0;

    const OptionalSigOpCosts optional = GetOptionalSigOpCosts(flags);
    unsigned int nSigOps = 0;
    for (const auto& txin : tx.vin) {
        const Coin& coin = inputs.AccessCoin(txin.prevout);
        assert(!coin.IsSpent());
        nSigOps += txin.scriptSig.GetSigOpCount(true, optional);
        // For P2SH this counts the redeem script; otherwise the scriptPubKey itself.
        nSigOps += coin.out.scriptPubKey.GetSigOpCount(txin.scriptSig, optional);
    }
    return nSigOps;
}

bool CheckTransaction(const CTransaction& tx, CValidationState &state, bool fCheckDuplicateInputs, bool fMempoolCheck, bool fBlockCheck)
{
    // Basic checks that don't depend on any context
#ifdef ENABLE_SELDON
    if (IsSeldonSpend(tx)) {
        seldon::Bytes row;
        seldon::Work work;
        if (!seldon::Configured() || !seldon::Row(tx, row) || !work.Add(row, true, true))
            return state.Invalid(false, REJECT_INVALID, "bad-seldon-form");
    } else
#endif
    if (tx.vin.empty())
        return state.DoS(10, false, REJECT_INVALID, "bad-txns-vin-empty");
    if (tx.vout.empty())
        return state.DoS(10, false, REJECT_INVALID, "bad-txns-vout-empty");
    // Size limits (this doesn't take the witness into account, as that hasn't been checked for malleability)
    if (::GetSerializeSize(tx, SER_NETWORK, PROTOCOL_VERSION | SERIALIZE_TRANSACTION_NO_WITNESS) * WITNESS_SCALE_FACTOR > GetMaxBlockWeight())
        return state.DoS(100, false, REJECT_INVALID, "bad-txns-oversize");

    // Check for negative or overflow output values
    CAmount nValueOut = 0;
    std::set<std::string> setAssetTransferNames;
    std::map<std::pair<std::string, std::string>, int> mapNullDataTxCount; // (asset_name, address) -> int
    std::set<std::string> setNullGlobalAssetChanges;
    bool fContainsNewRestrictedAsset = false;
    bool fContainsRestrictedAssetReissue = false;
    bool fContainsNullAssetVerifierTx = false;
    int nCountAddTagOuts = 0;
    for (const auto& txout : tx.vout)
    {
        if (txout.nValue < 0)
            return state.DoS(100, false, REJECT_INVALID, "bad-txns-vout-negative");
        if (txout.nValue > MAX_MONEY)
            return state.DoS(100, false, REJECT_INVALID, "bad-txns-vout-toolarge");
        nValueOut += txout.nValue;
        if (!MoneyRange(nValueOut))
            return state.DoS(100, false, REJECT_INVALID, "bad-txns-txouttotal-toolarge");

        /** XNA START */
        // Find and handle all new OP_XNA_ASSET null data transactions
        if (txout.scriptPubKey.IsNullAsset()) {
            CNullAssetTxData data;
            std::string address;
            std::string strError = "";

            if (txout.scriptPubKey.IsNullAssetTxDataScript()) {
                if (!AssetNullDataFromScript(txout.scriptPubKey, data, address))
                    return state.DoS(100, false, REJECT_INVALID, "bad-txns-null-asset-data-serialization");

                if (!VerifyNullAssetDataFlag(data.flag, strError))
                    return state.DoS(100, false, REJECT_INVALID, strError);

                // The name is not validated yet and is inspected below
                if (data.asset_name.empty())
                    return state.DoS(100, false, REJECT_INVALID, "bad-txns-null-data-empty-asset-name");

                auto pair = std::make_pair(data.asset_name, address);
                if(!mapNullDataTxCount.count(pair)){
                    mapNullDataTxCount.insert(std::make_pair(pair, 0));
                }

                mapNullDataTxCount.at(pair)++;

                if (mapNullDataTxCount.at(pair) > 1)
                    return state.DoS(100, false, REJECT_INVALID, "bad-txns-null-data-only-one-change-per-asset-address");

                // For each qualifier that is added, there is a burn fee
                if (IsAssetNameAQualifier(data.asset_name)) {
                    if (data.flag == (int)QualifierType::ADD_QUALIFIER) {
                        nCountAddTagOuts++;
                    }
                }

            } else if (txout.scriptPubKey.IsNullGlobalRestrictionAssetTxDataScript()) {
                if (!GlobalAssetNullDataFromScript(txout.scriptPubKey, data))
                    return state.DoS(100, false, REJECT_INVALID, "bad-txns-null-global-asset-data-serialization");

                // DEPIN names carry a transfer state operation (0 = CLOSE,
                // 1 = OPEN, 2 = SEAL); every other name is a global freeze flag
                if (IsAssetNameADEPIN(data.asset_name)) {
                    if (!VerifyDepinTransferStateFlag(data.flag, strError))
                        return state.DoS(100, false, REJECT_INVALID, strError);
                } else if (!VerifyNullAssetDataFlag(data.flag, strError)) {
                    return state.DoS(100, false, REJECT_INVALID, strError);
                }

                if (setNullGlobalAssetChanges.count(data.asset_name)) {
                    return state.DoS(100, false, REJECT_INVALID, "bad-txns-null-data-only-one-global-change-per-asset-name");
                }

                setNullGlobalAssetChanges.insert(data.asset_name);

            } else if (txout.scriptPubKey.IsNullAssetVerifierTxDataScript()) {

                if (!CheckVerifierAssetTxOut(txout, strError))
                    return state.DoS(100, false, REJECT_INVALID, strError);

                if (fContainsNullAssetVerifierTx)
                    return state.DoS(100, false, REJECT_INVALID, "bad-txns-null-data-only-one-verifier-per-tx");

                fContainsNullAssetVerifierTx = true;
            }
        }
        /** XNA END */

        /** XNA START */
        bool isAsset = false;
        int nType;
        bool fIsOwner;
        if (txout.scriptPubKey.IsAssetScript(nType, fIsOwner))
            isAsset = true;
        
        // Check for transfers that don't meet the assets units only if the assetCache is not null
        if (isAsset) {
            // Get the transfer transaction data from the scriptPubKey
            if (nType == TX_TRANSFER_ASSET) {
                CAssetTransfer transfer;
                std::string address;
                if (!TransferAssetFromScript(txout.scriptPubKey, transfer, address))
                    return state.DoS(100, false, REJECT_INVALID, "bad-txns-transfer-asset-bad-deserialize");

                // insert into set, so that later on we can check asset null data transactions
                setAssetTransferNames.insert(transfer.strName);

                // Check asset name validity and get type
                AssetType assetType;
                if (!IsAssetNameValid(transfer.strName, assetType)) {
                    return state.DoS(100, false, REJECT_INVALID, "bad-txns-transfer-asset-name-invalid");
                }

                // If the transfer is an ownership asset. Check to make sure that it is OWNER_ASSET_AMOUNT
                if (IsAssetNameAnOwner(transfer.strName)) {
                    if (transfer.nAmount != OWNER_ASSET_AMOUNT)
                        return state.DoS(100, false, REJECT_INVALID, "bad-txns-transfer-owner-amount-was-not-1");
                }

                // If the transfer is a unique asset. Check to make sure that it is UNIQUE_ASSET_AMOUNT
                if (assetType == AssetType::UNIQUE) {
                    if (transfer.nAmount != UNIQUE_ASSET_AMOUNT)
                        return state.DoS(100, false, REJECT_INVALID, "bad-txns-transfer-unique-amount-was-not-1");
                }

                // If the transfer is a restricted channel asset.
                if (assetType == AssetType::RESTRICTED) {
                    // TODO add checks here if any
                }

                // If the transfer is a qualifier channel asset.
                if (assetType == AssetType::QUALIFIER || assetType == AssetType::SUB_QUALIFIER) {
                    if (transfer.nAmount < QUALIFIER_ASSET_MIN_AMOUNT || transfer.nAmount > QUALIFIER_ASSET_MAX_AMOUNT)
                        return state.DoS(100, false, REJECT_INVALID, "bad-txns-transfer-qualifier-amount-must be between 1 - 100");
                }
                
                // Specific check and error message to go with to make sure the amount is 0
                if (txout.nValue != 0)
                    return state.DoS(100, false, REJECT_INVALID, "bad-txns-asset-transfer-amount-isn't-zero");
            } else if (nType == TX_NEW_ASSET) {
                // Specific check and error message to go with to make sure the amount is 0
                if (txout.nValue != 0)
                    return state.DoS(100, false, REJECT_INVALID, "bad-txns-asset-issued-amount-isn't-zero");
            } else if (nType == TX_REISSUE_ASSET) {
                // Specific check and error message to go with to make sure the amount is 0
                if (AreEnforcedValuesDeployed()) {
                    // We only want to not accept these txes when checking them from CheckBlock.
                    // We don't want to change the behavior when reading transactions from the database
                    // when AreEnforcedValuesDeployed return true
                    if (fBlockCheck) {
                        if (txout.nValue != 0) {
                            return state.DoS(0, false, REJECT_INVALID, "bad-txns-asset-reissued-amount-isn't-zero");
                        }
                    }
                }

                if (fMempoolCheck) {
                    // Don't accept to the mempool no matter what on these types of transactions
                    if (txout.nValue != 0) {
                        return state.DoS(0, false, REJECT_INVALID, "bad-mempool-txns-asset-reissued-amount-isn't-zero");
                    }
                }
            } else {
                return state.DoS(0, false, REJECT_INVALID, "bad-asset-type-not-any-of-the-main-three");
            }
        }
    }

    // Check for Add Tag Burn Fee
    if (nCountAddTagOuts) {
        if (!tx.CheckAddingTagBurnFee(nCountAddTagOuts))
            return state.DoS(100, false, REJECT_INVALID, "bad-txns-tx-doesn't-contain-required-burn-fee-for-adding-tags");
    }

    for (auto entry: mapNullDataTxCount) {
        if (entry.first.first.front() == RESTRICTED_CHAR) {
            std::string ownerToken = entry.first.first.substr(1,  entry.first.first.size()); // $TOKEN into TOKEN
            if (!setAssetTransferNames.count(ownerToken + OWNER_TAG)) {
                return state.DoS(100, false, REJECT_INVALID, "bad-txns-tx-contains-restricted-asset-null-tx-without-asset-transfer");
            }
        } else if (IsAssetNameADEPIN(entry.first.first)) {
            const bool hasDepinTransfer = setAssetTransferNames.count(entry.first.first);
            const bool hasOwnerTransfer = setAssetTransferNames.count(entry.first.first + OWNER_TAG);
            if (!hasDepinTransfer && !hasOwnerTransfer) {
                return state.DoS(100, false, REJECT_INVALID,
                                 "bad-txns-tx-contains-depin-asset-null-tx-without-asset-transfer");
            }
        } else { // must be a qualifier asset QUALIFIER_CHAR
            if (!setAssetTransferNames.count(entry.first.first)) {
                return state.DoS(100, false, REJECT_INVALID,
                                 "bad-txns-tx-contains-qualifier-asset-null-tx-without-asset-transfer");
            }
        }
    }

    for (auto name: setNullGlobalAssetChanges) {
        if (name.size() == 0)
            return state.DoS(100, false, REJECT_INVALID,"bad-txns-tx-contains-global-asset-null-tx-with-null-asset-name");

        if (IsAssetNameADEPIN(name)) {
            // A DEPIN transfer state operation on &X proves ownership by
            // transferring (spending and re-emitting) the owner token &X!
            // in the same transaction. "X!" would be the owner of an
            // unrelated root asset and does not count.
            if (!setAssetTransferNames.count(name + OWNER_TAG)) {
                return state.DoS(100, false, REJECT_INVALID, "bad-txns-tx-contains-depin-state-null-tx-without-owner-transfer");
            }
            continue;
        }

        std::string rootName = name.substr(1,  name.size()); // $TOKEN into TOKEN
        if (!setAssetTransferNames.count(rootName + OWNER_TAG)) {
            return state.DoS(100, false, REJECT_INVALID, "bad-txns-tx-contains-global-asset-null-tx-without-asset-transfer");
        }
    }

    /** XNA END */

    if (fCheckDuplicateInputs) {
        std::set<COutPoint> vInOutPoints;
        for (const auto& txin : tx.vin)
        {
            if (!vInOutPoints.insert(txin.prevout).second)
                return state.DoS(100, false, REJECT_INVALID, "bad-txns-inputs-duplicate");
        }
    }

    // NIP-014: structural validation for vrefin
    if (tx.nVersion != 3 && !tx.vrefin.empty()) {
        return state.DoS(100, false, REJECT_INVALID, "bad-txns-vrefin-no-v3",
                         false, "vrefin present in non-v3 transaction");
    }

    if (tx.nVersion == 3) {
        // No duplicate entries within vrefin
        if (fCheckDuplicateInputs) {
            std::set<COutPoint> vRefInOutPoints;
            for (const auto& refin : tx.vrefin) {
                if (!vRefInOutPoints.insert(refin).second) {
                    return state.DoS(100, false, REJECT_INVALID, "bad-txns-vrefin-duplicate");
                }
            }

            // No overlap between vin and vrefin
            std::set<COutPoint> vInOutPoints2;
            for (const auto& txin : tx.vin) {
                vInOutPoints2.insert(txin.prevout);
            }
            for (const auto& refin : tx.vrefin) {
                if (vInOutPoints2.count(refin)) {
                    return state.DoS(100, false, REJECT_INVALID, "bad-txns-vrefin-overlap-vin");
                }
            }
        }

        // Coinbase cannot have vrefin
        if (tx.IsCoinBase() && !tx.vrefin.empty()) {
            return state.DoS(100, false, REJECT_INVALID, "bad-cb-vrefin");
        }
    }

    if (tx.IsCoinBase())
    {
        if (tx.vin[0].scriptSig.size() < 2 || tx.vin[0].scriptSig.size() > 100)
            return state.DoS(100, false, REJECT_INVALID, "bad-cb-length");

        if (AreCoinbaseCheckAssetsDeployed()) {
            for (auto vout : tx.vout) {
                if (vout.scriptPubKey.IsAssetScript() || vout.scriptPubKey.IsNullAsset()) {
                    return state.DoS(0, error("%s: coinbase contains asset transaction", __func__),
                                     REJECT_INVALID, "bad-txns-coinbase-contains-asset-txes");
                }
            }
        }
    }
    else
    {
        for (const auto& txin : tx.vin)
            if (txin.prevout.IsNull())
                return state.DoS(10, false, REJECT_INVALID, "bad-txns-prevout-null");
    }

    /** XNA START */
    if (tx.IsNewAsset()) {
        /** Verify the reissue assets data */
        std::string strError = "";
        if(!tx.VerifyNewAsset(strError))
            return state.DoS(100, false, REJECT_INVALID, strError);

        CNewAsset asset;
        std::string strAddress;
        if (!AssetFromTransaction(tx, asset, strAddress))
            return state.DoS(100, false, REJECT_INVALID, "bad-txns-issue-asset-from-transaction");

        // Validate the new assets information
        if (!IsNewOwnerTxValid(tx, asset.strName, strAddress, strError))
            return state.DoS(100, false, REJECT_INVALID, strError);

        if(!CheckNewAsset(asset, strError))
            return state.DoS(100, false, REJECT_INVALID, strError);

    } else if (tx.IsReissueAsset()) {

        /** Verify the reissue assets data */
        std::string strError;
        if (!tx.VerifyReissueAsset(strError))
            return state.DoS(100, false, REJECT_INVALID, strError);

        CReissueAsset reissue;
        std::string strAddress;
        if (!ReissueAssetFromTransaction(tx, reissue, strAddress))
            return state.DoS(100, false, REJECT_INVALID, "bad-txns-reissue-asset");

        if (!CheckReissueAsset(reissue, strError))
            return state.DoS(100, false, REJECT_INVALID, strError);

        // Get the assetType
        AssetType type;
        IsAssetNameValid(reissue.strName, type);

        // If this is a reissuance of a restricted asset, mark it as such, so we can check to make sure only valid verifier string tx are added to the chain
        if (type == AssetType::RESTRICTED) {
            CNullAssetTxVerifierString new_verifier;
            bool fNotFound = false;

            // Try and get the verifier string if it was changed
            if (!tx.GetVerifierStringFromTx(new_verifier, strError, fNotFound)) {
                // If it return false for any other reason besides not being found, fail the transaction check
                if (!fNotFound) {
                    return state.DoS(100, false, REJECT_INVALID,
                                     "bad-txns-reissue-restricted-verifier-" + strError);
                }
            }

            fContainsRestrictedAssetReissue = true;
        }

    } else if (tx.IsNewUniqueAsset()) {

        /** Verify the unique assets data */
        std::string strError = "";
        if (!tx.VerifyNewUniqueAsset(strError)) {
            return state.DoS(100, false, REJECT_INVALID, strError);
        }


        for (auto out : tx.vout)
        {
            if (IsScriptNewUniqueAsset(out.scriptPubKey))
            {
                CNewAsset asset;
                std::string strAddress;
                if (!AssetFromScript(out.scriptPubKey, asset, strAddress))
                    return state.DoS(100, false, REJECT_INVALID, "bad-txns-check-transaction-issue-unique-asset-serialization");

                if (!CheckNewAsset(asset, strError))
                    return state.DoS(100, false, REJECT_INVALID, "bad-txns-issue-unique" + strError);
            }
        }
    } else if (tx.IsNewMsgChannelAsset()) {
        /** Verify the msg channel assets data */
        std::string strError = "";
        if(!tx.VerifyNewMsgChannelAsset(strError))
            return state.DoS(100, false, REJECT_INVALID, strError);

        CNewAsset asset;
        std::string strAddress;
        if (!MsgChannelAssetFromTransaction(tx, asset, strAddress))
            return state.DoS(100, false, REJECT_INVALID, "bad-txns-issue-msgchannel-from-transaction");

        if (!CheckNewAsset(asset, strError))
            return state.DoS(100, error("%s: %s", __func__, strError), REJECT_INVALID, "bad-txns-issue-msgchannel" + strError);

    } else if (tx.IsNewQualifierAsset()) {
        /** Verify the qualifier channel assets data */
        std::string strError = "";
        if(!tx.VerifyNewQualfierAsset(strError))
            return state.DoS(100, false, REJECT_INVALID, strError);

        CNewAsset asset;
        std::string strAddress;
        if (!QualifierAssetFromTransaction(tx, asset, strAddress))
            return state.DoS(100, false, REJECT_INVALID, "bad-txns-issue-qualifier-from-transaction");

        if (!CheckNewAsset(asset, strError))
            return state.DoS(100, false, REJECT_INVALID, "bad-txns-issue-qualfier" + strError);

    } else if (tx.IsNewRestrictedAsset()) {
        /** Verify the restricted assets data. */
        std::string strError = "";
        if(!tx.VerifyNewRestrictedAsset(strError))
            return state.DoS(100, false, REJECT_INVALID, strError);

        // Get asset data
        CNewAsset asset;
        std::string strAddress;
        if (!RestrictedAssetFromTransaction(tx, asset, strAddress))
            return state.DoS(100, false, REJECT_INVALID, "bad-txns-issue-restricted-from-transaction");

        if (!CheckNewAsset(asset, strError))
            return state.DoS(100, false, REJECT_INVALID, "bad-txns-issue-restricted" + strError);

        // Get verifier string
        CNullAssetTxVerifierString verifier;
        if (!tx.GetVerifierStringFromTx(verifier, strError))
            return state.DoS(100, false, REJECT_INVALID, "bad-txns-issue-restricted-verifier-search-" + strError);

        // Mark that this transaction has a restricted asset issuance, for checks later with the verifier string tx
        fContainsNewRestrictedAsset = true;
    }
    else {
        // Fail if transaction contains any non-transfer asset scripts and hasn't conformed to one of the
        // above transaction types.  Also fail if it contains OP_XNA_ASSET opcode but wasn't a valid script.
        for (auto out : tx.vout) {
            int nType;
            bool _isOwner;
            if (out.scriptPubKey.IsAssetScript(nType, _isOwner)) {
                if (nType != TX_TRANSFER_ASSET) {
                    return state.DoS(100, false, REJECT_INVALID, "bad-txns-bad-asset-transaction");
                }
            } else if (out.scriptPubKey.IsNullAsset()) {
                // Restricted asset control transactions legitimately include
                // OP_XNA_ASSET metadata outputs that are validated separately.
                continue;
            } else {
                // OP_XNA_ASSET placement rule (NIP revision 010). This check has
                // no height, so it applies the legacy rule; the strict rule is
                // height-dependent and applied by CheckXnaAssetStrictPlacement.
                switch (CheckXnaAssetOutputPlacement(out.scriptPubKey, /*strict=*/false)) {
                    case XnaAssetPlacement::NotInRightLocation:
                        return state.DoS(100, false, REJECT_INVALID,
                                         "bad-txns-op-xna-asset-not-in-right-script-location");
                    case XnaAssetPlacement::BadAssetScript:
                        return state.DoS(100, false, REJECT_INVALID, "bad-txns-bad-asset-script");
                    case XnaAssetPlacement::Ok:
                        break;
                }
            }
        }
    }

    // Check to make sure that if there is a verifier string, that there is also a issue or reissuance of a restricted asset
    if (fContainsNullAssetVerifierTx && !fContainsRestrictedAssetReissue && !fContainsNewRestrictedAsset)
        return state.DoS(100, false, REJECT_INVALID, "bad-txns-tx-cointains-verifier-string-without-restricted-asset-issuance-or-reissuance");

    // If there is a restricted asset issuance, verify that there is a verifier tx associated with it.
    if (fContainsNewRestrictedAsset && !fContainsNullAssetVerifierTx) {
        return state.DoS(100, false, REJECT_INVALID, "bad-txns-tx-cointains-restricted-asset-issuance-without-verifier");
    }

    // we allow restricted asset reissuance without having a verifier string transaction, we don't force it to be update
    /** XNA END */

    return true;
}

bool Consensus::CheckTxInputs(const CTransaction& tx, CValidationState& state, const CCoinsViewCache& inputs, int nSpendHeight, CAmount& txfee)
{
    // are the actual inputs available?
    if (!inputs.HaveInputs(tx)) {
        return state.DoS(100, false, REJECT_INVALID, "bad-txns-inputs-missingorspent", false,
                         strprintf("%s: inputs missing/spent", __func__), tx.GetHash());
    }

    CAmount nValueIn = 0;
    for (unsigned int i = 0; i < tx.vin.size(); ++i) {
        const COutPoint &prevout = tx.vin[i].prevout;
        const Coin& coin = inputs.AccessCoin(prevout);
        assert(!coin.IsSpent());

        // If prev is coinbase, check that it's matured
        if (coin.IsCoinBase() && nSpendHeight - coin.nHeight < GetCoinbaseMaturity()) {
            return state.Invalid(false,
                REJECT_INVALID, "bad-txns-premature-spend-of-coinbase",
                strprintf("tried to spend coinbase at depth %d", nSpendHeight - coin.nHeight));
        }

        // Check for negative or overflow input values
        nValueIn += coin.out.nValue;
        if (!MoneyRange(coin.out.nValue) || !MoneyRange(nValueIn)) {
            return state.DoS(100, false, REJECT_INVALID, "bad-txns-inputvalues-outofrange", false, "", tx.GetHash());
        }
    }

    // NIP025-patch1: sequence numbers retain their normal BIP68/CSV meaning
    // here. The no-RBF sequence rule (CheckNoRbfSequences) is applied by the
    // callers that know the block height.

#ifdef ENABLE_SELDON
    const auto reserve = seldon::CheckReserve(tx, inputs, nSpendHeight, nValueIn);
    if (reserve == seldon::Result::LocalError) return state.Error("seldon-reserve-unavailable");
    if (reserve == seldon::Result::Invalid) {
        return state.Invalid(false, REJECT_INVALID, "bad-seldon-reserve");
    }
#endif
    const CAmount value_out = tx.GetValueOut(AreEnforcedValuesDeployed());
    if (nValueIn < value_out) {
        return state.DoS(100, false, REJECT_INVALID, "bad-txns-in-belowout", false,
            strprintf("value in (%s) < value out (%s)", FormatMoney(nValueIn), FormatMoney(value_out)), tx.GetHash());
    }

    // Tally transaction fees
    const CAmount txfee_aux = nValueIn - value_out;
    if (!MoneyRange(txfee_aux)) {
        return state.DoS(100, false, REJECT_INVALID, "bad-txns-fee-out-of-range", false, "", tx.GetHash());
    }

    txfee = txfee_aux;
    return true;
}

//! Check to make sure that the inputs and outputs CAmount match exactly.
bool Consensus::CheckTxAssets(const CTransaction& tx, CValidationState& state, const CCoinsViewCache& inputs, CAssetsCache* assetCache, int nCandidateHeight, bool fCheckMempool, std::vector<std::pair<std::string, uint256> >& vPairReissueAssets, const bool fRunningUnitTests, std::set<CMessage>* setMessages, int64_t nBlocktime,   std::vector<std::pair<std::string, CNullAssetTxData>>* myNullAssetData, bool fUnconfirmedAssets)
{
    // are the actual inputs available?
    if (!inputs.HaveInputs(tx)) {
        return state.DoS(100, false, REJECT_INVALID, "bad-txns-inputs-missing-or-spent", false,
                         strprintf("%s: inputs missing/spent", __func__), tx.GetHash());
    }

    // Create map that stores the amount of an asset transaction input. Used to verify no assets are burned
    std::map<std::string, CAmount> totalInputs;

    // Asset transfer overflow/range enforcement (origin/main 9568f3b), gated by the
    // candidate height exactly like the NIP-040 marker rule below. Reads the static
    // consensus activation height, so it is deterministic and reorg-safe.
    const bool fEnforceAssetOverflow =
        IsAssetTransferOverflowActive(nCandidateHeight, GetParams().GetConsensus());

    std::map<std::string, std::string> mapAddresses;

    // DEPIN pre-pass: one context per DEPIN asset (escort, transfers, null
    // data, transfer state at the tip) built before the input and output
    // loops so that no DEPIN rule depends on vin / vout order. Empty, and
    // free, for transactions that touch no '&' asset.
    std::map<std::string, DepinTxContext> mapDepin;
    BuildDepinTxContext(tx, inputs, assetCache, mapDepin);

    for (unsigned int i = 0; i < tx.vin.size(); ++i) {
        const COutPoint &prevout = tx.vin[i].prevout;
        const Coin& coin = inputs.AccessCoin(prevout);
        assert(!coin.IsSpent());

        const CStrictAuthScriptContext inputContext(coin.StrictAssetContext());
        if (coin.IsAsset()) {
            CAssetOutputEntry data;
            if (!GetAssetData(coin.out.scriptPubKey, data))
                return state.DoS(100, false, REJECT_INVALID, "bad-txns-failed-to-get-asset-from-script", false, "", tx.GetHash());

            // Add to the total value of assets in the inputs. Checked sum: reject
            // out-of-range amounts and prevent int64 overflow BEFORE mutating the
            // accumulator (0 is allowed on inputs, coherent with MoneyRange).
            CAmount runningIn = totalInputs.count(data.assetName) ? totalInputs.at(data.assetName) : 0;
            if (fEnforceAssetOverflow) {
                if (data.nAmount < 0)
                    return state.DoS(100, false, REJECT_INVALID, "bad-txns-input-asset-amount-negative", false, "", tx.GetHash());
                if (data.nAmount > MAX_MONEY)
                    return state.DoS(100, false, REJECT_INVALID, "bad-txns-input-asset-amount-toolarge", false, "", tx.GetHash());
                if (runningIn > MAX_MONEY - data.nAmount)
                    return state.DoS(100, false, REJECT_INVALID, "bad-txns-input-asset-totalInputs-toolarge", false, "", tx.GetHash());
            }
            totalInputs[data.assetName] = runningIn + data.nAmount;

            if (AreMessagesDeployed()) {
                mapAddresses.insert(make_pair(data.assetName,EncodeDestination(data.destination)));
            }

            if (IsAssetNameAnRestricted(data.assetName)) {
                if (assetCache->CheckForAddressRestriction(data.assetName, EncodeDestination(data.destination), true)) {
                    return state.DoS(100, false, REJECT_INVALID, "bad-txns-restricted-asset-transfer-from-frozen-address", false, "", tx.GetHash());
                }
            }

            // DEPIN holder transfer (asset OPEN, no owner escort): the input
            // must not come from an address the owner froze or that revoked
            // itself. Under the owner escort (&X! spent and re-emitted) this
            // rule does not apply; spending the holder's output still needs
            // the holder's signature, so the escort is no way for the owner
            // to take units back. Owner tokens "&X!" are never keys of
            // mapDepin, so they fall through here.
            if (!mapDepin.empty()) {
                auto depinIt = mapDepin.find(data.assetName);
                if (depinIt != mapDepin.end() &&
                    depinIt->second.state == DepinTransferState::OPEN &&
                    !depinIt->second.Escorted() &&
                    assetCache &&
                    assetCache->CheckForDEPINRestriction(data.assetName, EncodeDestination(data.destination), true)) {
                    return state.DoS(100, false, REJECT_INVALID, "bad-txns-depin-transfer-from-restricted-address", false, "", tx.GetHash());
                }
            }
        }
    }

    // Create map that stores the amount of an asset transaction output. Used to verify no assets are burned
    std::map<std::string, CAmount> totalOutputs;

    // Memo for the self-revocation exception, one verdict per DEPIN asset.
    // IsDepinSelfRevocationTransaction() scans every vin and vout, and the
    // soulbound rule below runs once per TX_TRANSFER_ASSET output of that same
    // asset -- and a valid self-revocation may split its self-transfer across
    // many outputs (that shape is deliberately allowed). Without the memo the
    // cost is quadratic in the output count, in consensus code an attacker
    // chooses the shape of. The verdict only depends on (tx, inputs, asset),
    // all invariant across this loop, so one evaluation per asset is exact.
    std::map<std::string, bool> mapDepinSelfRevocationVerdict;

    int index = 0;
    int64_t currentTime = GetTime();
    std::string strError = "";
    int i = 0;

    // NIP-040: outputs must carry the marker that matches the candidate
    // height. Inputs are exempt (parsed above without any marker rule), so
    // legacy UTXOs stay spendable forever and convert on spend.
    const bool fNip040Active = IsAssetMarkerNip040Active(nCandidateHeight, GetParams().GetConsensus());

    for (const auto& txout : tx.vout) {
        i++;
        bool fIsAsset = false;
        int nType = 0;
        bool fIsOwner = false;
        int nStartingIndex = 0;
        AssetMarker marker = AssetMarker::LEGACY_RVN;
        if (txout.scriptPubKey.IsAssetScript(nType, fIsOwner, nStartingIndex, marker))
            fIsAsset = true;

        if (fIsAsset) {
            // The marker rule depends on the height. In the mempool a peer one
            // block away from the activation height may relay a transaction
            // that is valid for its own next block, so it is not penalised.
            const int nMarkerDoS = fCheckMempool ? 0 : 100;
            if (!fNip040Active && marker == AssetMarker::NEURAI_XNA)
                return state.DoS(nMarkerDoS, false, REJECT_INVALID, "bad-txns-asset-marker-before-nip040", false, "", tx.GetHash());
            if (fNip040Active && marker == AssetMarker::LEGACY_RVN)
                return state.DoS(nMarkerDoS, false, REJECT_INVALID, "bad-txns-legacy-asset-marker-after-nip040", false, "", tx.GetHash());
        }

        if (assetCache) {
            if (fIsAsset && !AreAssetsDeployed())
                return state.DoS(100, false, REJECT_INVALID, "bad-txns-is-asset-and-asset-not-active");

            if (txout.scriptPubKey.IsNullAsset()) {
                if (!AreRestrictedAssetsDeployed())
                    return state.DoS(100, false, REJECT_INVALID,
                                     "bad-tx-null-asset-data-before-restricted-assets-activated");

                if (txout.scriptPubKey.IsNullAssetTxDataScript()) {
                    if (!ContextualCheckNullAssetTxOut(txout, &tx, inputs, assetCache, nCandidateHeight, strError,
                                                       myNullAssetData, fUnconfirmedAssets ? &mempool : nullptr))
                        return state.DoS(100, false, REJECT_INVALID, strError, false, "", tx.GetHash());
                } else if (txout.scriptPubKey.IsNullGlobalRestrictionAssetTxDataScript()) {
                    if (!ContextualCheckGlobalAssetTxOut(txout, assetCache, nCandidateHeight, strError))
                        return state.DoS(100, false, REJECT_INVALID, strError, false, "", tx.GetHash());
                } else if (txout.scriptPubKey.IsNullAssetVerifierTxDataScript()) {
                    if (!ContextualCheckVerifierAssetTxOut(txout, assetCache, nCandidateHeight, strError))
                        return state.DoS(100, false, REJECT_INVALID, strError, false, "", tx.GetHash());
                } else {
                    return state.DoS(100, false, REJECT_INVALID, "bad-tx-null-asset-data-unknown-type", false, "", tx.GetHash());
                }
            }
        }

        if (nType == TX_TRANSFER_ASSET) {
            CAssetTransfer transfer;
            std::string address = "";
            if (!TransferAssetFromScript(txout.scriptPubKey, transfer, address))
                return state.DoS(100, false, REJECT_INVALID, "bad-tx-asset-transfer-bad-deserialize", false, "", tx.GetHash());

            if (!ContextualCheckTransferAsset(assetCache, transfer, address, nCandidateHeight, strError))
                return state.DoS(100, false, REJECT_INVALID, strError, false, "", tx.GetHash());

            // DEPIN assets: the soulbound rule, decided per asset on the
            // context built before the loops:
            //
            //   escorted (&X! spent and re-emitted)  -> valid, the owner acts.
            //      A null data next to it is an owner freeze / unfreeze and is
            //      validated by ContextualCheckNullAssetTxOut.
            //   null data for &X without escort       -> must be the self-revocation
            //      form (IsDepinSelfRevocationTransaction), whatever the state.
            //      A holder in OPEN that moves tokens elsewhere and attaches a
            //      self-revocation is rejected here.
            //   state OPEN                            -> valid, a holder transfer.
            //   otherwise (CLOSED / SEALED)           -> only the owner can move it.
            AssetType transferAssetType;
            if (IsAssetNameValid(transfer.strName, transferAssetType) && transferAssetType == AssetType::DEPIN) {
                auto ctxIt = mapDepin.find(transfer.strName);
                const DepinTxContext ctx = ctxIt != mapDepin.end() ? ctxIt->second : DepinTxContext();

                if (!ctx.Escorted()) {
                    if (ctx.hasNullData) {
                        // Single exception to the soulbound rule: a self-revocation.
                        // The holder relocates the asset to its own address --
                        // every input and every output of the asset at the same
                        // address, plus exactly one self-revocation null data for
                        // that (asset, address) -- so the token never changes
                        // hands. Spending the asset's own UTXO is the proof of key
                        // control and tenure; no index is consulted.
                        //
                        // Only the ownerless form qualifies. A transaction that
                        // spends or transfers the owner token is the owner acting,
                        // and is rejected by the predicate itself.
                        auto memo = mapDepinSelfRevocationVerdict.find(transfer.strName);
                        if (memo == mapDepinSelfRevocationVerdict.end()) {
                            std::string selfRevokeError;
                            memo = mapDepinSelfRevocationVerdict.emplace(
                                transfer.strName,
                                IsDepinSelfRevocationTransaction(tx, inputs, transfer.strName, selfRevokeError)).first;
                        }
                        if (!memo->second) {
                            return state.DoS(100, false, REJECT_INVALID,
                                           "bad-txns-depin-transfer-not-by-owner: DEPIN assets can only be transferred by the owner",
                                           false, "", tx.GetHash());
                        }
                    } else if (ctx.state != DepinTransferState::OPEN) {
                        return state.DoS(100, false, REJECT_INVALID,
                                       "bad-txns-depin-transfer-not-by-owner: DEPIN assets can only be transferred by the owner",
                                       false, "", tx.GetHash());
                    }
                }
            }

            // Add to the total value of assets in the outputs. Checked sum: reject
            // out-of-range amounts and prevent int64 overflow BEFORE mutating the
            // accumulator (negative already rejected by ContextualCheckTransferAsset).
            CAmount runningOut = totalOutputs.count(transfer.strName) ? totalOutputs.at(transfer.strName) : 0;
            if (fEnforceAssetOverflow) {
                if (transfer.nAmount < 0)
                    return state.DoS(100, false, REJECT_INVALID, "bad-txns-transfer-asset-amount-negative", false, "", tx.GetHash());
                if (transfer.nAmount > MAX_MONEY)
                    return state.DoS(100, false, REJECT_INVALID, "bad-txns-transfer-asset-amount-toolarge", false, "", tx.GetHash());
                if (runningOut > MAX_MONEY - transfer.nAmount)
                    return state.DoS(100, false, REJECT_INVALID, "bad-txns-transfer-asset-totalOutputs-toolarge", false, "", tx.GetHash());
            }
            totalOutputs[transfer.strName] = runningOut + transfer.nAmount;

            if (!fRunningUnitTests) {
                if (IsAssetNameAnOwner(transfer.strName)) {
                    if (transfer.nAmount != OWNER_ASSET_AMOUNT)
                        return state.DoS(100, false, REJECT_INVALID, "bad-txns-transfer-owner-amount-was-not-1", false, "", tx.GetHash());
                } else {
                    // For all other types of assets, make sure they are sending the right type of units
                    CNewAsset asset;
                    if (!GetAssetMetadataForTransfer(assetCache, tx, inputs, transfer.strName, asset, fUnconfirmedAssets))
                        return state.DoS(100, false, REJECT_INVALID, "bad-txns-transfer-asset-not-exist", false, "", tx.GetHash());

                    if (asset.strName != transfer.strName)
                        return state.DoS(100, false, REJECT_INVALID, "bad-txns-asset-database-corrupted", false, "", tx.GetHash());

                    if (!CheckAmountWithUnits(transfer.nAmount, asset.units))
                        return state.DoS(100, false, REJECT_INVALID, "bad-txns-transfer-asset-amount-not-match-units", false, "", tx.GetHash());
                }
            }

            /** Get messages from the transaction, only used when getting called from ConnectBlock **/
            // Get the messages from the Tx unless they are expired
            if (AreMessagesDeployed() && fMessaging && setMessages) {
                if (IsAssetNameAnOwner(transfer.strName) || IsAssetNameAnMsgChannel(transfer.strName)) {
                    if (!transfer.message.empty()) {
                        if (transfer.nExpireTime == 0 || transfer.nExpireTime > currentTime) {
                            if (mapAddresses.count(transfer.strName)) {
                                if (mapAddresses.at(transfer.strName) == address) {
                                    COutPoint out(tx.GetHash(), index);
                                    CMessage message(out, transfer.strName, transfer.message,
                                                     transfer.nExpireTime, nBlocktime);
                                    setMessages->insert(message);
                                }
                            }
                        }
                    }
                }
            }
        } else if (nType == TX_REISSUE_ASSET) {
            CReissueAsset reissue;
            std::string address;
            if (!ReissueAssetFromScript(txout.scriptPubKey, reissue, address))
                return state.DoS(100, false, REJECT_INVALID, "bad-tx-asset-reissue-bad-deserialize", false, "", tx.GetHash());

            // One pending reissue per asset is mempool policy: mapReissuedAssets
            // describes the local mempool, so only mempool admission may read
            // it. The validity of a block cannot depend on what this node has
            // pending.
            if (fCheckMempool) {
                if (mapReissuedAssets.count(reissue.strName)) {
                    if (mapReissuedAssets.at(reissue.strName) != tx.GetHash())
                        return state.DoS(0, false, REJECT_INVALID, "bad-tx-reissue-chaining-not-allowed", false, "", tx.GetHash());
                } else {
                    vPairReissueAssets.emplace_back(std::make_pair(reissue.strName, tx.GetHash()));
                }
            }
        }
        index++;
    }

    if (assetCache) {
        if (tx.IsNewAsset()) {
            // Get the asset type
            CNewAsset asset;
            std::string address;
            if (!AssetFromScript(tx.vout[tx.vout.size() - 1].scriptPubKey, asset, address)) {
                error("%s : Failed to get new asset from transaction: %s", __func__, tx.GetHash().GetHex());
                return state.DoS(100, false, REJECT_INVALID, "bad-txns-issue-serialzation-failed", false, "", tx.GetHash());
            }

            AssetType assetType;
            IsAssetNameValid(asset.strName, assetType);

            if (!ContextualCheckNewAsset(assetCache, asset, strError, fCheckMempool))
                return state.DoS(100, false, REJECT_INVALID, strError);

        } else if (tx.IsReissueAsset()) {
            CReissueAsset reissue_asset;
            std::string address;
            if (!ReissueAssetFromScript(tx.vout[tx.vout.size() - 1].scriptPubKey, reissue_asset, address)) {
                error("%s : Failed to get new asset from transaction: %s", __func__, tx.GetHash().GetHex());
                return state.DoS(100, false, REJECT_INVALID, "bad-txns-reissue-serialzation-failed", false, "", tx.GetHash());
            }
            if (!ContextualCheckReissueAsset(assetCache, reissue_asset, strError, tx, nCandidateHeight))
                return state.DoS(100, false, REJECT_INVALID, "bad-txns-reissue-contextual-" + strError, false, "", tx.GetHash());
        } else if (tx.IsNewUniqueAsset()) {
            if (!ContextualCheckUniqueAssetTx(assetCache, strError, tx))
                return state.DoS(100, false, REJECT_INVALID, "bad-txns-issue-unique-contextual-" + strError, false, "", tx.GetHash());
        } else if (tx.IsNewMsgChannelAsset()) {
            if (!AreMessagesDeployed())
                return state.DoS(100, false, REJECT_INVALID, "bad-txns-issue-msgchannel-before-messaging-is-active", false, "", tx.GetHash());

            CNewAsset asset;
            std::string strAddress;
            if (!MsgChannelAssetFromTransaction(tx, asset, strAddress))
                return state.DoS(100, false, REJECT_INVALID, "bad-txns-issue-msgchannel-serialzation-failed", false, "", tx.GetHash());

            if (!ContextualCheckNewAsset(assetCache, asset, strError, fCheckMempool))
                return state.DoS(100, error("%s: %s", __func__, strError), REJECT_INVALID,
                                 "bad-txns-issue-msgchannel-contextual-" + strError);
        } else if (tx.IsNewQualifierAsset()) {
            if (!AreRestrictedAssetsDeployed())
                return state.DoS(100, false, REJECT_INVALID, "bad-txns-issue-qualifier-before-it-is-active", false, "", tx.GetHash());

            CNewAsset asset;
            std::string strAddress;
            if (!QualifierAssetFromTransaction(tx, asset, strAddress))
                return state.DoS(100, false, REJECT_INVALID, "bad-txns-issue-qualifier-serialzation-failed", false, "", tx.GetHash());

            if (!ContextualCheckNewAsset(assetCache, asset, strError, fCheckMempool))
                return state.DoS(100, false, REJECT_INVALID, "bad-txns-issue-qualfier-contextual" + strError, false, "", tx.GetHash());

        } else if (tx.IsNewRestrictedAsset()) {
            if (!AreRestrictedAssetsDeployed())
                return state.DoS(100, false, REJECT_INVALID, "bad-txns-issue-restricted-before-it-is-active", false, "", tx.GetHash());

            // Get asset data
            CNewAsset asset;
            std::string strAddress;
            if (!RestrictedAssetFromTransaction(tx, asset, strAddress))
                return state.DoS(100, false, REJECT_INVALID, "bad-txns-issue-restricted-serialzation-failed", false, "", tx.GetHash());

            if (!ContextualCheckNewAsset(assetCache, asset, strError, fCheckMempool))
                return state.DoS(100, false, REJECT_INVALID, "bad-txns-issue-restricted-contextual" + strError, false, "", tx.GetHash());

            // Get verifier string
            CNullAssetTxVerifierString verifier;
            if (!tx.GetVerifierStringFromTx(verifier, strError))
                return state.DoS(100, false, REJECT_INVALID, "bad-txns-issue-restricted-verifier-search-" + strError, false, "", tx.GetHash());

            // Check the verifier string against the destination address
            if (!ContextualCheckVerifierString(assetCache, nCandidateHeight, verifier.verifier_string, strAddress, strError))
                return state.DoS(100, false, REJECT_INVALID, strError, false, "", tx.GetHash());

        } else {
            for (auto out : tx.vout) {
                int nType;
                bool _isOwner;
                if (out.scriptPubKey.IsAssetScript(nType, _isOwner)) {
                    if (nType != TX_TRANSFER_ASSET) {
                        return state.DoS(100, false, REJECT_INVALID, "bad-txns-bad-asset-transaction", false, "", tx.GetHash());
                    }
                } else if (out.scriptPubKey.IsNullAsset()) {
                    // Restricted asset control transactions legitimately include
                    // OP_XNA_ASSET metadata outputs that are not spendable asset
                    // transfer scripts. They were already fully validated above.
                    continue;
                } else {
                    if (out.scriptPubKey.Find(OP_XNA_ASSET)) {
                        if (AreRestrictedAssetsDeployed()) {
                            // Same placement rule as CheckTransaction, with the
                            // strict rule from its activation height (NIP revision 010).
                            switch (CheckXnaAssetOutputPlacement(out.scriptPubKey,
                                                                 GetParams().GetConsensus().IsXnaAssetStrictActive(nCandidateHeight))) {
                                case XnaAssetPlacement::NotInRightLocation:
                                    return state.DoS(100, false, REJECT_INVALID,
                                                     "bad-txns-op-xna-asset-not-in-right-script-location", false, "", tx.GetHash());
                                case XnaAssetPlacement::BadAssetScript:
                                    return state.DoS(100, false, REJECT_INVALID, "bad-txns-bad-asset-script", false, "", tx.GetHash());
                                case XnaAssetPlacement::Ok:
                                    break;
                            }
                        } else {
                            return state.DoS(100, false, REJECT_INVALID, "bad-txns-bad-asset-script", false, "", tx.GetHash());
                        }
                    }
                }
            }
        }
    }

    for (const auto& outValue : totalOutputs) {
        if (!totalInputs.count(outValue.first)) {
            std::string errorMsg;
            errorMsg = strprintf("Bad Transaction - Trying to create outpoint for asset that you don't have: %s", outValue.first);
            return state.DoS(100, false, REJECT_INVALID, "bad-tx-inputs-outputs-mismatch " + errorMsg, false, "", tx.GetHash());
        }

        if (totalInputs.at(outValue.first) != outValue.second) {
            std::string errorMsg;
            errorMsg = strprintf("Bad Transaction - Assets would be burnt %s", outValue.first);
            return state.DoS(100, false, REJECT_INVALID, "bad-tx-inputs-outputs-mismatch " + errorMsg, false, "", tx.GetHash());
        }
    }

    // Check the input size and the output size
    if (totalOutputs.size() != totalInputs.size()) {
        return state.DoS(100, false, REJECT_INVALID, "bad-tx-asset-inputs-size-does-not-match-outputs-size", false, "", tx.GetHash());
    }
    return true;
}
