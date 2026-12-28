// Copyright (c) 2017-2021 The Neurai developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <regex>
#include <script/script.h>
#include <version.h>
#include <streams.h>
#include <primitives/transaction.h>
#include <iostream>
#include <script/standard.h>
#include <util.h>
#include <chainparams.h>
#include <base58.h>
#include <validation.h>
#include <txmempool.h>
#include <tinyformat.h>
#include <wallet/wallet.h>
#include <boost/algorithm/string.hpp>
#include <consensus/validation.h>
#include <rpc/protocol.h>
#include <net.h>
#include "assets.h"

#include <atomic>
#include <limits>
#include "assetdb.h"
#include "assettypes.h"
#include "protocol.h"
#include "wallet/coincontrol.h"
#include "utilmoneystr.h"
#include "coins.h"
#include "wallet/wallet.h"
#include "LibBoolEE.h"

#define SIX_MONTHS 15780000 // Six months worth of seconds

#define OFFSET_THREE 3
#define OFFSET_FOUR 4
#define OFFSET_TWENTY_THREE 23


std::map<uint256, std::string> mapReissuedTx;
std::map<std::string, uint256> mapReissuedAssets;

// Name length limits and the DEPIN activation context live in
// assets_fromscript.cpp (GetMaxAssetNameLength, AreDepinAssetsActiveInContext).

// min lengths are expressed by quantifiers
static const std::regex ROOT_NAME_CHARACTERS("^[A-Z0-9._]{3,}$");
static const std::regex SUB_NAME_CHARACTERS("^[A-Z0-9._]+$");
static const std::regex UNIQUE_TAG_CHARACTERS("^[-A-Za-z0-9@$%&*()[\\]{}_.?:]+$");
static const std::regex MSG_CHANNEL_TAG_CHARACTERS("^[A-Za-z0-9_]+$");
static const std::regex VOTE_TAG_CHARACTERS("^[A-Z0-9._]+$");

// Restricted assets
static const std::regex QUALIFIER_NAME_CHARACTERS("#[A-Z0-9._]{3,}$");
static const std::regex SUB_QUALIFIER_NAME_CHARACTERS("#[A-Z0-9._]+$");
static const std::regex RESTRICTED_NAME_CHARACTERS("\\$[A-Z0-9._]{3,}$");

// DEPIN assets (soulbound, enabled on testnet and regtest)
static const std::regex DEPIN_NAME_CHARACTERS("&[A-Z0-9._]{3,}$");
static const std::regex SUB_DEPIN_NAME_CHARACTERS("&[A-Z0-9._/]+$");

static const std::regex DOUBLE_PUNCTUATION("^.*[._]{2,}.*$");
static const std::regex LEADING_PUNCTUATION("^[._].*$");
static const std::regex TRAILING_PUNCTUATION("^.*[._]$");
static const std::regex QUALIFIER_LEADING_PUNCTUATION("^[#\\$][._].*$"); // Used for qualifier assets, and restricted asset only

static const std::string SUB_NAME_DELIMITER = "/";
static const std::string UNIQUE_TAG_DELIMITER = "#";
static const std::string MSG_CHANNEL_TAG_DELIMITER = "~";

static void NormalizeAssetDestinationScript(CScript& script)
{
    (void)script;
}

static const std::string VOTE_TAG_DELIMITER = "^";
static const std::string RESTRICTED_TAG_DELIMITER = "$";

static const std::regex UNIQUE_INDICATOR(R"(^[^^~#!]+#[^~#!\/]+$)");
static const std::regex MSG_CHANNEL_INDICATOR(R"(^[^^~#!]+~[^~#!\/]+$)");
static const std::regex OWNER_INDICATOR(R"(^[^^~#!]+!$)");
static const std::regex VOTE_INDICATOR(R"(^[^^~#!]+\^[^~#!\/]+$)");

static const std::regex QUALIFIER_INDICATOR("^[#][A-Z0-9._]{3,}$"); // Starts with #
static const std::regex SUB_QUALIFIER_INDICATOR("^#[A-Z0-9._]+\\/#[A-Z0-9._]+$"); // Starts with #
static const std::regex RESTRICTED_INDICATOR("^[\\$][A-Z0-9._]{3,}$"); // Starts with $
static const std::regex DEPIN_INDICATOR("^[&][A-Z0-9._]{3,}$"); // Starts with &
static const std::regex SUB_DEPIN_INDICATOR("^&[A-Z0-9._]+\\/[A-Z0-9._/]+$"); // Sub-DEPIN with /

static const std::regex NEURAI_NAMES("^XNA$|^NEURAI$|^NEURAICOIN$|^#XNA$|^#NEURAI$|^#NEURAICOIN$");

bool IsRootNameValid(const std::string& name)
{
    return std::regex_match(name, ROOT_NAME_CHARACTERS)
        && !std::regex_match(name, DOUBLE_PUNCTUATION)
        && !std::regex_match(name, LEADING_PUNCTUATION)
        && !std::regex_match(name, TRAILING_PUNCTUATION)
        && !std::regex_match(name, NEURAI_NAMES);
}

bool IsQualifierNameValid(const std::string& name)
{
    return std::regex_match(name, QUALIFIER_NAME_CHARACTERS)
           && !std::regex_match(name, DOUBLE_PUNCTUATION)
           && !std::regex_match(name, QUALIFIER_LEADING_PUNCTUATION)
           && !std::regex_match(name, TRAILING_PUNCTUATION)
           && !std::regex_match(name, NEURAI_NAMES);
}

bool IsRestrictedNameValid(const std::string& name)
{
    return std::regex_match(name, RESTRICTED_NAME_CHARACTERS)
           && !std::regex_match(name, DOUBLE_PUNCTUATION)
           && !std::regex_match(name, LEADING_PUNCTUATION)
           && !std::regex_match(name, TRAILING_PUNCTUATION)
           && !std::regex_match(name, NEURAI_NAMES);
}

bool IsSubQualifierNameValid(const std::string& name)
{
    return std::regex_match(name, SUB_QUALIFIER_NAME_CHARACTERS)
           && !std::regex_match(name, DOUBLE_PUNCTUATION)
           && !std::regex_match(name, LEADING_PUNCTUATION)
           && !std::regex_match(name, TRAILING_PUNCTUATION);
}

bool IsSubNameValid(const std::string& name)
{
    return std::regex_match(name, SUB_NAME_CHARACTERS)
        && !std::regex_match(name, DOUBLE_PUNCTUATION)
        && !std::regex_match(name, LEADING_PUNCTUATION)
        && !std::regex_match(name, TRAILING_PUNCTUATION);
}

bool IsVoteTagValid(const std::string& tag)
{
    return std::regex_match(tag, VOTE_TAG_CHARACTERS);
}

bool IsMsgChannelTagValid(const std::string &tag)
{
    return std::regex_match(tag, MSG_CHANNEL_TAG_CHARACTERS)
        && !std::regex_match(tag, DOUBLE_PUNCTUATION)
        && !std::regex_match(tag, LEADING_PUNCTUATION)
        && !std::regex_match(tag, TRAILING_PUNCTUATION);
}

bool IsNameValidBeforeTag(const std::string& name)
{
    std::vector<std::string> parts;
    boost::split(parts, name, boost::is_any_of(SUB_NAME_DELIMITER));

    if (!IsRootNameValid(parts.front())) return false;

    if (parts.size() > 1)
    {
        for (unsigned long i = 1; i < parts.size(); i++)
        {
            if (!IsSubNameValid(parts[i])) return false;
        }
    }

    return true;
}

bool IsQualifierNameValidBeforeTag(const std::string& name)
{
    std::vector<std::string> parts;
    boost::split(parts, name, boost::is_any_of(SUB_NAME_DELIMITER));

    if (!IsQualifierNameValid(parts.front())) return false;

    // Qualifiers can only have one sub qualifier under it
    if (parts.size() > 2) {
        return false;
    }

    if (parts.size() > 1)
    {

        for (unsigned long i = 1; i < parts.size(); i++)
        {
            if (!IsSubQualifierNameValid(parts[i])) return false;
        }
    }

    return true;
}

std::string RestrictedNameToOwnerName(const std::string& name)
{
    if (!IsAssetNameAnRestricted(name)) {
        return "";
    }

    std::string temp_owner = name.substr(1,name.length());
    temp_owner = temp_owner + OWNER_TAG;

    return temp_owner;
}

std::string GetParentName(const std::string& name)
{
    AssetType type;
    if (!IsAssetNameValid(name, type))
        return "";

    auto index = std::string::npos;
    if (type == AssetType::SUB) {
        index = name.find_last_of(SUB_NAME_DELIMITER);
    } else if (type == AssetType::UNIQUE) {
        index = name.find_last_of(UNIQUE_TAG_DELIMITER);
    } else if (type == AssetType::MSGCHANNEL) {
        index = name.find_last_of(MSG_CHANNEL_TAG_DELIMITER);
    } else if (type == AssetType::VOTE) {
        index = name.find_last_of(VOTE_TAG_DELIMITER);
    } else if (type == AssetType::ROOT) {
        return name;
    } else if (type == AssetType::QUALIFIER) {
        return name;
    } else if (type == AssetType::SUB_QUALIFIER) {
        index = name.find_last_of(SUB_NAME_DELIMITER);
    } else if (type == AssetType::RESTRICTED) {
        return name;
    } else if (type == AssetType::DEPIN) {
        // Sub-DEPIN ("&TOKEN/SUB") resolves to its immediate parent, matching the
        // AssetType::SUB policy above (branch delegation is intentional).
        // A root DEPIN ("&TOKEN") has no '/', so index stays npos and the name is
        // returned unchanged below, like ROOT/QUALIFIER/RESTRICTED.
        index = name.find_last_of(SUB_NAME_DELIMITER);
    }

    if (std::string::npos != index)
    {
        return name.substr(0, index);
    }

    return name;
}

std::string GetUniqueAssetName(const std::string& parent, const std::string& tag)
{
    std::string unique = parent + "#" + tag;

    AssetType type;
    if (!IsAssetNameValid(unique, type)) {
        return "";
    }

    if (type != AssetType::UNIQUE)
        return "";

    return unique;
}

bool CNewAsset::IsNull() const
{
    return strName == "";
}

CNewAsset::CNewAsset(const CNewAsset& asset)
{
    this->strName = asset.strName;
    this->nAmount = asset.nAmount;
    this->units = asset.units;
    this->nHasIPFS = asset.nHasIPFS;
    this->nReissuable = asset.nReissuable;
    this->strIPFSHash = asset.strIPFSHash;
}

CNewAsset& CNewAsset::operator=(const CNewAsset& asset)
{
    this->strName = asset.strName;
    this->nAmount = asset.nAmount;
    this->units = asset.units;
    this->nHasIPFS = asset.nHasIPFS;
    this->nReissuable = asset.nReissuable;
    this->strIPFSHash = asset.strIPFSHash;
    return *this;
}

std::string CNewAsset::ToString()
{
    std::stringstream ss;
    ss << "Printing an asset" << "\n";
    ss << "name : " << strName << "\n";
    ss << "amount : " << nAmount << "\n";
    ss << "units : " << std::to_string(units) << "\n";
    ss << "reissuable : " << std::to_string(nReissuable) << "\n";
    ss << "has_ipfs : " << std::to_string(nHasIPFS) << "\n";

    if (nHasIPFS)
        ss << "ipfs_hash : " << strIPFSHash;

    return ss.str();
}

CNewAsset::CNewAsset(const std::string& strName, const CAmount& nAmount, const int& units, const int& nReissuable, const int& nHasIPFS, const std::string& strIPFSHash)
{
    this->SetNull();
    this->strName = strName;
    this->nAmount = nAmount;
    this->units = int8_t(units);
    this->nReissuable = int8_t(nReissuable);
    this->nHasIPFS = int8_t(nHasIPFS);
    this->strIPFSHash = strIPFSHash;
}
CNewAsset::CNewAsset(const std::string& strName, const CAmount& nAmount)
{
    this->SetNull();
    this->strName = strName;
    this->nAmount = nAmount;
    this->units = int8_t(DEFAULT_UNITS);
    this->nReissuable = int8_t(DEFAULT_REISSUABLE);
    this->nHasIPFS = int8_t(DEFAULT_HAS_IPFS);
    this->strIPFSHash = DEFAULT_IPFS;
}

CDatabasedAssetData::CDatabasedAssetData(const CNewAsset& asset, const int& nHeight, const uint256& blockHash)
{
    this->SetNull();
    this->asset = asset;
    this->nHeight = nHeight;
    this->blockHash = blockHash;
}

CDatabasedAssetData::CDatabasedAssetData()
{
    this->SetNull();
}

bool IsDepinTransferStateActive(int nHeight, const Consensus::Params& params)
{
    // INT_MAX is the "not scheduled" sentinel: explicitly inactive so a
    // candidate height of INT_MAX can never flip it on by accident.
    if (params.nDepinTransferStateHeight == std::numeric_limits<int>::max())
        return false;
    return nHeight >= params.nDepinTransferStateHeight;
}

//! State the transition table restores when the operation that applied
//! `applied` is undone: undo OPEN -> CLOSED, undo CLOSE -> OPEN, undo SEAL -> CLOSED.
static DepinTransferState DepinUndoState(DepinTransferState applied)
{
    return applied == DepinTransferState::CLOSED ? DepinTransferState::OPEN : DepinTransferState::CLOSED;
}

//! Persist one DEPIN transfer state, keeping the LRU and the database in the
//! same step. CLOSED is the default and is stored as absence.
static bool WriteDepinTransferStateToDatabase(const std::string& assetName, DepinTransferState state)
{
    if (state == DepinTransferState::CLOSED) {
        if (passetsDepinTransferStateCache)
            passetsDepinTransferStateCache->Erase(assetName);
        return prestricteddb->EraseDepinTransferState(assetName);
    }

    if (passetsDepinTransferStateCache)
        passetsDepinTransferStateCache->Put(assetName, static_cast<int8_t>(state));
    return prestricteddb->WriteDepinTransferState(assetName, static_cast<int8_t>(state));
}

bool IsAssetMarkerNip040Active(int nHeight, const Consensus::Params& params)
{
    // INT_MAX is the "fork not scheduled" sentinel, explicitly inactive even
    // for a (theoretical) candidate height of INT_MAX.
    if (params.nAssetMarkerNip040Height == std::numeric_limits<int>::max())
        return false;
    return nHeight >= params.nAssetMarkerNip040Height;
}

bool IsAssetTransferOverflowActive(int nHeight, const Consensus::Params& params)
{
    // Same sentinel semantics as NIP-040: INT_MAX means "not scheduled", explicitly
    // inactive even for a (theoretical) candidate height of INT_MAX.
    if (params.nAssetTransferOverflowCheckActivation == std::numeric_limits<int>::max())
        return false;
    return nHeight >= params.nAssetTransferOverflowCheckActivation;
}

AssetMarker MarkerForNewAssetOutput(int nTargetHeight, const Consensus::Params& params)
{
    return IsAssetMarkerNip040Active(nTargetHeight, params) ? AssetMarker::NEURAI_XNA
                                                            : AssetMarker::LEGACY_RVN;
}

AssetMarker MarkerForNextBlockOutput()
{
    LOCK(cs_main);
    return MarkerForNewAssetOutput(chainActive.Height() + 1, GetParams().GetConsensus());
}

// NIP-040: the only two places marker bytes may come from are this helper and
// the dual parser in script.cpp — no scattered "rvn"/"xna" literals.
static void AppendAssetMarkerPrefix(std::vector<unsigned char>& vchMessage, AssetMarker marker)
{
    if (marker == AssetMarker::NEURAI_XNA) {
        vchMessage.push_back(XNA_X); // x
        vchMessage.push_back(XNA_N); // n
        vchMessage.push_back(XNA_A); // a
    } else {
        vchMessage.push_back(XNA_R); // r
        vchMessage.push_back(XNA_V); // v
        vchMessage.push_back(XNA_N); // n
    }
}

/**
 * Constructs a CScript that carries the asset name and quantity and adds to to the end of the given script
 * @param dest - The destination that the asset will belong to
 * @param script - This script needs to be a pay to address script
 */
void CNewAsset::ConstructTransaction(CScript& script, AssetMarker marker) const
{
    NormalizeAssetDestinationScript(script);

    CDataStream ssAsset(SER_NETWORK, PROTOCOL_VERSION);
    ssAsset << *this;

    std::vector<unsigned char> vchMessage;
    AppendAssetMarkerPrefix(vchMessage, marker);
    vchMessage.push_back(XNA_Q); // q

    vchMessage.insert(vchMessage.end(), ssAsset.begin(), ssAsset.end());
    script << OP_XNA_ASSET << ToByteVector(vchMessage) << OP_DROP;
}

void CNewAsset::ConstructOwnerTransaction(CScript& script, AssetMarker marker) const
{
    NormalizeAssetDestinationScript(script);

    CDataStream ssOwner(SER_NETWORK, PROTOCOL_VERSION);
    ssOwner << std::string(this->strName + OWNER_TAG);

    std::vector<unsigned char> vchMessage;
    AppendAssetMarkerPrefix(vchMessage, marker);
    vchMessage.push_back(XNA_O); // o

    vchMessage.insert(vchMessage.end(), ssOwner.begin(), ssOwner.end());
    script << OP_XNA_ASSET << ToByteVector(vchMessage) << OP_DROP;
}

bool AssetFromTransaction(const CTransaction& tx, CNewAsset& asset, std::string& strAddress)
{
    // Check to see if the transaction is an new asset issue tx
    if (!tx.IsNewAsset())
        return false;

    // Get the scriptPubKey from the last tx in vout
    CScript scriptPubKey = tx.vout[tx.vout.size() - 1].scriptPubKey;

    return AssetFromScript(scriptPubKey, asset, strAddress);
}

bool MsgChannelAssetFromTransaction(const CTransaction& tx, CNewAsset& asset, std::string& strAddress)
{
    // Check to see if the transaction is an new asset issue tx
    if (!tx.IsNewMsgChannelAsset())
        return false;

    // Get the scriptPubKey from the last tx in vout
    CScript scriptPubKey = tx.vout[tx.vout.size() - 1].scriptPubKey;

    return MsgChannelAssetFromScript(scriptPubKey, asset, strAddress);
}

bool QualifierAssetFromTransaction(const CTransaction& tx, CNewAsset& asset, std::string& strAddress)
{
    // Check to see if the transaction is an new asset qualifier issue tx
    if (!tx.IsNewQualifierAsset())
        return false;

    // Get the scriptPubKey from the last tx in vout
    CScript scriptPubKey = tx.vout[tx.vout.size() - 1].scriptPubKey;

    return QualifierAssetFromScript(scriptPubKey, asset, strAddress);
}
bool RestrictedAssetFromTransaction(const CTransaction& tx, CNewAsset& asset, std::string& strAddress)
{
    // Check to see if the transaction is an new asset qualifier issue tx
    if (!tx.IsNewRestrictedAsset())
        return false;

    // Get the scriptPubKey from the last tx in vout
    CScript scriptPubKey = tx.vout[tx.vout.size() - 1].scriptPubKey;

    return RestrictedAssetFromScript(scriptPubKey, asset, strAddress);
}

bool ReissueAssetFromTransaction(const CTransaction& tx, CReissueAsset& reissue, std::string& strAddress)
{
    // Check to see if the transaction is a reissue tx
    if (!tx.IsReissueAsset())
        return false;

    // Get the scriptPubKey from the last tx in vout
    CScript scriptPubKey = tx.vout[tx.vout.size() - 1].scriptPubKey;

    return ReissueAssetFromScript(scriptPubKey, reissue, strAddress);
}

bool UniqueAssetFromTransaction(const CTransaction& tx, CNewAsset& asset, std::string& strAddress)
{
    // Check to see if the transaction is an new asset issue tx
    if (!tx.IsNewUniqueAsset())
        return false;

    // Get the scriptPubKey from the last tx in vout
    CScript scriptPubKey = tx.vout[tx.vout.size() - 1].scriptPubKey;

    return AssetFromScript(scriptPubKey, asset, strAddress);
}

bool IsNewOwnerTxValid(const CTransaction& tx, const std::string& assetName, const std::string& address, std::string& errorMsg)
{
    // TODO when ready to ship. Put the owner validation code in own method if needed
    std::string ownerName;
    std::string ownerAddress;
    if (!OwnerFromTransaction(tx, ownerName, ownerAddress)) {
        errorMsg = "bad-txns-bad-owner";
        return false;
    }

    int size = ownerName.size();

    if (ownerAddress != address) {
        errorMsg = "bad-txns-owner-address-mismatch";
        return false;
    }

    if (size < OWNER_LENGTH + MIN_ASSET_LENGTH) {
        errorMsg = "bad-txns-owner-asset-length";
        return false;
    }

    if (ownerName != std::string(assetName + OWNER_TAG)) {
        errorMsg = "bad-txns-owner-name-mismatch";
        return false;
    }

    return true;
}

bool OwnerFromTransaction(const CTransaction& tx, std::string& ownerName, std::string& strAddress)
{
    // Check to see if the transaction is an new asset issue tx
    if (!tx.IsNewAsset())
        return false;

    // Get the scriptPubKey from the last tx in vout
    CScript scriptPubKey = tx.vout[tx.vout.size() - 2].scriptPubKey;

    return OwnerAssetFromScript(scriptPubKey, ownerName, strAddress);
}

// TransferAssetFromScript, AssetFromScript, MsgChannelAssetFromScript,
// QualifierAssetFromScript, RestrictedAssetFromScript, OwnerAssetFromScript,
// ReissueAssetFromScript — moved to assets/assets_fromscript.cpp
// (LIBNEURAI_COMMON) so that neurai-tx can link without the full server stack.

//! Call VerifyNewAsset if this function returns true
bool CTransaction::IsNewAsset() const
{
    // New Asset transaction will always have at least three outputs.
    // 1. Owner Token output
    // 2. Issue Asset output
    // 3. XNA Burn Fee
    if (vout.size() < 3) {
        return false;
    }

    // Check for the assets data CTxOut. This will always be the last output in the transaction
    if (!CheckIssueDataTx(vout[vout.size() - 1]))
        return false;

    // Check to make sure the owner asset is created
    if (!CheckOwnerDataTx(vout[vout.size() - 2]))
        return false;

    // Don't overlap with IsNewUniqueAsset()
    CScript script = vout[vout.size() - 1].scriptPubKey;
    if (IsScriptNewUniqueAsset(script)|| IsScriptNewRestrictedAsset(script))
        return false;

    return true;
}

//! Make sure to call VerifyNewUniqueAsset if this call returns true
bool CTransaction::IsNewUniqueAsset() const
{
    // Check trailing outpoint for issue data with unique asset name
    if (!CheckIssueDataTx(vout[vout.size() - 1]))
        return false;

    if (!IsScriptNewUniqueAsset(vout[vout.size() - 1].scriptPubKey))
        return false;

    return true;
}

//! Call this function after IsNewUniqueAsset
bool CTransaction::VerifyNewUniqueAsset(std::string& strError) const
{
    // Must contain at least 3 outpoints (XNA burn, owner change and one or more new unique assets that share a root (should be in trailing position))
    if (vout.size() < 3) {
        strError  = "bad-txns-unique-vout-size-to-small";
        return false;
    }

    // check for (and count) new unique asset outpoints.  make sure they share a root.
    std::set<std::string> setUniqueAssets;
    std::string assetRoot = "";
    int assetOutpointCount = 0;

    for (auto out : vout) {
        if (IsScriptNewUniqueAsset(out.scriptPubKey)) {
            CNewAsset asset;
            std::string address;
            if (!AssetFromScript(out.scriptPubKey, asset, address)) {
                strError = "bad-txns-issue-unique-asset-from-script";
                return false;
            }
            std::string root = GetParentName(asset.strName);
            if (assetRoot.compare("") == 0)
                assetRoot = root;
            if (assetRoot.compare(root) != 0) {
                strError = "bad-txns-issue-unique-asset-compare-failed";
                return false;
            }

            // Check for duplicate unique assets in the same transaction
            if (setUniqueAssets.count(asset.strName)) {
                strError = "bad-txns-issue-unique-duplicate-name-in-same-tx";
                return false;
            }

            setUniqueAssets.insert(asset.strName);
            assetOutpointCount += 1;
        }
    }

    if (assetOutpointCount == 0) {
        strError = "bad-txns-issue-unique-asset-bad-outpoint-count";
        return false;
    }

    // check for burn outpoint (must account for each new asset)
    bool fBurnOutpointFound = false;
    for (auto out : vout) {
        if (CheckIssueBurnTx(out, AssetType::UNIQUE, assetOutpointCount)) {
            fBurnOutpointFound = true;
            break;
        }
    }

    if (!fBurnOutpointFound) {
        strError = "bad-txns-issue-unique-asset-burn-outpoints-not-found";
        return false;
    }

    // check for owner change outpoint that matches root
    bool fOwnerOutFound = false;
    for (auto out : vout) {
        CAssetTransfer transfer;
        std::string transferAddress;
        if (TransferAssetFromScript(out.scriptPubKey, transfer, transferAddress)) {
            if (assetRoot + OWNER_TAG == transfer.strName) {
                fOwnerOutFound = true;
                break;
            }
        }
    }

    if (!fOwnerOutFound) {
        strError = "bad-txns-issue-unique-asset-missing-owner-asset";
        return false;
    }

    // Loop through all of the vouts and make sure only the expected asset creations are taking place
    int nTransfers = 0;
    int nOwners = 0;
    int nIssues = 0;
    int nReissues = 0;
    GetTxOutAssetTypes(vout, nIssues, nReissues, nTransfers, nOwners);

    if (nOwners > 0 || nReissues > 0 || nIssues != assetOutpointCount) {
        strError = "bad-txns-failed-unique-asset-formatting-check";
        return false;
    }

    return true;
}

//! To be called on CTransactions where IsNewAsset returns true
bool CTransaction::VerifyNewAsset(std::string& strError) const {
    // Issuing an Asset must contain at least 3 CTxOut( Neurai Burn Tx, Any Number of other Outputs ..., Owner Asset Tx, New Asset Tx)
    if (vout.size() < 3) {
        strError = "bad-txns-issue-vout-size-to-small";
        return false;
    }

    // Check for the assets data CTxOut. This will always be the last output in the transaction
    if (!CheckIssueDataTx(vout[vout.size() - 1])) {
        strError = "bad-txns-issue-data-not-found";
        return false;
    }

    // Check to make sure the owner asset is created
    if (!CheckOwnerDataTx(vout[vout.size() - 2])) {
        strError = "bad-txns-issue-owner-data-not-found";
        return false;
    }

    // Get the asset type
    CNewAsset asset;
    std::string address;
    if (!AssetFromScript(vout[vout.size() - 1].scriptPubKey, asset, address)) {
        strError = "bad-txns-issue-serialzation-failed";
        return error("%s : Failed to get new asset from transaction: %s", __func__, this->GetHash().GetHex());
    }

    AssetType assetType;
    IsAssetNameValid(asset.strName, assetType);

    std::string strOwnerName;
    if (!OwnerAssetFromScript(vout[vout.size() - 2].scriptPubKey, strOwnerName, address)) {
        strError = "bad-txns-issue-owner-serialzation-failed";
        return false;
    }

    if (strOwnerName != asset.strName + OWNER_TAG) {
        strError = "bad-txns-issue-owner-name-doesn't-match";
        return false;
    }

    // Check for the Burn CTxOut in one of the vouts ( This is needed because the change CTxOut is places in a random position in the CWalletTx
    bool fFoundIssueBurnTx = false;
    for (auto out : vout) {
        if (CheckIssueBurnTx(out, assetType)) {
            fFoundIssueBurnTx = true;
            break;
        }
    }

    if (!fFoundIssueBurnTx) {
        strError = "bad-txns-issue-burn-not-found";
        return false;
    }

    // Sub-assets require spending the parent's owner token, so only the parent's
    // owner can create names under it. Sub-DEPIN ("&TOKEN/SUB") is AssetType::DEPIN,
    // not AssetType::SUB, so it needs an explicit check here; a root DEPIN
    // ("&TOKEN") has no parent and is excluded by IsAssetNameASubDEPIN().
    if (assetType == AssetType::SUB || IsAssetNameASubDEPIN(asset.strName)) {
        std::string root = GetParentName(asset.strName);
        bool fOwnerOutFound = false;
        for (auto out : this->vout) {
            CAssetTransfer transfer;
            std::string transferAddress;
            if (TransferAssetFromScript(out.scriptPubKey, transfer, transferAddress)) {
                if (root + OWNER_TAG == transfer.strName) {
                    fOwnerOutFound = true;
                    break;
                }
            }
        }

        if (!fOwnerOutFound) {
            strError = "bad-txns-issue-new-asset-missing-owner-asset";
            return false;
        }
    }

    // Loop through all of the vouts and make sure only the expected asset creations are taking place
    int nTransfers = 0;
    int nOwners = 0;
    int nIssues = 0;
    int nReissues = 0;
    GetTxOutAssetTypes(vout, nIssues, nReissues, nTransfers, nOwners);

    if (nOwners != 1 || nIssues != 1 || nReissues > 0) {
        strError = "bad-txns-failed-issue-asset-formatting-check";
        return false;
    }

    return true;
}

//! Make sure to call VerifyNewUniqueAsset if this call returns true
bool CTransaction::IsNewMsgChannelAsset() const
{
    // Check trailing outpoint for issue data with unique asset name
    if (!CheckIssueDataTx(vout[vout.size() - 1]))
        return false;

    if (!IsScriptNewMsgChannelAsset(vout[vout.size() - 1].scriptPubKey))
        return false;

    return true;
}

//! To be called on CTransactions where IsNewAsset returns true
bool CTransaction::VerifyNewMsgChannelAsset(std::string &strError) const
{
    // Issuing an Asset must contain at least 3 CTxOut( Neurai Burn Tx, Any Number of other Outputs ..., Owner Asset Tx, New Asset Tx)
    if (vout.size() < 3) {
        strError  = "bad-txns-issue-msgchannel-vout-size-to-small";
        return false;
    }

    // Check for the assets data CTxOut. This will always be the last output in the transaction
    if (!CheckIssueDataTx(vout[vout.size() - 1])) {
        strError  = "bad-txns-issue-data-not-found";
        return false;
    }

    // Get the asset type
    CNewAsset asset;
    std::string address;
    if (!MsgChannelAssetFromScript(vout[vout.size() - 1].scriptPubKey, asset, address)) {
        strError = "bad-txns-issue-msgchannel-serialzation-failed";
        return error("%s : Failed to get new msgchannel asset from transaction: %s", __func__, this->GetHash().GetHex());
    }

    AssetType assetType;
    IsAssetNameValid(asset.strName, assetType);

    // Check for the Burn CTxOut in one of the vouts ( This is needed because the change CTxOut is places in a random position in the CWalletTx
    bool fFoundIssueBurnTx = false;
    for (auto out : vout) {
        if (CheckIssueBurnTx(out, AssetType::MSGCHANNEL)) {
            fFoundIssueBurnTx = true;
            break;
        }
    }

    if (!fFoundIssueBurnTx) {
        strError = "bad-txns-issue-msgchannel-burn-not-found";
        return false;
    }

    // check for owner change outpoint that matches root
    std::string root = GetParentName(asset.strName);
    bool fOwnerOutFound = false;
    for (auto out : vout) {
        CAssetTransfer transfer;
        std::string transferAddress;
        if (TransferAssetFromScript(out.scriptPubKey, transfer, transferAddress)) {
            if (root + OWNER_TAG == transfer.strName) {
                fOwnerOutFound = true;
                break;
            }
        }
    }

    if (!fOwnerOutFound) {
        strError = "bad-txns-issue-msg-channel-asset-bad-owner-asset";
        return false;
    }

    // Loop through all of the vouts and make sure only the expected asset creations are taking place
    int nTransfers = 0;
    int nOwners = 0;
    int nIssues = 0;
    int nReissues = 0;
    GetTxOutAssetTypes(vout, nIssues, nReissues, nTransfers, nOwners);

    if (nOwners != 0 || nIssues != 1 || nReissues > 0) {
        strError = "bad-txns-failed-issue-msgchannel-asset-formatting-check";
        return false;
    }

    return true;
}

//! Make sure to call VerifyNewQualifierAsset if this call returns true
bool CTransaction::IsNewQualifierAsset() const
{
    // Check trailing outpoint for issue data with unique asset name
    if (!CheckIssueDataTx(vout[vout.size() - 1]))
        return false;

    if (!IsScriptNewQualifierAsset(vout[vout.size() - 1].scriptPubKey))
        return false;

    return true;
}

//! To be called on CTransactions where IsNewQualifierAsset returns true
bool CTransaction::VerifyNewQualfierAsset(std::string &strError) const
{
    // Issuing an Asset must contain at least 2 CTxOut( Neurai Burn Tx, New Asset Tx, Any Number of other Outputs...)
    if (vout.size() < 2) {
        strError  = "bad-txns-issue-qualifier-vout-size-to-small";
        return false;
    }

    // Check for the assets data CTxOut. This will always be the last output in the transaction
    if (!CheckIssueDataTx(vout[vout.size() - 1])) {
        strError  = "bad-txns-issue-qualifider-data-not-found";
        return false;
    }

    // Get the asset type
    CNewAsset asset;
    std::string address;
    if (!QualifierAssetFromScript(vout[vout.size() - 1].scriptPubKey, asset, address)) {
        strError = "bad-txns-issue-qualifier-serialzation-failed";
        return error("%s : Failed to get new qualifier asset from transaction: %s", __func__, this->GetHash().GetHex());
    }

    AssetType assetType;
    IsAssetNameValid(asset.strName, assetType);

    // Check for the Burn CTxOut in one of the vouts ( This is needed because the change CTxOut is places in a random position in the CWalletTx
    bool fFoundIssueBurnTx = false;
    for (auto out : vout) {
        if (CheckIssueBurnTx(out, assetType)) {
            fFoundIssueBurnTx = true;
            break;
        }
    }

    if (!fFoundIssueBurnTx) {
        strError = "bad-txns-issue-qualifier-burn-not-found";
        return false;
    }

    if (assetType == AssetType::SUB_QUALIFIER) {
        // Check that there is an asset transfer with the parent name, qualifier use just the parent name, they don't use not parent + !
        bool fOwnerOutFound = false;
        std::string root = GetParentName(asset.strName);
        for (auto out : vout) {
            CAssetTransfer transfer;
            std::string transferAddress;
            if (TransferAssetFromScript(out.scriptPubKey, transfer, transferAddress)) {
                if (root == transfer.strName) {
                    fOwnerOutFound = true;
                    break;
                }
            }
        }

        if (!fOwnerOutFound) {
            strError  = "bad-txns-issue-sub-qualifier-parent-outpoint-not-found";
            return false;
        }
    }

    // Loop through all of the vouts and make sure only the expected asset creations are taking place
    int nTransfers = 0;
    int nOwners = 0;
    int nIssues = 0;
    int nReissues = 0;
    GetTxOutAssetTypes(vout, nIssues, nReissues, nTransfers, nOwners);

    if (nOwners != 0 || nIssues != 1 || nReissues > 0) {
        strError = "bad-txns-failed-issue-asset-formatting-check";
        return false;
    }

    return true;
}

//! Make sure to call VerifyNewAsset if this call returns true
bool CTransaction::IsNewRestrictedAsset() const
{
    // Check trailing outpoint for issue data with unique asset name
    if (!CheckIssueDataTx(vout[vout.size() - 1]))
        return false;

    if (!IsScriptNewRestrictedAsset(vout[vout.size() - 1].scriptPubKey))
        return false;

    return true;
}

//! To be called on CTransactions where IsNewRestrictedAsset returns true
bool CTransaction::VerifyNewRestrictedAsset(std::string& strError) const {
    // Issuing a restricted asset must cointain at least 4 CTxOut(Neurai Burn Tx, Asset Creation, Root Owner Token Transfer, and CNullAssetTxVerifierString)
    if (vout.size() < 4) {
        strError = "bad-txns-issue-restricted-vout-size-to-small";
        return false;
    }

    // Check for the assets data CTxOut. This will always be the last output in the transaction
    if (!CheckIssueDataTx(vout[vout.size() - 1])) {
        strError = "bad-txns-issue-restricted-data-not-found";
        return false;
    }

    // Get the asset type
    CNewAsset asset;
    std::string address;
    if (!RestrictedAssetFromScript(vout[vout.size() - 1].scriptPubKey, asset, address)) {
        strError = "bad-txns-issue-restricted-serialization-failed";
        return error("%s : Failed to get new restricted asset from transaction: %s", __func__, this->GetHash().GetHex());
    }

    AssetType assetType;
    IsAssetNameValid(asset.strName, assetType);

    // Check for the Burn CTxOut in one of the vouts ( This is needed because the change CTxOut is places in a random position in the CWalletTx
    bool fFoundIssueBurnTx = false;
    for (auto out : vout) {
        if (CheckIssueBurnTx(out, assetType)) {
            fFoundIssueBurnTx = true;
            break;
        }
    }

    if (!fFoundIssueBurnTx) {
        strError = "bad-txns-issue-restricted-burn-not-found";
        return false;
    }

    // Check that there is an asset transfer with the parent name, restricted assets use the root owner token. So issuing $TOKEN requires TOKEN!
    bool fRootOwnerOutFound = false;
    std::string root = GetParentName(asset.strName);
    std::string strippedRoot = root.substr(1, root.size() -1) + OWNER_TAG; // $TOKEN checks for TOKEN!
    for (auto out : vout) {
        CAssetTransfer transfer;
        std::string transferAddress;
        if (TransferAssetFromScript(out.scriptPubKey, transfer, transferAddress)) {
            if (strippedRoot == transfer.strName) {
                fRootOwnerOutFound = true;
                break;
            }
        }
    }

    if (!fRootOwnerOutFound) {
        strError  = "bad-txns-issue-restricted-root-owner-token-outpoint-not-found";
        return false;
    }

    // Check to make sure we can get the verifier string from the transaction
    CNullAssetTxVerifierString verifier;
    if (!GetVerifierStringFromTx(verifier, strError)) {
        return false;
    }

    // TODO is verifier string valid check, this happen automatically when processing the nullasset tx outputs

    // Loop through all of the vouts and make sure only the expected asset creations are taking place
    int nTransfers = 0;
    int nOwners = 0;
    int nIssues = 0;
    int nReissues = 0;
    GetTxOutAssetTypes(vout, nIssues, nReissues, nTransfers, nOwners);

    if (nOwners != 0 || nIssues != 1 || nReissues > 0) {
        strError = "bad-txns-failed-issue-asset-formatting-check";
        return false;
    }

    return true;
}

bool CTransaction::GetVerifierStringFromTx(CNullAssetTxVerifierString& verifier, std::string& strError, bool& fNotFound) const
{
    fNotFound = false;
    bool found = false;
    int count = 0;
    for (auto out : vout) {
        if (out.scriptPubKey.IsNullAssetVerifierTxDataScript()) {
            count++;

            if (count > 1) {
                strError = _("Multiple verifier strings found in transaction");
                return false;
            }
            if (!AssetNullVerifierDataFromScript(out.scriptPubKey, verifier)) {
                strError = _("Failed to get verifier string from output: ") + out.ToString();
                return false;
            }

            found = true;
        }
    }

    // Set error message, for if it returns false
    if (!found) {
        fNotFound = true;
        strError = _("Verifier string not found");
    }

    return found && count == 1;
}

bool CTransaction::GetVerifierStringFromTx(CNullAssetTxVerifierString& verifier, std::string& strError) const
{
    bool fNotFound = false;
    return GetVerifierStringFromTx(verifier, strError, fNotFound);
}

bool CTransaction::IsReissueAsset() const
{
    // Check for the reissue asset data CTxOut. This will always be the last output in the transaction
    if (!CheckReissueDataTx(vout[vout.size() - 1]))
        return false;

    return true;
}

//! To be called on CTransactions where IsReissueAsset returns true
bool CTransaction::VerifyReissueAsset(std::string& strError) const
{
    // Reissuing an Asset must contain at least 3 CTxOut ( Neurai Burn Tx, Any Number of other Outputs ..., Reissue Asset Tx, Owner Asset Change Tx)
    if (vout.size() < 3) {
        strError  = "bad-txns-vout-size-to-small";
        return false;
    }

    // Check for the reissue asset data CTxOut. This will always be the last output in the transaction
    if (!CheckReissueDataTx(vout[vout.size() - 1])) {
        strError  = "bad-txns-reissue-data-not-found";
        return false;
    }

    CReissueAsset reissue;
    std::string address;
    if (!ReissueAssetFromScript(vout[vout.size() - 1].scriptPubKey, reissue, address)) {
        strError  = "bad-txns-reissue-serialization-failed";
        return false;
    }

    // Reissuing a regular asset checks the reissue_asset_name + "!"
    AssetType asset_type = AssetType::INVALID;
    IsAssetNameValid(reissue.strName, asset_type);

    // This is going to be the asset name that we need to verify that the owner token of was added to the transaction
    std::string asset_name_to_check = reissue.strName;

    // If the asset type is restricted, remove the $ from the name, so we can check for the correct owner token transfer
    if (asset_type == AssetType::RESTRICTED) {
        asset_name_to_check = reissue.strName.substr(1, reissue.strName.size() -1);
    }

    // Check that there is an asset transfer, this will be the owner asset change
    bool fOwnerOutFound = false;
    std::string ownerTransferAddress;
    for (auto out : vout) {
        CAssetTransfer transfer;
        std::string transferAddress;
        if (TransferAssetFromScript(out.scriptPubKey, transfer, transferAddress)) {
            if (asset_name_to_check + OWNER_TAG == transfer.strName) {
                fOwnerOutFound = true;
                ownerTransferAddress = transferAddress;
                break;
            }
        }
    }

    if (!fOwnerOutFound) {
        strError  = "bad-txns-reissue-owner-outpoint-not-found";
        return false;
    }

    if (asset_type == AssetType::DEPIN && ownerTransferAddress != address) {
        strError = "bad-txns-depin-reissue-owner-address-mismatch";
        return false;
    }

    // Check for the Burn CTxOut in one of the vouts ( This is needed because the change CTxOut is placed in a random position in the CWalletTx
    bool fFoundReissueBurnTx = false;
    for (auto out : vout) {
        if (CheckReissueBurnTx(out)) {
            fFoundReissueBurnTx = true;
            break;
        }
    }

    if (!fFoundReissueBurnTx) {
        strError = "bad-txns-reissue-burn-outpoint-not-found";
        return false;
    }

    // Loop through all of the vouts and make sure only the expected asset creations are taking place
    int nTransfers = 0;
    int nOwners = 0;
    int nIssues = 0;
    int nReissues = 0;
    GetTxOutAssetTypes(vout, nIssues, nReissues, nTransfers, nOwners);

    if (nOwners > 0 || nReissues != 1 || nIssues > 0) {
        strError = "bad-txns-failed-reissue-asset-formatting-check";
        return false;
    }

    return true;
}

bool CTransaction::CheckAddingTagBurnFee(const int& count) const
{
    // check for burn outpoint )
    bool fBurnOutpointFound = false;
    for (auto out : vout) {
        if (CheckIssueBurnTx(out, AssetType::NULL_ADD_QUALIFIER, count)) {
            fBurnOutpointFound = true;
            break;
        }
    }

   return fBurnOutpointFound;
}

CAssetTransfer::CAssetTransfer(const std::string& strAssetName, const CAmount& nAmount, const std::string& message, const int64_t& nExpireTime)
{
    SetNull();
    this->strName = strAssetName;
    this->nAmount = nAmount;
    this->message = message;
    if (!message.empty()) {
        if (nExpireTime) {
            this->nExpireTime = nExpireTime;
        } else {
            this->nExpireTime = 0;
        }
    }
}

bool CAssetTransfer::IsValid(std::string& strError) const
{
    // Don't use this function with any sort of consensus checks
    // All of these checks are run with ContextualCheckTransferAsset also

    strError = "";

    if (!IsAssetNameValid(std::string(strName))) {
        strError = strprintf("Invalid parameter: asset_name must only consist of valid characters and have a size between 3 and %d characters. See help for more details.", GetMaxAssetNameLength() - 1);
        return false;
    }

    // this function is only being called in createrawtranasction, so it is fine to have a contextual check here
    // if this gets called anywhere else, we will need to move this to a Contextual function
    if (nAmount <= 0) {
        strError = "Invalid parameter: asset amount can't be equal to or less than zero.";
        return false;
    }

    if (message.empty() && nExpireTime > 0) {
        strError = "Invalid parameter: asset transfer expiration time requires a message to be attached to the transfer";
        return false;
    }

    if (nExpireTime < 0) {
        strError = "Invalid parameter: expiration time must be a positive value";
        return false;
    }

    if (message.size() && !CheckEncoded(message, strError)) {
        return false;
    }

    return true;
}

bool CAssetTransfer::ContextualCheckAgainstVerifyString(CAssetsCache *assetCache, const std::string& address, int nCandidateHeight, std::string& strError) const
{
    // Get the verifier string
    CNullAssetTxVerifierString verifier;
    if (!assetCache->GetAssetVerifierStringIfExists(this->strName, verifier, true)) {
        // This shouldn't ever happen, but if it does we need to know
        strError = _("Verifier String doesn't exist for asset: ") + this->strName;
        return false;
    }

    if (!ContextualCheckVerifierString(assetCache, nCandidateHeight, verifier.verifier_string, address, strError))
        return false;

    return true;
}

void CAssetTransfer::ConstructTransaction(CScript& script, AssetMarker marker) const
{
    NormalizeAssetDestinationScript(script);

    CDataStream ssTransfer(SER_NETWORK, PROTOCOL_VERSION);
    ssTransfer << *this;

    std::vector<unsigned char> vchMessage;
    AppendAssetMarkerPrefix(vchMessage, marker);
    vchMessage.push_back(XNA_T); // t

    vchMessage.insert(vchMessage.end(), ssTransfer.begin(), ssTransfer.end());
    script << OP_XNA_ASSET << ToByteVector(vchMessage) << OP_DROP;
}

CReissueAsset::CReissueAsset(const std::string &strAssetName, const CAmount &nAmount, const int &nUnits, const int &nReissuable,
                             const std::string &strIPFSHash)
{
    SetNull();
    this->strName = strAssetName;
    this->strIPFSHash = strIPFSHash;
    this->nReissuable = int8_t(nReissuable);
    this->nAmount = nAmount;
    this->nUnits = nUnits;
}

void CReissueAsset::ConstructTransaction(CScript& script, AssetMarker marker) const
{
    NormalizeAssetDestinationScript(script);

    CDataStream ssReissue(SER_NETWORK, PROTOCOL_VERSION);
    ssReissue << *this;

    std::vector<unsigned char> vchMessage;
    AppendAssetMarkerPrefix(vchMessage, marker);
    vchMessage.push_back(XNA_R); // r

    vchMessage.insert(vchMessage.end(), ssReissue.begin(), ssReissue.end());
    script << OP_XNA_ASSET << ToByteVector(vchMessage) << OP_DROP;
}

bool CReissueAsset::IsNull() const
{
    return strName == "" || nAmount < 0;
}

bool CAssetsCache::AddTransferAsset(const CAssetTransfer& transferAsset, const std::string& address, const COutPoint& out, const CTxOut& txOut)
{
    if (!(nStateDatabases & ASSET_STATE_DB_ASSETS))
        return true; // not a change to the database this cache is for
    AddToAssetBalance(transferAsset.strName, address, transferAsset.nAmount);

    // Add to cache so we can save to database
    CAssetCacheNewTransfer newTransfer(transferAsset, address, out);

    if (setNewTransferAssetsToRemove.count(newTransfer))
        setNewTransferAssetsToRemove.erase(newTransfer);

    setNewTransferAssetsToAdd.insert(newTransfer);

    return true;
}

void CAssetsCache::AddToAssetBalance(const std::string& strName, const std::string& address, const CAmount& nAmount)
{
    if (fAssetIndex) {
        auto pair = std::make_pair(strName, address);
        // Add to map address -> amount map

        // Get the best amount
        if (!GetBestAssetAddressAmount(*this, strName, address))
            mapAssetsAddressAmount.insert(make_pair(pair, 0));

        // Add the new amount to the balance
        if (IsAssetNameAnOwner(strName))
            mapAssetsAddressAmount.at(pair) = OWNER_ASSET_AMOUNT;
        else
            mapAssetsAddressAmount.at(pair) += nAmount;
    }
}

bool CAssetsCache::TrySpendCoin(const COutPoint& out, const Coin& coin)
{
    const CStrictAuthScriptContext context(coin.StrictAssetContext());
    const CTxOut& txOut = coin.out;
    if (!(nStateDatabases & ASSET_STATE_DB_ASSETS))
        return true; // not a change to the database this cache is for
    // Placeholder strings that will get set if you successfully get the transfer or asset from the script
    std::string address = "";
    std::string assetName = "";
    CAmount nAmount = -1;

    // Get the asset tx data
    int nType = -1;
    bool fIsOwner = false;
    if (txOut.scriptPubKey.IsAssetScript(nType, fIsOwner)) {

        // Get the New Asset or Transfer Asset from the scriptPubKey
        if (nType == TX_NEW_ASSET && !fIsOwner) {
            CNewAsset asset;
            if (AssetFromScript(txOut.scriptPubKey, asset, address)) {
                assetName = asset.strName;
                nAmount = asset.nAmount;
            }
        } else if (nType == TX_TRANSFER_ASSET) {
            CAssetTransfer transfer;
            if (TransferAssetFromScript(txOut.scriptPubKey, transfer, address)) {
                assetName = transfer.strName;
                nAmount = transfer.nAmount;
            }
        } else if (nType == TX_NEW_ASSET && fIsOwner) {
            if (!OwnerAssetFromScript(txOut.scriptPubKey, assetName, address))
                return error("%s : ERROR Failed to get owner asset from the OutPoint: %s", __func__,
                             out.ToString());
            nAmount = OWNER_ASSET_AMOUNT;
        } else if (nType == TX_REISSUE_ASSET) {
            CReissueAsset reissue;
            if (ReissueAssetFromScript(txOut.scriptPubKey, reissue, address)) {
                assetName = reissue.strName;
                nAmount = reissue.nAmount;
            }
        }
    } else {
        // If it isn't an asset tx return true, we only fail if an error occurs
        return true;
    }

    // If we got the address and the assetName, proceed to remove it from the database, and in memory objects
    if (address != "" && assetName != "") {
        if (fAssetIndex && nAmount > 0) {
            CAssetCacheSpendAsset spend(assetName, address, nAmount);
            if (GetBestAssetAddressAmount(*this, assetName, address)) {
                auto pair = make_pair(assetName, address);
                if (mapAssetsAddressAmount.count(pair))
                    mapAssetsAddressAmount.at(pair) -= nAmount;

                if (mapAssetsAddressAmount.at(pair) < 0)
                    mapAssetsAddressAmount.at(pair) = 0;

                // Update the cache so we can save to database
                vSpentAssets.push_back(spend);
            }
        }
    } else {
        return error("%s : ERROR Failed to get asset from the OutPoint: %s", __func__, out.ToString());
    }

    return true;
}

bool CAssetsCache::ContainsAsset(const CNewAsset& asset)
{
    return CheckIfAssetExists(asset.strName);
}

bool CAssetsCache::ContainsAsset(const std::string& assetName)
{
    return CheckIfAssetExists(assetName);
}

bool CAssetsCache::UndoAssetCoin(const Coin& coin, const COutPoint& out)
{
    const CStrictAuthScriptContext context(coin.StrictAssetContext());
    if (!(nStateDatabases & ASSET_STATE_DB_ASSETS))
        return true; // not a change to the database this cache is for
    std::string strAddress = "";
    std::string assetName = "";
    CAmount nAmount = 0;

    // Get the asset tx from the script
    int nType = -1;
    bool fIsOwner = false;
    if(coin.out.scriptPubKey.IsAssetScript(nType, fIsOwner)) {

        if (nType == TX_NEW_ASSET && !fIsOwner) {
            CNewAsset asset;
            if (!AssetFromScript(coin.out.scriptPubKey, asset, strAddress)) {
                return error("%s : Failed to get asset from script while trying to undo asset spend. OutPoint : %s",
                             __func__,
                             out.ToString());
            }
            assetName = asset.strName;

            nAmount = asset.nAmount;
        } else if (nType == TX_TRANSFER_ASSET) {
            CAssetTransfer transfer;
            if (!TransferAssetFromScript(coin.out.scriptPubKey, transfer, strAddress))
                return error(
                        "%s : Failed to get transfer asset from script while trying to undo asset spend. OutPoint : %s",
                        __func__,
                        out.ToString());

            assetName = transfer.strName;
            nAmount = transfer.nAmount;
        } else if (nType == TX_NEW_ASSET && fIsOwner) {
            std::string ownerName;
            if (!OwnerAssetFromScript(coin.out.scriptPubKey, ownerName, strAddress))
                return error(
                        "%s : Failed to get owner asset from script while trying to undo asset spend. OutPoint : %s",
                        __func__, out.ToString());
            assetName = ownerName;
            nAmount = OWNER_ASSET_AMOUNT;
        } else if (nType == TX_REISSUE_ASSET) {
            CReissueAsset reissue;
            if (!ReissueAssetFromScript(coin.out.scriptPubKey, reissue, strAddress))
                return error(
                        "%s : Failed to get reissue asset from script while trying to undo asset spend. OutPoint : %s",
                        __func__, out.ToString());
            assetName = reissue.strName;
            nAmount = reissue.nAmount;
        }
    }

    if (assetName == "" || strAddress == "" || nAmount == 0)
        return error("%s : AssetName, Address or nAmount is invalid., Asset Name: %s, Address: %s, Amount: %d", __func__, assetName, strAddress, nAmount);

    if (!AddBackSpentAsset(coin, assetName, strAddress, nAmount, out))
        return error("%s : Failed to add back the spent asset. OutPoint : %s", __func__, out.ToString());

    return true;
}

//! Changes Memory Only
bool CAssetsCache::AddBackSpentAsset(const Coin& coin, const std::string& assetName, const std::string& address, const CAmount& nAmount, const COutPoint& out)
{
    if (fAssetIndex) {
        // Update the assets address balance
        auto pair = std::make_pair(assetName, address);

        // Get the map address amount from database if the map doesn't have it already
        if (!GetBestAssetAddressAmount(*this, assetName, address))
            mapAssetsAddressAmount.insert(std::make_pair(pair, 0));

        mapAssetsAddressAmount.at(pair) += nAmount;
    }

    // Add the undoAmount to the vector so we know what changes are dirty and what needs to be saved to database
    CAssetCacheUndoAssetAmount undoAmount(assetName, address, nAmount);
    vUndoAssetAmount.push_back(undoAmount);

    return true;
}

//! Changes Memory Only
bool CAssetsCache::UndoTransfer(const CAssetTransfer& transfer, const std::string& address, const COutPoint& outToRemove)
{
    if (fAssetIndex) {
        // Make sure we are in a valid state to undo the transfer of the asset
        if (!GetBestAssetAddressAmount(*this, transfer.strName, address))
            return error("%s : Failed to get the assets address balance from the database. Asset : %s Address : %s",
                         __func__, transfer.strName, address);

        auto pair = std::make_pair(transfer.strName, address);
        if (!mapAssetsAddressAmount.count(pair))
            return error(
                    "%s : Tried undoing a transfer and the map of address amount didn't have the asset address pair. Asset : %s Address : %s",
                    __func__, transfer.strName, address);

        if (mapAssetsAddressAmount.at(pair) < transfer.nAmount)
            return error(
                    "%s : Tried undoing a transfer and the map of address amount had less than the amount we are trying to undo. Asset : %s Address : %s",
                    __func__, transfer.strName, address);

        // Change the in memory balance of the asset at the address
        mapAssetsAddressAmount[pair] -= transfer.nAmount;
    }

    return true;
}

//! Changes Memory Only
bool CAssetsCache::RemoveNewAsset(const CNewAsset& asset, const std::string address)
{
    if (!(nStateDatabases & ASSET_STATE_DB_ASSETS))
        return true; // not a change to the database this cache is for
    if (!CheckIfAssetExists(asset.strName))
        return error("%s : Tried removing an asset that didn't exist. Asset Name : %s", __func__, asset.strName);

    CAssetCacheNewAsset newAsset(asset, address, 0 , uint256());

    if (setNewAssetsToAdd.count(newAsset))
        setNewAssetsToAdd.erase(newAsset);

    setNewAssetsToRemove.insert(newAsset);

    // The data of its reissues goes with it
    mapReissuedAssetData.erase(asset.strName);

    if (fAssetIndex)
        mapAssetsAddressAmount[std::make_pair(asset.strName, address)] = 0;

    return true;
}

//! Changes Memory Only
bool CAssetsCache::AddNewAsset(const CNewAsset& asset, const std::string address, const int& nHeight, const uint256& blockHash)
{
    if (!(nStateDatabases & ASSET_STATE_DB_ASSETS))
        return true; // not a change to the database this cache is for
    if(CheckIfAssetExists(asset.strName))
        return error("%s: Tried adding new asset, but it already existed in the set of assets: %s", __func__, asset.strName);

    CAssetCacheNewAsset newAsset(asset, address, nHeight, blockHash);

    if (setNewAssetsToRemove.count(newAsset))
        setNewAssetsToRemove.erase(newAsset);

    setNewAssetsToAdd.insert(newAsset);

    // Reissue data under this name belongs to an asset that was removed
    mapReissuedAssetData.erase(asset.strName);

    if (fAssetIndex) {
        // Insert the asset into the assests address amount map
        mapAssetsAddressAmount[std::make_pair(asset.strName, address)] = asset.nAmount;
    }

    return true;
}

//! Changes Memory Only
bool CAssetsCache::AddReissueAsset(const CReissueAsset& reissue, const std::string address, const COutPoint& out)
{
    if (!(nStateDatabases & ASSET_STATE_DB_ASSETS))
        return true; // not a change to the database this cache is for
    auto pair = std::make_pair(reissue.strName, address);

    CNewAsset asset;
    int assetHeight;
    uint256 assetBlockHash;
    if (!GetAssetMetaDataIfExists(reissue.strName, asset, assetHeight, assetBlockHash))
        return error("%s: Failed to get the original asset that is getting reissued. Asset Name : %s",
                     __func__, reissue.strName);

    // Insert the reissue information into the reissue map
    if (!mapReissuedAssetData.count(reissue.strName)) {
        asset.nAmount += reissue.nAmount;
        asset.nReissuable = reissue.nReissuable;
        if (reissue.nUnits != -1)
            asset.units = reissue.nUnits;

        if (reissue.strIPFSHash != "") {
            asset.nHasIPFS = 1;
            asset.strIPFSHash = reissue.strIPFSHash;
        }
        mapReissuedAssetData.insert(make_pair(reissue.strName, asset));
    } else {
        mapReissuedAssetData.at(reissue.strName).nAmount += reissue.nAmount;
        mapReissuedAssetData.at(reissue.strName).nReissuable = reissue.nReissuable;
        if (reissue.nUnits != -1) {
            mapReissuedAssetData.at(reissue.strName).units = reissue.nUnits;
        }
        if (reissue.strIPFSHash != "") {
            mapReissuedAssetData.at(reissue.strName).nHasIPFS = 1;
            mapReissuedAssetData.at(reissue.strName).strIPFSHash = reissue.strIPFSHash;
        }
    }

    CAssetCacheReissueAsset reissueAsset(reissue, address, out, assetHeight, assetBlockHash);

    if (setNewReissueToRemove.count(reissueAsset))
        setNewReissueToRemove.erase(reissueAsset);

    setNewReissueToAdd.insert(reissueAsset);

    if (fAssetIndex) {
        // Add the reissued amount to the address amount map
        if (!GetBestAssetAddressAmount(*this, reissue.strName, address))
            mapAssetsAddressAmount.insert(make_pair(pair, 0));

        // Add the reissued amount to the amount in the map
        mapAssetsAddressAmount[pair] += reissue.nAmount;
    }

    return true;

}

//! Changes Memory Only
bool CAssetsCache::RemoveReissueVerifier(const std::string& assetName, const std::vector<std::pair<std::string, CBlockAssetUndo> >& vUndoData)
{
    for (const auto& undoItem : vUndoData) {
        if (undoItem.first == assetName) {
            if (undoItem.second.fChangedVerifierString)
                return RemoveRestrictedVerifier(assetName, undoItem.second.verifierString, true);
            break;
        }
    }
    return true;
}

bool CAssetsCache::RemoveReissueAsset(const CReissueAsset& reissue, const std::string address, const COutPoint& out, const std::vector<std::pair<std::string, CBlockAssetUndo> >& vUndoIPFS)
{
    if (!(nStateDatabases & ASSET_STATE_DB_ASSETS))
        return true; // not a change to the database this cache is for
    auto pair = std::make_pair(reissue.strName, address);

    CNewAsset assetData;
    int height;
    uint256 blockHash;
    if (!GetAssetMetaDataIfExists(reissue.strName, assetData, height, blockHash))
        return error("%s: Tried undoing reissue of an asset, but that asset didn't exist: %s", __func__, reissue.strName);

    // Change the asset data by undoing what was reissued
    assetData.nAmount -= reissue.nAmount;
    assetData.nReissuable = 1;

    // Find the ipfs hash in the undoblock data and restore the ipfs hash to its previous hash.
    // The verifier string is restored by RemoveReissueVerifier.
    for (auto undoItem : vUndoIPFS) {
        if (undoItem.first == reissue.strName) {
            if (undoItem.second.fChangedIPFS)
                assetData.strIPFSHash = undoItem.second.strIPFS;
            if(undoItem.second.fChangedUnits)
                assetData.units = undoItem.second.nUnits;
            if (assetData.strIPFSHash == "")
                assetData.nHasIPFS = 0;
            break;
        }
    }

    mapReissuedAssetData[assetData.strName] = assetData;

    CAssetCacheReissueAsset reissueAsset(reissue, address, out, height, blockHash);

    if (setNewReissueToAdd.count(reissueAsset))
        setNewReissueToAdd.erase(reissueAsset);

    setNewReissueToRemove.insert(reissueAsset);

    if (fAssetIndex) {
        // Get the best amount form the database or dirty cache
        if (!GetBestAssetAddressAmount(*this, reissue.strName, address)) {
            if (reissueAsset.reissue.nAmount != 0)
                return error("%s : Trying to undo reissue of an asset but the assets amount isn't in the database",
                         __func__);
        }
        mapAssetsAddressAmount[pair] -= reissue.nAmount;

        if (mapAssetsAddressAmount[pair] < 0)
            return error("%s : Tried undoing reissue of an asset, but the assets amount went negative: %s", __func__,
                         reissue.strName);
    }

    return true;
}

//! Changes Memory Only
bool CAssetsCache::AddOwnerAsset(const std::string& assetsName, const std::string address)
{
    if (!(nStateDatabases & ASSET_STATE_DB_ASSETS))
        return true; // not a change to the database this cache is for
    // Update the cache
    CAssetCacheNewOwner newOwner(assetsName, address);

    if (setNewOwnerAssetsToRemove.count(newOwner))
        setNewOwnerAssetsToRemove.erase(newOwner);

    setNewOwnerAssetsToAdd.insert(newOwner);

    if (fAssetIndex) {
        // Insert the asset into the assests address amount map
        mapAssetsAddressAmount[std::make_pair(assetsName, address)] = OWNER_ASSET_AMOUNT;
    }

    return true;
}

//! Changes Memory Only
bool CAssetsCache::RemoveOwnerAsset(const std::string& assetsName, const std::string address)
{
    if (!(nStateDatabases & ASSET_STATE_DB_ASSETS))
        return true; // not a change to the database this cache is for
    // Update the cache
    CAssetCacheNewOwner newOwner(assetsName, address);
    if (setNewOwnerAssetsToAdd.count(newOwner))
        setNewOwnerAssetsToAdd.erase(newOwner);

    setNewOwnerAssetsToRemove.insert(newOwner);

    if (fAssetIndex) {
        auto pair = std::make_pair(assetsName, address);
        mapAssetsAddressAmount[pair] = 0;
    }

    return true;
}

//! Changes Memory Only
bool CAssetsCache::RemoveTransfer(const CAssetTransfer &transfer, const std::string &address, const COutPoint &out)
{
    if (!(nStateDatabases & ASSET_STATE_DB_ASSETS))
        return true; // not a change to the database this cache is for
    if (!UndoTransfer(transfer, address, out))
        return error("%s : Failed to undo the transfer", __func__);

    CAssetCacheNewTransfer newTransfer(transfer, address, out);
    if (setNewTransferAssetsToAdd.count(newTransfer))
        setNewTransferAssetsToAdd.erase(newTransfer);

    setNewTransferAssetsToRemove.insert(newTransfer);

    return true;
}

// Keep each changed child in exactly one bucket in each layer.
static void SetPendingChild(CAssetsCache& cache, const CAssetCacheRootQualifierChecker& key,
                            const std::string& name, bool present)
{
    auto& added = cache.mapRootQualifierAddressesAdd;
    auto& removed = cache.mapRootQualifierAddressesRemove;
    auto& opposite = present ? removed : added;
    auto it = opposite.find(key);
    if (it != opposite.end()) {
        it->second.erase(name);
        if (it->second.empty())
            opposite.erase(it);
    }
    (present ? added : removed)[key].insert(name);
}

//! Changes Memory Only, this only called when adding a block to the chain
bool CAssetsCache::AddQualifierAddress(const std::string& assetName, const std::string& address, const QualifierType type)
{
    if (!(nStateDatabases & ASSET_STATE_DB_RESTRICTED))
        return true; // not a change to the database this cache is for
    CAssetCacheQualifierAddress newQualifier(assetName, address, type);

    // We are adding a qualifier that was in a transaction, so, if the set of qualifiers
    // that contains qualifiers to undo contains the same qualfier assetName, and address, erase it
    if (setNewQualifierAddressToRemove.count(newQualifier)) {
        setNewQualifierAddressToRemove.erase(newQualifier);
    }

    // If the set of qualifiers from transactions contains our qualifier already, we need to overwrite it
    if (setNewQualifierAddressToAdd.count(newQualifier)) {
        setNewQualifierAddressToAdd.erase(newQualifier);
    }

    if (IsAssetNameASubQualifier(assetName))
        SetPendingChild(*this, {GetParentName(assetName), address}, assetName, type == QualifierType::ADD_QUALIFIER);

    setNewQualifierAddressToAdd.insert(newQualifier);

    return true;
}

//! Changes Memory Only, this is only called when undoing a block from the chain
bool CAssetsCache::RemoveQualifierAddress(const std::string& assetName, const std::string& address, const QualifierType type)
{
    if (!(nStateDatabases & ASSET_STATE_DB_RESTRICTED))
        return true; // not a change to the database this cache is for
    CAssetCacheQualifierAddress newQualifier(assetName, address, type);

    // We are adding a qualifier that was in a transaction, so, if the set of qualifiers
    // that contains qualifiers to undo contains the same qualfier assetName, and address, erase it
    if (setNewQualifierAddressToAdd.count(newQualifier)) {
        setNewQualifierAddressToAdd.erase(newQualifier);
    }

    // If the set of qualifiers from transactions contains our qualifier already, we need to overwrite it
    if (setNewQualifierAddressToRemove.count(newQualifier)) {
        setNewQualifierAddressToRemove.erase(newQualifier);
    }

    if (IsAssetNameASubQualifier(assetName))
        SetPendingChild(*this, {GetParentName(assetName), address}, assetName, type == QualifierType::REMOVE_QUALIFIER);

    setNewQualifierAddressToRemove.insert(newQualifier);

    return true;
}


//! Changes Memory Only, this only called when adding a block to the chain
bool CAssetsCache::AddRestrictedAddress(const std::string& assetName, const std::string& address, const RestrictedType type)
{
    if (!(nStateDatabases & ASSET_STATE_DB_RESTRICTED))
        return true; // not a change to the database this cache is for
    CAssetCacheRestrictedAddress newRestricted(assetName, address, type);

    // We are adding a restricted address that was in a transaction, so, if the set of restricted addresses
    // to undo contains our restricted address. Erase it
    if (setNewRestrictedAddressToRemove.count(newRestricted)) {
        setNewRestrictedAddressToRemove.erase(newRestricted);
    }

    // If the set of restricted addresses from transactions contains our restricted asset address already, we need to overwrite it
    if (setNewRestrictedAddressToAdd.count(newRestricted)) {
        setNewRestrictedAddressToAdd.erase(newRestricted);
    }

    setNewRestrictedAddressToAdd.insert(newRestricted);

    return true;
}

//! Changes Memory Only, this is only called when undoing a block from the chain
bool CAssetsCache::RemoveRestrictedAddress(const std::string& assetName, const std::string& address, const RestrictedType type)
{
    if (!(nStateDatabases & ASSET_STATE_DB_RESTRICTED))
        return true; // not a change to the database this cache is for
    CAssetCacheRestrictedAddress newRestricted(assetName, address, type);

    // We are undoing a restricted address transaction, so if the set that contains restricted address from new block
    // contains this restricted address, erase it.
    if (setNewRestrictedAddressToAdd.count(newRestricted)) {
        setNewRestrictedAddressToAdd.erase(newRestricted);
    }

    // If the set of restricted address to undo contains our restricted address already, we need to overwrite it
    if (setNewRestrictedAddressToRemove.count(newRestricted)) {
        setNewRestrictedAddressToRemove.erase(newRestricted);
    }

    setNewRestrictedAddressToRemove.insert(newRestricted);

    return true;
}

//! Changes Memory Only, this only called when adding a block to the chain
bool CAssetsCache::AddSelfRestriction(const std::string& assetName, const std::string& address, bool isSelfRevoke)
{
    if (!(nStateDatabases & ASSET_STATE_DB_RESTRICTED))
        return true; // not a change to the database this cache is for
    CAssetCacheSelfRestriction newSelfRestriction(assetName, address, isSelfRevoke);

    // We are adding a self-restriction that was in a transaction, so, if the set of self-restrictions
    // to undo contains the same self-restriction, erase it
    if (setNewSelfRestrictionToRemove.count(newSelfRestriction)) {
        setNewSelfRestrictionToRemove.erase(newSelfRestriction);
    }

    // If the set of self-restrictions from transactions contains our self-restriction already, we need to overwrite it
    if (setNewSelfRestrictionToAdd.count(newSelfRestriction)) {
        setNewSelfRestrictionToAdd.erase(newSelfRestriction);
    }

    setNewSelfRestrictionToAdd.insert(newSelfRestriction);

    return true;
}

//! Changes Memory Only, this is only called when undoing a block from the chain
bool CAssetsCache::RemoveSelfRestriction(const std::string& assetName, const std::string& address, bool isSelfRevoke)
{
    if (!(nStateDatabases & ASSET_STATE_DB_RESTRICTED))
        return true; // not a change to the database this cache is for
    CAssetCacheSelfRestriction newSelfRestriction(assetName, address, isSelfRevoke);

    // We are undoing a self-restriction transaction, so if the set that contains self-restrictions from new block
    // contains this self-restriction, erase it.
    if (setNewSelfRestrictionToAdd.count(newSelfRestriction)) {
        setNewSelfRestrictionToAdd.erase(newSelfRestriction);
    }

    // If the set of self-restrictions to undo contains our self-restriction already, we need to overwrite it
    if (setNewSelfRestrictionToRemove.count(newSelfRestriction)) {
        setNewSelfRestrictionToRemove.erase(newSelfRestriction);
    }

    setNewSelfRestrictionToRemove.insert(newSelfRestriction);

    return true;
}

//! Changes Memory Only, this only called when adding a block to the chain
bool CAssetsCache::AddGlobalRestricted(const std::string& assetName, const RestrictedType type)
{
    if (!(nStateDatabases & ASSET_STATE_DB_RESTRICTED))
        return true; // not a change to the database this cache is for
    CAssetCacheRestrictedGlobal newGlobalRestriction(assetName, type);

    // We are adding a global restriction transaction, so if the set the contains undo global restrictions,
    // contains this global restriction, erase it
    if (setNewRestrictedGlobalToRemove.count(newGlobalRestriction)) {
        setNewRestrictedGlobalToRemove.erase(newGlobalRestriction);
    }

    // If the set of global restrictions to add already contains our set, overwrite it
    if (setNewRestrictedGlobalToAdd.count(newGlobalRestriction)) {
        setNewRestrictedGlobalToAdd.erase(newGlobalRestriction);
    }

    setNewRestrictedGlobalToAdd.insert(newGlobalRestriction);

    return true;
}

//! Changes Memory Only, this is only called when undoing a block from the chain
bool CAssetsCache::RemoveGlobalRestricted(const std::string& assetName, const RestrictedType type)
{
    if (!(nStateDatabases & ASSET_STATE_DB_RESTRICTED))
        return true; // not a change to the database this cache is for
    CAssetCacheRestrictedGlobal newGlobalRestriction(assetName, type);

    // We are undoing a global restriction transaction, so if the set the contains new global restrictions,
    // contains this global restriction, erase it
    if (setNewRestrictedGlobalToAdd.count(newGlobalRestriction)) {
        setNewRestrictedGlobalToAdd.erase(newGlobalRestriction);
    }

    // If the set of global restrictions to undo already contains our set, overwrite it
    if (setNewRestrictedGlobalToRemove.count(newGlobalRestriction)) {
        setNewRestrictedGlobalToRemove.erase(newGlobalRestriction);
    }

    setNewRestrictedGlobalToRemove.insert(newGlobalRestriction);

    return true;
}

//! Changes Memory Only, this only called when adding a block to the chain.
//! Overwrites by name: the set is keyed by assetName only, so the last write
//! for an asset wins (see CAssetCacheDepinState).
bool CAssetsCache::AddDepinTransferState(const std::string& assetName, const DepinTransferState state)
{
    if (!(nStateDatabases & ASSET_STATE_DB_RESTRICTED))
        return true; // not a change to the database this cache is for
    CAssetCacheDepinState newState(assetName, state);

    // We are applying a state change, so a pending undo for this asset is superseded
    if (setNewDepinStateToRemove.count(newState)) {
        setNewDepinStateToRemove.erase(newState);
    }

    // If the set of state changes to add already contains this asset, overwrite it
    if (setNewDepinStateToAdd.count(newState)) {
        setNewDepinStateToAdd.erase(newState);
    }

    setNewDepinStateToAdd.insert(newState);

    return true;
}

//! Changes Memory Only, this is only called when undoing a block from the chain.
//! `state` is the state the disconnected operation had applied; the state to
//! restore follows from the transition table (DepinUndoState).
bool CAssetsCache::RemoveDepinTransferState(const std::string& assetName, const DepinTransferState state)
{
    if (!(nStateDatabases & ASSET_STATE_DB_RESTRICTED))
        return true; // not a change to the database this cache is for
    CAssetCacheDepinState undoState(assetName, state);

    // We are undoing a state change, so a pending addition for this asset is superseded
    if (setNewDepinStateToAdd.count(undoState)) {
        setNewDepinStateToAdd.erase(undoState);
    }

    // If the set of state changes to undo already contains this asset, overwrite it
    if (setNewDepinStateToRemove.count(undoState)) {
        setNewDepinStateToRemove.erase(undoState);
    }

    setNewDepinStateToRemove.insert(undoState);

    return true;
}

//! Changes Memory Only
bool CAssetsCache::AddRestrictedVerifier(const std::string& assetName, const std::string& verifier)
{
    if (!(nStateDatabases & ASSET_STATE_DB_RESTRICTED))
        return true; // not a change to the database this cache is for
    // Insert the reissue information into the reissue map
    CAssetCacheRestrictedVerifiers newVerifier(assetName, verifier);

    if (setNewRestrictedVerifierToRemove.count(newVerifier))
        setNewRestrictedVerifierToRemove.erase(newVerifier);

    setNewRestrictedVerifierToAdd.insert(newVerifier);

    return true;
}

//! Changes Memory Only
bool CAssetsCache::RemoveRestrictedVerifier(const std::string& assetName, const std::string& verifier, const bool fUndoingReissue)
{
    if (!(nStateDatabases & ASSET_STATE_DB_RESTRICTED))
        return true; // not a change to the database this cache is for
    CAssetCacheRestrictedVerifiers newVerifier(assetName, verifier);
    newVerifier.fUndoingRessiue = fUndoingReissue;

    if (setNewRestrictedVerifierToAdd.count(newVerifier))
        setNewRestrictedVerifierToAdd.erase(newVerifier);

    setNewRestrictedVerifierToRemove.insert(newVerifier);

    return true;
}

namespace {
//! Collects the single writes of a database in a batch for as long as it lives.
class CPendingBatchScope
{
    CDBWrapper& m_db;
public:
    CPendingBatchScope(CDBWrapper& db, CDBBatch& batch) : m_db(db) { m_db.BeginPendingBatch(batch); }
    ~CPendingBatchScope() { m_db.EndPendingBatch(); }
    CPendingBatchScope(const CPendingBatchScope&) = delete;
    CPendingBatchScope& operator=(const CPendingBatchScope&) = delete;
};
} // namespace

bool CAssetsCache::DumpCacheToDatabase(const uint256& hashBestBlock, unsigned int nDatabases, bool fSync)
{
    if (!passetsdb || !prestricteddb)
        return error("%s : asset databases are not available", __func__);

    CDBBatch assetsBatch(*passetsdb);
    CDBBatch restrictedBatch(*prestricteddb);
    {
        // Every write of WriteCacheToPendingBatches lands in these batches
        CPendingBatchScope assetsScope(*passetsdb, assetsBatch);
        CPendingBatchScope restrictedScope(*prestricteddb, restrictedBatch);
        if (!WriteCacheToPendingBatches())
            return false;
        if (!passetsdb->WriteBestBlock(hashBestBlock) || !prestricteddb->WriteBestBlock(hashBestBlock))
            return error("%s : failed to record the best block", __func__);
    }

    // Each database moves from the state of one block to the state of another
    // in one write. A failure between both writes leaves them at different
    // blocks, which their best block records tell apart at start-up.
    if ((nDatabases & ASSET_STATE_DB_ASSETS) && !passetsdb->WriteBatch(assetsBatch, fSync))
        return error("%s : failed to write the asset database", __func__);
    AssetFlushCrashPoint(2);
    if ((nDatabases & ASSET_STATE_DB_RESTRICTED) && !prestricteddb->WriteBatch(restrictedBatch, fSync))
        return error("%s : failed to write the restricted asset database", __func__);

    ClearDirtyCache();
    return true;
}

bool CAssetsCache::WriteCacheToPendingBatches()
{
    try {
        bool dirty = false;
        std::string message;

        // Remove new assets from the database
        for (auto newAsset : setNewAssetsToRemove) {
            passetsCache->Erase(newAsset.asset.strName);
            if (!passetsdb->EraseAssetData(newAsset.asset.strName)) {
                dirty = true;
                message = "_Failed Erasing New Asset Data from database";
            }

            if (dirty) {
                return error("%s : %s", __func__, message);
            }

            if (!prestricteddb->EraseVerifier(newAsset.asset.strName)) {
                dirty = true;
                message = "_Failed Erasing verifier of new asset removal data from database";
            }

            if (fAssetIndex) {
                if (!passetsdb->EraseAssetAddressQuantity(newAsset.asset.strName, newAsset.address)) {
                    dirty = true;
                    message = "_Failed Erasing Address Balance from database";
                }

                if (!passetsdb->EraseAddressAssetQuantity(newAsset.address, newAsset.asset.strName)) {
                    dirty = true;
                    message = "_Failed Erasing New Asset Address Balance from AddressAsset database";
                }
            }

            if (dirty) {
                return error("%s : %s", __func__, message);
            }
        }

        // Add the new assets to the database
        for (auto newAsset : setNewAssetsToAdd) {
            passetsCache->Put(newAsset.asset.strName, CDatabasedAssetData(newAsset.asset, newAsset.blockHeight, newAsset.blockHash));
            if (!passetsdb->WriteAssetData(newAsset.asset, newAsset.blockHeight, newAsset.blockHash)) {
                dirty = true;
                message = "_Failed Writing New Asset Data to database";
            }

            if (dirty) {
                return error("%s : %s", __func__, message);
            }

            if (fAssetIndex) {
                if (!passetsdb->WriteAssetAddressQuantity(newAsset.asset.strName, newAsset.address,
                                                          newAsset.asset.nAmount)) {
                    dirty = true;
                    message = "_Failed Writing Address Balance to database";
                }

                if (!passetsdb->WriteAddressAssetQuantity(newAsset.address, newAsset.asset.strName,
                                                          newAsset.asset.nAmount)) {
                    dirty = true;
                    message = "_Failed Writing Address Balance to database";
                }
            }

            if (dirty) {
                return error("%s : %s", __func__, message);
            }
        }

        if (fAssetIndex) {
            // Remove the new owners from database
            for (auto ownerAsset : setNewOwnerAssetsToRemove) {
                if (!passetsdb->EraseAssetAddressQuantity(ownerAsset.assetName, ownerAsset.address)) {
                    dirty = true;
                    message = "_Failed Erasing Owner Address Balance from database";
                }

                if (!passetsdb->EraseAddressAssetQuantity(ownerAsset.address, ownerAsset.assetName)) {
                    dirty = true;
                    message = "_Failed Erasing New Owner Address Balance from AddressAsset database";
                }

                if (dirty) {
                    return error("%s : %s", __func__, message);
                }
            }

            // Add the new owners to database
            for (auto ownerAsset : setNewOwnerAssetsToAdd) {
                auto pair = std::make_pair(ownerAsset.assetName, ownerAsset.address);
                if (mapAssetsAddressAmount.count(pair) && mapAssetsAddressAmount.at(pair) > 0) {
                    if (!passetsdb->WriteAssetAddressQuantity(ownerAsset.assetName, ownerAsset.address,
                                                              mapAssetsAddressAmount.at(pair))) {
                        dirty = true;
                        message = "_Failed Writing Owner Address Balance to database";
                    }

                    if (!passetsdb->WriteAddressAssetQuantity(ownerAsset.address, ownerAsset.assetName,
                                                              mapAssetsAddressAmount.at(pair))) {
                        dirty = true;
                        message = "_Failed Writing Address Balance to database";
                    }

                    if (dirty) {
                        return error("%s : %s", __func__, message);
                    }
                }
            }

            // Undo the transfering by updating the balances in the database

            for (auto undoTransfer : setNewTransferAssetsToRemove) {
                auto pair = std::make_pair(undoTransfer.transfer.strName, undoTransfer.address);
                if (mapAssetsAddressAmount.count(pair)) {
                    if (mapAssetsAddressAmount.at(pair) == 0) {
                        if (!passetsdb->EraseAssetAddressQuantity(undoTransfer.transfer.strName,
                                                                  undoTransfer.address)) {
                            dirty = true;
                            message = "_Failed Erasing Address Quantity from database";
                        }

                        if (!passetsdb->EraseAddressAssetQuantity(undoTransfer.address,
                                                                  undoTransfer.transfer.strName)) {
                            dirty = true;
                            message = "_Failed Erasing UndoTransfer Address Balance from AddressAsset database";
                        }

                        if (dirty) {
                            return error("%s : %s", __func__, message);
                        }
                    } else {
                        if (!passetsdb->WriteAssetAddressQuantity(undoTransfer.transfer.strName,
                                                                  undoTransfer.address,
                                                                  mapAssetsAddressAmount.at(pair))) {
                            dirty = true;
                            message = "_Failed Writing updated Address Quantity to database when undoing transfers";
                        }

                        if (!passetsdb->WriteAddressAssetQuantity(undoTransfer.address,
                                                                  undoTransfer.transfer.strName,
                                                                  mapAssetsAddressAmount.at(pair))) {
                            dirty = true;
                            message = "_Failed Writing Address Balance to database";
                        }

                        if (dirty) {
                            return error("%s : %s", __func__, message);
                        }
                    }
                }
            }


            // Save the new transfers by updating the quantity in the database
            for (auto newTransfer : setNewTransferAssetsToAdd) {
                auto pair = std::make_pair(newTransfer.transfer.strName, newTransfer.address);
                // During init and reindex it disconnects and verifies blocks, can create a state where vNewTransfer will contain transfers that have already been spent. So if they aren't in the map, we can skip them.
                if (mapAssetsAddressAmount.count(pair)) {
                    if (!passetsdb->WriteAssetAddressQuantity(newTransfer.transfer.strName, newTransfer.address,
                                                              mapAssetsAddressAmount.at(pair))) {
                        dirty = true;
                        message = "_Failed Writing new address quantity to database";
                    }

                    if (!passetsdb->WriteAddressAssetQuantity(newTransfer.address, newTransfer.transfer.strName,
                                                              mapAssetsAddressAmount.at(pair))) {
                        dirty = true;
                        message = "_Failed Writing Address Balance to database";
                    }

                    if (dirty) {
                        return error("%s : %s", __func__, message);
                    }
                }
            }
        }

        for (auto newReissue : setNewReissueToAdd) {
            auto reissue_name = newReissue.reissue.strName;
            auto pair = make_pair(reissue_name, newReissue.address);
            if (mapReissuedAssetData.count(reissue_name)) {
                // The block the asset was issued in is read now, not taken from the record
                int nIssueHeight = newReissue.blockHeight;
                uint256 issueBlockHash = newReissue.blockHash;
                int nFoundHeight;
                uint256 foundBlockHash;
                if (GetAssetIssueBlock(reissue_name, nFoundHeight, foundBlockHash)) {
                    nIssueHeight = nFoundHeight;
                    issueBlockHash = foundBlockHash;
                }
                if(!passetsdb->WriteAssetData(mapReissuedAssetData.at(reissue_name), nIssueHeight, issueBlockHash)) {
                    dirty = true;
                    message = "_Failed Writing reissue asset data to database";
                }

                if (dirty) {
                    return error("%s : %s", __func__, message);
                }

                passetsCache->Erase(reissue_name);

                if (fAssetIndex) {

                    if (mapAssetsAddressAmount.count(pair) && mapAssetsAddressAmount.at(pair) > 0) {
                        if (!passetsdb->WriteAssetAddressQuantity(pair.first, pair.second,
                                                                  mapAssetsAddressAmount.at(pair))) {
                            dirty = true;
                            message = "_Failed Writing reissue asset quantity to the address quantity database";
                        }

                        if (!passetsdb->WriteAddressAssetQuantity(pair.second, pair.first,
                                                                  mapAssetsAddressAmount.at(pair))) {
                            dirty = true;
                            message = "_Failed Writing Address Balance to database";
                        }

                        if (dirty) {
                            return error("%s, %s", __func__, message);
                        }
                    }
                }
            }
        }

        for (auto undoReissue : setNewReissueToRemove) {
            // In the case the the issue and reissue are both being removed
            // we can skip this call because the removal of the issue should remove all data pertaining the to asset
            // Fixes the issue where the reissue data will write over the removed asset meta data that was removed above
            CNewAsset asset(undoReissue.reissue.strName, 0);
            CAssetCacheNewAsset testNewAssetCache(asset, "", 0 , uint256());
            if (setNewAssetsToRemove.count(testNewAssetCache)) {
                continue;
            }

            auto reissue_name = undoReissue.reissue.strName;
            if (mapReissuedAssetData.count(reissue_name)) {
                // The block the asset was issued in is read now. This record may
                // be the undo of a reissue of an earlier asset of the same name,
                // disconnected with it, and carry the block that one was issued in.
                int nIssueHeight = undoReissue.blockHeight;
                uint256 issueBlockHash = undoReissue.blockHash;
                int nFoundHeight;
                uint256 foundBlockHash;
                if (GetAssetIssueBlock(reissue_name, nFoundHeight, foundBlockHash)) {
                    nIssueHeight = nFoundHeight;
                    issueBlockHash = foundBlockHash;
                }
                if(!passetsdb->WriteAssetData(mapReissuedAssetData.at(reissue_name), nIssueHeight, issueBlockHash)) {
                    dirty = true;
                    message = "_Failed Writing undo reissue asset data to database";
                }

                if (fAssetIndex) {
                    auto pair = make_pair(undoReissue.reissue.strName, undoReissue.address);
                    if (mapAssetsAddressAmount.count(pair)) {
                        if (mapAssetsAddressAmount.at(pair) == 0) {
                            if (!passetsdb->EraseAssetAddressQuantity(reissue_name, undoReissue.address)) {
                                dirty = true;
                                message = "_Failed Erasing Address Balance from database";
                            }

                            if (!passetsdb->EraseAddressAssetQuantity(undoReissue.address, reissue_name)) {
                                dirty = true;
                                message = "_Failed Erasing UndoReissue Balance from AddressAsset database";
                            }
                        } else {
                            if (!passetsdb->WriteAssetAddressQuantity(reissue_name, undoReissue.address,
                                                                      mapAssetsAddressAmount.at(pair))) {
                                dirty = true;
                                message = "_Failed Writing the undo of reissue of asset from database";
                            }

                            if (!passetsdb->WriteAddressAssetQuantity(undoReissue.address, reissue_name,
                                                                      mapAssetsAddressAmount.at(pair))) {
                                dirty = true;
                                message = "_Failed Writing Address Balance to database";
                            }
                        }
                    }
                }

                if (dirty) {
                    return error("%s : %s", __func__, message);
                }

                passetsCache->Erase(reissue_name);
            }
        }

        // Add new verifier strings for restricted assets
        for (auto newVerifier : setNewRestrictedVerifierToAdd) {
            auto assetName = newVerifier.assetName;
            if (!prestricteddb->WriteVerifier(assetName, newVerifier.verifier)) {
                dirty = true;
                message = "_Failed Writing restricted verifier to database";
            }

            if (dirty) {
                return error("%s : %s", __func__, message);
            }

            passetsVerifierCache->Erase(assetName);
        }

        // Undo verifier string for restricted assets
        for (auto undoVerifiers : setNewRestrictedVerifierToRemove) {
            auto assetName = undoVerifiers.assetName;

            // If we are undoing a reissue, we need to save back the old verifier string to database
            if (undoVerifiers.fUndoingRessiue) {
                if (!prestricteddb->WriteVerifier(assetName, undoVerifiers.verifier)) {
                    dirty = true;
                    message = "_Failed Writing undo restricted verifer to database";
                }
            } else {
                if (!prestricteddb->EraseVerifier(assetName)) {
                    dirty = true;
                    message = "_Failed Writing undo restricted verifer to database";
                }
            }

            if (dirty) {
                return error("%s : %s", __func__, message);
            }

            passetsVerifierCache->Erase(assetName);
        }

        // Add the new qualifier commands to the database
        for (auto newQualifierAddress : setNewQualifierAddressToAdd) {
            if (newQualifierAddress.type == QualifierType::REMOVE_QUALIFIER) {
                passetsQualifierCache->Erase(newQualifierAddress.GetHash().GetHex());
                if (!prestricteddb->EraseAddressQualifier(newQualifierAddress.address, newQualifierAddress.assetName)) {
                    dirty = true;
                    message = "_Failed Erasing address qualifier from database";
                }
                if (fAssetIndex && !dirty) {
                    if (!prestricteddb->EraseQualifierAddress(newQualifierAddress.address,
                                                              newQualifierAddress.assetName)) {
                        dirty = true;
                        message = "_Failed Erasing qualifier address from database";
                    }
                }
            } else if (newQualifierAddress.type == QualifierType::ADD_QUALIFIER) {
                passetsQualifierCache->Put(newQualifierAddress.GetHash().GetHex(), 1);
                if (!prestricteddb->WriteAddressQualifier(newQualifierAddress.address, newQualifierAddress.assetName))
                {
                    dirty = true;
                    message = "_Failed Writing address qualifier to database";
                }
                if (fAssetIndex && !dirty) {
                    if (!prestricteddb->WriteQualifierAddress(newQualifierAddress.address, newQualifierAddress.assetName))
                    {
                        dirty = true;
                        message = "_Failed Writing qualifier address to database";
                    }
                }
            }

            if (dirty) {
                return error("%s : %s", __func__, message);
            }
        }

        // Undo the qualifier commands
        for (auto undoQualifierAddress : setNewQualifierAddressToRemove) {
            if (undoQualifierAddress.type == QualifierType::REMOVE_QUALIFIER) { // If we are undoing a removal, we write the data to database
                passetsQualifierCache->Put(undoQualifierAddress.GetHash().GetHex(), 1);
                if (!prestricteddb->WriteAddressQualifier(undoQualifierAddress.address, undoQualifierAddress.assetName)) {
                    dirty = true;
                    message = "_Failed undoing a removal of a address qualifier  from database";
                }
                if (fAssetIndex && !dirty) {
                    if (!prestricteddb->WriteQualifierAddress(undoQualifierAddress.address, undoQualifierAddress.assetName))
                    {
                        dirty = true;
                        message = "_Failed undoing a removal of a qualifier address from database";
                    }
                }
            } else if (undoQualifierAddress.type == QualifierType::ADD_QUALIFIER) { // If we are undoing an addition, we remove the data from the database
                passetsQualifierCache->Erase(undoQualifierAddress.GetHash().GetHex());
                if (!prestricteddb->EraseAddressQualifier(undoQualifierAddress.address, undoQualifierAddress.assetName))
                {
                    dirty = true;
                    message = "_Failed undoing a addition of a address qualifier to database";
                }
                if (fAssetIndex && !dirty) {
                    if (!prestricteddb->EraseQualifierAddress(undoQualifierAddress.address,
                                                              undoQualifierAddress.assetName)) {
                        dirty = true;
                        message = "_Failed undoing a addition of a qualifier address from database";
                    }
                }
            }

            if (dirty) {
                return error("%s : %s", __func__, message);
            }
        }

        // Add new restricted address commands
        for (auto newRestrictedAddress : setNewRestrictedAddressToAdd) {
            if (newRestrictedAddress.type == RestrictedType::UNFREEZE_ADDRESS) {
                passetsRestrictionCache->Erase(newRestrictedAddress.GetHash().GetHex());
                if (!prestricteddb->EraseRestrictedAddress(newRestrictedAddress.address, newRestrictedAddress.assetName)) {
                    dirty = true;
                    message = "_Failed Erasing restricted address from database";
                }
            } else if (newRestrictedAddress.type == RestrictedType::FREEZE_ADDRESS) {
                passetsRestrictionCache->Put(newRestrictedAddress.GetHash().GetHex(), 1);
                if (!prestricteddb->WriteRestrictedAddress(newRestrictedAddress.address, newRestrictedAddress.assetName))
                {
                    dirty = true;
                    message = "_Failed Writing restricted address to database";
                }
            }

            if (dirty) {
                return error("%s : %s", __func__, message);
            }
        }

        // Undo the qualifier addresses from database
        for (auto undoRestrictedAddress : setNewRestrictedAddressToRemove) {
            if (undoRestrictedAddress.type == RestrictedType::UNFREEZE_ADDRESS) { // If we are undoing an unfreeze, we need to freeze the address
                passetsRestrictionCache->Put(undoRestrictedAddress.GetHash().GetHex(), 1);
                if (!prestricteddb->WriteRestrictedAddress(undoRestrictedAddress.address, undoRestrictedAddress.assetName)) {
                    dirty = true;
                    message = "_Failed undoing a removal of a restricted address from database";
                }
            } else if (undoRestrictedAddress.type == RestrictedType::FREEZE_ADDRESS) { // If we are undoing a freeze, we need to unfreeze the address
                passetsRestrictionCache->Erase(undoRestrictedAddress.GetHash().GetHex());
                if (!prestricteddb->EraseRestrictedAddress(undoRestrictedAddress.address, undoRestrictedAddress.assetName))
                {
                    dirty = true;
                    message = "_Failed undoing a addition of a restricted address to database";
                }
            }

            if (dirty) {
                return error("%s : %s", __func__, message);
            }
        }

        // Add new global restriction commands
        for (auto newGlobalRestriction : setNewRestrictedGlobalToAdd) {
            if (newGlobalRestriction.type == RestrictedType::GLOBAL_UNFREEZE) {
                passetsGlobalRestrictionCache->Erase(newGlobalRestriction.assetName);
                if (!prestricteddb->EraseGlobalRestriction(newGlobalRestriction.assetName)) {
                    dirty = true;
                    message = "_Failed Erasing global restriction from database";
                }
            } else if (newGlobalRestriction.type == RestrictedType::GLOBAL_FREEZE) {
                passetsGlobalRestrictionCache->Put(newGlobalRestriction.assetName, 1);
                if (!prestricteddb->WriteGlobalRestriction(newGlobalRestriction.assetName))
                {
                    dirty = true;
                    message = "_Failed Writing global restriction to database";
                }
            }

            if (dirty) {
                return error("%s : %s", __func__, message);
            }
        }

        // Undo the global restriction commands
        for (auto undoGlobalRestriction : setNewRestrictedGlobalToRemove) {
            if (undoGlobalRestriction.type == RestrictedType::GLOBAL_UNFREEZE) { // If we are undoing an global unfreeze, we need to write a global freeze
                passetsGlobalRestrictionCache->Put(undoGlobalRestriction.assetName, 1);
                if (!prestricteddb->WriteGlobalRestriction(undoGlobalRestriction.assetName)) {
                    dirty = true;
                    message = "_Failed undoing a global unfreeze of a restricted asset from database";
                }
            } else if (undoGlobalRestriction.type == RestrictedType::GLOBAL_FREEZE) { // If we are undoing a global freeze, erase the freeze from the database
                passetsGlobalRestrictionCache->Erase(undoGlobalRestriction.assetName);
                if (!prestricteddb->EraseGlobalRestriction(undoGlobalRestriction.assetName))
                {
                    dirty = true;
                    message = "_Failed undoing a global freeze of a restricted asset to database";
                }
            }

            if (dirty) {
                return error("%s : %s", __func__, message);
            }
        }

        // Apply the new DEPIN transfer states. The LRU is updated in the same
        // step as the database so no LRU entry can ever contradict it.
        for (auto newDepinState : setNewDepinStateToAdd) {
            if (!WriteDepinTransferStateToDatabase(newDepinState.assetName, newDepinState.state)) {
                dirty = true;
                message = "_Failed writing DEPIN transfer state to database";
            }

            if (dirty) {
                return error("%s : %s", __func__, message);
            }
        }

        // Undo DEPIN transfer state changes: write the state the transition
        // table restores (undo OPEN -> CLOSED, undo CLOSE -> OPEN, undo SEAL -> CLOSED)
        for (auto undoDepinState : setNewDepinStateToRemove) {
            if (!WriteDepinTransferStateToDatabase(undoDepinState.assetName, DepinUndoState(undoDepinState.state))) {
                dirty = true;
                message = "_Failed undoing a DEPIN transfer state change in database";
            }

            if (dirty) {
                return error("%s : %s", __func__, message);
            }
        }

        // Add new DEPIN self-restriction commands
        for (const auto& selfRestriction : setNewSelfRestrictionToAdd) {
            if (selfRestriction.isSelfRevoke) {
                // Holder is self-revoking
                if (passetsSelfRestrictionCache)
                    passetsSelfRestrictionCache->Put(selfRestriction.GetHash().GetHex(), 1);
                if (!prestricteddb->WriteSelfRestriction(selfRestriction.address, selfRestriction.assetName)) {
                    dirty = true;
                    message = "_Failed writing self-restriction to database";
                }
            } else {
                // Owner is un-revoking a self-restriction
                if (passetsSelfRestrictionCache)
                    passetsSelfRestrictionCache->Erase(selfRestriction.GetHash().GetHex());
                if (!prestricteddb->EraseSelfRestriction(selfRestriction.address, selfRestriction.assetName)) {
                    dirty = true;
                    message = "_Failed erasing self-restriction from database";
                }
            }

            if (dirty) {
                return error("%s : %s", __func__, message);
            }
        }

        // Undo the DEPIN self-restriction commands
        for (const auto& selfRestriction : setNewSelfRestrictionToRemove) {
            if (selfRestriction.isSelfRevoke) {
                // Undoing a self-revoke, we need to erase it
                if (passetsSelfRestrictionCache)
                    passetsSelfRestrictionCache->Erase(selfRestriction.GetHash().GetHex());
                if (!prestricteddb->EraseSelfRestriction(selfRestriction.address, selfRestriction.assetName)) {
                    dirty = true;
                    message = "_Failed undoing a self-restriction from database";
                }
            } else {
                // Undoing an un-revoke, we need to write it back
                if (passetsSelfRestrictionCache)
                    passetsSelfRestrictionCache->Put(selfRestriction.GetHash().GetHex(), 1);
                if (!prestricteddb->WriteSelfRestriction(selfRestriction.address, selfRestriction.assetName)) {
                    dirty = true;
                    message = "_Failed undoing an un-self-restriction to database";
                }
            }

            if (dirty) {
                return error("%s : %s", __func__, message);
            }
        }

        if (fAssetIndex) {
            // Undo the asset spends by updating there balance in the database
            for (auto undoSpend : vUndoAssetAmount) {
                auto pair = std::make_pair(undoSpend.assetName, undoSpend.address);
                if (mapAssetsAddressAmount.count(pair)) {
                    // An address that received the asset and spent it within the
                    // disconnected blocks ends at zero: the transfer undo above
                    // erased it, so erase it again rather than write an empty
                    // holder that rewards snapshots would count.
                    if (mapAssetsAddressAmount.at(pair) == 0) {
                        if (!passetsdb->EraseAssetAddressQuantity(undoSpend.assetName, undoSpend.address)) {
                            dirty = true;
                            message = "_Failed Erasing Address Quantity from database when undoing spends";
                        }

                        if (!passetsdb->EraseAddressAssetQuantity(undoSpend.address, undoSpend.assetName)) {
                            dirty = true;
                            message = "_Failed Erasing Address Balance from database when undoing spends";
                        }
                    } else {
                        if (!passetsdb->WriteAssetAddressQuantity(undoSpend.assetName, undoSpend.address,
                                                                  mapAssetsAddressAmount.at(pair))) {
                            dirty = true;
                            message = "_Failed Writing updated Address Quantity to database when undoing spends";
                        }

                        if (!passetsdb->WriteAddressAssetQuantity(undoSpend.address, undoSpend.assetName,
                                                                  mapAssetsAddressAmount.at(pair))) {
                            dirty = true;
                            message = "_Failed Writing Address Balance to database";
                        }
                    }

                    if (dirty) {
                        return error("%s : %s", __func__, message);
                    }
                }
            }


            // Save the assets that have been spent by erasing the quantity in the database
            for (auto spentAsset : vSpentAssets) {
                auto pair = make_pair(spentAsset.assetName, spentAsset.address);
                if (mapAssetsAddressAmount.count(pair)) {
                    if (mapAssetsAddressAmount.at(pair) == 0) {
                        if (!passetsdb->EraseAssetAddressQuantity(spentAsset.assetName, spentAsset.address)) {
                            dirty = true;
                            message = "_Failed Erasing a Spent Asset, from database";
                        }

                        if (!passetsdb->EraseAddressAssetQuantity(spentAsset.address, spentAsset.assetName)) {
                            dirty = true;
                            message = "_Failed Erasing a Spent Asset from AddressAsset database";
                        }

                        if (dirty) {
                            return error("%s : %s", __func__, message);
                        }
                    } else {
                        if (!passetsdb->WriteAssetAddressQuantity(spentAsset.assetName, spentAsset.address,
                                                                  mapAssetsAddressAmount.at(pair))) {
                            dirty = true;
                            message = "_Failed Erasing a Spent Asset, from database";
                        }

                        if (!passetsdb->WriteAddressAssetQuantity(spentAsset.address, spentAsset.assetName,
                                                                  mapAssetsAddressAmount.at(pair))) {
                            dirty = true;
                            message = "_Failed Writing Address Balance to database";
                        }

                        if (dirty) {
                            return error("%s : %s", __func__, message);
                        }
                    }
                }
            }
        }

        return true;
    } catch (const std::runtime_error& e) {
        return error("%s : %s ", __func__, std::string("System error while flushing assets: ") + e.what());
    }
}

// This function will put all current cache data into the global passets cache.
//! Do not call this function on the passets pointer
bool CAssetsCache::Flush()
{

    if (!passets)
        return error("%s: Couldn't find passets pointer while trying to flush assets cache", __func__);

    try {
        // An asset that is issued or removed leaves no reissue data of an
        // earlier life of its name in the cache below. The reissues of this
        // cache are copied after this.
        for (auto &item : setNewAssetsToAdd) {
            if (passets->setNewAssetsToRemove.count(item))
                passets->setNewAssetsToRemove.erase(item);
            passets->setNewAssetsToAdd.insert(item);
            passets->mapReissuedAssetData.erase(item.asset.strName);
        }

        for (auto &item : setNewAssetsToRemove) {
            if (passets->setNewAssetsToAdd.count(item))
                passets->setNewAssetsToAdd.erase(item);
            passets->setNewAssetsToRemove.insert(item);
            passets->mapReissuedAssetData.erase(item.asset.strName);
        }

        for (auto &item : mapAssetsAddressAmount)
            passets->mapAssetsAddressAmount[item.first] = item.second;

        for (auto &item : mapReissuedAssetData)
            passets->mapReissuedAssetData[item.first] = item.second;

        for (auto &item : setNewOwnerAssetsToAdd) {
            if (passets->setNewOwnerAssetsToRemove.count(item))
                passets->setNewOwnerAssetsToRemove.erase(item);
            passets->setNewOwnerAssetsToAdd.insert(item);
        }

        for (auto &item : setNewOwnerAssetsToRemove) {
            if (passets->setNewOwnerAssetsToAdd.count(item))
                passets->setNewOwnerAssetsToAdd.erase(item);
            passets->setNewOwnerAssetsToRemove.insert(item);
        }

        for (auto &item : setNewReissueToAdd) {
            if (passets->setNewReissueToRemove.count(item))
                passets->setNewReissueToRemove.erase(item);
            passets->setNewReissueToAdd.insert(item);
        }

        for (auto &item : setNewReissueToRemove) {
            if (passets->setNewReissueToAdd.count(item))
                passets->setNewReissueToAdd.erase(item);
            passets->setNewReissueToRemove.insert(item);
        }

        for (auto &item : setNewTransferAssetsToAdd) {
            if (passets->setNewTransferAssetsToRemove.count(item))
                passets->setNewTransferAssetsToRemove.erase(item);
            passets->setNewTransferAssetsToAdd.insert(item);
        }

        for (auto &item : setNewTransferAssetsToRemove) {
            if (passets->setNewTransferAssetsToAdd.count(item))
                passets->setNewTransferAssetsToAdd.erase(item);
            passets->setNewTransferAssetsToRemove.insert(item);
        }

        for (auto &item : vSpentAssets) {
            passets->vSpentAssets.emplace_back(item);
        }

        for (auto &item : vUndoAssetAmount) {
            passets->vUndoAssetAmount.emplace_back(item);
        }

        for(auto &item : setNewQualifierAddressToAdd) {
            if (passets->setNewQualifierAddressToRemove.count(item)) {
                passets->setNewQualifierAddressToRemove.erase(item);
            }

            if (passets->setNewQualifierAddressToAdd.count(item)) {
                passets->setNewQualifierAddressToAdd.erase(item);
            }

            passets->setNewQualifierAddressToAdd.insert(item);
        }

        for(auto &item : setNewQualifierAddressToRemove) {
            if (passets->setNewQualifierAddressToAdd.count(item)) {
                passets->setNewQualifierAddressToAdd.erase(item);
            }

            if (passets->setNewQualifierAddressToRemove.count(item)) {
                passets->setNewQualifierAddressToRemove.erase(item);
            }

            passets->setNewQualifierAddressToRemove.insert(item);
        }

        for(auto &item : setNewRestrictedAddressToAdd) {
            if (passets->setNewRestrictedAddressToRemove.count(item)) {
                passets->setNewRestrictedAddressToRemove.erase(item);
            }

            if (passets->setNewRestrictedAddressToAdd.count(item)) {
                passets->setNewRestrictedAddressToAdd.erase(item);
            }

            passets->setNewRestrictedAddressToAdd.insert(item);
        }

        for(auto &item : setNewRestrictedAddressToRemove) {
            if (passets->setNewRestrictedAddressToAdd.count(item)) {
                passets->setNewRestrictedAddressToAdd.erase(item);
            }

            if (passets->setNewRestrictedAddressToRemove.count(item)) {
                passets->setNewRestrictedAddressToRemove.erase(item);
            }

            passets->setNewRestrictedAddressToRemove.insert(item);
        }

        for(auto &item : setNewRestrictedGlobalToAdd) {
            if (passets->setNewRestrictedGlobalToRemove.count(item)) {
                passets->setNewRestrictedGlobalToRemove.erase(item);
            }

            if (passets->setNewRestrictedGlobalToAdd.count(item)) {
                passets->setNewRestrictedGlobalToAdd.erase(item);
            }

            passets->setNewRestrictedGlobalToAdd.insert(item);
        }

        for(auto &item : setNewRestrictedGlobalToRemove) {
            if (passets->setNewRestrictedGlobalToAdd.count(item)) {
                passets->setNewRestrictedGlobalToAdd.erase(item);
            }

            if (passets->setNewRestrictedGlobalToRemove.count(item)) {
                passets->setNewRestrictedGlobalToRemove.erase(item);
            }

            passets->setNewRestrictedGlobalToRemove.insert(item);
        }

        for(auto &item : setNewDepinStateToAdd) {
            if (passets->setNewDepinStateToRemove.count(item)) {
                passets->setNewDepinStateToRemove.erase(item);
            }

            if (passets->setNewDepinStateToAdd.count(item)) {
                passets->setNewDepinStateToAdd.erase(item);
            }

            passets->setNewDepinStateToAdd.insert(item);
        }

        for(auto &item : setNewDepinStateToRemove) {
            if (passets->setNewDepinStateToAdd.count(item)) {
                passets->setNewDepinStateToAdd.erase(item);
            }

            if (passets->setNewDepinStateToRemove.count(item)) {
                passets->setNewDepinStateToRemove.erase(item);
            }

            passets->setNewDepinStateToRemove.insert(item);
        }

        for (auto &item : setNewRestrictedVerifierToAdd) {
            if (passets->setNewRestrictedVerifierToRemove.count(item)) {
                passets->setNewRestrictedVerifierToRemove.erase(item);
            }

            if (passets->setNewRestrictedVerifierToAdd.count(item)) {
                passets->setNewRestrictedVerifierToAdd.erase(item);
            }

            passets->setNewRestrictedVerifierToAdd.insert(item);
        }

        for (auto &item : setNewRestrictedVerifierToRemove) {
            if (passets->setNewRestrictedVerifierToAdd.count(item)) {
                passets->setNewRestrictedVerifierToAdd.erase(item);
            }

            if (passets->setNewRestrictedVerifierToRemove.count(item)) {
                passets->setNewRestrictedVerifierToRemove.erase(item);
            }

            passets->setNewRestrictedVerifierToRemove.insert(item);
        }

        for (auto &item : setNewSelfRestrictionToAdd) {
            if (passets->setNewSelfRestrictionToRemove.count(item)) {
                passets->setNewSelfRestrictionToRemove.erase(item);
            }

            if (passets->setNewSelfRestrictionToAdd.count(item)) {
                passets->setNewSelfRestrictionToAdd.erase(item);
            }

            passets->setNewSelfRestrictionToAdd.insert(item);
        }

        for (auto &item : setNewSelfRestrictionToRemove) {
            if (passets->setNewSelfRestrictionToAdd.count(item)) {
                passets->setNewSelfRestrictionToAdd.erase(item);
            }

            if (passets->setNewSelfRestrictionToRemove.count(item)) {
                passets->setNewSelfRestrictionToRemove.erase(item);
            }

            passets->setNewSelfRestrictionToRemove.insert(item);
        }

        for (const auto& item : mapRootQualifierAddressesAdd)
            for (const auto& child : item.second)
                SetPendingChild(*passets, item.first, child, true);

        for (const auto& item : mapRootQualifierAddressesRemove)
            for (const auto& child : item.second)
                SetPendingChild(*passets, item.first, child, false);

        return true;

    } catch (const std::runtime_error& e) {
        return error("%s : %s ", __func__, std::string("System error while flushing assets: ") + e.what());
    }
}

//! Get the amount of memory the cache is using
size_t CAssetsCache::DynamicMemoryUsage() const
{
    // TODO make sure this is accurate
    return memusage::DynamicUsage(mapAssetsAddressAmount) + memusage::DynamicUsage(mapReissuedAssetData);
}

//! Get an estimated size of the cache in bytes that will be needed inorder to save to database
size_t CAssetsCache::GetCacheSize() const
{
    // COutPoint: 32 bytes
    // CNewAsset: Max 80 bytes
    // CAssetTransfer: Asset Name, CAmount ( 40 bytes)
    // CReissueAsset: Max 80 bytes
    // CAmount: 8 bytes
    // Asset Name: Max 32 bytes
    // Address: 40 bytes
    // Block hash: 32 bytes
    // CTxOut: CAmount + CScript (105 + 8 = 113 bytes)

    size_t size = 0;

    size += (32 + 40 + 8) * vUndoAssetAmount.size(); // Asset Name, Address, CAmount

    size += (40 + 40 + 32) * setNewTransferAssetsToRemove.size(); // CAssetTrasnfer, Address, COutPoint
    size += (40 + 40 + 32) * setNewTransferAssetsToAdd.size(); // CAssetTrasnfer, Address, COutPoint

    size += 72 * setNewOwnerAssetsToAdd.size(); // Asset Name, Address
    size += 72 * setNewOwnerAssetsToRemove.size(); // Asset Name, Address

    size += (32 + 40 + 8) * vSpentAssets.size(); // Asset Name, Address, CAmount

    size += (80 + 40 + 32 + sizeof(int)) * setNewAssetsToAdd.size(); // CNewAsset, Address, Block hash, int
    size += (80 + 40 + 32 + sizeof(int)) * setNewAssetsToRemove.size(); // CNewAsset, Address, Block hash, int

    size += (80 + 40 + 32 + 32 + sizeof(int)) * setNewReissueToAdd.size(); // CReissueAsset, Address, COutPoint, Block hash, int
    size += (80 + 40 + 32 + 32 + sizeof(int)) * setNewReissueToRemove.size(); // CReissueAsset, Address, COutPoint, Block hash, int

    // TODO add the qualfier, and restricted sets into this calculation

    return size;
}

//! Get an estimated size of the cache in bytes that will be needed inorder to save to database
size_t CAssetsCache::GetCacheSizeV2() const
{
    // COutPoint: 32 bytes
    // CNewAsset: Max 80 bytes
    // CAssetTransfer: Asset Name, CAmount ( 40 bytes)
    // CReissueAsset: Max 80 bytes
    // CAmount: 8 bytes
    // Asset Name: Max 32 bytes
    // Address: 40 bytes
    // Block hash: 32 bytes
    // CTxOut: CAmount + CScript (105 + 8 = 113 bytes)

    size_t size = 0;
    size += memusage::DynamicUsage(vUndoAssetAmount);
    size += memusage::DynamicUsage(setNewTransferAssetsToRemove);
    size += memusage::DynamicUsage(setNewTransferAssetsToAdd);
    size += memusage::DynamicUsage(setNewOwnerAssetsToAdd);
    size += memusage::DynamicUsage(setNewOwnerAssetsToRemove);
    size += memusage::DynamicUsage(vSpentAssets);
    size += memusage::DynamicUsage(setNewAssetsToAdd);
    size += memusage::DynamicUsage(setNewAssetsToRemove);
    size += memusage::DynamicUsage(setNewReissueToAdd);
    size += memusage::DynamicUsage(setNewReissueToRemove);
    size += memusage::DynamicUsage(setNewDepinStateToAdd);
    size += memusage::DynamicUsage(setNewDepinStateToRemove);

    return size;
}

bool CheckIssueBurnTx(const CTxOut& txOut, const AssetType& type, const int numberIssued)
{
    if (type == AssetType::REISSUE || type == AssetType::VOTE || type == AssetType::OWNER || type == AssetType::INVALID)
        return false;

    CAmount burnAmount = 0;
    std::string burnAddress = "";

    // Get the burn address and amount for the type of asset
    burnAmount = GetBurnAmount(type);
    burnAddress = GetBurnAddress(type);

    // If issuing multiple (unique) assets need to burn for each
    burnAmount *= numberIssued;

    // Check if script satisfies the burn amount
    if (!(txOut.nValue == burnAmount))
        return false;

    // Extract the destination
    CTxDestination destination;
    if (!ExtractDestination(txOut.scriptPubKey, destination))
        return false;

    // Verify destination is valid
    if (!IsValidDestination(destination))
        return false;

    // Check destination address is the burn address
    auto strDestination = EncodeDestination(destination);
    if (!(strDestination == burnAddress))
        return false;

    return true;
}

bool CheckIssueBurnTx(const CTxOut& txOut, const AssetType& type)
{
    return CheckIssueBurnTx(txOut, type, 1);
}

bool CheckReissueBurnTx(const CTxOut& txOut)
{
    // Check the first transaction and verify that the correct XNA Amount
    if (txOut.nValue != GetReissueAssetBurnAmount())
        return false;

    // Extract the destination
    CTxDestination destination;
    if (!ExtractDestination(txOut.scriptPubKey, destination))
        return false;

    // Verify destination is valid
    if (!IsValidDestination(destination))
        return false;

    // Check destination address is the correct burn address
    if (EncodeDestination(destination) != GetParams().ReissueAssetBurnAddress())
        return false;

    return true;
}

bool CheckIssueDataTx(const CTxOut& txOut)
{
    // Verify 'xnaq' is in the transaction
    CScript scriptPubKey = txOut.scriptPubKey;

    int nStartingIndex = 0;
    return IsScriptNewAsset(scriptPubKey, nStartingIndex);
}

bool CheckReissueDataTx(const CTxOut& txOut)
{
    // Verify 'xnar' is in the transaction
    CScript scriptPubKey = txOut.scriptPubKey;

    return IsScriptReissueAsset(scriptPubKey);
}

bool CheckOwnerDataTx(const CTxOut& txOut)
{
    // Verify 'xnaq' is in the transaction
    CScript scriptPubKey = txOut.scriptPubKey;

    return IsScriptOwnerAsset(scriptPubKey);
}

bool CheckTransferOwnerTx(const CTxOut& txOut)
{
    // Verify 'xnaq' is in the transaction
    CScript scriptPubKey = txOut.scriptPubKey;

    return IsScriptTransferAsset(scriptPubKey);
}

//! Returns a boolean on if the asset exists
bool CAssetsCache::CheckIfAssetExists(const std::string& name, bool fForceDuplicateCheck)
{
    // If we are reindexing, we don't know if an asset exists when accepting blocks
    if (fReindex) {
        return true;
    }

    // Create objects that will be used to check the dirty cache
    CNewAsset asset;
    asset.strName = name;
    CAssetCacheNewAsset cachedAsset(asset, "", 0, uint256());

    // Check the dirty caches first and see if it was recently added or removed
    if (setNewAssetsToRemove.count(cachedAsset)) {
        return false;
    }

    // This cache comes before the one it is layered on: what it added is not
    // hidden by what the cache below removed
    if (setNewAssetsToAdd.count(cachedAsset)) {
        if (fForceDuplicateCheck) {
            return true;
        }
        else {
            LogPrintf("%s : Found asset %s in setNewAssetsToAdd but force duplicate check wasn't true\n", __func__, name);
        }
    }

    // Check the dirty caches first and see if it was recently added or removed
    if (passets->setNewAssetsToRemove.count(cachedAsset)) {
        return false;
    }

    if (passets->setNewAssetsToAdd.count(cachedAsset)) {
        if (fForceDuplicateCheck) {
            return true;
        }
        else {
            LogPrintf("%s : Found asset %s in setNewAssetsToAdd but force duplicate check wasn't true\n", __func__, name);
        }
    }

    // Check the cache, if it doesn't exist in the cache. Try and read it from database
    if (passetsCache) {
        if (passetsCache->Exists(name)) {
            if (fForceDuplicateCheck) {
                return true;
            }
            else {
                LogPrintf("%s : Found asset %s in passetsCache but force duplicate check wasn't true\n", __func__, name);
            }
        } else {
            if (passetsdb) {
                CNewAsset readAsset;
                int nHeight;
                uint256 hash;
                if (passetsdb->ReadAssetData(name, readAsset, nHeight, hash)) {
                    passetsCache->Put(readAsset.strName, CDatabasedAssetData(readAsset, nHeight, hash));
                    if (fForceDuplicateCheck) {
                        return true;
                    }
                    else {
                        LogPrintf("%s : Found asset %s in passetsdb but force duplicate check wasn't true\n", __func__, name);
                    }
                }
            }
        }
    }
    return false;
}

bool CAssetsCache::GetAssetMetaDataIfExists(const std::string &name, CNewAsset &asset)
{
    int height;
    uint256 hash;
    return GetAssetMetaDataIfExists(name, asset, height, hash);
}

bool CAssetsCache::GetAssetIssueBlock(const std::string& name, int& nHeight, uint256& blockHash)
{
    nHeight = 0;
    blockHash.SetNull();

    CNewAsset tempAsset;
    tempAsset.strName = name;
    CAssetCacheNewAsset cachedAsset(tempAsset, "", 0, uint256());

    // Issued in a block that is not on disk yet
    for (const CAssetsCache* cache : {static_cast<const CAssetsCache*>(this), static_cast<const CAssetsCache*>(passets)}) {
        if (!cache)
            continue;
        auto setIterator = cache->setNewAssetsToAdd.find(cachedAsset);
        if (setIterator != cache->setNewAssetsToAdd.end()) {
            nHeight = setIterator->blockHeight;
            blockHash = setIterator->blockHash;
            return true;
        }
    }

    if (passetsCache && passetsCache->Exists(name)) {
        CDatabasedAssetData data = passetsCache->Get(name);
        nHeight = data.nHeight;
        blockHash = data.blockHash;
        return true;
    }

    if (passetsdb) {
        CNewAsset readAsset;
        int height;
        uint256 hash;
        if (passetsdb->ReadAssetData(name, readAsset, height, hash)) {
            nHeight = height;
            blockHash = hash;
            return true;
        }
    }

    return false;
}

bool CAssetsCache::GetAssetMetaDataIfExists(const std::string &name, CNewAsset &asset, int& nHeight, uint256& blockHash)
{
    nHeight = 0;
    blockHash.SetNull();

    // Create objects that will be used to check the dirty cache
    CNewAsset tempAsset;
    tempAsset.strName = name;
    CAssetCacheNewAsset cachedAsset(tempAsset, "", 0, uint256());

    // The changes that are not on disk yet, layer by layer: this cache, then
    // the one it is layered on. In a layer a removal comes first, then the
    // data of a reissue, then the issue. What a layer says is never hidden by
    // the layer below it: an asset issued in this cache exists, also when the
    // cache below still holds the removal of an earlier issue of that name.
    for (const CAssetsCache* layer : {static_cast<const CAssetsCache*>(this), static_cast<const CAssetsCache*>(passets)}) {
        if (!layer)
            continue;

        if (layer->setNewAssetsToRemove.count(cachedAsset)) {
            LogPrintf("%s : Found in new assets to Remove - Returning False\n", __func__);
            return false;
        }

        // The data of a reissue carries no block: a reissue keeps the block the asset was issued in
        auto reissued = layer->mapReissuedAssetData.find(name);
        if (reissued != layer->mapReissuedAssetData.end()) {
            asset = reissued->second;
            GetAssetIssueBlock(name, nHeight, blockHash);
            return true;
        }

        auto setIterator = layer->setNewAssetsToAdd.find(cachedAsset);
        if (setIterator != layer->setNewAssetsToAdd.end()) {
            asset = setIterator->asset;
            nHeight = setIterator->blockHeight;
            blockHash = setIterator->blockHash;
            return true;
        }
    }

    // Check the cache, if it doesn't exist in the cache. Try and read it from database
    if (passetsCache) {
        if (passetsCache->Exists(name)) {
            CDatabasedAssetData data;
            data = passetsCache->Get(name);
            asset = data.asset;
            nHeight = data.nHeight;
            blockHash = data.blockHash;
            return true;
        }
    }

    if (passetsdb && passetsCache) {
        CNewAsset readAsset;
        int height;
        uint256 hash;
        if (passetsdb->ReadAssetData(name, readAsset, height, hash)) {
            asset = readAsset;
            nHeight = height;
            blockHash = hash;
            passetsCache->Put(readAsset.strName, CDatabasedAssetData(readAsset, height, hash));
            return true;
        }
    }

    LogPrintf("%s : Didn't find asset meta data anywhere. Returning False\n", __func__);
    return false;
}

bool GetAssetInfoFromScript(const CScript& scriptPubKey, std::string& strName, CAmount& nAmount)
{
    CAssetOutputEntry data;
    if(!GetAssetData(scriptPubKey, data))
        return false;

    strName = data.assetName;
    nAmount = data.nAmount;

    return true;
}

bool GetAssetInfoFromCoin(const Coin& coin, std::string& strName, CAmount& nAmount)
{
    const CStrictAuthScriptContext context(coin.StrictAssetContext());
    return GetAssetInfoFromScript(coin.out.scriptPubKey, strName, nAmount);
}

#ifdef ENABLE_WALLET
void GetAllAdministrativeAssets(CWallet *pwallet, std::vector<std::string> &names, int nMinConf)
{
    if(!pwallet)
        return;

    GetAllMyAssets(pwallet, names, nMinConf, true, true);
}

void GetAllMyAssets(CWallet* pwallet, std::vector<std::string>& names, int nMinConf, bool fIncludeAdministrator, bool fOnlyAdministrator)
{
    if(!pwallet)
        return;

    std::map<std::string, std::vector<COutput> > mapAssets;
    pwallet->AvailableAssets(mapAssets, true, nullptr, 1, MAX_MONEY, MAX_MONEY, 0, nMinConf); // Set the mincof, set the rest to the defaults

    for (auto item : mapAssets) {
        bool isOwner = IsAssetNameAnOwner(item.first);

        if (isOwner) {
            if (fOnlyAdministrator || fIncludeAdministrator)
                names.emplace_back(item.first);
        } else {
            if (fOnlyAdministrator)
                continue;
            names.emplace_back(item.first);
        }
    }
}
#endif

CAmount GetIssueAssetBurnAmount()
{
    return GetParams().IssueAssetBurnAmount();
}

CAmount GetReissueAssetBurnAmount()
{
    return GetParams().ReissueAssetBurnAmount();
}

CAmount GetIssueSubAssetBurnAmount()
{
    return GetParams().IssueSubAssetBurnAmount();
}

CAmount GetIssueUniqueAssetBurnAmount()
{
    return GetParams().IssueUniqueAssetBurnAmount();
}

CAmount GetIssueMsgChannelAssetBurnAmount()
{
    return GetParams().IssueMsgChannelAssetBurnAmount();
}

CAmount GetIssueQualifierAssetBurnAmount()
{
    return GetParams().IssueQualifierAssetBurnAmount();
}

CAmount GetIssueSubQualifierAssetBurnAmount()
{
    return GetParams().IssueSubQualifierAssetBurnAmount();
}

CAmount GetIssueRestrictedAssetBurnAmount()
{
    return GetParams().IssueRestrictedAssetBurnAmount();
}

CAmount GetAddNullQualifierTagBurnAmount()
{
    return GetParams().AddNullQualifierTagBurnAmount();
}

CAmount GetBurnAmount(const int nType)
{
    return GetBurnAmount((AssetType(nType)));
}

CAmount GetBurnAmount(const AssetType type)
{
    switch (type) {
        case AssetType::ROOT:
            return GetIssueAssetBurnAmount();
        case AssetType::SUB:
            return GetIssueSubAssetBurnAmount();
        case AssetType::MSGCHANNEL:
            return GetIssueMsgChannelAssetBurnAmount();
        case AssetType::OWNER:
            return 0;
        case AssetType::UNIQUE:
            return GetIssueUniqueAssetBurnAmount();
        case AssetType::DEPIN:
            return GetIssueUniqueAssetBurnAmount();  // DEPIN assets use same burn as unique assets
        case AssetType::VOTE:
            return 0;
        case AssetType::REISSUE:
            return GetReissueAssetBurnAmount();
        case AssetType::QUALIFIER:
            return GetIssueQualifierAssetBurnAmount();
        case AssetType::SUB_QUALIFIER:
            return GetIssueSubQualifierAssetBurnAmount();
        case AssetType::RESTRICTED:
            return GetIssueRestrictedAssetBurnAmount();
        case AssetType::NULL_ADD_QUALIFIER:
            return GetAddNullQualifierTagBurnAmount();
        default:
            return 0;
    }
}

std::string GetBurnAddress(const int nType)
{
    return GetBurnAddress((AssetType(nType)));
}

std::string GetBurnAddress(const AssetType type)
{
    switch (type) {
        case AssetType::ROOT:
            return GetParams().IssueAssetBurnAddress();
        case AssetType::SUB:
            return GetParams().IssueSubAssetBurnAddress();
        case AssetType::MSGCHANNEL:
            return GetParams().IssueMsgChannelAssetBurnAddress();
        case AssetType::OWNER:
            return "";
        case AssetType::UNIQUE:
            return GetParams().IssueUniqueAssetBurnAddress();
        case AssetType::DEPIN:
            return GetParams().IssueUniqueAssetBurnAddress();  // DEPIN assets use same burn address as unique assets
        case AssetType::VOTE:
            return "";
        case AssetType::REISSUE:
            return GetParams().ReissueAssetBurnAddress();
        case AssetType::QUALIFIER:
            return GetParams().IssueQualifierAssetBurnAddress();
        case AssetType::SUB_QUALIFIER:
            return GetParams().IssueSubQualifierAssetBurnAddress();
        case AssetType::RESTRICTED:
            return GetParams().IssueRestrictedAssetBurnAddress();
        case AssetType::NULL_ADD_QUALIFIER:
            return GetParams().AddNullQualifierTagBurnAddress();
        default:
            return "";
    }
}

//! This will get the amount that an address for a certain asset contains from the database if they cache doesn't already have it
bool GetBestAssetAddressAmount(CAssetsCache& cache, const std::string& assetName, const std::string& address)
{
    if (fAssetIndex) {
        auto pair = make_pair(assetName, address);

        // If the caches map has the pair, return true because the map already contains the best dirty amount
        if (cache.mapAssetsAddressAmount.count(pair))
            return true;

        // If the caches map has the pair, return true because the map already contains the best dirty amount
        if (passets->mapAssetsAddressAmount.count(pair)) {
            cache.mapAssetsAddressAmount[pair] = passets->mapAssetsAddressAmount.at(pair);
            return true;
        }

        // If the database contains the assets address amount, insert it into the database and return true
        CAmount nDBAmount;
        if (passetsdb->ReadAssetAddressQuantity(pair.first, pair.second, nDBAmount)) {
            cache.mapAssetsAddressAmount.insert(make_pair(pair, nDBAmount));
            return true;
        }
    }

    // The amount wasn't found return false
    return false;
}

bool AddressHasAssetToken(CAssetsCache& cache, const std::string& assetName, const std::string& address)
{
    if (!GetBestAssetAddressAmount(cache, assetName, address)) {
        return false;
    }

    const auto pair = std::make_pair(assetName, address);
    return cache.mapAssetsAddressAmount.count(pair) && cache.mapAssetsAddressAmount.at(pair) > 0;
}

bool AddressHasDEPINOwnerToken(CAssetsCache& cache, const std::string& assetName, const std::string& address)
{
    return AddressHasAssetToken(cache, assetName + OWNER_TAG, address);
}

bool TxContainsAssetTransfer(const CTransaction& tx, const std::string& assetName)
{
    for (const auto& txout : tx.vout) {
        CAssetTransfer transfer;
        std::string address;
        if (TransferAssetFromScript(txout.scriptPubKey, transfer, address) && transfer.strName == assetName) {
            return true;
        }
    }

    return false;
}

bool TxContainsAssetTransferToAddress(const CTransaction& tx, const std::string& assetName, const std::string& address)
{
    for (const auto& txout : tx.vout) {
        CAssetTransfer transfer;
        std::string transferAddress;
        if (TransferAssetFromScript(txout.scriptPubKey, transfer, transferAddress) && transfer.strName == assetName && transferAddress == address) {
            return true;
        }
    }

    return false;
}

bool IsScriptHashDestination(const CTxDestination& destination)
{
    return boost::get<CScriptID>(&destination) != nullptr;
}

std::string ScriptHashAssetError(const std::string& address)
{
    return "Script-hash addresses cannot hold assets, nor be tagged or restricted: " + address;
}

bool TxContainsDEPINOwnerTokenTransfer(const CTransaction& tx, const std::string& assetName)
{
    return TxContainsAssetTransfer(tx, assetName + OWNER_TAG);
}

bool TxSpendsDEPINOwnerTokenFromAddress(const CTransaction& tx, const CCoinsViewCache& inputs,
                                        const std::string& assetName, const std::string& address)
{
    const std::string ownerTokenName = assetName + OWNER_TAG;

    for (const auto& txin : tx.vin) {
        const Coin& coin = inputs.AccessCoin(txin.prevout);
        if (coin.IsSpent())
            continue;

        int inputType = 0;
        bool fInputIsOwner = false;
        const CStrictAuthScriptContext inputContext(coin.StrictAssetContext());
        if (!coin.out.scriptPubKey.IsAssetScript(inputType, fInputIsOwner))
            continue;

        // The owner token as it comes out of issuance.
        if (inputType == TX_NEW_ASSET && fInputIsOwner) {
            std::string inputOwnerName;
            std::string inputOwnerAddress;
            if (OwnerAssetFromScript(coin.out.scriptPubKey, inputOwnerName, inputOwnerAddress) &&
                inputOwnerName == ownerTokenName && inputOwnerAddress == address) {
                return true;
            }
        }

        // The owner token as it comes out of any later transfer. Both shapes
        // have to be covered: missing this one would let the check be bypassed
        // by simply having moved the token once.
        CAssetTransfer inputTransfer;
        std::string inputAddress;
        if (TransferAssetFromScript(coin.out.scriptPubKey, inputTransfer, inputAddress) &&
            inputTransfer.strName == ownerTokenName && inputAddress == address) {
            return true;
        }
    }

    return false;
}

namespace {

// Cheap pre-filter: the regex-backed IsAssetNameADEPIN only runs on names
// that can be DEPIN at all.
inline bool MaybeDepinName(const std::string& name)
{
    return !name.empty() && name.front() == DEPIN_CHAR;
}

// "&X!" -> "&X" when `name` is the owner token of a DEPIN asset; empty otherwise.
std::string DepinBaseOfOwnerToken(const std::string& name)
{
    if (!MaybeDepinName(name) || !IsAssetNameAnOwner(name))
        return "";
    const std::string base = name.substr(0, name.size() - 1);
    return IsAssetNameADEPIN(base) ? base : "";
}

} // namespace

void BuildDepinTxContext(const CTransaction& tx, const CCoinsViewCache& inputs, CAssetsCache* assetCache,
                         std::map<std::string, DepinTxContext>& mapDepin)
{
    // --- Outputs: transfers of &X, transfers of &X!, per-address null data of &X
    for (const auto& txout : tx.vout) {
        if (txout.scriptPubKey.IsNullAssetTxDataScript()) {
            CNullAssetTxData nullData;
            std::string nullAddress;
            if (AssetNullDataFromScript(txout.scriptPubKey, nullData, nullAddress) &&
                MaybeDepinName(nullData.asset_name) && IsAssetNameADEPIN(nullData.asset_name)) {
                mapDepin[nullData.asset_name].hasNullData = true;
            }
            continue;
        }

        int nType = 0;
        bool fIsOwner = false;
        if (!txout.scriptPubKey.IsAssetScript(nType, fIsOwner))
            continue;
        if (nType != TX_TRANSFER_ASSET)
            continue;

        CAssetTransfer transfer;
        std::string address;
        if (!TransferAssetFromScript(txout.scriptPubKey, transfer, address))
            continue;
        if (!MaybeDepinName(transfer.strName))
            continue;

        const std::string ownerBase = DepinBaseOfOwnerToken(transfer.strName);
        if (!ownerBase.empty()) {
            mapDepin[ownerBase].transfersOwnerToken = true;
        } else if (IsAssetNameADEPIN(transfer.strName)) {
            mapDepin[transfer.strName].transfersAsset = true;
        }
    }

    // --- Inputs: &X and &X! in either shape (issuance output or transfer output)
    for (const auto& txin : tx.vin) {
        const Coin& coin = inputs.AccessCoin(txin.prevout);
        if (coin.IsSpent())
            continue;

        int nType = 0;
        bool fIsOwner = false;
        const CStrictAuthScriptContext inputContext(coin.StrictAssetContext());
        if (!coin.out.scriptPubKey.IsAssetScript(nType, fIsOwner))
            continue;

        CAssetOutputEntry entry;
        if (!GetAssetData(coin.out.scriptPubKey, entry))
            continue;
        if (!MaybeDepinName(entry.assetName))
            continue;

        const std::string ownerBase = DepinBaseOfOwnerToken(entry.assetName);
        if (!ownerBase.empty()) {
            mapDepin[ownerBase].spendsOwnerToken = true;
        } else if (IsAssetNameADEPIN(entry.assetName)) {
            mapDepin[entry.assetName].spendsAsset = true;
        }
    }

    // --- State snapshot at the connected tip, one read per asset
    if (assetCache) {
        for (auto& item : mapDepin) {
            item.second.state = assetCache->GetDepinTransferState(item.first, true);
        }
    }
}

void GetDepinStateOperations(const CTransaction& tx, std::set<std::string>& setAssets)
{
    for (const auto& txout : tx.vout) {
        if (!txout.scriptPubKey.IsNullGlobalRestrictionAssetTxDataScript())
            continue;
        CNullAssetTxData data;
        if (!GlobalAssetNullDataFromScript(txout.scriptPubKey, data))
            continue;
        if (MaybeDepinName(data.asset_name) && IsAssetNameADEPIN(data.asset_name))
            setAssets.insert(data.asset_name);
    }
}

void GetDepinOwnerAddressOperations(const CTransaction& tx, std::set<std::pair<std::string, std::string>>& setOps)
{
    for (const auto& txout : tx.vout) {
        if (!txout.scriptPubKey.IsNullAssetTxDataScript())
            continue;
        CNullAssetTxData data;
        std::string address;
        if (!AssetNullDataFromScript(txout.scriptPubKey, data, address))
            continue;
        // Same test ContextualCheckNullAssetTxOut uses to tell an owner
        // operation from a self-revocation
        if (MaybeDepinName(data.asset_name) && IsAssetNameADEPIN(data.asset_name) &&
            TxContainsDEPINOwnerTokenTransfer(tx, data.asset_name))
            setOps.insert(std::make_pair(data.asset_name, address));
    }
}

// Regression instrumentation, not API: counts evaluations so the tests can
// pin "once per (transaction, asset)" -- the memo in CheckTxAssets is what
// keeps a split self-revocation from turning quadratic, and the answer stays
// correct without it, so only this counter can see the regression. The cost in
// production is one relaxed atomic increment on a rare code path; accepted
// explicitly, because this file is compiled once into the server library and a
// test-only macro would strip it from the test binary too. Deliberately NOT
// declared in assets.h: the test declares the extern itself, so this never
// becomes part of the assets interface.
std::atomic<uint64_t> gDepinSelfRevocationEvaluations{0};

bool IsDepinSelfRevocationTransaction(const CTransaction& tx, const CCoinsViewCache& inputs,
                                      const std::string& assetName, std::string& strError)
{
    gDepinSelfRevocationEvaluations.fetch_add(1, std::memory_order_relaxed);

    const std::string ownerTokenName = assetName + OWNER_TAG;

    // --- Output side: one fresh pass over the WHOLE vout, deliberately not the
    // caller's loop position. The soulbound rule runs inside a per-output loop,
    // and the self-revocation null data usually sits AFTER the transfer in vout
    // order (the wallet appends null datas last); deciding from a partial view
    // would make the verdict depend on output ordering.
    std::string revokeAddress;
    unsigned int nNullData = 0;
    std::set<std::string> transferOutAddresses;

    for (const auto& txout : tx.vout) {
        if (txout.scriptPubKey.IsNullAssetTxDataScript()) {
            CNullAssetTxData nullData;
            std::string nullAddress;
            if (!AssetNullDataFromScript(txout.scriptPubKey, nullData, nullAddress)) {
                strError = "self-revoke: unreadable null asset data";
                return false;
            }
            if (nullData.asset_name != assetName)
                continue;

            // Exactly one action for this asset, and it must be a revocation
            // (flag 1). Counting instead of taking the first is what rejects a
            // second, conflicting null data for another address.
            nNullData++;
            if (nullData.flag != 1) {
                strError = "self-revoke: null data flag is not a self-revocation";
                return false;
            }
            revokeAddress = nullAddress;
            continue;
        }

        int nType = 0;
        bool fIsOwner = false;
        if (!txout.scriptPubKey.IsAssetScript(nType, fIsOwner))
            continue;

        CAssetOutputEntry outEntry;
        if (!GetAssetData(txout.scriptPubKey, outEntry)) {
            // Fail closed: an asset output that cannot be read might be this
            // asset. "All outputs at one address" cannot be asserted over a set
            // that was not read in full.
            strError = "self-revoke: unreadable asset output";
            return false;
        }

        if (outEntry.assetName == ownerTokenName) {
            // Any owner-token output reclassifies the action as the owner's;
            // the exception is only for the ownerless form.
            strError = "self-revoke: transaction moves the owner token";
            return false;
        }
        if (outEntry.assetName != assetName)
            continue;

        if (outEntry.type != TX_TRANSFER_ASSET) {
            // Issuing or reissuing the asset in the same transaction is not a
            // self-relocation, whatever else the transaction carries.
            strError = "self-revoke: transaction issues or reissues the asset";
            return false;
        }

        const std::string outAddress = EncodeDestination(outEntry.destination);
        if (outAddress.empty()) {
            strError = "self-revoke: asset output with unextractable destination";
            return false;
        }
        transferOutAddresses.insert(outAddress);
    }

    if (nNullData != 1) {
        strError = "self-revoke: expected exactly one self-revocation null data for the asset";
        return false;
    }
    if (transferOutAddresses.size() != 1 || *transferOutAddresses.begin() != revokeAddress) {
        strError = "self-revoke: every asset output must pay the revoked address";
        return false;
    }

    // --- Input side: every input of the asset must come from the revoked
    // address. Spending those UTXOs is the whole proof -- it demonstrates key
    // control of the address AND tenure of the token in one act, with no
    // address->asset index involved. The amounts need no checking here: the
    // inputs/outputs balance rule already rejects any mismatch for every asset.
    bool fSpendsAssetFromRevokedAddress = false;
    for (const auto& txin : tx.vin) {
        const Coin& coin = inputs.AccessCoin(txin.prevout);
        if (coin.IsSpent())
            continue;
        const CStrictAuthScriptContext inputContext(coin.StrictAssetContext());
        if (!coin.out.scriptPubKey.IsAssetScript())
            continue;

        CAssetOutputEntry inEntry;
        if (!GetAssetData(coin.out.scriptPubKey, inEntry)) {
            strError = "self-revoke: unreadable asset input";
            return false;
        }

        if (inEntry.assetName == ownerTokenName) {
            strError = "self-revoke: transaction spends the owner token";
            return false;
        }
        if (inEntry.assetName != assetName)
            continue;

        // Both shapes count: the issuance output the owner distributed to this
        // address (the common case -- a soulbound token has usually never
        // moved) and a transfer output if it ever did move.
        if (EncodeDestination(inEntry.destination) != revokeAddress) {
            strError = "self-revoke: asset input from a different address";
            return false;
        }
        fSpendsAssetFromRevokedAddress = true;
    }

    if (!fSpendsAssetFromRevokedAddress) {
        strError = "self-revoke: transaction does not spend the asset from the revoked address";
        return false;
    }

    strError.clear();
    return true;
}


#ifdef ENABLE_WALLET
//! sets _balances_ with the total quantity of each owned asset
bool GetAllMyAssetBalances(std::map<std::string, std::vector<COutput> >& outputs, std::map<std::string, CAmount>& amounts, const int confirmations, const std::string& prefix) {

    // Return false if no wallet was found to compute asset balances
    if (!vpwallets.size())
        return false;

    // Keep depths and transaction pointers stable until all outputs have been decoded.
    LOCK2(cs_main, vpwallets[0]->cs_wallet);
    // Get the map of assetnames to outputs
    vpwallets[0]->AvailableAssets(outputs, true, nullptr, 1, MAX_MONEY, MAX_MONEY, 0, confirmations);

    // Loop through all pairs of Asset Name -> vector<COutput>
    for (const auto& pair : outputs) {
        if (prefix.empty() || pair.first.find(prefix) == 0) { // Check for prefix
            CAmount balance = 0;
            for (auto txout : pair.second) { // Compute balance of asset by summing all Available Outputs
                const CStrictAuthScriptContext outputContext(txout.tx->StrictAssetContext());
                CAssetOutputEntry data;
                if (GetAssetData(txout.tx->tx->vout[txout.i].scriptPubKey, data))
                    balance += data.nAmount;
            }
            amounts.insert(std::make_pair(pair.first, balance));
        }
    }

    return true;
}

bool GetMyAssetBalance(const std::string& name, CAmount& balance, const int& confirmations) {

    // Return false if no wallet was found to compute asset balances
    if (!vpwallets.size())
        return false;

    // Keep depths and transaction pointers stable until all outputs have been decoded.
    LOCK2(cs_main, vpwallets[0]->cs_wallet);
    // Get the map of assetnames to outputs
    std::map<std::string, std::vector<COutput> > outputs;
    vpwallets[0]->AvailableAssets(outputs, true, nullptr, 1, MAX_MONEY, MAX_MONEY, 0, confirmations);

    // Loop through all pairs of Asset Name -> vector<COutput>
    if (outputs.count(name)) {
        auto& ref = outputs.at(name);
        for (const auto& txout : ref) {
            const CStrictAuthScriptContext outputContext(txout.tx->StrictAssetContext());
            CAssetOutputEntry data;
            if (GetAssetData(txout.tx->tx->vout[txout.i].scriptPubKey, data)) {
                balance += data.nAmount;
            }
        }
    }

    return true;
}
#endif

// Parse user input only. Assets store a SHA2-256 multihash (implicit DAG-PB)
// or a txid. Never discard a codec or path that would change the target.
std::string DecodeAssetData(std::string encoded)
{
    if (encoded.size() == 64 && IsHex(encoded)) {
        const auto vec = ParseHex(encoded);
        return std::string(vec.begin(), vec.end());
    }

    if (encoded.compare(0, 7, "ipfs://") == 0)
        encoded.erase(0, 7);

    std::string hash;
    if (encoded.size() == 46 && encoded.compare(0, 2, "Qm") == 0) {
        hash = DecodeIPFS(encoded);
        if (hash.empty() || EncodeIPFS(hash) != encoded)
            return {};
    } else if (encoded.size() == 59 && encoded[0] == 'b') {
        // CIDv1 in canonical unpadded lowercase base32, version 1, DAG-PB (0x70).
        const std::string padded = encoded.substr(1) + "======";
        const std::string cid = DecodeBase32(padded);
        if (cid.size() != 36 || cid[0] != 1 || cid[1] != 0x70 || EncodeBase32(cid) != padded)
            return {};
        hash = cid.substr(2);
    } else {
        return {};
    }

    if (hash.size() != 34 || hash[0] != IPFS_SHA2_256 || hash[1] != IPFS_SHA2_256_LEN)
        return {};
    return hash;
}

#ifdef ENABLE_WALLET
// Not static: the RPC and GUI pre-checks need it. It answers "where does the
// owner token live?" from the wallet's own outputs (AvailableAssets), so unlike
// AddressHasDEPINOwnerToken it does not depend on -assetindex. It only sees what
// this wallet controls, which makes it fit for an early warning and unfit as a
// rule -- consensus stays the authority.
bool GetWalletOwnerTokenAddress(CWallet* pwallet, const std::string& ownerTokenName, std::string& ownerAddress)
{
    ownerAddress.clear();

    if (!pwallet) {
        return false;
    }

    std::map<std::string, std::vector<COutput>> mapAssetCoins;
    pwallet->AvailableAssets(mapAssetCoins, true, nullptr, 1, MAX_MONEY, MAX_MONEY, 0, 0);

    const auto it = mapAssetCoins.find(ownerTokenName);
    if (it == mapAssetCoins.end()) {
        return false;
    }

    for (const auto& output : it->second) {
        if (!output.tx || !output.tx->tx || output.i >= output.tx->tx->vout.size()) {
            continue;
        }

        const CScript& script = output.tx->tx->vout[output.i].scriptPubKey;
        std::string parsedOwnerName;
        if (OwnerAssetFromScript(script, parsedOwnerName, ownerAddress) && parsedOwnerName == ownerTokenName) {
            return true;
        }

        CAssetTransfer transfer;
        if (TransferAssetFromScript(script, transfer, ownerAddress) && transfer.strName == ownerTokenName) {
            return true;
        }
    }

    ownerAddress.clear();
    return false;
}

// Same idea as GetWalletOwnerTokenAddress, for the asset itself. Replaces the
// GetBestAssetAddressAmount() loops that used to do this: those go through
// -assetindex, so on a default node they found nothing and the wallet reported
// not holding a token it was in fact holding.
bool GetWalletAssetHolderAddress(CWallet* pwallet, const std::string& assetName,
                                 std::string& holderAddress, bool& fFoundOwnerControlledHolding)
{
    holderAddress.clear();
    fFoundOwnerControlledHolding = false;

    if (!pwallet) {
        return false;
    }

    std::map<std::string, std::vector<COutput>> mapAssetCoins;
    pwallet->AvailableAssets(mapAssetCoins, true, nullptr, 1, MAX_MONEY, MAX_MONEY, 0, 0);

    const auto it = mapAssetCoins.find(assetName);
    if (it == mapAssetCoins.end()) {
        return false;
    }

    // Where this wallet keeps the owner token, if it has it at all. Used only to
    // skip that address: it is the one that cannot self-revoke.
    std::string ownerAddress;
    const bool fHasOwnerToken = GetWalletOwnerTokenAddress(pwallet, assetName + OWNER_TAG, ownerAddress);

    for (const auto& output : it->second) {
        if (!output.tx || !output.tx->tx || output.i >= output.tx->tx->vout.size()) {
            continue;
        }

        const CScript& script = output.tx->tx->vout[output.i].scriptPubKey;

        CAssetTransfer transfer;
        std::string address;
        if (!TransferAssetFromScript(script, transfer, address) || transfer.strName != assetName) {
            CNewAsset issued;
            if (!AssetFromScript(script, issued, address) || issued.strName != assetName) {
                continue;
            }
        }

        if (fHasOwnerToken && address == ownerAddress) {
            fFoundOwnerControlledHolding = true;
            continue;
        }

        holderAddress = address;
        return true;
    }

    return false;
}

// One concrete UTXO of `assetName`, for the self-revocation self-transfer.
//
// A specific outpoint with its exact amount, not the address's aggregate
// balance: asking for the aggregate lets coin selection top the amount up with
// UTXOs from OTHER addresses, which breaks the consensus pattern ("every input
// of the asset at the revoked address") intermittently -- it depends on what
// UTXOs the wallet happens to hold when the call is made. One outpoint,
// re-transferred for exactly its amount, can never recruit extra inputs.
//
// Skips addresses that also hold the owner token, same as
// GetWalletAssetHolderAddress: consensus permits an owner self-revocation, but
// recovering from it takes two transactions (move &X! away, then unfreeze), so
// the wallet does not auto-pick that address.
bool GetWalletAssetHolderOutpoint(CWallet* pwallet, const std::string& assetName,
                                  std::string& holderAddress, COutPoint& outpointRet,
                                  CAmount& amountRet, bool& fFoundOwnerControlledHolding)
{
    holderAddress.clear();
    outpointRet.SetNull();
    amountRet = 0;
    fFoundOwnerControlledHolding = false;

    if (!pwallet) {
        return false;
    }

    std::map<std::string, std::vector<COutput>> mapAssetCoins;
    pwallet->AvailableAssets(mapAssetCoins, true, nullptr, 1, MAX_MONEY, MAX_MONEY, 0, 0);

    const auto it = mapAssetCoins.find(assetName);
    if (it == mapAssetCoins.end()) {
        return false;
    }

    std::string ownerAddress;
    const bool fHasOwnerToken = GetWalletOwnerTokenAddress(pwallet, assetName + OWNER_TAG, ownerAddress);

    for (const auto& output : it->second) {
        if (!output.tx || !output.tx->tx || output.i >= output.tx->tx->vout.size()) {
            continue;
        }

        const CScript& script = output.tx->tx->vout[output.i].scriptPubKey;
        CAssetOutputEntry entry;
        if (!GetAssetData(script, entry) || entry.assetName != assetName) {
            continue;
        }
        if (entry.nAmount <= 0) {
            continue;
        }

        const std::string address = EncodeDestination(entry.destination);
        if (address.empty()) {
            continue;
        }
        if (fHasOwnerToken && address == ownerAddress) {
            fFoundOwnerControlledHolding = true;
            continue;
        }

        holderAddress = address;
        outpointRet = COutPoint(output.tx->GetHash(), output.i);
        amountRet = entry.nAmount;
        return true;
    }

    return false;
}

bool CreateAssetTransaction(CWallet* pwallet, CCoinControl& coinControl, const CNewAsset& asset, const std::string& address, std::pair<int, std::string>& error, CWalletTx& wtxNew, CReserveKey& reservekey, CAmount& nFeeRequired, std::string* verifier_string)
{
    std::vector<CNewAsset> assets;
    assets.push_back(asset);
    return CreateAssetTransaction(pwallet, coinControl, assets, address, error, wtxNew, reservekey, nFeeRequired, verifier_string);
}

// For the builders below: refuse a script-hash address wherever an asset
// output or null asset data would be built for it.
static bool RefuseScriptHashForAssets(const std::string& address, std::pair<int, std::string>& error)
{
    if (!IsScriptHashDestination(DecodeDestination(address)))
        return false;
    error = std::make_pair(RPC_INVALID_ADDRESS_OR_KEY, ScriptHashAssetError(address));
    return true;
}

bool CreateAssetTransaction(CWallet* pwallet, CCoinControl& coinControl, const std::vector<CNewAsset> assets, const std::string& address, std::pair<int, std::string>& error, CWalletTx& wtxNew, CReserveKey& reservekey, CAmount& nFeeRequired, std::string* verifier_string)
{
    if (RefuseScriptHashForAssets(address, error))
        return false;

    std::string change_address = EncodeDestination(coinControl.destChange);

    auto currentActiveAssetCache = GetCurrentAssetCache();
    // Validate the assets data
    std::string strError;
    for (auto asset : assets) {
        if (!ContextualCheckNewAsset(currentActiveAssetCache, asset, strError)) {
            error = std::make_pair(RPC_INVALID_PARAMETER, strError);
            return false;
        }
    }

    if (!change_address.empty()) {
        CTxDestination destination = DecodeDestination(change_address);
        if (!IsValidDestination(destination)) {
            error = std::make_pair(RPC_INVALID_ADDRESS_OR_KEY, std::string("Invalid Neurai address: ") + change_address);
            return false;
        }
    } else {
        // no coin control: send change to newly generated address
        CTxDestination change_dest;
        std::string strFailReason;
        if (!pwallet->CreateNewChangeAddress(reservekey, change_dest, strFailReason)) {
            error = std::make_pair(RPC_WALLET_KEYPOOL_RAN_OUT, strFailReason);
            return false;
        }

        change_address = EncodeDestination(change_dest);
        coinControl.destChange = DecodeDestination(change_address);
    }

    AssetType assetType;
    std::string parentName;
    for (auto asset : assets) {
        if (!IsAssetNameValid(asset.strName, assetType)) {
            error = std::make_pair(RPC_INVALID_PARAMETER, "Asset name not valid");
            return false;
        }
        if (assets.size() > 1 && assetType != AssetType::UNIQUE) {
            error = std::make_pair(RPC_INVALID_PARAMETER, "Only unique assets can be issued in bulk.");
            return false;
        }
        std::string parent = GetParentName(asset.strName);
        if (parentName.empty())
            parentName = parent;
        if (parentName != parent) {
            error = std::make_pair(RPC_INVALID_PARAMETER, "All assets must have the same parent.");
            return false;
        }
    }

    // Sub-DEPIN ("&TOKEN/SUB") needs the parent owner token like any other sub-asset,
    // but it is AssetType::DEPIN rather than AssetType::SUB. Bulk issuance is limited
    // to UNIQUE above, so a DEPIN issuance always carries exactly one asset here.
    const bool fIsSubDepin = assets.size() == 1 && IsAssetNameASubDEPIN(assets.front().strName);

    // Assign the correct burn amount and the correct burn address depending on the type of asset issuance that is happening
    CAmount burnAmount = GetBurnAmount(assetType) * assets.size();
    CScript scriptPubKey = GetScriptForDestination(DecodeDestination(GetBurnAddress(assetType)));

    CAmount curBalance = pwallet->GetBalance();

    // Check to make sure the wallet has the XNA required by the burnAmount
    if (curBalance < burnAmount) {
        error = std::make_pair(RPC_WALLET_INSUFFICIENT_FUNDS, "Insufficient funds");
        return false;
    }

    if (pwallet->GetBroadcastTransactions() && !g_connman) {
        error = std::make_pair(RPC_CLIENT_P2P_DISABLED, "Error: Peer-to-peer functionality missing or disabled");
        return false;
    }

    LOCK2(cs_main, pwallet->cs_wallet);

    // Create and send the transaction
    std::string strTxError;
    std::vector<CRecipient> vecSend;
    int nChangePosRet = -1;
    bool fSubtractFeeFromAmount = false;

    CRecipient recipient = {scriptPubKey, burnAmount, fSubtractFeeFromAmount};
    vecSend.push_back(recipient);

    // NIP-040: one marker for every asset output this transaction constructs.
    const AssetMarker assetMarker = MarkerForNextBlockOutput();

    // If the asset is a subasset or unique asset. We need to send the ownertoken change back to ourselfs
    if (assetType == AssetType::SUB || assetType == AssetType::UNIQUE || assetType == AssetType::MSGCHANNEL || fIsSubDepin) {
        // The change address also receives the owner token
        if (RefuseScriptHashForAssets(change_address, error))
            return false;
        // Get the script for the destination address for the assets
        CScript scriptTransferOwnerAsset = GetScriptForDestination(DecodeDestination(change_address));

        CAssetTransfer assetTransfer(parentName + OWNER_TAG, OWNER_ASSET_AMOUNT);
        assetTransfer.ConstructTransaction(scriptTransferOwnerAsset, assetMarker);
        CRecipient rec = {scriptTransferOwnerAsset, 0, fSubtractFeeFromAmount};
        vecSend.push_back(rec);
    }

    // If the asset is a sub qualifier. We need to send the token parent change back to ourselfs
    if (assetType == AssetType::SUB_QUALIFIER) {
        // The change address also receives the parent qualifier
        if (RefuseScriptHashForAssets(change_address, error))
            return false;
        // Get the script for the destination address for the assets
        CScript scriptTransferQualifierAsset = GetScriptForDestination(DecodeDestination(change_address));

        CAssetTransfer assetTransfer(parentName, OWNER_ASSET_AMOUNT);
        assetTransfer.ConstructTransaction(scriptTransferQualifierAsset, assetMarker);
        CRecipient rec = {scriptTransferQualifierAsset, 0, fSubtractFeeFromAmount};
        vecSend.push_back(rec);
    }

    // Get the owner outpoints if this is a subasset or unique asset
    if (assetType == AssetType::SUB || assetType == AssetType::UNIQUE || assetType == AssetType::MSGCHANNEL || fIsSubDepin) {
        // Verify that this wallet is the owner for the asset, and get the owner asset outpoint
        for (auto asset : assets) {
            if (!VerifyWalletHasAsset(pwallet, parentName + OWNER_TAG, error)) {
                return false;
            }
        }
    }

    // Get the owner outpoints if this is a sub_qualifier asset
    if (assetType == AssetType::SUB_QUALIFIER) {
        // Verify that this wallet is the owner for the asset, and get the owner asset outpoint
        for (auto asset : assets) {
            if (!VerifyWalletHasAsset(pwallet, parentName, error)) {
                return false;
            }
        }
    }

    if (assetType == AssetType::RESTRICTED) {
        // Restricted assets require the ROOT! token to be sent with the issuance,
        // and the change address receives it back
        if (RefuseScriptHashForAssets(change_address, error))
            return false;
        CScript scriptTransferOwnerAsset = GetScriptForDestination(DecodeDestination(change_address));

        // Create a transaction that sends the ROOT owner token (e.g. $TOKEN requires TOKEN!)
        std::string strStripped = parentName.substr(1, parentName.size() - 1);

        // Verify that this wallet is the owner for the asset, and get the owner asset outpoint
        if (!VerifyWalletHasAsset(pwallet, strStripped + OWNER_TAG, error)) {
            return false;
        }

        CAssetTransfer assetTransfer(strStripped + OWNER_TAG, OWNER_ASSET_AMOUNT);
        assetTransfer.ConstructTransaction(scriptTransferOwnerAsset, assetMarker);

        CRecipient ownerRec = {scriptTransferOwnerAsset, 0, fSubtractFeeFromAmount};
        vecSend.push_back(ownerRec);

        // Every restricted asset issuance must have a verifier string
        if (!verifier_string) {
            error = std::make_pair(RPC_INVALID_PARAMETER, "Error: Verifier string not found");
            return false;
        }

        // Create the asset null data transaction that will get added to the issue transaction
        CScript verifierScript;
        CNullAssetTxVerifierString verifier(*verifier_string);
        verifier.ConstructTransaction(verifierScript);

        CRecipient rec = {verifierScript, 0, false};
        vecSend.push_back(rec);
    }

    if (!pwallet->CreateTransactionWithAssets(vecSend, wtxNew, reservekey, nFeeRequired, nChangePosRet, strTxError, coinControl, assets, DecodeDestination(address), assetType, assetMarker)) {
        if (!fSubtractFeeFromAmount && burnAmount + nFeeRequired > curBalance)
            strTxError = strprintf("Error: This transaction requires a transaction fee of at least %s", FormatMoney(nFeeRequired));
        error = std::make_pair(RPC_WALLET_ERROR, strTxError);
        return false;
    }
    return true;
}

bool CreateReissueAssetTransaction(CWallet* pwallet, CCoinControl& coinControl, const CReissueAsset& reissueAsset, const std::string& address, std::pair<int, std::string>& error, CWalletTx& wtxNew, CReserveKey& reservekey, CAmount& nFeeRequired, std::string* verifier_string)
{
    // Create transaction variables
    std::string strTxError;
    std::vector<CRecipient> vecSend;
    int nChangePosRet = -1;
    bool fSubtractFeeFromAmount = false;

    // Create asset variables
    std::string asset_name = reissueAsset.strName;
    std::string change_address = EncodeDestination(coinControl.destChange);
    std::string owner_change_address = change_address;

    // Get the asset type
    AssetType asset_type = AssetType::INVALID;
    IsAssetNameValid(asset_name, asset_type);

    // Check that validitity of the address
    if (!IsValidDestinationString(address)) {
        error = std::make_pair(RPC_INVALID_ADDRESS_OR_KEY, std::string("Invalid Neurai address: ") + address);
        return false;
    }
    if (RefuseScriptHashForAssets(address, error))
        return false;

    // Validate the optional wallet change address
    if (!change_address.empty()) {
        CTxDestination destination = DecodeDestination(change_address);
        if (!IsValidDestination(destination)) {
            error = std::make_pair(RPC_INVALID_ADDRESS_OR_KEY, std::string("Invalid Neurai address: ") + change_address);
            return false;
        }
    } else if (asset_type != AssetType::DEPIN) {
        CTxDestination change_dest;
        std::string strFailReason;
        if (!pwallet->CreateNewChangeAddress(reservekey, change_dest, strFailReason)) {
            error = std::make_pair(RPC_WALLET_KEYPOOL_RAN_OUT, strFailReason);
            return false;
        }

        change_address = EncodeDestination(change_dest);
        coinControl.destChange = DecodeDestination(change_address);
    }

    // Check the assets name
    if (!IsAssetNameValid(asset_name)) {
        error = std::make_pair(RPC_INVALID_PARAMS, std::string("Invalid asset name: ") + asset_name);
        return false;
    }

    if (asset_type == AssetType::DEPIN) {
        owner_change_address = address;
    } else {
        owner_change_address = change_address;
    }

    // Check to make sure this isn't an owner token
    if (IsAssetNameAnOwner(asset_name)) {
        error = std::make_pair(RPC_INVALID_PARAMS, std::string("Owner Assets are not able to be reissued"));
        return false;
    }

    // passets and passetsCache need to be initialized
    auto currentActiveAssetCache = GetCurrentAssetCache();
    if (!currentActiveAssetCache) {
        error = std::make_pair(RPC_DATABASE_ERROR, std::string("passets isn't initialized"));
        return false;
    }

    // Fail if the asset cache isn't initialized
    if (!passetsCache) {
        error = std::make_pair(RPC_DATABASE_ERROR,
                               std::string("passetsCache isn't initialized"));
        return false;
    }

    // Check to make sure that the reissue asset data is valid
    std::string strError;
    if (!ContextualCheckReissueAsset(currentActiveAssetCache, reissueAsset, strError)) {
        error = std::make_pair(RPC_VERIFY_ERROR,
                               std::string("Failed to create reissue asset object. Error: ") + strError);
        return false;
    }

    // strip of the first character of the asset name, this is used for restricted assets only
    std::string stripped_asset_name = asset_name.substr(1, asset_name.size() - 1);

    // If we are reissuing a restricted asset, check to see if we have the root owner token $TOKEN check for TOKEN!
    if (asset_type == AssetType::RESTRICTED) {
        // Verify that this wallet is the owner for the asset, and get the owner asset outpoint
        if (!VerifyWalletHasAsset(pwallet, stripped_asset_name + OWNER_TAG, error)) {
            return false;
        }
    } else {
        // Verify that this wallet is the owner for the asset, and get the owner asset outpoint
        if (!VerifyWalletHasAsset(pwallet, asset_name + OWNER_TAG, error)) {
            return false;
        }
    }

    // Check the wallet balance
    CAmount curBalance = pwallet->GetBalance();

    // Get the current burn amount for issuing an asset
    CAmount burnAmount = GetReissueAssetBurnAmount();

    // Check to make sure the wallet has the XNA required by the burnAmount
    if (curBalance < burnAmount) {
        error = std::make_pair(RPC_WALLET_INSUFFICIENT_FUNDS, "Insufficient funds");
        return false;
    }

    if (pwallet->GetBroadcastTransactions() && !g_connman) {
        error = std::make_pair(RPC_CLIENT_P2P_DISABLED, "Error: Peer-to-peer functionality missing or disabled");
        return false;
    }

    // The change address also receives the owner token
    if (RefuseScriptHashForAssets(owner_change_address, error))
        return false;

    // Get the script for the destination address for the assets
    CScript scriptTransferOwnerAsset = GetScriptForDestination(DecodeDestination(owner_change_address));

    // NIP-040: one marker for every asset output this transaction constructs.
    const AssetMarker assetMarker = MarkerForNextBlockOutput();

    if (asset_type == AssetType::RESTRICTED) {
        CAssetTransfer assetTransfer(stripped_asset_name + OWNER_TAG, OWNER_ASSET_AMOUNT);
        assetTransfer.ConstructTransaction(scriptTransferOwnerAsset, assetMarker);
    } else {
        CAssetTransfer assetTransfer(asset_name + OWNER_TAG, OWNER_ASSET_AMOUNT);
        assetTransfer.ConstructTransaction(scriptTransferOwnerAsset, assetMarker);
    }

    if (asset_type == AssetType::RESTRICTED) {
        // If we are changing the verifier string, check to make sure the new address meets the new verifier string rules
        if (verifier_string) {
            if (reissueAsset.nAmount > 0) {
                std::string strError = "";
                ErrorReport report;
                if (!ContextualCheckVerifierString(passets, *verifier_string, address, strError, &report)) {
                    error = std::make_pair(RPC_INVALID_PARAMETER, strError);
                    return false;
                }
            } else {
                // If we aren't adding any assets but we are changing the verifier string, Check to make sure the verifier string parses correctly
                std::string strError = "";
                if (!ContextualCheckVerifierString(passets, *verifier_string, "", strError)) {
                    error = std::make_pair(RPC_INVALID_PARAMETER, strError);
                    return false;
                }
            }
        } else {
            // If the user is reissuing more assets, and they aren't changing the verifier string, check it against the current verifier string
            if (reissueAsset.nAmount > 0) {
                CNullAssetTxVerifierString verifier;
                if (!passets->GetAssetVerifierStringIfExists(reissueAsset.strName, verifier)) {
                    error = std::make_pair(RPC_DATABASE_ERROR, "Failed to get the assets cache pointer");
                    return false;
                }

                std::string strError = "";
                if (!ContextualCheckVerifierString(passets, verifier.verifier_string, address, strError)) {
                    error = std::make_pair(RPC_INVALID_PARAMETER, strError);
                    return false;
                }
            }
        }

        // Every restricted asset issuance must have a verifier string
        if (verifier_string) {
            // Create the asset null data transaction that will get added to the issue transaction
            CScript verifierScript;
            CNullAssetTxVerifierString verifier(*verifier_string);
            verifier.ConstructTransaction(verifierScript);

            CRecipient rec = {verifierScript, 0, false};
            vecSend.push_back(rec);
        }
    }

    // Get the script for the burn address
    CScript scriptPubKeyBurn = GetScriptForDestination(DecodeDestination(GetParams().ReissueAssetBurnAddress()));

    // Create and send the transaction
    CRecipient recipient = {scriptPubKeyBurn, burnAmount, fSubtractFeeFromAmount};
    CRecipient recipient2 = {scriptTransferOwnerAsset, 0, fSubtractFeeFromAmount};
    vecSend.push_back(recipient);
    vecSend.push_back(recipient2);
    if (!pwallet->CreateTransactionWithReissueAsset(vecSend, wtxNew, reservekey, nFeeRequired, nChangePosRet, strTxError, coinControl, reissueAsset, DecodeDestination(address), assetMarker)) {
        if (!fSubtractFeeFromAmount && burnAmount + nFeeRequired > curBalance)
            strTxError = strprintf("Error: This transaction requires a transaction fee of at least %s", FormatMoney(nFeeRequired));
        error = std::make_pair(RPC_WALLET_ERROR, strTxError);
        return false;
    }
    return true;
}


// nullAssetTxData -> Use this for freeze/unfreeze an address or adding a qualifier to an address
// nullGlobalRestrictionData -> Use this to globally freeze/unfreeze a restricted asset.
bool CreateTransferAssetTransaction(CWallet* pwallet, const CCoinControl& coinControl, const std::vector< std::pair<CAssetTransfer, std::string> >vTransfers, const std::string& changeAddress, std::pair<int, std::string>& error, CWalletTx& wtxNew, CReserveKey& reservekey, CAmount& nFeeRequired, std::vector<std::pair<CNullAssetTxData, std::string> >* nullAssetTxData, std::vector<CNullAssetTxData>* nullGlobalRestrictionData)
{
    if (IsScriptHashDestination(coinControl.assetDestChange)) {
        error = std::make_pair(RPC_INVALID_ADDRESS_OR_KEY, ScriptHashAssetError(EncodeDestination(coinControl.assetDestChange)));
        return false;
    }

    // Initialize Values for transaction
    std::string strTxError;
    std::vector<CRecipient> vecSend;
    int nChangePosRet = -1;
    bool fSubtractFeeFromAmount = false;

    // Check for a balance before processing transfers
    CAmount curBalance = pwallet->GetBalance();
    if (curBalance == 0) {
        error = std::make_pair(RPC_WALLET_INSUFFICIENT_FUNDS, std::string("This wallet doesn't contain any XNA, transfering an asset requires a network fee"));
        return false;
    }

    // Check for peers and connections
    if (pwallet->GetBroadcastTransactions() && !g_connman) {
        error = std::make_pair(RPC_CLIENT_P2P_DISABLED, "Error: Peer-to-peer functionality missing or disabled");
        return false;
    }

    CCoinControl transferCoinControl = coinControl;
    std::vector<std::pair<CAssetTransfer, std::string>> transfers = vTransfers;
    std::set<std::string> depinOwnerTransfersAdded;

    for (const auto& transfer : vTransfers) {
        AssetType assetType = AssetType::INVALID;
        if (!IsAssetNameValid(transfer.first.strName, assetType) || assetType != AssetType::DEPIN) {
            continue;
        }

        const std::string ownerTokenName = transfer.first.strName + OWNER_TAG;
        if (depinOwnerTransfersAdded.count(ownerTokenName)) {
            continue;
        }

        // Self-revocation: a self-transfer accompanied by its own flag-1 null
        // data for the same asset and the same address must go out WITHOUT the
        // owner token. Attaching it would reclassify the action as an owner
        // freeze (classification is by owner-token presence), and requiring it
        // would break the ordinary holder, who does not have it. Consensus
        // validates the full pattern; this only stops the wallet from
        // sabotaging it.
        bool fIsSelfRevocation = false;
        if (nullAssetTxData) {
            for (const auto& nullPair : *nullAssetTxData) {
                if (nullPair.first.asset_name == transfer.first.strName &&
                    nullPair.first.flag == 1 &&
                    nullPair.second == transfer.second) {
                    fIsSelfRevocation = true;
                    break;
                }
            }
        }
        if (fIsSelfRevocation) {
            continue;
        }

        bool fOwnerTransferAlreadyPresent = false;
        for (const auto& existingTransfer : transfers) {
            if (existingTransfer.first.strName == ownerTokenName) {
                fOwnerTransferAlreadyPresent = true;
                break;
            }
        }

        if (fOwnerTransferAlreadyPresent) {
            depinOwnerTransfersAdded.insert(ownerTokenName);
            continue;
        }

        std::string ownerAddress;
        if (!GetWalletOwnerTokenAddress(pwallet, ownerTokenName, ownerAddress)) {
            // Holder transfer: while the asset is OPEN consensus accepts a
            // transfer of &X without the owner escort, so a wallet that does
            // not hold &X! can still move the asset. In any other state the
            // escort is mandatory and only the owner can move it.
            if (passets->GetDepinTransferState(transfer.first.strName, true) == DepinTransferState::OPEN) {
                continue;
            }
            error = std::make_pair(RPC_INVALID_REQUEST, strprintf("Wallet doesn't have owner token for DEPIN asset: %s", transfer.first.strName));
            return false;
        }

        // Address-filtered transfers select only the requested asset coins.
        // If we add an owner escort, select its input too, without allowing
        // unrelated asset inputs or changing the caller's source selection.
        if (transferCoinControl.HasAssetSelected() && !transferCoinControl.fAllowOtherInputs) {
            std::map<std::string, std::vector<COutput>> ownerCoins;
            pwallet->AvailableAssets(ownerCoins, true, nullptr, 1, MAX_MONEY, MAX_MONEY, 0, 0);
            bool selected = false;
            const auto it = ownerCoins.find(ownerTokenName);
            if (it != ownerCoins.end()) {
                for (const auto& output : it->second) {
                    if (!output.fSpendable || !output.tx || !output.tx->tx ||
                        output.i >= output.tx->tx->vout.size()) {
                        continue;
                    }
                    CTxDestination destination;
                    if (ExtractDestination(output.tx->tx->vout[output.i].scriptPubKey, destination) &&
                        EncodeDestination(destination) == ownerAddress) {
                        transferCoinControl.SelectAsset(COutPoint(output.tx->GetHash(), output.i));
                        selected = true;
                        break;
                    }
                }
            }
            if (!selected) {
                error = std::make_pair(RPC_WALLET_INSUFFICIENT_FUNDS,
                    strprintf("No spendable owner token for DEPIN asset: %s", transfer.first.strName));
                return false;
            }
        }

        transfers.emplace_back(std::make_pair(CAssetTransfer(ownerTokenName, OWNER_ASSET_AMOUNT), ownerAddress));
        depinOwnerTransfersAdded.insert(ownerTokenName);
    }

    // NIP-040: one marker for every asset output this transaction constructs.
    const AssetMarker assetMarker = MarkerForNextBlockOutput();

    // Loop through all transfers and create scriptpubkeys for them
    for (auto transfer : transfers) {
        std::string address = transfer.second;
        std::string asset_name = transfer.first.strName;
        std::string message = transfer.first.message;
        CAmount nAmount = transfer.first.nAmount;
        int64_t expireTime = transfer.first.nExpireTime;

        if (!IsValidDestinationString(address)) {
            error = std::make_pair(RPC_INVALID_ADDRESS_OR_KEY, std::string("Invalid Neurai address: ") + address);
            return false;
        }
        if (RefuseScriptHashForAssets(address, error))
            return false;
        auto currentActiveAssetCache = GetCurrentAssetCache();
        if (!currentActiveAssetCache) {
            error = std::make_pair(RPC_DATABASE_ERROR, std::string("passets isn't initialized"));
            return false;
        }

        if (!VerifyWalletHasAsset(pwallet, asset_name, error)) // Sets error if it fails
            return false;

        // If it is an ownership transfer, make a quick check to make sure the amount is 1
        if (IsAssetNameAnOwner(asset_name)) {
            if (nAmount != OWNER_ASSET_AMOUNT) {
                error = std::make_pair(RPC_INVALID_PARAMS, std::string(
                        _("When transferring an 'Ownership Asset' the amount must always be 1. Please try again with the amount of 1")));
                return false;
            }
        }

        // If the asset is a restricted asset, check the verifier script
        if (IsAssetNameAnRestricted(asset_name)) {
            LOCK(cs_main);
            std::string strError = "";

            // Check for global restriction
            if (passets->CheckForGlobalRestriction(transfer.first.strName, true)) {
                error = std::make_pair(RPC_INVALID_PARAMETER, _("Unable to transfer restricted asset, this restricted asset has been globally frozen"));
                return false;
            }

            if (!transfer.first.ContextualCheckAgainstVerifyString(passets, address, chainActive.Height() + 1, strError)) {
                error = std::make_pair(RPC_INVALID_PARAMETER, strError);
                return false;
            }

            if (!coinControl.assetDestChange.empty()) {
                std::string change_address = EncodeDestination(coinControl.assetDestChange);
                // If this is a transfer of a restricted asset, check the destination address against the verifier string
                CNullAssetTxVerifierString verifier;
                if (!passets->GetAssetVerifierStringIfExists(asset_name, verifier)) {
                    error = std::make_pair(RPC_DATABASE_ERROR, _("Unable to get restricted assets verifier string. Database out of sync. Reindex required"));
                    return false;
                }

                if (!ContextualCheckVerifierString(passets, verifier.verifier_string, change_address, strError)) {
                    error = std::make_pair(RPC_DATABASE_ERROR, std::string(_("Change address can not be sent to because it doesn't have the correct qualifier tags ") + strError));
                    return false;
                }
            }
        }

        // Get the script for the burn address
        CScript scriptPubKey = GetScriptForDestination(DecodeDestination(address));

        // Update the scriptPubKey with the transfer asset information
        CAssetTransfer assetTransfer(asset_name, nAmount, message, expireTime);
        assetTransfer.ConstructTransaction(scriptPubKey, assetMarker);

        CRecipient recipient = {scriptPubKey, 0, fSubtractFeeFromAmount};
        vecSend.push_back(recipient);
    }

    // If assetTxData is not nullptr, the user wants to add some OP_XNA_ASSET data transactions into the transaction
    if (nullAssetTxData) {
        LOCK(cs_main);
        std::string strError = "";
        int nAddTagCount = 0;
        for (auto pair : *nullAssetTxData) {
            // A tag or a restriction on a script-hash address would be recorded
            // for the key-hash address with the same bytes
            if (RefuseScriptHashForAssets(pair.second, error))
                return false;

            if (IsAssetNameAQualifier(pair.first.asset_name)) {
                if (!VerifyQualifierChange(*passets, pair.first, pair.second, chainActive.Height() + 1, strError)) {
                    error = std::make_pair(RPC_INVALID_REQUEST, strError);
                    return false;
                }
                if (!pair.first.flag && !passets->CheckForAddressExactQualifier(pair.first.asset_name, pair.second)) {
                    error = std::make_pair(RPC_INVALID_REQUEST, _("Only a directly assigned tag can be removed. Remove the subqualifier that grants it."));
                    return false;
                }
                if (pair.first.flag == (int)QualifierType::ADD_QUALIFIER)
                    nAddTagCount++;
            } else if (IsAssetNameAnRestricted(pair.first.asset_name)) {
                if (!VerifyRestrictedAddressChange(*passets, pair.first, pair.second, strError)) {
                    error = std::make_pair(RPC_INVALID_REQUEST, strError);
                    return false;
                }
            } else if (IsAssetNameADEPIN(pair.first.asset_name)) {
                bool fHasOwnerTransfer = false;
                for (const auto& transferPair : transfers) {
                    if (transferPair.first.strName == pair.first.asset_name + OWNER_TAG) {
                        fHasOwnerTransfer = true;
                        break;
                    }
                }

                if (fHasOwnerTransfer) {
                    if (!VerifyDEPINOwnerChange(*passets, pair.first, pair.second, strError)) {
                        error = std::make_pair(RPC_INVALID_REQUEST, strError);
                        return false;
                    }
                } else if (!VerifySelfRestrictionChange(*passets, pair.first, pair.second, strError)) {
                    error = std::make_pair(RPC_INVALID_REQUEST, strError);
                    return false;
                }
            }

            CScript dataScript = GetScriptForNullAssetDataDestination(DecodeDestination(pair.second));
            pair.first.ConstructTransaction(dataScript);

            CRecipient recipient = {dataScript, 0, false};
            vecSend.push_back(recipient);
        }

        // Add the burn recipient for adding tags to addresses
        if (nAddTagCount) {
            CScript addTagBurnScript = GetScriptForDestination(DecodeDestination(GetBurnAddress(AssetType::NULL_ADD_QUALIFIER)));
            CRecipient addTagBurnRecipient = {addTagBurnScript, GetBurnAmount(AssetType::NULL_ADD_QUALIFIER) * nAddTagCount, false};
            vecSend.push_back(addTagBurnRecipient);
        }
    }

    // nullGlobalRestiotionData, the user wants to add OP_XNA_ASSET OP_XNA_ASSET OP_XNA_ASSETS data transaction to the transaction
    if (nullGlobalRestrictionData) {
        std::string strError = "";
        for (auto dataObject : *nullGlobalRestrictionData) {

            if (IsAssetNameADEPIN(dataObject.asset_name)) {
                // DEPIN transfer state operation: validated for the block the
                // transaction would confirm at (tip + 1), the height the
                // mempool will judge it against
                if (!VerifyDepinTransferStateChange(*passets, dataObject, chainActive.Height() + 1, strError)) {
                    error = std::make_pair(RPC_INVALID_REQUEST, strError);
                    return false;
                }
            } else if (!VerifyGlobalRestrictedChange(*passets, dataObject, strError)) {
                error = std::make_pair(RPC_INVALID_REQUEST, strError);
                return false;
            }

            CScript dataScript;
            dataObject.ConstructGlobalRestrictionTransaction(dataScript);
            CRecipient recipient = {dataScript, 0, false};
            vecSend.push_back(recipient);
        }
    }

    // Create and send the transaction
    if (!pwallet->CreateTransactionWithTransferAsset(vecSend, wtxNew, reservekey, nFeeRequired, nChangePosRet, strTxError, transferCoinControl, assetMarker)) {
        if (!fSubtractFeeFromAmount && nFeeRequired > curBalance) {
            error = std::make_pair(RPC_WALLET_ERROR, strprintf("Error: This transaction requires a transaction fee of at least %s", FormatMoney(nFeeRequired)));
            return false;
        }
        error = std::make_pair(RPC_TRANSACTION_ERROR, strTxError);
        return false;
    }
    return true;
}

bool SendAssetTransaction(CWallet* pwallet, CWalletTx& transaction, CReserveKey& reserveKey, std::pair<int, std::string>& error, std::string& txid)
{
    CValidationState state;
    if (!pwallet->CommitTransaction(transaction, reserveKey, g_connman.get(), state)) {
        error = std::make_pair(RPC_WALLET_ERROR, strprintf("Error: The transaction was rejected! Reason given: %s", state.GetRejectReason()));
        return false;
    }

    txid = transaction.GetHash().GetHex();
    return true;
}

bool VerifyWalletHasAsset(CWallet* pwallet, const std::string& asset_name, std::pair<int, std::string>& pairError)
{
    if (!pwallet) {
        pairError = std::make_pair(RPC_WALLET_ERROR, strprintf("Wallet not found. Can't verify if it contains: %s", asset_name));
        return false;
    }

    std::vector<COutput> vCoins;
    std::map<std::string, std::vector<COutput> > mapAssetCoins;
    pwallet->AvailableAssets(mapAssetCoins);

    if (mapAssetCoins.count(asset_name))
        return true;

    pairError = std::make_pair(RPC_INVALID_REQUEST, strprintf("Wallet doesn't have asset: %s", asset_name));
    return false;
}

#endif

// Return true if the amount is valid with the units passed in
bool CheckAmountWithUnits(const CAmount& nAmount, const int8_t nUnits)
{
    return nAmount % int64_t(pow(10, (MAX_UNIT - nUnits))) == 0;
}

bool CheckEncoded(const std::string& hash, std::string& strError) {
    std::string encodedStr = EncodeAssetData(hash);
    if (encodedStr.substr(0, 2) == "Qm" && encodedStr.size() == 46) {
        return true;
    }

    if (AreMessagesDeployed()) {
        if (IsHex(encodedStr) && encodedStr.length() == 64) {
            return true;
        }
    }

    strError = _("Invalid parameter: ipfs_hash is not valid, or txid hash is not the right length");

    return false;
}

void GetTxOutAssetTypes(const std::vector<CTxOut>& vout, int& issues, int& reissues, int& transfers, int& owners)
{
    for (auto out: vout) {
        int type;
        bool fIsOwner;
        if (out.scriptPubKey.IsAssetScript(type, fIsOwner)) {
            if (type == TX_NEW_ASSET && !fIsOwner)
                issues++;
            else if (type == TX_NEW_ASSET && fIsOwner)
                owners++;
            else if (type == TX_TRANSFER_ASSET)
                transfers++;
            else if (type == TX_REISSUE_ASSET)
                reissues++;
        }
    }
}

bool ParseAssetScript(CScript scriptPubKey, uint160 &hashBytes, std::string &assetName, CAmount &assetAmount) {
    int nType;
    bool fIsOwner;
    int _nStartingPoint;
    std::string _strAddress;
    bool isAsset = false;
    if (scriptPubKey.IsAssetScript(nType, fIsOwner, _nStartingPoint)) {
        if (nType == TX_NEW_ASSET) {
            if (fIsOwner) {
                if (OwnerAssetFromScript(scriptPubKey, assetName, _strAddress)) {
                    assetAmount = OWNER_ASSET_AMOUNT;
                    isAsset = true;
                } else {
                    LogPrintf("%s : Couldn't get new owner asset from script: %s", __func__, HexStr(scriptPubKey));
                }
            } else {
                CNewAsset asset;
                if (AssetFromScript(scriptPubKey, asset, _strAddress)) {
                    assetName = asset.strName;
                    assetAmount = asset.nAmount;
                    isAsset = true;
                } else {
                    LogPrintf("%s : Couldn't get new asset from script: %s", __func__, HexStr(scriptPubKey));
                }
            }
        } else if (nType == TX_REISSUE_ASSET) {
            CReissueAsset asset;
            if (ReissueAssetFromScript(scriptPubKey, asset, _strAddress)) {
                assetName = asset.strName;
                assetAmount = asset.nAmount;
                isAsset = true;
            } else {
                LogPrintf("%s : Couldn't get reissue asset from script: %s", __func__, HexStr(scriptPubKey));
            }
        } else if (nType == TX_TRANSFER_ASSET) {
            CAssetTransfer asset;
            if (TransferAssetFromScript(scriptPubKey, asset, _strAddress)) {
                assetName = asset.strName;
                assetAmount = asset.nAmount;
                isAsset = true;
            } else {
                LogPrintf("%s : Couldn't get transfer asset from script: %s", __func__, HexStr(scriptPubKey));
            }
        } else {
            LogPrintf("%s : Unsupported asset type: %s", __func__, nType);
        }
    } else {
//        LogPrintf("%s : Found no asset in script: %s", __func__, HexStr(scriptPubKey));
    }
    if (isAsset) {
//        LogPrintf("%s : Found assets in script at address %s : %s (%s)", __func__, _strAddress, assetName, assetAmount);
        CTxDestination destination;
        if (!ExtractAssetDestination(scriptPubKey, destination)) {
            return false;
        }

        if (const CKeyID* keyID = boost::get<CKeyID>(&destination)) {
            hashBytes = uint160(*keyID);
            return true;
        }
        if (const WitnessV1AuthScript* authScriptDest = boost::get<WitnessV1AuthScript>(&destination)) {
            hashBytes = Hash160(authScriptDest->begin(), authScriptDest->end());
            return true;
        }
        if (const WitnessStrictAuthScript* strictDest = boost::get<WitnessStrictAuthScript>(&destination)) {
            hashBytes = Hash160(strictDest->commitment.begin(), strictDest->commitment.end());
            return true;
        }
    }
    return false;
}

CNullAssetTxData::CNullAssetTxData(const std::string &strAssetname, const int8_t &nFlag)
{
    SetNull();
    this->asset_name = strAssetname;
    this->flag = nFlag;
}

bool CNullAssetTxData::IsValid(std::string &strError, CAssetsCache &assetCache, bool fForceCheckPrimaryAssetExists) const
{
    AssetType type;
    if (!IsAssetNameValid(asset_name, type)) {
        strError = _("Asset name is not valid");
        return false;
    }

    if (type != AssetType::QUALIFIER && type != AssetType::SUB_QUALIFIER && type != AssetType::RESTRICTED && type != AssetType::DEPIN) {
        strError = _("Asset must be a qualifier, sub qualifier, restricted asset, or DEPIN asset");
        return false;
    }

    if (flag != 0 && flag != 1) {
        strError = _("Flag must be 1 or 0");
        return false;
    }

    if (fForceCheckPrimaryAssetExists) {
        if (!assetCache.CheckIfAssetExists(asset_name)) {
            strError = _("Asset doesn't exist: ") + asset_name;
            return false;
        }
    }

    return true;
}

void CNullAssetTxData::ConstructTransaction(CScript &script) const
{
    CDataStream ssAssetTxData(SER_NETWORK, PROTOCOL_VERSION);
    ssAssetTxData << *this;

    std::vector<unsigned char> vchMessage;
    vchMessage.insert(vchMessage.end(), ssAssetTxData.begin(), ssAssetTxData.end());
    script << ToByteVector(vchMessage);
}

void CNullAssetTxData::ConstructGlobalRestrictionTransaction(CScript &script) const
{
    CDataStream ssAssetTxData(SER_NETWORK, PROTOCOL_VERSION);
    ssAssetTxData << *this;

    std::vector<unsigned char> vchMessage;
    vchMessage.insert(vchMessage.end(), ssAssetTxData.begin(), ssAssetTxData.end());
    script << OP_XNA_ASSET << OP_RESERVED << OP_RESERVED << ToByteVector(vchMessage);
}

CNullAssetTxVerifierString::CNullAssetTxVerifierString(const std::string &verifier)
{
    SetNull();
    this->verifier_string = verifier;
}

void CNullAssetTxVerifierString::ConstructTransaction(CScript &script) const
{
    CDataStream ssAssetTxData(SER_NETWORK, PROTOCOL_VERSION);
    ssAssetTxData << *this;

    std::vector<unsigned char> vchMessage;
    vchMessage.insert(vchMessage.end(), ssAssetTxData.begin(), ssAssetTxData.end());
    script << OP_XNA_ASSET << OP_RESERVED << ToByteVector(vchMessage);
}

bool CAssetsCache::GetAssetVerifierStringIfExists(const std::string &name, CNullAssetTxVerifierString& verifierString, bool fSkipTempCache)
{

    /** There are circumstances where a blocks transactions could be changing an assets verifier string, While at the
     * same time a transaction is added to the same block that is trying to transfer the assets who verifier string is
     * changing.
     * Depending on the ordering of these two transactions. The verifier string used to verify the validity of the
     * transaction could be different.
     * To fix this all restricted asset transfer validation checks will use only the latest connect block tips caches
     * and databases to validate it. This allows for asset transfers and verify string change transactions to be added in the same block
     * without failing validation
    **/

    // Create objects that will be used to check the dirty cache
    CAssetCacheRestrictedVerifiers tempCacheVerifier {name, ""};

    auto setIterator = setNewRestrictedVerifierToRemove.find(tempCacheVerifier);
    // Check the dirty caches first and see if it was recently added or removed
    if (!fSkipTempCache && setIterator != setNewRestrictedVerifierToRemove.end()) {
        if (setIterator->fUndoingRessiue) {
            verifierString.verifier_string = setIterator->verifier;
            return true;
        }
        return false;
    }

    // This cache comes before the one it is layered on: what it added is not
    // hidden by what the cache below removed
    setIterator = setNewRestrictedVerifierToAdd.find(tempCacheVerifier);
    if (!fSkipTempCache && setIterator != setNewRestrictedVerifierToAdd.end()) {
        verifierString.verifier_string = setIterator->verifier;
        return true;
    }

    setIterator = passets->setNewRestrictedVerifierToRemove.find(tempCacheVerifier);
    // Check the dirty caches first and see if it was recently added or removed
    if (setIterator != passets->setNewRestrictedVerifierToRemove.end()) {
        if (setIterator->fUndoingRessiue) {
            verifierString.verifier_string = setIterator->verifier;
            return true;
        }
        return false;
    }

    setIterator = passets->setNewRestrictedVerifierToAdd.find(tempCacheVerifier);
    if (setIterator != passets->setNewRestrictedVerifierToAdd.end()) {
        verifierString.verifier_string = setIterator->verifier;
        return true;
    }

    // Check the cache, if it doesn't exist in the cache. Try and read it from database
    if (passetsVerifierCache) {
        if (passetsVerifierCache->Exists(name)) {
            verifierString = passetsVerifierCache->Get(name);
            return true;
        }
    }

    if (prestricteddb) {
        std::string verifier;
        if (prestricteddb->ReadVerifier(name, verifier)) {
            verifierString.verifier_string = verifier;
            if (passetsVerifierCache)
                passetsVerifierCache->Put(name, verifierString);
            return true;
        }
    }

    return false;
}

// A pending absence shadows both a cached positive and a stored row. During
// block validation only the parent view is visible, regardless of transaction order.
static bool PendingQualifier(const CAssetsCache* local, const CAssetCacheQualifierAddress& key, bool& present)
{
    for (const CAssetsCache* layer : {local, static_cast<const CAssetsCache*>(passets)}) {
        if (!layer)
            continue;
        auto undo = layer->setNewQualifierAddressToRemove.find(key);
        if (undo != layer->setNewQualifierAddressToRemove.end()) {
            present = undo->type == QualifierType::REMOVE_QUALIFIER;
            return true;
        }
        auto change = layer->setNewQualifierAddressToAdd.find(key);
        if (change != layer->setNewQualifierAddressToAdd.end()) {
            present = change->type == QualifierType::ADD_QUALIFIER;
            return true;
        }
    }
    return false;
}

bool CAssetsCache::CheckForAddressExactQualifier(const std::string& name, const std::string& address, bool skipLocal) const
{
    CAssetCacheQualifierAddress key(name, address, QualifierType::ADD_QUALIFIER);
    bool present;
    if (PendingQualifier(skipLocal || this == passets ? nullptr : this, key, present))
        return present;
    const auto hash = key.GetHash().GetHex();
    if (passetsQualifierCache && passetsQualifierCache->Exists(hash))
        return true;
    if (!prestricteddb || !prestricteddb->ReadAddressQualifier(address, name))
        return false;
    if (passetsQualifierCache)
        passetsQualifierCache->Put(hash, 1);
    return true;
}

bool CAssetsCache::GetSubQualifierIssueHeight(const std::string& name, int& issued)
{
    CNewAsset asset;
    uint256 block;
    if (!GetAssetMetaDataIfExists(name, asset, issued, block))
        return false;
    if (asset.strName != name || issued <= 0 || block.IsNull())
        throw dbwrapper_error("Invalid subqualifier issuance metadata for " + name);
    return true;
}

bool CAssetsCache::IsRetiredSubQualifier(const std::string& name, int height, bool skipLocal)
{
    const auto& params = GetParams().GetConsensus();
    if (!params.IsQualifierRemoveExactActive(height) || !IsAssetNameASubQualifier(name))
        return false;

    // Called only for a known asset or a stored assignment. A missing issue
    // record cannot safely decide either a positive or a negated verifier.
    int issued;
    CAssetsCache* view = skipLocal ? passets : this;
    if (!view || !view->GetSubQualifierIssueHeight(name, issued))
        throw dbwrapper_error("Missing subqualifier issuance metadata for " + name);
    return issued < params.nQualifierRemoveExactHeight;
}

bool CAssetsCache::HasQualifierChild(const std::string& root, const std::string& address, int height, bool skipLocal)
{
    const CAssetsCache* local = skipLocal || this == passets ? nullptr : this;
    const CAssetCacheRootQualifierChecker group(root, address);
    const auto eligible = [&](const std::string& name) {
        bool present;
        if (PendingQualifier(local, {name, address, QualifierType::ADD_QUALIFIER}, present) && !present)
            return false;
        return !IsRetiredSubQualifier(name, height, skipLocal);
    };
    for (const CAssetsCache* layer : {local, static_cast<const CAssetsCache*>(passets)}) {
        if (!layer)
            continue;
        auto it = layer->mapRootQualifierAddressesAdd.find(group);
        if (it != layer->mapRootQualifierAddressesAdd.end())
            for (const auto& child : it->second)
                if (eligible(child))
                    return true;
    }
    if (!prestricteddb)
        return false;
    std::unique_ptr<CDBIterator> cursor(prestricteddb->NewIterator());
    return CRestrictedDB::HasMatchingChild(*cursor, address, root, eligible);
}

bool CAssetsCache::CheckForAddressQualifier(const std::string& name, const std::string& address, int height, bool skipLocal)
{
    if (CheckForAddressExactQualifier(name, address, skipLocal))
        return !IsRetiredSubQualifier(name, height, skipLocal);
    return IsAssetNameAQualifier(name, true) && HasQualifierChild(name, address, height, skipLocal);
}


bool CAssetsCache::CheckForAddressRestriction(const std::string &restricted_name, const std::string& address, bool fSkipTempCache)
{
    /** There are circumstances where a blocks transactions could be removing or adding a restriction to an address,
     * While at the same time a transaction is added to the same block that is trying to transfer from that address.
     * Depending on the ordering of these two transactions. The address restriction database used to verify the validity of the
     * transactions could be different.
     * To fix this all restricted asset transfer validation checks will use only the latest connect block tips caches
     * and databases to validate it. This allows for asset transfers and address restriction transactions to be added in the same block
     * without failing validation
    **/

    // Create cache object that will be used to check the dirty caches (type, doesn't matter in this search)
    CAssetCacheRestrictedAddress cachedRestrictedAddress(restricted_name, address, RestrictedType::FREEZE_ADDRESS);

    // Check the dirty caches first and see if it was recently added or removed
    auto setIterator = setNewRestrictedAddressToRemove.find(cachedRestrictedAddress);
    if (!fSkipTempCache && setIterator != setNewRestrictedAddressToRemove.end()) {
        // Undoing a unfreeze, means that we are adding back a freeze
        return setIterator->type == RestrictedType::UNFREEZE_ADDRESS;
    }

    // This cache comes before the one it is layered on: what it added is not
    // hidden by what the cache below removed
    setIterator = setNewRestrictedAddressToAdd.find(cachedRestrictedAddress);
    if (!fSkipTempCache && setIterator != setNewRestrictedAddressToAdd.end()) {
        // Return true if we are freezing the address
        return setIterator->type == RestrictedType::FREEZE_ADDRESS;
    }

    setIterator = passets->setNewRestrictedAddressToRemove.find(cachedRestrictedAddress);
    if (setIterator != passets->setNewRestrictedAddressToRemove.end()) {
        // Undoing a unfreeze, means that we are adding back a freeze
        return setIterator->type == RestrictedType::UNFREEZE_ADDRESS;
    }

    setIterator = passets->setNewRestrictedAddressToAdd.find(cachedRestrictedAddress);
    if (setIterator != passets->setNewRestrictedAddressToAdd.end()) {
        // Return true if we are freezing the address
        return setIterator->type == RestrictedType::FREEZE_ADDRESS;
    }

    // Check the cache, if it doesn't exist in the cache. Try and read it from database
    if (passetsRestrictionCache) {
        if (passetsRestrictionCache->Exists(cachedRestrictedAddress.GetHash().GetHex())) {
            return true;
        }
    }

    if (prestricteddb) {
        if (prestricteddb->ReadRestrictedAddress(address, restricted_name)) {
            if (passetsRestrictionCache) {
                passetsRestrictionCache->Put(cachedRestrictedAddress.GetHash().GetHex(), 1);
            }
            return true;
        }
    }

    return false;
}

bool CAssetsCache::CheckForGlobalRestriction(const std::string &restricted_name, bool fSkipTempCache)
{
    /** There are circumstances where a blocks transactions could be freezing all asset transfers. While at
     * the same time a transaction is added to the same block that is trying to transfer the same asset that is being
     * frozen.
     * Depending on the ordering of these two transactions. The global restriction database used to verify the validity of the
     * transactions could be different.
     * To fix this all restricted asset transfer validation checks will use only the latest connect block tips caches
     * and databases to validate it. This allows for asset transfers and global restriction transactions to be added in the same block
     * without failing validation
    **/

    // Create cache object that will be used to check the dirty caches (type, doesn't matter in this search)
    CAssetCacheRestrictedGlobal cachedRestrictedGlobal(restricted_name, RestrictedType::GLOBAL_FREEZE);

    // Check the dirty caches first and see if it was recently added or removed
    auto setIterator = setNewRestrictedGlobalToRemove.find(cachedRestrictedGlobal);
    if (!fSkipTempCache && setIterator != setNewRestrictedGlobalToRemove.end()) {
        // Undoing a removal of a global unfreeze, means that is will become frozen
        return setIterator->type == RestrictedType::GLOBAL_UNFREEZE;
    }

    // This cache comes before the one it is layered on: what it added is not
    // hidden by what the cache below removed
    setIterator = setNewRestrictedGlobalToAdd.find(cachedRestrictedGlobal);
    if (!fSkipTempCache && setIterator != setNewRestrictedGlobalToAdd.end()) {
        // Return true if we are adding a freeze command
        return setIterator->type == RestrictedType::GLOBAL_FREEZE;
    }

    setIterator = passets->setNewRestrictedGlobalToRemove.find(cachedRestrictedGlobal);
    if (setIterator != passets->setNewRestrictedGlobalToRemove.end()) {
        // Undoing a removal of a global unfreeze, means that is will become frozen
        return setIterator->type == RestrictedType::GLOBAL_UNFREEZE;
    }

    setIterator = passets->setNewRestrictedGlobalToAdd.find(cachedRestrictedGlobal);
    if (setIterator != passets->setNewRestrictedGlobalToAdd.end()) {
        // Return true if we are adding a freeze command
        return setIterator->type == RestrictedType::GLOBAL_FREEZE;
    }

    // Check the cache, if it doesn't exist in the cache. Try and read it from database
    if (passetsGlobalRestrictionCache) {
        if (passetsGlobalRestrictionCache->Exists(cachedRestrictedGlobal.assetName)) {
            return true;
        }
    }

    if (prestricteddb) {
        if (prestricteddb->ReadGlobalRestriction(restricted_name)) {
            if (passetsGlobalRestrictionCache)
                passetsGlobalRestrictionCache->Put(cachedRestrictedGlobal.assetName, 1);
            return true;
        }
    }

    return false;
}

bool CAssetsCache::CheckForDEPINRestriction(const std::string &assetName, const std::string& address, bool fSkipTempCache)
{
    /** Check if a DEPIN asset is blocked (frozen) for an address.
     * This can happen in two ways:
     * 1. Owner freeze (using existing CheckForAddressRestriction - flag 'R')
     * 2. Self-revocation by holder (new flag 'S')
     * Returns true if the asset is blocked/invalid, false if active/valid
    **/

    return CheckForAddressRestriction(assetName, address, fSkipTempCache) ||
           CheckForDEPINSelfRestriction(assetName, address, fSkipTempCache);
}

bool CAssetsCache::CheckForDEPINSelfRestriction(const std::string &assetName, const std::string& address, bool fSkipTempCache)
{
    // Same lookup order as CheckForAddressRestriction: pending undo entries,
    // then pending additions, then the LRU and the database. An undo pending a
    // flush must win over the database, which still holds the old state.
    CAssetCacheSelfRestriction selfCache(assetName, address, true);

    auto it = setNewSelfRestrictionToRemove.find(selfCache);
    if (!fSkipTempCache && it != setNewSelfRestrictionToRemove.end()) {
        // Undoing an un-revoke brings the self-revocation back
        return !it->isSelfRevoke;
    }

    // This cache comes before the one it is layered on: what it added is not
    // hidden by what the cache below removed
    it = setNewSelfRestrictionToAdd.find(selfCache);
    if (!fSkipTempCache && it != setNewSelfRestrictionToAdd.end()) {
        return it->isSelfRevoke;
    }

    it = passets->setNewSelfRestrictionToRemove.find(selfCache);
    if (it != passets->setNewSelfRestrictionToRemove.end()) {
        return !it->isSelfRevoke;
    }

    it = passets->setNewSelfRestrictionToAdd.find(selfCache);
    if (it != passets->setNewSelfRestrictionToAdd.end()) {
        return it->isSelfRevoke;
    }

    // Its own LRU: owner freezes key passetsRestrictionCache on the same hash
    if (passetsSelfRestrictionCache && passetsSelfRestrictionCache->Exists(selfCache.GetHash().GetHex())) {
        return true;
    }

    if (prestricteddb) {
        if (prestricteddb->ReadSelfRestriction(address, assetName)) {
            if (passetsSelfRestrictionCache)
                passetsSelfRestrictionCache->Put(selfCache.GetHash().GetHex(), 1);
            return true;
        }
    }

    return false;
}

DepinTransferState CAssetsCache::GetDepinTransferState(const std::string& assetName, bool fSkipTempCache)
{
    /** Same snapshot semantics as CheckForGlobalRestriction: with
     * fSkipTempCache the dirty sets of the cache being built (the block being
     * connected) are ignored, so a state change and a holder transfer in the
     * same block are judged against the connected tip regardless of their
     * order inside the block. The sets of passets, the LRU and the database
     * are always consulted.
     **/
    CAssetCacheDepinState key(assetName, DepinTransferState::CLOSED);

    // Undo entries restore the state the transition table maps to
    auto setIterator = setNewDepinStateToRemove.find(key);
    if (!fSkipTempCache && setIterator != setNewDepinStateToRemove.end()) {
        return DepinUndoState(setIterator->state);
    }

    // This cache comes before the one it is layered on: what it added is not
    // hidden by what the cache below removed
    setIterator = setNewDepinStateToAdd.find(key);
    if (!fSkipTempCache && setIterator != setNewDepinStateToAdd.end()) {
        return setIterator->state;
    }

    setIterator = passets->setNewDepinStateToRemove.find(key);
    if (setIterator != passets->setNewDepinStateToRemove.end()) {
        return DepinUndoState(setIterator->state);
    }

    setIterator = passets->setNewDepinStateToAdd.find(key);
    if (setIterator != passets->setNewDepinStateToAdd.end()) {
        return setIterator->state;
    }

    // Check the LRU cache, then the database. Absent means CLOSED.
    if (passetsDepinTransferStateCache) {
        if (passetsDepinTransferStateCache->Exists(assetName)) {
            return static_cast<DepinTransferState>(passetsDepinTransferStateCache->Get(assetName));
        }
    }

    if (prestricteddb) {
        int8_t state = 0;
        if (prestricteddb->ReadDepinTransferState(assetName, state)) {
            if (passetsDepinTransferStateCache)
                passetsDepinTransferStateCache->Put(assetName, state);
            return static_cast<DepinTransferState>(state);
        }
    }

    return DepinTransferState::CLOSED;
}

std::string DepinTransferStateToString(DepinTransferState state)
{
    switch (state) {
        case DepinTransferState::OPEN: return "open";
        case DepinTransferState::SEALED: return "sealed";
        case DepinTransferState::CLOSED:
        default: return "closed";
    }
}

void ExtractVerifierStringQualifiers(const std::string& verifier, std::set<std::string>& qualifiers)
{
    std::string s(verifier);

    std::regex regexSearch = std::regex(R"([A-Z0-9_.]+)");
    std::smatch match;

    while (std::regex_search(s,match,regexSearch)) {
        for (auto str : match)
            qualifiers.insert(str);
        s = match.suffix().str();
    }
}

std::string GetStrippedVerifierString(const std::string& verifier)
{
    // Remove all white spaces from the verifier string
    std::string str_without_whitespaces = LibBoolEE::removeWhitespaces(verifier);

    // Remove all '#' from the verifier string
    std::string str_without_qualifier_tags = LibBoolEE::removeCharacter(str_without_whitespaces, QUALIFIER_CHAR);

    return str_without_qualifier_tags;
}

bool CheckVerifierString(const std::string& verifier, std::set<std::string>& setFoundQualifiers, std::string& strError, ErrorReport* errorReport)
{
    // If verifier string is true, always return true
    if (verifier == "true") {
        return true;
    }

    // If verifier string is empty, return false
    if (verifier.empty()) {
        strError = _("Verifier string can not be empty. To default to true, use \"true\"");
        if (errorReport) {
            errorReport->type = ErrorReport::ErrorType::EmptyString;
            errorReport->strDevData = "bad-txns-null-verifier-empty";
        }
        return false;
    }

    // Remove all white spaces, and # from the string as this is how it will be stored in database, and in the script
    std::string strippedVerifier = GetStrippedVerifierString(verifier);

    // Check the stripped size to make sure it isn't over 80
    if (strippedVerifier.length() > 80){
        strError = _("Verifier string has length greater than 80 after whitespaces and '#' are removed");
        if (errorReport) {
            errorReport->type = ErrorReport::ErrorType::LengthToLarge;
            errorReport->strDevData = "bad-txns-null-verifier-length-greater-than-max-length";
            errorReport->vecUserData.emplace_back(strippedVerifier);
        }
        return false;
    }

    // Extract the qualifiers from the verifier string
    ExtractVerifierStringQualifiers(strippedVerifier, setFoundQualifiers);

    // Create an object that stores if an address contains a qualifier
    LibBoolEE::Vals vals;

    // If the check address is empty

    // set all qualifiers in the verifier to true
    for (auto qualifier : setFoundQualifiers) {

        std::string edited_qualifier;

        // Qualifer string was stripped above, so we need to add back the #
        edited_qualifier = QUALIFIER_CHAR + qualifier;

        if (!IsQualifierNameValid(edited_qualifier)) {
            strError = "bad-txns-null-verifier-invalid-asset-name-" + qualifier;
            if (errorReport) {
                errorReport->type = ErrorReport::ErrorType::InvalidQualifierName;
                errorReport->vecUserData.emplace_back(edited_qualifier);
                errorReport->strDevData = "bad-txns-null-verifier-invalid-asset-name-" + qualifier;
            }
            return false;
        }

        vals.insert(std::make_pair(qualifier, true));
    }

    try {
        LibBoolEE::resolve(verifier, vals, errorReport);
        return true;
    } catch (const std::runtime_error& run_error) {
        if (errorReport) {
            if (errorReport->type == ErrorReport::ErrorType::NotSetError) {
                errorReport->type = ErrorReport::ErrorType::InvalidSyntax;
                errorReport->vecUserData.emplace_back(run_error.what());
                errorReport->strDevData = "bad-txns-null-verifier-failed-syntax-check";
            }
        }
        strError = "bad-txns-null-verifier-failed-syntax-check";
        return error("%s : Verifier string failed to resolve. Please check string syntax - exception: %s\n", __func__, run_error.what());
    }
}

bool VerifyNullAssetDataFlag(const int& flag, std::string& strError)
{
    // Check the flag
    if (flag != 0 && flag != 1) {
        strError = "bad-txns-null-data-flag-must-be-0-or-1";
        return false;
    }

    return true;
}

bool HasOnlyExactQualifierRemovals(const CTransaction& tx, const CAssetsCache& cache, int height)
{
    if (GetParams().GetConsensus().IsQualifierRemoveExactActive(height))
        return true; // Already enforced by CheckTxAssets.
    for (const auto& out : tx.vout) {
        CNullAssetTxData data;
        std::string address;
        if (out.scriptPubKey.IsNullAssetTxDataScript() && AssetNullDataFromScript(out.scriptPubKey, data, address) &&
            !data.flag && IsAssetNameAQualifier(data.asset_name, true) &&
            !cache.CheckForAddressExactQualifier(data.asset_name, address, true))
            return false;
    }
    return true;
}

bool VerifyQualifierChange(CAssetsCache& cache, const CNullAssetTxData& data, const std::string& address, int nCandidateHeight, std::string& strError, const CTxMemPool* pendingIssues)
{
    // Check the flag
    if (!VerifyNullAssetDataFlag(data.flag, strError))
        return false;

    const auto& params = GetParams().GetConsensus();
    if (params.IsQualifierRemoveExactActive(nCandidateHeight) && IsAssetNameASubQualifier(data.asset_name)) {
        // Authority may come from an issuance spent later in the same
        // block. Only membership below is restricted to the parent state.
        // CheckIfAssetExists assumes every name exists during -reindex.
        int issued;
        if (cache.GetSubQualifierIssueHeight(data.asset_name, issued)) {
            if (issued < params.nQualifierRemoveExactHeight) {
                strError = "bad-txns-null-data-retired-subqualifier";
                return false;
            }
        } else {
            // Only admission and mempool rechecks can see unconfirmed
            // issuances. The matching transfer must still pass CheckTxAssets.
            bool pending = false;
            if (pendingIssues) {
                LOCK(pendingIssues->cs);
                pending = pendingIssues->mapAssetToHash.count(data.asset_name) != 0;
            }
            if (!pending) {
                strError = "bad-txns-null-data-unknown-subqualifier";
                return false;
            }
        }
    }

    const bool exact = !data.flag && params.IsQualifierRemoveExactActive(nCandidateHeight);
    const bool fHasQualifier = exact
        ? cache.CheckForAddressExactQualifier(data.asset_name, address, true)
        : cache.CheckForAddressQualifier(data.asset_name, address, nCandidateHeight, true);
    QualifierType type = data.flag ? QualifierType::ADD_QUALIFIER : QualifierType::REMOVE_QUALIFIER;
    if (type == QualifierType::ADD_QUALIFIER) {
        if (fHasQualifier) {
            strError = "bad-txns-null-data-add-qualifier-when-already-assigned";
            return false;
        }
    } else if (type == QualifierType::REMOVE_QUALIFIER) {
        if (!fHasQualifier) {
            strError = "bad-txns-null-data-removing-qualifier-when-not-assigned";
            return false;
        }
    }

    return true;
}

bool VerifyRestrictedAddressChange(CAssetsCache& cache, const CNullAssetTxData& data, const std::string& address, std::string& strError)
{
    // Check the flag
    if (!VerifyNullAssetDataFlag(data.flag, strError))
        return false;

    // No DEPIN branch here. This function is only ever reached for restricted
    // ("$") names -- both dispatches, ContextualCheckNullAssetTxOut and
    // CreateTransferAssetTransaction, test IsAssetNameAnRestricted() first --
    // and a name cannot start with both '$' and '&'. The DEPIN guard that used
    // to sit here was unreachable, and it depended on fAssetIndex.

    // Get the current status of the asset and the given address
    bool fIsFrozen = cache.CheckForAddressRestriction(data.asset_name, address, true);

    // Assign the type based on the data
    RestrictedType type = data.flag ? RestrictedType::FREEZE_ADDRESS : RestrictedType::UNFREEZE_ADDRESS;

    if (type == RestrictedType::FREEZE_ADDRESS) {
        if (fIsFrozen) {
            strError = "bad-txns-null-data-freeze-address-when-already-frozen";
            return false;
        }
    } else if (type == RestrictedType::UNFREEZE_ADDRESS) {
        if (!fIsFrozen) {
            strError = "bad-txns-null-data-unfreeze-address-when-not-frozen";
            return false;
        }
    }

    return true;
}

/**
 * State half of the owner freeze/unfreeze check: flag validity and whether the
 * transition makes sense against the current restriction state. Deliberately
 * does NOT decide whether `address` holds the owner token.
 *
 * That question is answered structurally by the caller, from the transaction's
 * inputs and outputs (see ContextualCheckNullAssetTxOut). It cannot live here
 * for two reasons: the wallet calls this during CreateTransferAssetTransaction,
 * when the transaction does not exist yet and has no inputs to look at; and the
 * previous answer went through AddressHasDEPINOwnerToken -> fAssetIndex, a
 * local option that made consensus differ between nodes.
 *
 * Everything left in here is index-free: CheckForAddressRestriction and
 * CheckForDEPINSelfRestriction read the pending sets, the LRU and
 * prestricteddb, never fAssetIndex.
 */
bool VerifyDEPINOwnerChange(CAssetsCache& cache, const CNullAssetTxData& data, const std::string& address, std::string& strError)
{
    if (!VerifyNullAssetDataFlag(data.flag, strError))
        return false;

    const bool fIsOwnerFrozen = cache.CheckForAddressRestriction(data.asset_name, address, true);
    const bool fIsSelfRevoked = cache.CheckForDEPINSelfRestriction(data.asset_name, address, true);

    if (data.flag) {
        if (fIsOwnerFrozen) {
            strError = "bad-txns-null-data-freeze-address-when-already-frozen";
            return false;
        }
    } else if (!fIsOwnerFrozen && !fIsSelfRevoked) {
        strError = "bad-txns-depin-owner-unrevoke-when-address-is-active";
        return false;
    }

    return true;
}

bool VerifySelfRestrictionChange(CAssetsCache& cache, const CNullAssetTxData& data, const std::string& address, std::string& strError)
{
    // DEPIN self-restriction validation
    // flag = 1: self-revoke (holder marks their own asset as invalid)
    // flag = 0: NOT ALLOWED (only owner can un-revoke via freeze/unfreeze)

    // Check the flag (must be 1 for self-revoke)
    if (data.flag != 1) {
        strError = "bad-txns-depin-self-restriction-invalid-flag";
        return false;
    }

    // No owner-token guard here, on purpose. It used to reject when the address
    // held the owner token, via AddressHasDEPINOwnerToken -> fAssetIndex -- a
    // local, off-by-default option, so nodes disagreed on the same transaction.
    // The check is the proof of a negative ("this address does NOT hold an
    // unspent &X!"), which a single transaction cannot demonstrate; it cannot be
    // rebuilt structurally. An owner self-revoking is a voluntary act by the
    // party with the most authority, reversible via unfreezedepin (after moving
    // the owner token off the address first -- the structural owner checks
    // reject spending it from, or returning it to, the revoked address).

    // Check if already self-revoked
    if (cache.CheckForDEPINSelfRestriction(data.asset_name, address, true)) {
        strError = "bad-txns-depin-already-self-revoked";
        return false;
    }

    // Check if owner-freezed (cannot self-revoke if already owner-freezed)
    if (cache.CheckForAddressRestriction(data.asset_name, address, true)) {
        strError = "bad-txns-depin-cannot-self-revoke-when-owner-freezed";
        return false;
    }

    return true;
}

bool VerifyGlobalRestrictedChange(CAssetsCache& cache, const CNullAssetTxData& data, std::string& strError)
{
    // Check the flag
    if (!VerifyNullAssetDataFlag(data.flag, strError))
        return false;

    // Get the current status of the asset globally
    bool fIsGloballyFrozen = cache.CheckForGlobalRestriction(data.asset_name, true);

    // Assign the type based on the data
    RestrictedType type = data.flag ? RestrictedType::GLOBAL_FREEZE : RestrictedType::GLOBAL_UNFREEZE;

    if (type == RestrictedType::GLOBAL_FREEZE) {
        if (fIsGloballyFrozen) {
            strError = "bad-txns-null-data-global-freeze-when-already-frozen";
            return false;
        }
    } else if (type == RestrictedType::GLOBAL_UNFREEZE) {
        if (!fIsGloballyFrozen) {
            strError = "bad-txns-null-data-global-unfreeze-when-not-frozen";
            return false;
        }
    }

    return true;
}

////////////////


bool CheckVerifierAssetTxOut(const CTxOut& txout, std::string& strError)
{
    CNullAssetTxVerifierString verifier;
    if (!AssetNullVerifierDataFromScript(txout.scriptPubKey, verifier)) {
        strError = "bad-txns-null-verifier-data-serialization";
        return false;
    }

    // All restricted verifiers should have white spaces stripped from the data before it is added to a script
    if ((int)verifier.verifier_string.find_first_of(' ') != -1) {
        strError = "bad-txns-null-verifier-data-contained-whitespaces";
        return false;
    }

    // All restricted verifiers should have # stripped from that data before it is added to a script
    if ((int)verifier.verifier_string.find_first_of('#') != -1) {
        strError = "bad-txns-null-verifier-data-contained-qualifier-character-#";
        return false;
    }

    std::set<std::string> setFoundQualifiers;
    if (!CheckVerifierString(verifier.verifier_string, setFoundQualifiers, strError))
        return false;

    return true;
}
///////////////
bool ContextualCheckNullAssetTxOut(const CTxOut& txout, const CTransaction* tx, const CCoinsViewCache& inputs, CAssetsCache* assetCache, int nCandidateHeight, std::string& strError, std::vector<std::pair<std::string, CNullAssetTxData>>* myNullAssetData, const CTxMemPool* pendingIssues)
{
    // Get the data from the script
    CNullAssetTxData data;
    std::string address;
    if (!AssetNullDataFromScript(txout.scriptPubKey, data, address)) {
        strError = "bad-txns-null-asset-data-serialization";
        return false;
    }

    // Validate the tx data against the cache, and database
    if (assetCache) {
        if (IsAssetNameAQualifier(data.asset_name)) {
            if (!VerifyQualifierChange(*assetCache, data, address, nCandidateHeight, strError, pendingIssues)) {
                return false;
            }

        } else if (IsAssetNameAnRestricted(data.asset_name)) {
            if (!VerifyRestrictedAddressChange(*assetCache, data, address, strError))
                return false;
        } else if (IsAssetNameADEPIN(data.asset_name)) {
            if (tx && TxContainsDEPINOwnerTokenTransfer(*tx, data.asset_name)) {
                // "The address holding the owner token cannot be frozen or
                // revoked", decided structurally in both directions:
                //
                //   salida -> el owner token estaba fuera y acaba aqui
                //   entrada -> el owner token estaba aqui y sale en esta tx
                //
                // The second half used to be AddressHasDEPINOwnerToken(), which
                // resolves through fAssetIndex -- a local, off-by-default option.
                // Nodes with and without the index disagreed on the same
                // transaction. See TxSpendsDEPINOwnerTokenFromAddress() for why
                // reading the inputs answers exactly the same question.
                if (TxContainsAssetTransferToAddress(*tx, data.asset_name + OWNER_TAG, address)) {
                    strError = "bad-txns-depin-owner-holder-address-cannot-be-revoked";
                    return false;
                }
                if (TxSpendsDEPINOwnerTokenFromAddress(*tx, inputs, data.asset_name, address)) {
                    strError = "bad-txns-depin-owner-holder-address-cannot-be-revoked";
                    return false;
                }
                if (!VerifyDEPINOwnerChange(*assetCache, data, address, strError))
                    return false;
            } else if (!VerifySelfRestrictionChange(*assetCache, data, address, strError)) {
                return false;
            }
        } else {
            strError = "bad-txns-null-asset-data-on-non-restricted-or-qualifier-asset";
            return false;
        }
    }

#ifdef ENABLE_WALLET
    if (myNullAssetData && vpwallets.size()) {
        if (IsMine(*vpwallets[0], DecodeDestination(address)) & ISMINE_ALL) {
            myNullAssetData->emplace_back(std::make_pair(address, data));
        }
    }
#endif
    return true;
}

bool VerifyDepinTransferStateFlag(const int& flag, std::string& strError)
{
    if (flag != (int)DepinTransferState::CLOSED && flag != (int)DepinTransferState::OPEN && flag != (int)DepinTransferState::SEALED) {
        strError = "bad-txns-depin-state-flag-must-be-0-1-or-2";
        return false;
    }

    return true;
}

bool VerifyDepinTransferStateChange(CAssetsCache& cache, const CNullAssetTxData& data, int nCandidateHeight, std::string& strError)
{
    if (!VerifyDepinTransferStateFlag(data.flag, strError))
        return false;

    if (!IsDepinTransferStateActive(nCandidateHeight, GetParams().GetConsensus())) {
        strError = "bad-txns-depin-state-before-activation";
        return false;
    }

    // Judged against the connected tip (fSkipTempCache), never against the
    // block being built: see GetDepinTransferState
    const DepinTransferState current = cache.GetDepinTransferState(data.asset_name, true);
    const DepinTransferState requested = static_cast<DepinTransferState>(data.flag);

    if (current == DepinTransferState::SEALED) {
        strError = "bad-txns-depin-state-sealed";
        return false;
    }

    if (requested == DepinTransferState::OPEN) {
        if (current == DepinTransferState::OPEN) {
            strError = "bad-txns-depin-state-already-open";
            return false;
        }
    } else if (requested == DepinTransferState::CLOSED) {
        if (current == DepinTransferState::CLOSED) {
            strError = "bad-txns-depin-state-already-closed";
            return false;
        }
    } else if (requested == DepinTransferState::SEALED) {
        // SEAL is only reachable from CLOSED: an OPEN asset must be closed first
        if (current != DepinTransferState::CLOSED) {
            strError = "bad-txns-depin-state-seal-requires-closed";
            return false;
        }
    }

    return true;
}

bool ContextualCheckGlobalAssetTxOut(const CTxOut& txout, CAssetsCache* assetCache, int nCandidateHeight, std::string& strError)
{
    // Get the data from the script
    CNullAssetTxData data;
    if (!GlobalAssetNullDataFromScript(txout.scriptPubKey, data)) {
        strError = "bad-txns-null-global-asset-data-serialization";
        return false;
    }

    // Validate the tx data against the cache, and database
    if (assetCache) {
        if (IsAssetNameADEPIN(data.asset_name)) {
            if (!VerifyDepinTransferStateChange(*assetCache, data, nCandidateHeight, strError))
                return false;
        } else if (!VerifyGlobalRestrictedChange(*assetCache, data, strError)) {
            return false;
        }
    }
    return true;
}

bool ContextualCheckVerifierAssetTxOut(const CTxOut& txout, CAssetsCache* assetCache, int nCandidateHeight, std::string& strError)
{
    CNullAssetTxVerifierString verifier;
    if (!AssetNullVerifierDataFromScript(txout.scriptPubKey, verifier)) {
        strError = "bad-txns-null-verifier-data-serialization";
        return false;
    }

    if (assetCache) {
        std::string strError = "";
        std::string address = "";
        std::string strVerifier = verifier.verifier_string;
        if (!ContextualCheckVerifierString(assetCache, nCandidateHeight, strVerifier, address, strError))
            return false;
    }

    return true;
}

bool ContextualCheckVerifierString(CAssetsCache* cache, const std::string& verifier, const std::string& check_address, std::string& strError, ErrorReport* errorReport)
{
    LOCK(cs_main);
    return ContextualCheckVerifierString(cache, chainActive.Height() + 1, verifier, check_address, strError, errorReport);
}

bool ContextualCheckVerifierString(CAssetsCache* cache, int nCandidateHeight, const std::string& verifier, const std::string& check_address, std::string& strError, ErrorReport* errorReport)
{
    // If verifier is set to true, return true
    if (verifier == "true")
        return true;

    // Check against the non contextual changes first
    std::set<std::string> setFoundQualifiers;
    if (!CheckVerifierString(verifier, setFoundQualifiers, strError, errorReport))
        return false;

    // Loop through each qualifier and make sure that the asset exists
    for(auto qualifier : setFoundQualifiers) {
        std::string search = QUALIFIER_CHAR + qualifier;
        if (!cache->CheckIfAssetExists(search, true)) {
            if (errorReport) {
                errorReport->type = ErrorReport::ErrorType::AssetDoesntExist;
                errorReport->vecUserData.emplace_back(search);
                errorReport->strDevData = "bad-txns-null-verifier-contains-non-issued-qualifier";
            }
            strError = "bad-txns-null-verifier-contains-non-issued-qualifier";
            return false;
        }
    }

    // If we got this far, and the check_address is empty. The CheckVerifyString method already did the syntax checks
    // No need to do any more checks, as it will fail because the check_address is empty
    if (check_address.empty())
        return true;

    // Create an object that stores if an address contains a qualifier
    LibBoolEE::Vals vals;

    // Add the qualifiers into the vals object
    for (auto qualifier : setFoundQualifiers) {
        std::string search = QUALIFIER_CHAR + qualifier;

        // Check to see if the address contains the qualifier
        bool has_qualifier = cache->CheckForAddressQualifier(search, check_address, nCandidateHeight, true);

        // Add the true or false value into the vals
        vals.insert(std::make_pair(qualifier, has_qualifier));
    }

    try {
        bool ret = LibBoolEE::resolve(verifier, vals, errorReport);
        if (!ret) {
            if (errorReport) {
                if (errorReport->type == ErrorReport::ErrorType::NotSetError) {
                    errorReport->type = ErrorReport::ErrorType::FailedToVerifyAgainstAddress;
                    errorReport->vecUserData.emplace_back(check_address);
                    errorReport->strDevData = "bad-txns-null-verifier-address-failed-verification";
                }
            }

            error("%s : The address %s failed to verify against: %s. Is null %d", __func__, check_address, verifier, errorReport ? 0 : 1);
            strError = "bad-txns-null-verifier-address-failed-verification";
        }
        return ret;

    } catch (const std::runtime_error& run_error) {

        if (errorReport) {
            if (errorReport->type == ErrorReport::ErrorType::NotSetError) {
                errorReport->type = ErrorReport::ErrorType::InvalidSyntax;
            }

            errorReport->vecUserData.emplace_back(run_error.what());
            errorReport->strDevData = "bad-txns-null-verifier-failed-contexual-syntax-check";
        }

        strError = "bad-txns-null-verifier-failed-contexual-syntax-check";
        return error("%s : Verifier string failed to resolve. Please check string syntax - exception: %s\n", __func__, run_error.what());
    }
}

bool ContextualCheckTransferAsset(CAssetsCache* assetCache, const CAssetTransfer& transfer, const std::string& address, int nCandidateHeight, std::string& strError)
{
    strError = "";
    AssetType assetType;
    if (!IsAssetNameValid(transfer.strName, assetType)) {
        strError = strprintf("Invalid parameter: asset_name must only consist of valid characters and have a size between 3 and %d characters. See help for more details.", GetMaxAssetNameLength() - 1);
        return false;
    }

    if (transfer.nAmount <= 0) {
        strError = "Invalid parameter: asset amount can't be equal to or less than zero.";
        return false;
    }

    if (AreMessagesDeployed()) {
        // This is for the current testnet6 only.
        if (transfer.nAmount <= 0) {
            strError = "Invalid parameter: asset amount can't be equal to or less than zero.";
            return false;
        }

        if (transfer.message.empty() && transfer.nExpireTime > 0) {
            strError = "Invalid parameter: asset transfer expiration time requires a message to be attached to the transfer";
            return false;
        }

        if (transfer.nExpireTime < 0) {
            strError = "Invalid parameter: expiration time must be a positive value";
            return false;
        }

        if (transfer.message.size() && !CheckEncoded(transfer.message, strError)) {
            return false;
        }
    }

    // If the transfer is a message channel asset. Check to make sure that it is UNIQUE_ASSET_AMOUNT
    if (assetType == AssetType::MSGCHANNEL) {
        if (!AreMessagesDeployed()) {
            strError = "bad-txns-transfer-msgchannel-before-messaging-is-active";
            return false;
        }
    }

    if (assetType == AssetType::RESTRICTED) {
        if (!AreRestrictedAssetsDeployed()) {
            strError = "bad-txns-transfer-restricted-before-it-is-active";
            return false;
        }

        if (assetCache) {
            if (assetCache->CheckForGlobalRestriction(transfer.strName, true)) {
                strError = "bad-txns-transfer-restricted-asset-that-is-globally-restricted";
                return false;
            }
        }


        if (!transfer.ContextualCheckAgainstVerifyString(assetCache, address, nCandidateHeight, strError)) {
            error("%s : %s", __func__, strError);
            return false;
        }
    }

    // If the transfer is a qualifier channel asset.
    if (assetType == AssetType::QUALIFIER || assetType == AssetType::SUB_QUALIFIER) {
        if (!AreRestrictedAssetsDeployed()) {
            strError = "bad-txns-transfer-qualifier-before-it-is-active";
            return false;
        }
    }

    // DEPIN assets validation
    if (assetType == AssetType::DEPIN) {
        // DEPIN assets exist only from the unified fork on
        if (!AreDepinAssetsActiveInContext()) {
            strError = "bad-txns-depin-not-enabled: DEPIN assets are not active yet on this chain";
            return false;
        }

        // DEPIN assets are soulbound (non-transferable except by owner).
        if (transfer.nAmount <= 0) {
            strError = "bad-txns-depin-invalid-amount: DEPIN assets must transfer a positive amount";
            return false;
        }
    }

    return true;
}

bool CheckNewAsset(const CNewAsset& asset, std::string& strError)
{
    strError = "";

    AssetType assetType;
    if (!IsAssetNameValid(std::string(asset.strName), assetType)) {
        strError = strprintf(_("Invalid parameter: asset_name must only consist of valid characters and have a size between 3 and %d characters. See help for more details."), GetMaxAssetNameLength() - 1);
        return false;
    }

    if (assetType == AssetType::UNIQUE || assetType == AssetType::MSGCHANNEL) {
        if (asset.units != UNIQUE_ASSET_UNITS) {
            strError = _("Invalid parameter: units must be ") + std::to_string(UNIQUE_ASSET_UNITS);
            return false;
        }
        if (asset.nAmount != UNIQUE_ASSET_AMOUNT) {
            strError = _("Invalid parameter: amount must be ") + std::to_string(UNIQUE_ASSET_AMOUNT);
            return false;
        }
        if (asset.nReissuable != 0) {
            strError = _("Invalid parameter: reissuable must be 0");
            return false;
        }
    }

    if (assetType == AssetType::QUALIFIER || assetType == AssetType::SUB_QUALIFIER) {
        if (asset.units != QUALIFIER_ASSET_UNITS) {
            strError = _("Invalid parameter: units must be ") + std::to_string(QUALIFIER_ASSET_UNITS);
            return false;
        }
        if (asset.nAmount < QUALIFIER_ASSET_MIN_AMOUNT || asset.nAmount > QUALIFIER_ASSET_MAX_AMOUNT) {
            strError = _("Invalid parameter: amount must be between ") + std::to_string(QUALIFIER_ASSET_MIN_AMOUNT) + " - " + std::to_string(QUALIFIER_ASSET_MAX_AMOUNT);
            return false;
        }
        if (asset.nReissuable != 0) {
            strError = _("Invalid parameter: reissuable must be 0");
            return false;
        }
    }

    if (assetType == AssetType::DEPIN && asset.units != DEPIN_ASSET_UNITS) {
        strError = _("Invalid parameter: DEPIN assets must use units=0");
        return false;
    }

    if (IsAssetNameAnOwner(std::string(asset.strName))) {
        strError = _("Invalid parameters: asset_name can't have a '!' at the end of it. See help for more details.");
        return false;
    }

    if (asset.nAmount <= 0) {
        strError = _("Invalid parameter: asset amount can't be equal to or less than zero.");
        return false;
    }

    if (asset.nAmount > MAX_MONEY) {
        strError = _("Invalid parameter: asset amount greater than max money: ") + std::to_string(MAX_MONEY / COIN);
        return false;
    }

    if (asset.units < 0 || asset.units > 8) {
        strError = _("Invalid parameter: units must be between 0-8.");
        return false;
    }

    if (!CheckAmountWithUnits(asset.nAmount, asset.units)) {
        strError = _("Invalid parameter: amount must be divisible by the smaller unit assigned to the asset");
        return false;
    }

    if (asset.nReissuable != 0 && asset.nReissuable != 1) {
        strError = _("Invalid parameter: reissuable must be 0 or 1");
        return false;
    }

    if (asset.nHasIPFS != 0 && asset.nHasIPFS != 1) {
        strError = _("Invalid parameter: has_ipfs must be 0 or 1.");
        return false;
    }

    return true;
}

bool ContextualCheckNewAsset(CAssetsCache* assetCache, const CNewAsset& asset, std::string& strError, bool fCheckMempool)
{
    if (!AreAssetsDeployed() && !fUnitTest) {
        strError = "bad-txns-new-asset-when-assets-is-not-active";
        return false;
    }

    if (!CheckNewAsset(asset, strError))
        return false;

    // Check our current cache to see if the asset has been created yet
    if (assetCache->CheckIfAssetExists(asset.strName, true)) {
        strError = std::string(_("Invalid parameter: asset_name '")) + asset.strName + std::string(_("' has already been used"));
        return false;
    }

    // Check the mempool
    if (fCheckMempool) {
        if (mempool.mapAssetToHash.count(asset.strName)) {
            strError = _("Asset with this name is already in the mempool");
            return false;
        }
    }

    // Check the ipfs hash as it changes when messaging goes active
    if (asset.nHasIPFS && asset.strIPFSHash.size() != 34) {
        if (!AreMessagesDeployed()) {
            strError = _("Invalid parameter: ipfs_hash must be 46 characters. Txid must be valid 64 character hash");
            return false;
        } else {
            if (asset.strIPFSHash.size() != 32) {
                strError = _("Invalid parameter: ipfs_hash must be 46 characters. Txid must be valid 64 character hash");
                return false;
            }
        }
    }

    if (asset.nHasIPFS) {
        if (!CheckEncoded(asset.strIPFSHash, strError))
            return false;
    }

    return true;
}

bool CheckReissueAsset(const CReissueAsset& asset, std::string& strError)
{
    strError = "";

    if (asset.nAmount < 0 || asset.nAmount >= MAX_MONEY) {
        strError = _("Unable to reissue asset: amount must be 0 or larger");
        return false;
    }

    if (asset.nUnits > MAX_UNIT || asset.nUnits < -1) {
        strError = _("Unable to reissue asset: unit must be between 8 and -1");
        return false;
    }

    if (asset.nReissuable != 0 && asset.nReissuable != 1) {
        strError = _("Unable to reissue asset: reissuable must be 0 or 1");
        return false;
    }

    AssetType type;
    IsAssetNameValid(asset.strName, type);

    if (type == AssetType::DEPIN && asset.nUnits != -1 && asset.nUnits != DEPIN_ASSET_UNITS) {
        strError = _("Unable to reissue asset: DEPIN assets must keep units=0");
        return false;
    }

    if (type == AssetType::RESTRICTED) {
        // TODO Add checks for restricted asset if we can come up with any
    }

    return true;
}

bool ContextualCheckReissueAsset(CAssetsCache* assetCache, const CReissueAsset& reissue_asset, std::string& strError, const CTransaction& tx)
{
    LOCK(cs_main);
    return ContextualCheckReissueAsset(assetCache, reissue_asset, strError, tx, chainActive.Height() + 1);
}

bool ContextualCheckReissueAsset(CAssetsCache* assetCache, const CReissueAsset& reissue_asset, std::string& strError, const CTransaction& tx, int nCandidateHeight)
{
    // We are using this just to get the strAddress
    CReissueAsset reissue;
    std::string strAddress;
    if (!ReissueAssetFromTransaction(tx, reissue, strAddress)) {
        strError = "bad-txns-reissue-asset-contextual-check";
        return false;
    }

    // run non contextual checks
    if (!CheckReissueAsset(reissue_asset, strError))
        return false;

    // Check previous asset data with the reissuesd data
    CNewAsset prev_asset;
    if (!assetCache->GetAssetMetaDataIfExists(reissue_asset.strName, prev_asset)) {
        strError = _("Unable to reissue asset: asset_name '") + reissue_asset.strName + _("' doesn't exist in the database");
        return false;
    }

    if (!prev_asset.nReissuable) {
        // Check to make sure the asset can be reissued
        strError = _("Unable to reissue asset: reissuable is set to false");
        return false;
    }

    if (prev_asset.nAmount + reissue_asset.nAmount > MAX_MONEY) {
        strError = _("Unable to reissue asset: asset_name '") + reissue_asset.strName +
                   _("' the amount trying to reissue is to large");
        return false;
    }

    if (!CheckAmountWithUnits(reissue_asset.nAmount, prev_asset.units)) {
        strError = _("Unable to reissue asset: amount must be divisible by the smaller unit assigned to the asset");
        return false;
    }

    if (reissue_asset.nUnits < prev_asset.units && reissue_asset.nUnits != -1) {
        strError = _("Unable to reissue asset: unit must be larger than current unit selection");
        return false;
    }

    // Check the ipfs hash
    if (reissue_asset.strIPFSHash != "" && reissue_asset.strIPFSHash.size() != 34 && (AreMessagesDeployed() && reissue_asset.strIPFSHash.size() != 32)) {
        strError = _("Invalid parameter: ipfs_hash must be 34 bytes, Txid must be 32 bytes");
        return false;
    }

    if (reissue_asset.strIPFSHash != "") {
        if (!CheckEncoded(reissue_asset.strIPFSHash, strError))
            return false;
    }

    if (IsAssetNameAnRestricted(reissue_asset.strName)) {
        CNullAssetTxVerifierString new_verifier;
        bool fNotFound = false;

        // Try and get the verifier string if it was changed
        if (!tx.GetVerifierStringFromTx(new_verifier, strError, fNotFound)) {
            // If it return false for any other reason besides not being found, fail the transaction check
            if (!fNotFound) {
                return false;
            }
        }

        if (reissue_asset.nAmount > 0) {
            // If it wasn't found, get the current verifier and validate against it
            if (fNotFound) {
                CNullAssetTxVerifierString current_verifier;
                if (assetCache->GetAssetVerifierStringIfExists(reissue_asset.strName, current_verifier)) {
                    if (!ContextualCheckVerifierString(assetCache, nCandidateHeight, current_verifier.verifier_string, strAddress, strError))
                        return false;
                } else {
                    // This should happen, but if it does. The wallet needs to shutdown,
                    // TODO, remove this after restricted assets have been tested in testnet for some time, and this hasn't happened yet. It this has happened. Investigation is required by the dev team
                    error("%s : failed to get verifier string from a restricted asset, this shouldn't happen, database is out of sync. Reindex required. Please report this is to development team asset name: %s, txhash : %s",__func__, reissue_asset.strName, tx.GetHash().GetHex());
                    strError = "failed to get verifier string from a restricted asset, database is out of sync. Reindex required. Please report this is to development team";
                    return false;
                }
            } else {
                if (!ContextualCheckVerifierString(assetCache, nCandidateHeight, new_verifier.verifier_string, strAddress, strError))
                    return false;
            }
        }
    }


    return true;
}

bool ContextualCheckReissueAsset(CAssetsCache* assetCache, const CReissueAsset& reissue_asset, std::string& strError)
{
    // run non contextual checks
    if (!CheckReissueAsset(reissue_asset, strError))
        return false;

    // Check previous asset data with the reissuesd data
    if (assetCache) {
        CNewAsset prev_asset;
        if (!assetCache->GetAssetMetaDataIfExists(reissue_asset.strName, prev_asset)) {
            strError = _("Unable to reissue asset: asset_name '") + reissue_asset.strName +
                       _("' doesn't exist in the database");
            return false;
        }

        if (!prev_asset.nReissuable) {
            // Check to make sure the asset can be reissued
            strError = _("Unable to reissue asset: reissuable is set to false");
            return false;
        }

        if (prev_asset.nAmount + reissue_asset.nAmount > MAX_MONEY) {
            strError = _("Unable to reissue asset: asset_name '") + reissue_asset.strName +
                       _("' the amount trying to reissue is to large");
            return false;
        }

        if (!CheckAmountWithUnits(reissue_asset.nAmount, prev_asset.units)) {
            strError = _("Unable to reissue asset: amount must be divisible by the smaller unit assigned to the asset");
            return false;
        }

        if (reissue_asset.nUnits < prev_asset.units && reissue_asset.nUnits != -1) {
            strError = _("Unable to reissue asset: unit must be larger than current unit selection");
            return false;
        }
    }

    // Check the ipfs hash
    if (reissue_asset.strIPFSHash != "" && reissue_asset.strIPFSHash.size() != 34 && (AreMessagesDeployed() && reissue_asset.strIPFSHash.size() != 32)) {
        strError = _("Invalid parameter: ipfs_hash must be 34 bytes, Txid must be 32 bytes");
        return false;
    }

    if (reissue_asset.strIPFSHash != "") {
        if (!CheckEncoded(reissue_asset.strIPFSHash, strError))
            return false;
    }

    return true;
}

bool ContextualCheckUniqueAssetTx(CAssetsCache* assetCache, std::string& strError, const CTransaction& tx)
{
    for (auto out : tx.vout)
    {
        if (IsScriptNewUniqueAsset(out.scriptPubKey))
        {
            CNewAsset asset;
            std::string strAddress;
            if (!AssetFromScript(out.scriptPubKey, asset, strAddress)) {
                strError = "bad-txns-issue-unique-serialization-failed";
                return false;
            }

            if (!ContextualCheckUniqueAsset(assetCache, asset, strError))
                return false;
        }
    }

    return true;
}

bool ContextualCheckUniqueAsset(CAssetsCache* assetCache, const CNewAsset& unique_asset, std::string& strError)
{
    if (!ContextualCheckNewAsset(assetCache, unique_asset, strError))
        return false;

    return true;
}

std::string GetUserErrorString(const ErrorReport& report)
{
    switch (report.type) {
        case ErrorReport::ErrorType::NotSetError: return _("Error not set");
        case ErrorReport::ErrorType::InvalidQualifierName: return _("Invalid Qualifier Name: ") + report.vecUserData[0];
        case ErrorReport::ErrorType::EmptyString: return _("Verifier string is empty");
        case ErrorReport::ErrorType::LengthToLarge: return _("Length is to large. Please use a smaller length");
        case ErrorReport::ErrorType::InvalidSubExpressionFormula: return _("Invalid expressions in verifier string: ") + report.vecUserData[0];
        case ErrorReport::ErrorType::InvalidSyntax: return _("Invalid syntax: ") + report.vecUserData[0];
        case ErrorReport::ErrorType::AssetDoesntExist: return _("Asset doesn't exist: ") + report.vecUserData[0];
        case ErrorReport::ErrorType::FailedToVerifyAgainstAddress: return _("This address doesn't contain the correct tags to pass the verifier string check: ") + report.vecUserData[0];
        case ErrorReport::ErrorType::EmptySubExpression: return _("The verifier string has two operators without a tag between them");
        case ErrorReport::ErrorType::UnknownOperator: return _("The symbol: '") + report.vecUserData[0] + _("' is not a valid character in the expression: ") + report.vecUserData[1];
        case ErrorReport::ErrorType::ParenthesisParity: return _("Every '(' must have a corresponding ')' in the expression: ") + report.vecUserData[0];
        case ErrorReport::ErrorType::VariableNotFound: return _("Variable is not allow in the expression: '") + report.vecUserData[0] + "'";;
        default:
            return _("Error not set");
    }
}
