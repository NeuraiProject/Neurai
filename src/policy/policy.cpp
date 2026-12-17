// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2016 The Bitcoin Core developers
// Copyright (c) 2017-2021 The Neurai developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// NOTE: This file is intended to be customised by the end user, and includes only local node policy logic

#include "policy/policy.h"
#ifdef ENABLE_SELDON
#include "reserve.h"
#include "work.h"
#endif

#include "consensus/params.h"
#include "consensus/validation.h"
#include "validation.h"
#include "coins.h"
#include "pubkey.h"
#include "serialize.h"
#include "tinyformat.h"
#include "util.h"
#include "utilstrencodings.h"

#include <algorithm>
#include <limits>

static size_t EstimateWitnessInputVBytes(int witnessversion, const std::vector<unsigned char>& witnessprogram)
{
    // Native segwit v0 keyhash spend, kept as the historical baseline.
    if (witnessversion == 0) {
        return (32 + 4 + 1 + (107 / WITNESS_SCALE_FACTOR) + 4);
    }

    // AuthScript: generic witness v1 and the strict families (v2 PQ, v3 ECDSA),
    // all with a 32-byte program and a witness of the shape
    //   [authType, signature, pubkey, ..., witnessScript].
    //
    // The strict families reveal their spend type through the version. Generic
    // v1 does not: its 32 bytes hide whether the spend will be PQ, ECDSA or a
    // contract. As a documented POLICY CHOICE (not an upper bound: a v1
    // contract with several arguments or signatures can cost more) a v1 output
    // is estimated as the wallet's default template, a PQ key with OP_TRUE.
    // Before this, v1 outputs fell through to the 107-byte ECDSA estimate and
    // PQ dust thresholds came out roughly nine times too low.
    if ((witnessversion == 1 || IsStrictAuthScriptWitnessVersion(witnessversion)) && witnessprogram.size() == 32) {
        const size_t base_bytes = 32 + 4 + 1 + 4;
        size_t sig_bytes = 0;
        size_t pubkey_bytes = 0;
        if (witnessversion == 1 || witnessversion == STRICT_AUTHSCRIPT_WITNESS_V2_PQ) {
            sig_bytes = ML_DSA_44_SIG_SIZE + 1;
            pubkey_bytes = 1 + ML_DSA_44_PUBKEY_SIZE;
        } else {
            sig_bytes = 72 + 1;   // max DER signature + sighash byte
            pubkey_bytes = 33;    // compressed secp256k1
        }
        const size_t witness_bytes =
                1 /* stack item count */ +
                GetSizeOfCompactSize(1) + 1 +                       // authType
                GetSizeOfCompactSize(sig_bytes) + sig_bytes +       // signature
                GetSizeOfCompactSize(pubkey_bytes) + pubkey_bytes + // pubkey
                GetSizeOfCompactSize(1) + 1;                        // OP_TRUE
        return base_bytes + (witness_bytes / WITNESS_SCALE_FACTOR);
    }

    return (32 + 4 + 1 + (107 / WITNESS_SCALE_FACTOR) + 4);
}

CAmount GetDustThreshold(const CTxOut& txout, const CFeeRate& dustRelayFeeIn)
{
    // "Dust" is defined in terms of dustRelayFee,
    // which has units satoshis-per-kilobyte.
    // If you'd pay more in fees than the value of the output
    // to spend something, then we consider it dust.
    // A typical spendable non-segwit txout is 34 bytes big, and will
    // need a CTxIn of at least 148 bytes to spend:
    // so dust is a spendable txout less than
    // 182*dustRelayFee/1000 (in satoshis).
    // 546 satoshis at the default rate of 3000 sat/kB.
    // A typical spendable segwit txout is 31 bytes big, and will
    // need a CTxIn of at least 67 bytes to spend:
    // so dust is a spendable txout less than
    // 98*dustRelayFee/1000 (in satoshis).
    // 294 satoshis at the default rate of 3000 sat/kB.
    if (txout.scriptPubKey.IsUnspendable())
        return 0;

    size_t nSize = GetSerializeSize(txout, SER_DISK, 0);
    int witnessversion = 0;
    std::vector<unsigned char> witnessprogram;

    if (txout.scriptPubKey.IsWitnessProgram(witnessversion, witnessprogram)) {
        // sum the sizes of the parts of a transaction input
        // with 75% segwit discount applied to the script size.
        nSize += EstimateWitnessInputVBytes(witnessversion, witnessprogram);
    } else {
        nSize += (32 + 4 + 1 + 107 + 4); // the 148 mentioned above
    }

    return dustRelayFeeIn.GetFee(nSize);
}

bool IsDust(const CTxOut& txout, const CFeeRate& dustRelayFeeIn)
{

    if (txout.scriptPubKey.IsAssetScript())
        return false;
    else
        return (txout.nValue < GetDustThreshold(txout, dustRelayFeeIn));
}

bool IsStandard(const CScript& scriptPubKey, txnouttype& whichType, const bool witnessEnabled) {
    std::vector<std::vector<unsigned char> > vSolutions;
    if (!Solver(scriptPubKey, whichType, vSolutions))
        return false;

    int assetWitnessVersion = 0;
    std::vector<unsigned char> assetWitnessProgram;
    if (!witnessEnabled && GetAssetScriptWitnessProgram(scriptPubKey, assetWitnessVersion, assetWitnessProgram)) {
        return false;
    }


    if (whichType == TX_MULTISIG) {
        unsigned char m = vSolutions.front()[0];
        unsigned char n = vSolutions.back()[0];
        // Support up to x-of-3 multisig txns as standard
        if (n < 1 || n > 3)
            return false;
        if (m < 1 || m > n)
            return false;
    } else if (whichType == TX_NULL_DATA &&
               (!fAcceptDatacarrier || scriptPubKey.size() > GetMaxDatacarrierBytes()))
        return false;
    else if (whichType == TX_RESTRICTED_ASSET_DATA && scriptPubKey.size() > GetMaxOPReturnRelay())
        return false;
    else if (!witnessEnabled && (whichType == TX_WITNESS_V0_KEYHASH || whichType == TX_WITNESS_V0_SCRIPTHASH))
        return false;
    // Below the unified fork an asset part after any 25 bytes is an asset, as
    // in 1.0.7, but only after a P2PKH script is it relayed: the other prefixes
    // stop being assets at the fork.
    else if ((whichType == TX_NEW_ASSET || whichType == TX_REISSUE_ASSET || whichType == TX_TRANSFER_ASSET) &&
             !IsStrictAuthScriptActiveInContext() &&
             !(scriptPubKey[0] == OP_DUP && scriptPubKey[1] == OP_HASH160 && scriptPubKey[2] == 0x14 &&
               scriptPubKey[23] == OP_EQUALVERIFY && scriptPubKey[24] == OP_CHECKSIG))
        return false;

    return whichType != TX_NONSTANDARD ;
}

bool IsStandardTx(const CTransaction& tx, std::string& reason, const bool witnessEnabled)
{
    if (tx.nVersion > CTransaction::MAX_STANDARD_VERSION || tx.nVersion < 1) {
#ifdef ENABLE_SELDON
        if (!IsSeldonSpend(tx) || !seldon::Configured())
#endif
        {
            reason = "version";
            return false;
        }
    }

    // NIP-014: limit reference inputs
    if (tx.nVersion == 3 && tx.vrefin.size() > MAX_STANDARD_REFINPUTS) {
        reason = "too-many-refinputs";
        return false;
    }

    // Extremely large transactions with lots of inputs can cost the network
    // almost as much to process as they cost the sender in fees, because
    // computing signature hashes is O(ninputs*txsize). Limiting transactions
    // to MAX_STANDARD_TX_WEIGHT mitigates CPU exhaustion attacks.
    unsigned int sz = GetTransactionWeight(tx);
    if (sz >= MAX_STANDARD_TX_WEIGHT) {
        reason = "tx-size";
        return false;
    }

    // Transactions smaller than 65 bytes without witness are not relayed: one
    // of exactly 64 bytes can be read as an inner node of the Merkle tree, and
    // the consensus cleanup (BIP-54) makes it invalid.
    if (::GetSerializeSize(tx, SER_NETWORK, PROTOCOL_VERSION | SERIALIZE_TRANSACTION_NO_WITNESS) < MIN_STANDARD_TX_NONWITNESS_SIZE) {
        reason = "tx-size-small";
        return false;
    }

    for (const CTxIn& txin : tx.vin)
    {
        // Biggest 'standard' txin is a 15-of-15 P2SH multisig with compressed
        // keys (remember the 520 byte limit on redeemScript size). That works
        // out to a (15*(33+1))+3=513 byte redeemScript, 513+1+15*(73+1)+3=1627
        // bytes of scriptSig, which we round off to 1650 bytes for some minor
        // future-proofing. That's also enough to spend a 20-of-20
        // CHECKMULTISIG scriptPubKey, though such a scriptPubKey is not
        // considered standard.
        if (txin.scriptSig.size() > 1650) {
            reason = "scriptsig-size";
            return false;
        }
        if (!txin.scriptSig.IsPushOnly()) {
            reason = "scriptsig-not-pushonly";
            return false;
        }
    }

    unsigned int nDataOut = 0;
    unsigned int nAssetDataOut = 0;
    txnouttype whichType;
    for (const CTxOut& txout : tx.vout) {
        if (!::IsStandard(txout.scriptPubKey, whichType, witnessEnabled)) {
#ifdef ENABLE_SELDON
            // Only the canonical first output can exceed the normal data
            // limit. The next-block admission check still verifies the proof.
            if (fAcceptDatacarrier && whichType == TX_NULL_DATA && &txout == &tx.vout.front() &&
                txout.scriptPubKey.size() > GetMaxDatacarrierBytes() && seldon::Configured()) {
                seldon::Bytes row;
                seldon::Work work;
                if (seldon::Row(tx, row) && work.Add(row, true, true)) {
                    ++nDataOut;
                    continue;
                }
            }
#endif
            reason = "scriptpubkey";
            return false;
        }

        if (whichType == TX_NULL_DATA)
            nDataOut++;
        else if (whichType == TX_RESTRICTED_ASSET_DATA)
            nAssetDataOut++;
        else if ((whichType == TX_MULTISIG) && (!fIsBareMultisigStd)) {
            reason = "bare-multisig";
            return false;
        } else if (IsDust(txout, ::dustRelayFee)) {
            reason = "dust";
            return false;
        }
    }

    // only one OP_RETURN txout is permitted
    if (nDataOut > 1) {
        reason = "multi-op-return";
        return false;
    }

    // only one hundred OP_NEURAI_ASSET txout is permitted
    if (nAssetDataOut > 100) {
        reason = "tomany-op-xna-asset";
        return false;
    }

    return true;
}

/**
 * Check transaction inputs to mitigate two
 * potential denial-of-service attacks:
 *
 * 1. scriptSigs with extra data stuffed into them,
 *    not consumed by scriptPubKey (or P2SH script)
 * 2. P2SH scripts with a crazy number of expensive
 *    CHECKSIG/CHECKMULTISIG operations
 *
 * Why bother? To avoid denial-of-service attacks; an attacker
 * can submit a standard HASH... OP_EQUAL transaction,
 * which will get accepted into blocks. The redemption
 * script can be anything; an attacker could use a very
 * expensive-to-check-upon-redemption script like:
 *   DUP CHECKSIG DROP ... repeated 100 times... OP_1
 */
bool AreInputsStandard(const CTransaction& tx, const CCoinsViewCache& mapInputs, const OptionalSigOpCosts& optional)
{
    if (tx.IsCoinBase())
        return true; // Coinbases don't use vin normally

    for (unsigned int i = 0; i < tx.vin.size(); i++)
    {
        const CTxOut& prev = mapInputs.AccessCoin(tx.vin[i].prevout).out;

        std::vector<std::vector<unsigned char> > vSolutions;
        txnouttype whichType;
        // get the scriptPubKey corresponding to this input:
        const CScript& prevScript = prev.scriptPubKey;
        if (!Solver(prevScript, whichType, vSolutions))
            return false;

        if (whichType == TX_SCRIPTHASH)
        {
            std::vector<std::vector<unsigned char> > stack;
            // convert the scriptSig into a stack, so we can inspect the redeemScript
            if (!EvalScript(stack, tx.vin[i].scriptSig, SCRIPT_VERIFY_NONE, BaseSignatureChecker(), SIGVERSION_BASE))
                return false;
            if (stack.empty())
                return false;
            CScript subscript(stack.back().begin(), stack.back().end());
            if (subscript.GetSigOpCount(true, optional) > MAX_P2SH_SIGOPS) {
                return false;
            }
        }
    }

    return true;
}

bool IsWitnessStandard(const CTransaction& tx, const CCoinsViewCache& mapInputs,
                        bool largeWitnessItemsActive, script_verify_flags treeFlags)
{
    if (tx.IsCoinBase())
        return true; // Coinbases are skipped

    unsigned int zkOps = 0;
    for (unsigned int i = 0; i < tx.vin.size(); i++)
    {
        // We don't care if witness for this input is empty, since it must not be bloated.
        // If the script is invalid without witness, it would be caught sooner or later during validation.
        if (tx.vin[i].scriptWitness.IsNull())
            continue;

        const CTxOut &prev = mapInputs.AccessCoin(tx.vin[i].prevout).out;

        // get the scriptPubKey corresponding to this input:
        CScript prevScript = prev.scriptPubKey;

        if (prevScript.IsPayToScriptHash()) {
            std::vector <std::vector<unsigned char> > stack;
            // If the scriptPubKey is P2SH, we try to extract the redeemScript casually by converting the scriptSig
            // into a stack. We do not check IsPushOnly nor compare the hash as these will be done later anyway.
            // If the check fails at this stage, we know that this txid must be a bad one.
            if (!EvalScript(stack, tx.vin[i].scriptSig, SCRIPT_VERIFY_NONE, BaseSignatureChecker(), SIGVERSION_BASE))
                return false;
            if (stack.empty())
                return false;
            prevScript = CScript(stack.back().begin(), stack.back().end());
        }

        int witnessversion = 0;
        std::vector<unsigned char> witnessprogram;

        // Non-witness program must not be associated with any witness
        if (!prevScript.IsWitnessProgram(witnessversion, witnessprogram) &&
            !GetAssetScriptWitnessProgram(prevScript, witnessversion, witnessprogram))
            return false;

        if (witnessversion == 1 && witnessprogram.size() == 32 &&
            (treeFlags & SCRIPT_VERIFY_ZKVERIFY)) {
            const auto& witness = tx.vin[i].scriptWitness;
            size_t scriptIndex = witness.stack.size()-1;
            if ((treeFlags & SCRIPT_VERIFY_AUTHSCRIPT_TREE) && witness.stack[0].size()==1 &&
                witness.stack[0][0]>=0x10 && witness.stack[0][0]<=0x12) {
                size_t offset;
                if (!ParseAuthScriptTreeWitness(witness, offset)) return false;
                --scriptIndex;
            }
            const auto& bytes = witness.stack[scriptIndex];
            zkOps += CScript(bytes.begin(), bytes.end()).CountZKVerify();
            if (zkOps > 4) return false;
        }

        // Strict AuthScript families: the witness is a fixed 4-item template.
        // Consensus enforces the exact shape; policy additionally bounds the
        // item sizes so oversized junk never reaches script verification.
        if (IsStrictAuthScriptWitnessVersion(witnessversion) && witnessprogram.size() == 32) {
            const auto& stack = tx.vin[i].scriptWitness.stack;
            if (stack.size() != 4)
                return false;
            const size_t maxSig = (witnessversion == STRICT_AUTHSCRIPT_WITNESS_V2_PQ) ? ML_DSA_44_SIG_SIZE + 1 : 73;
            const size_t maxPubKey = (witnessversion == STRICT_AUTHSCRIPT_WITNESS_V2_PQ) ? 1 + ML_DSA_44_PUBKEY_SIZE : 33;
            if (stack[0].size() != 1 || stack[1].size() > maxSig || stack[2].size() > maxPubKey || stack[3].size() != 1)
                return false;
            continue;
        }

        if (witnessversion == 1 && witnessprogram.size() == 32 &&
            (treeFlags & SCRIPT_VERIFY_AUTHSCRIPT_TREE)) {
            const auto& witness = tx.vin[i].scriptWitness;
            if (!witness.stack.empty() && witness.stack[0].size() == 1 &&
                witness.stack[0][0] >= 0x10 && witness.stack[0][0] <= 0x12) {
                size_t offset;
                if (!ParseAuthScriptTreeWitness(witness, offset) ||
                    witness.stack.size()-offset-2 > MAX_STACK_SIZE) return false;
                for (size_t j=offset; j+2<witness.stack.size(); ++j)
                    if (witness.stack[j].size() > EffectiveMaxScriptElementSize(treeFlags)) return false;
            }
        }

        // Check P2WSH standard limits
        if (witnessversion == 0 && witnessprogram.size() == 32) {
            if (tx.vin[i].scriptWitness.stack.back().size() > MAX_STANDARD_P2WSH_SCRIPT_SIZE)
                return false;
            size_t sizeWitnessStack = tx.vin[i].scriptWitness.stack.size() - 1;
            if (sizeWitnessStack > MAX_STANDARD_P2WSH_STACK_ITEMS)
                return false;
            const size_t maxItemSize = largeWitnessItemsActive
                ? MAX_CSFS_STANDARD_P2WSH_STACK_ITEM_SIZE
                : MAX_STANDARD_P2WSH_STACK_ITEM_SIZE;
            for (unsigned int j = 0; j < sizeWitnessStack; j++) {
                if (tx.vin[i].scriptWitness.stack[j].size() > maxItemSize)
                    return false;
            }
        }
    }
    return true;
}

CFeeRate incrementalRelayFee = CFeeRate(DEFAULT_INCREMENTAL_RELAY_FEE);
CFeeRate dustRelayFee = CFeeRate(DUST_RELAY_TX_FEE);
unsigned int nBytesPerSigOp = DEFAULT_BYTES_PER_SIGOP;

uint64_t GetMaxStandardTxPoseidonWork(int nHeight, const Consensus::Params& params)
{
    return params.IsBlockTimeReductionActive(nHeight) ? MAX_STANDARD_TX_POSEIDON_WORK_NIP028 : MAX_STANDARD_TX_POSEIDON_WORK;
}

uint64_t GetMaxStandardTxAssetAuthWork(int nHeight, const Consensus::Params& params)
{
    return params.IsBlockTimeReductionActive(nHeight) ? MAX_STANDARD_TX_ASSETAUTH_WORK_NIP028 : MAX_STANDARD_TX_ASSETAUTH_WORK;
}

int64_t GetMaxStandardTxWitnessSigOps(int nHeight, const Consensus::Params& params)
{
    return params.IsBlockTimeReductionActive(nHeight) ? MAX_STANDARD_TX_WITNESS_SIGOPS_NIP028
                                                       : std::numeric_limits<int64_t>::max();
}

int64_t GetVirtualTransactionSize(int64_t nWeight, int64_t nSigOpCost)
{
    return GetVirtualTransactionSize(nWeight, nSigOpCost, 0);
}

int64_t GetVirtualTransactionSize(int64_t nWeight, int64_t nSigOpCost, int64_t nWorkWeight)
{
    return (std::max({nWeight, nSigOpCost * nBytesPerSigOp, nWorkWeight}) + WITNESS_SCALE_FACTOR - 1) / WITNESS_SCALE_FACTOR;
}

bool IsWorkWeightActive(int nHeight, const Consensus::Params& params)
{
    return params.IsBlockTimeReductionActive(nHeight);
}

int64_t GetTransactionWorkWeight(uint64_t nPoseidonWork, uint64_t nAssetAuthWork, int nHeight,
                                 const Consensus::Params& params)
{
    if (!IsWorkWeightActive(nHeight, params)) return 0;
    // Saturate instead of overflowing: no block can hold that much work.
    const auto weigh = [](uint64_t work, int64_t factor) -> int64_t {
        const uint64_t cap = static_cast<uint64_t>(std::numeric_limits<int64_t>::max() / factor);
        return static_cast<int64_t>(std::min(work, cap)) * factor;
    };
    return std::max(weigh(nPoseidonWork, WORK_WEIGHT_PER_POSEIDON_PERMUTATION),
                    weigh(nAssetAuthWork, WORK_WEIGHT_PER_ASSETAUTH_UNIT));
}

int64_t GetVirtualTransactionSize(const CTransaction& tx, int64_t nSigOpCost)
{
    return GetVirtualTransactionSize(GetTransactionWeight(tx), nSigOpCost);
}
