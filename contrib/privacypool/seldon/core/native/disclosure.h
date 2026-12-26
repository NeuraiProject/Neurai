// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
#ifndef NEURAI_SELDON_DISCLOSURE_H
#define NEURAI_SELDON_DISCLOSURE_H

#include <reserve.h>
#include <rpc/protocol.h>
#include <support/allocators/secure.h>
#include <validation.h>
#include <consensus/merkle.h>
#include <chainparamsbase.h>

extern "C" int32_t neurai_seldon_disclose(uint32_t, const unsigned char*, const unsigned char*,
                                          size_t, unsigned char*, size_t);

namespace seldon_audit {
enum Operation : uint32_t { VIEW, AUDIT, ADDRESS, INSPECT, PROVE, VERIFY };
constexpr size_t ADDRESS_BYTES = seldon_ipa::ADDRESS_LEN;
constexpr size_t PAYMENT_BYTES = 8 + ADDRESS_BYTES;
constexpr size_t OPENING_BYTES = 32;

inline seldon::Bytes Scope()
{
    const auto& chain = GetParams();
    if (chain.NetworkIDString() == CBaseChainParams::MAIN || !seldon::Configured() || !seldon::Settings().valid())
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Seldon disclosure requires a scheduled test network");
    const auto& genesis = chain.GetConsensus().hashGenesisBlock;
    seldon::Bytes bytes(genesis.begin(), genesis.end());
    bytes.resize(36);
    WriteLE32(bytes.data() + 32, seldon::ActivationHeight());
    const auto profile = ParseHex(seldon::Settings().Keys());
    bytes.insert(bytes.end(), profile.begin(), profile.end());
    return bytes;
}

inline SecureVector Call(Operation op, const SecureVector& key, const seldon::Bytes& row = {})
{
    const auto scope = Scope();
    SecureVector input;
    input.reserve(key.size() + row.size());
    input.insert(input.end(), key.begin(), key.end());
    input.insert(input.end(), row.begin(), row.end());
    SecureVector result(4096);
    int size = neurai_seldon_disclose(op, scope.data(), input.data(), input.size(), result.data(), result.size());
    if (size < 0 || size > int(result.size()))
        throw JSONRPCError(RPC_INTERNAL_ERROR, "Seldon disclosure adapter failure");
    result.resize(size);
    return result;
}

inline int Height(const UniValue& value)
{
    int32_t height;
    if ((!value.isNum() && !value.isStr()) ||
        !ParseInt32(value.isNum() ? value.getValStr() : value.get_str(), &height) ||
        height < seldon::ActivationHeight())
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Expected a confirmed height at or after Seldon activation");
    return height;
}

// Read only blocks from the validated active chain. Check the original end
// hash again after scanning so no mixed-branch report can leave the node.
inline uint256 Anchor(int height)
{
    LOCK(cs_main);
    const auto* index = chainActive[height];
    if (!index || !seldon::Enabled(height))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Seldon block is not active");
    return index->GetBlockHash();
}

inline void Read(int height, CBlock& block)
{
    const CBlockIndex* index;
    {
        LOCK(cs_main);
        index = chainActive[height];
        if (!index || !(index->nStatus & BLOCK_HAVE_DATA))
            throw JSONRPCError(RPC_DATABASE_ERROR, "Missing Seldon block, use an archival node");
    }
    bool mutated = false;
    if (!ReadBlockFromDisk(block, index, GetParams().GetConsensus()) ||
        BlockMerkleRoot(block, &mutated) != block.hashMerkleRoot || mutated)
        throw JSONRPCError(RPC_DATABASE_ERROR, "Failed to verify Seldon block data");
}

inline seldon::Bytes Payment(const UniValue& txid, int height, uint256& blockhash)
{
    Scope();
    if (!txid.isStr() || txid.get_str().size() != 64 || !IsHex(txid.get_str()))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Expected a payment transaction ID");
    const auto hash = uint256S(txid.get_str());
    blockhash = Anchor(height);
    CBlock block;
    Read(height, block);
    seldon::Bytes row;
    for (const auto& tx : block.vtx) {
        if (tx->GetHash() != hash) continue;
        if (seldon::Row(*tx, row) && !row.empty() && (row[0] == 2 || row[0] == 4 || row[0] == 5) &&
            block.GetHash() == blockhash && Anchor(height) == blockhash) return row;
        break;
    }
    throw JSONRPCError(RPC_INVALID_PARAMETER, "Expected a confirmed private payment in the selected active block");
}
} // namespace seldon_audit
#endif
