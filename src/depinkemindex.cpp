// Copyright (c) 2026 The Neurai developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "depinkemindex.h"

#include "chain.h"
#include "coins.h"
#include "chainparams.h"
#include "dbwrapper.h"
#include "primitives/block.h"
#include "script/script.h"
#include "undo.h"
#include "util.h"
#include "utilstrencodings.h"
#include "validation.h"

#include <memory>
#include <tuple>

namespace depinkem {
namespace {

const char DB_SCHEMA = 'V';
const char DB_TIP = 'T';          // last marked block, where startup resumes
const char DB_BLOCK = 'B';        // marker: block hash -> number of registrations
const char DB_REGISTRATION = 'R'; // (dest_id, suite, txid) -> Registration

const size_t INDEX_CACHE_BYTES = 4 << 20;
const size_t INDEX_BATCH_BYTES = 16 << 20;

std::unique_ptr<CDBWrapper> g_db;
bool g_ready = false;

using RegistrationKey = std::pair<char, std::pair<std::vector<unsigned char>, std::pair<uint8_t, uint256>>>;

RegistrationKey KeyOf(const std::vector<unsigned char>& destination, uint8_t suite, const uint256& txid)
{
    return std::make_pair(DB_REGISTRATION, std::make_pair(destination, std::make_pair(suite, txid)));
}

fs::path IndexPath()
{
    return GetDataDir() / "indexes" / "depinkem";
}

void WriteBlock(CDBBatch& batch, const CBlockIndex* pindex, const std::vector<Registration>& registrations)
{
    for (const auto& registration : registrations)
        batch.Write(KeyOf(registration.destination, registration.suite, registration.txid), registration);
    batch.Write(std::make_pair(DB_BLOCK, pindex->GetBlockHash()), static_cast<uint32_t>(registrations.size()));
    batch.Write(DB_TIP, pindex->GetBlockHash());
}

bool InActiveChain(const Registration& registration)
{
    const CBlockIndex* pindex = chainActive[registration.height];
    return pindex && pindex->GetBlockHash() == registration.blockHash;
}

} // namespace

int IndexStartHeight(const CChainParams& chainparams)
{
    return std::max(1, chainparams.GetConsensus().nOptInFeaturesHeight);
}

void BuildBlockRegistrations(const CBlock& block, const CBlockUndo& undo, const CBlockIndex* pindex,
                             std::vector<Registration>& out)
{
    out.clear();
    // Strict scripts are solved as the rules of the block's height say
    CStrictAuthScriptContext strict(GetParams().GetConsensus().IsStrictAuthScriptActive(pindex->nHeight));
    for (size_t i = 1; i < block.vtx.size() && i - 1 < undo.vtxundo.size(); ++i) {
        const CTransaction& tx = *block.vtx[i];
        if (!HasNkemOutput(tx) || undo.vtxundo[i - 1].vprevout.size() != 1) continue;
        DepinRecipient owner;
        Registration registration;
        if (!CheckNkemRegistration(tx, undo.vtxundo[i - 1].vprevout[0].out, owner, registration.ek)) continue;
        registration.destination = owner.Id();
        registration.suite = DEPIN_KEM_SUITE;
        registration.txid = tx.GetHash();
        registration.blockHash = pindex->GetBlockHash();
        registration.height = pindex->nHeight;
        registration.txIndex = i;
        out.push_back(std::move(registration));
    }
}

bool IndexConnectedBlock(const CBlock& block, const CBlockUndo& undo, const CBlockIndex* pindex,
                         std::set<std::string>* registered)
{
    // Not open yet: the startup catch-up will index the block
    if (!g_db) return true;
    std::vector<Registration> registrations;
    BuildBlockRegistrations(block, undo, pindex, registrations);
    if (registered) {
        for (const auto& registration : registrations) {
            DepinRecipient owner;
            Registration previous;
            if (DepinRecipient::FromId(registration.destination, owner) && !GetRegistration(owner, previous))
                registered->insert(owner.Address());
        }
    }
    CDBBatch batch(*g_db);
    WriteBlock(batch, pindex, registrations);
    return g_db->WriteBatch(batch);
}

bool BlockHasRegistrations(const uint256& blockHash)
{
    uint32_t count = 0;
    return g_db && g_db->Read(std::make_pair(DB_BLOCK, blockHash), count) && count > 0;
}

bool InitIndex(const CChainParams& chainparams, std::string& error)
{
    LOCK(cs_main);
    g_db.reset();
    g_ready = false;
    if (!fPubKeyIndex) return true;

    g_db.reset(new CDBWrapper(IndexPath(), INDEX_CACHE_BYTES));
    uint8_t schema = 0;
    if (!g_db->Read(DB_SCHEMA, schema) || schema != INDEX_SCHEMA) {
        LogPrintf("DePIN KEM index: new or schema changed, building it from the blocks\n");
        g_db.reset();
        g_db.reset(new CDBWrapper(IndexPath(), INDEX_CACHE_BYTES, false, true));
        if (!g_db->Write(DB_SCHEMA, INDEX_SCHEMA, true)) {
            error = _("Failed to write the DePIN KEM index");
            return false;
        }
    }

    const int start = IndexStartHeight(chainparams);
    int resume = start;
    uint256 tip;
    if (g_db->Read(DB_TIP, tip)) {
        const auto it = mapBlockIndex.find(tip);
        if (it != mapBlockIndex.end()) {
            const CBlockIndex* fork = chainActive.FindFork(it->second);
            if (fork) resume = std::max(start, fork->nHeight + 1);
        }
    }

    CDBBatch batch(*g_db);
    int indexed = 0;
    for (int height = resume; height <= chainActive.Height(); ++height) {
        const CBlockIndex* pindex = chainActive[height];
        if (g_db->Exists(std::make_pair(DB_BLOCK, pindex->GetBlockHash()))) continue;
        if (!(pindex->nStatus & BLOCK_HAVE_DATA) || !(pindex->nStatus & BLOCK_HAVE_UNDO)) {
            error = strprintf(_("The DePIN KEM index needs block %d, which is not on disk; restart with -reindex"), height);
            return false;
        }
        CBlock block;
        CBlockUndo undo;
        if (!ReadBlockFromDisk(block, pindex, chainparams.GetConsensus()) ||
            !UndoReadFromDisk(undo, pindex->GetUndoPos(), pindex->pprev->GetBlockHash())) {
            error = strprintf(_("Failed to read block %d for the DePIN KEM index"), height);
            return false;
        }
        std::vector<Registration> registrations;
        BuildBlockRegistrations(block, undo, pindex, registrations);
        WriteBlock(batch, pindex, registrations);
        ++indexed;
        if (batch.SizeEstimate() > INDEX_BATCH_BYTES) {
            if (!g_db->WriteBatch(batch)) {
                error = _("Failed to write the DePIN KEM index");
                return false;
            }
            batch.Clear();
        }
    }
    if (!g_db->WriteBatch(batch, true)) {
        error = _("Failed to write the DePIN KEM index");
        return false;
    }
    g_ready = true;
    LogPrintf("DePIN KEM index: %d blocks indexed at startup, synced to height %d\n", indexed, chainActive.Height());
    return true;
}

void ShutdownIndex()
{
    g_ready = false;
    g_db.reset();
}

bool IsReady()
{
    return g_db && g_ready;
}

bool GetRegistration(const DepinRecipient& owner, Registration& out, uint8_t suite)
{
    AssertLockHeld(cs_main);
    if (!g_db) return false;
    const auto destination = owner.Id();
    std::unique_ptr<CDBIterator> cursor(g_db->NewIterator());
    cursor->Seek(KeyOf(destination, suite, uint256()));
    bool found = false;
    while (cursor->Valid()) {
        RegistrationKey key;
        if (!cursor->GetKey(key) || key.first != DB_REGISTRATION || key.second.first != destination ||
            key.second.second.first != suite)
            break;
        Registration registration;
        if (cursor->GetValue(registration) && InActiveChain(registration) &&
            (!found || std::make_tuple(registration.height, registration.txIndex) < std::make_tuple(out.height, out.txIndex))) {
            out = registration;
            found = true;
        }
        cursor->Next();
    }
    return found;
}

bool GetRegistration(const std::string& address, Registration& out, uint8_t suite)
{
    DepinRecipient owner;
    return DepinRecipient::FromAddress(address, owner, /*allowPQ=*/true) && GetRegistration(owner, out, suite);
}

UniValue RegistrationToJSON(const Registration& registration)
{
    UniValue entry(UniValue::VOBJ);
    entry.pushKV("suite", DepinKemSuiteName(registration.suite));
    entry.pushKV("pubkey", HexStr(registration.ek));
    entry.pushKV("key_id", DepinKemKeyIdHex(registration.ek));
    entry.pushKV("height", registration.height);
    entry.pushKV("blockhash", registration.blockHash.GetHex());
    entry.pushKV("txid", registration.txid.GetHex());
    return entry;
}

} // namespace depinkem
