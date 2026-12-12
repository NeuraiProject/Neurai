// Copyright (c) 2026 The Neurai developers
// Distributed under the MIT software license, see COPYING.

#include "assets/assets.h"
#include "chainparams.h"
#include "coins.h"
#include "core_io.h"
#include "hash.h"
#include "privacypoolindex.h"
#include "privacypoolrows.h"
#include "rpc/server.h"
#include "script/standard.h"
#include "sync.h"
#include "txdb.h"
#include "utilstrencodings.h"
#include "validation.h"

#include <boost/thread/thread.hpp>
#include <algorithm>
#include <limits>
#include <list>
#include <map>
#include <memory>
#include <set>
#include <univalue.h>

namespace {
// These are RPC resource limits, not consensus or pool-capacity limits.
constexpr int DEFAULT_PAGE_LIMIT = 100;
constexpr int MAX_PAGE_LIMIT = 1000;
constexpr size_t MAX_PAGE_BYTES = 1024 * 1024;
constexpr size_t MAX_CURSOR_WALK = 10000;
constexpr size_t MAX_CACHED_POSITIONS = 4096;
constexpr size_t FOLLOW_BATCH = 2000;
// A chunk of rows is sealed when its last transition has this many
// confirmations: more than the deepest reorganisation a node accepts by default.
constexpr int SEAL_CONFIRMATIONS = 150;
constexpr uint32_t TERMINAL_VOUT = std::numeric_limits<uint32_t>::max();

struct ConfirmedTx {
    CTransactionRef tx;
    const CBlockIndex* block;
};

struct Pool {
    COutPoint birth;
    ConfirmedTx origin;
    std::vector<unsigned char> commitment;
    bool hasAsset = false;
    std::string asset;
    CAmount assetAmount = 0;
    uint256 id;
};

struct Position {
    COutPoint point;
    ConfirmedTx created;
    int64_t sequence = 0;
    bool Terminal() const { return point.n == TERMINAL_VOUT; }
};

// A disposable acceleration cache, not a pool registry. On a cache miss (also
// after restarting the node), prove ancestry again using the existing indexes.
// A cached position is usable only after its block and birth are checked on the
// captured active chain. Active ancestry binds all of the intervening steps.
CCriticalSection cs_positions;
std::map<std::pair<COutPoint, COutPoint>, int64_t> verifiedPositions;

void Remember(const Pool& pool, const Position& position)
{
    LOCK(cs_positions);
    if (verifiedPositions.size() >= MAX_CACHED_POSITIONS) verifiedPositions.clear();
    verifiedPositions[{pool.birth, position.point}] = position.sequence;
}

void ObjectFields(const UniValue& value, const std::set<std::string>& allowed, const char* name)
{
    if (!value.isObject()) throw JSONRPCError(RPC_INVALID_PARAMETER, std::string(name) + " must be an object");
    std::set<std::string> seen;
    for (const auto& key : value.getKeys()) {
        if (!allowed.count(key) || !seen.insert(key).second)
            throw JSONRPCError(RPC_INVALID_PARAMETER, std::string(name) + " contains an unknown or duplicate field");
    }
}

int64_t Integer(const UniValue& value, int64_t minimum, int64_t maximum, const char* name)
{
    if (!value.isNum()) throw JSONRPCError(RPC_INVALID_PARAMETER, std::string(name) + " must be an integer");
    int64_t result;
    try { result = value.get_int64(); }
    catch (const std::exception&) { throw JSONRPCError(RPC_INVALID_PARAMETER, std::string(name) + " must be an integer"); }
    if (result < minimum || result > maximum)
        throw JSONRPCError(RPC_INVALID_PARAMETER, std::string(name) + " is out of range");
    return result;
}

COutPoint ReadPoint(const UniValue& value, bool terminal = false)
{
    ObjectFields(value, {"txid", "vout"}, "outpoint");
    const auto& index = find_value(value, "vout");
    // Only cursor positions can encode a spent thread with no matching successor.
    const auto& keys = value.getKeys();
    if (std::find(keys.begin(), keys.end(), "vout") == keys.end())
        throw JSONRPCError(RPC_INVALID_PARAMETER, "outpoint requires vout");
    return COutPoint(ParseHashV(find_value(value, "txid"), "txid"),
        terminal && index.isNull() ? TERMINAL_VOUT : Integer(index, 0, TERMINAL_VOUT - 1, "vout"));
}

UniValue PointJSON(const COutPoint& point)
{
    UniValue result(UniValue::VOBJ);
    result.pushKV("txid", point.hash.GetHex());
    if (point.n == TERMINAL_VOUT) result.pushKV("vout", UniValue());
    else result.pushKV("vout", static_cast<int64_t>(point.n));
    return result;
}

UniValue BlockJSON(const CBlockIndex* block)
{
    UniValue result(UniValue::VOBJ);
    result.pushKV("height", block->nHeight);
    result.pushKV("hash", block->GetBlockHash().GetHex());
    return result;
}

const CBlockIndex* Snapshot(const UniValue& cursor)
{
    LOCK(cs_main);
    if (!fSpentIndex || !fTxIndex)
        throw JSONRPCError(RPC_MISC_ERROR, "Privacy-pool transport requires -spentindex and -txindex; rebuild the indexes when enabling them");
    if (!chainActive.Tip()) throw JSONRPCError(RPC_IN_WARMUP, "Active chain unavailable");
    if (cursor.isNull()) return chainActive.Tip();
    ObjectFields(cursor, {"version", "pool_id", "position", "sequence", "anchor", "snapshot", "complete"}, "cursor");
    Integer(find_value(cursor, "version"), 1, 1, "cursor version");
    const auto& complete = find_value(cursor, "complete");
    if (!complete.isBool()) throw JSONRPCError(RPC_INVALID_PARAMETER, "cursor complete must be boolean");
    const auto& snapshot = find_value(cursor, "snapshot");
    ObjectFields(snapshot, {"height", "hash"}, "cursor snapshot");
    const int height = Integer(find_value(snapshot, "height"), 0, std::numeric_limits<int>::max(), "snapshot height");
    const uint256 hash = ParseHashV(find_value(snapshot, "hash"), "snapshot hash");
    if (height > chainActive.Height() || chainActive[height]->GetBlockHash() != hash)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Cursor snapshot reorganized; restart from a canonical checkpoint or birth");
    // Pages share one immutable snapshot. A completed cursor starts a new scan
    // at today's tip, retaining its already-verified position.
    return complete.get_bool() ? chainActive.Tip() : chainActive[height];
}

void CheckSnapshot(const CBlockIndex* snapshot)
{
    LOCK(cs_main);
    if (!chainActive.Contains(snapshot))
        throw JSONRPCError(RPC_MISC_ERROR, "Chain reorganized during privacy-pool query; retry");
}

ConfirmedTx ReadConfirmed(const uint256& txid, const CBlockIndex* snapshot)
{
    boost::this_thread::interruption_point();
    // GetTransaction takes cs_main. Keep this scope to one disk lookup rather
    // than holding the chain lock for the entire paginated history query.
    LOCK(cs_main);
    CTransactionRef tx;
    uint256 blockHash;
    if (!GetTransaction(txid, tx, GetParams().GetConsensus(), blockHash, false) || blockHash.IsNull())
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Confirmed transaction or its historical data unavailable");
    const auto found = mapBlockIndex.find(blockHash);
    if (found == mapBlockIndex.end() || !chainActive.Contains(found->second) ||
        found->second->nHeight > snapshot->nHeight || snapshot->GetAncestor(found->second->nHeight) != found->second)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Transaction is not in the captured active-chain snapshot");
    return {tx, found->second};
}

bool Identity(const CTxOut& output, std::vector<unsigned char>& commitment, CAssetTransfer& asset, bool& hasAsset)
{
    int version;
    hasAsset = output.scriptPubKey.IsAssetScript();
    if (hasAsset) {
        std::string address;
        return GetAssetScriptWitnessProgram(output.scriptPubKey, version, commitment) && version == 1 &&
            TransferAssetFromScript(output.scriptPubKey, asset, address);
    }
    return output.scriptPubKey.IsWitnessProgram(version, commitment) && version == 1 && commitment.size() == 32;
}

Pool ReadPool(const UniValue& value, const CBlockIndex* snapshot)
{
    Pool pool;
    pool.birth = ReadPoint(value);
    pool.origin = ReadConfirmed(pool.birth.hash, snapshot);
    if (pool.birth.n >= pool.origin.tx->vout.size()) throw JSONRPCError(RPC_INVALID_PARAMETER, "Birth vout does not exist");
    CAssetTransfer asset;
    if (!Identity(pool.origin.tx->vout[pool.birth.n], pool.commitment, asset, pool.hasAsset))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Birth must be an AuthScript v1 output, optionally with an asset transfer wrapper");
    pool.asset = asset.strName;
    pool.assetAmount = asset.nAmount;
    CHashWriter identity(SER_GETHASH, 0);
    identity << std::string("Neurai/privacy-pool/transport/v1") << GetParams().GenesisBlock().GetHash() << pool.birth;
    pool.id = identity.GetHash();
    return pool;
}

bool Matches(const Pool& pool, const CTxOut& output)
{
    std::vector<unsigned char> commitment;
    CAssetTransfer asset;
    bool hasAsset;
    return Identity(output, commitment, asset, hasAsset) && commitment == pool.commitment && hasAsset == pool.hasAsset &&
        (!hasAsset || (asset.strName == pool.asset && asset.nAmount == pool.assetAmount));
}

bool Next(const Pool& pool, const Position& position, const CBlockIndex* snapshot, Position& next, unsigned int& input)
{
    if (position.Terminal()) return false;
    CSpentIndexKey key(position.point.hash, position.point.n);
    CSpentIndexValue spender;
    {
        LOCK(cs_main);
        // Deliberately bypass GetSpentIndex: it overlays mempool spends.
        if (!pblocktree->ReadSpentIndex(key, spender)) {
            const Coin& coin = pcoinsTip->AccessCoin(position.point);
            if (coin.IsSpent() || coin.out != position.created.tx->vout[position.point.n])
                throw JSONRPCError(RPC_DATABASE_ERROR, "Consumed state missing from confirmed spent index");
            return false;
        }
    }
    if (spender.blockHeight > snapshot->nHeight) return false;
    auto confirmed = ReadConfirmed(spender.txid, snapshot);
    if (spender.blockHeight != confirmed.block->nHeight || spender.inputIndex >= confirmed.tx->vin.size() ||
        confirmed.tx->vin[spender.inputIndex].prevout != position.point || confirmed.block->nHeight < position.created.block->nHeight)
        throw JSONRPCError(RPC_DATABASE_ERROR, "Spent index disagrees with confirmed state transaction");
    uint32_t successor = TERMINAL_VOUT;
    for (size_t n = 0; n < confirmed.tx->vout.size(); ++n) {
        if (!Matches(pool, confirmed.tx->vout[n])) continue;
        if (successor != TERMINAL_VOUT)
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Ambiguous state successors; this pool needs a profile-specific adapter");
        successor = n;
    }
    input = spender.inputIndex;
    next = {COutPoint(spender.txid, successor), confirmed, position.sequence + 1};
    Remember(pool, next);
    return true;
}

// The compact row of the transition that created `state`, with the block that
// confirmed it. False when the witness does not have a known layout.
bool RowOf(const Position& state, unsigned int input, privacypoolindex::Row& row, std::string& error)
{
    if (!privacypoolrows::Extract(*state.created.tx, input, row.payload, error)) return false;
    row.sequence = state.sequence;
    row.state = state.point;
    row.height = state.created.block->nHeight;
    row.block = state.created.block->GetBlockHash();
    return true;
}

CCriticalSection cs_follow;

bool Resume(const privacypoolindex::Mark& mark, const CBlockIndex* tip, Position& position)
{
    if (mark.IsNull()) return false;
    try {
        position = {mark.point, ReadConfirmed(mark.point.hash, tip), mark.sequence};
    } catch (const UniValue&) {
        // Reorganised away since it was recorded.
        return false;
    }
    return true;
}

// Brings the recorded states of a listed pool (-privacypoolindex), and their
// compact rows, up to the active tip. The walk resumes where the previous one
// stopped, so each state is followed once however many cursors are checked
// against it.
void Follow(const Pool& pool)
{
    LOCK(cs_follow);
    const CBlockIndex* tip;
    {
        LOCK(cs_main);
        tip = chainActive.Tip();
    }
    privacypoolindex::Progress progress;
    privacypoolindex::ReadProgress(pool.birth, progress);
    if (progress.height == tip->nHeight && progress.hash == tip->GetBlockHash()) return;

    // A state deeper than any reorganisation the node accepts is a safe place
    // to resume from when the last one followed is no longer in the chain.
    const int depth = GetParams().MaxReorganizationDepth(tip->nHeight);
    const auto buried = [&](const Position& state) {
        return depth > 0 && tip->nHeight - state.created.block->nHeight >= depth;
    };
    std::vector<privacypoolindex::Mark> marks;
    std::vector<privacypoolindex::Row> rows;
    Position position;
    if (!Resume(progress.last, tip, position) && !Resume(progress.buried, tip, position)) {
        position = {pool.birth, pool.origin, 0};
        progress.buried = privacypoolindex::Mark();
        marks.push_back({0, pool.birth});
    }
    if (buried(position)) progress.buried = {position.sequence, position.point};
    const int64_t resumed = position.sequence;

    const auto record = [&](bool complete) {
        progress.last = {position.sequence, position.point};
        progress.height = complete ? tip->nHeight : -1;
        progress.hash = complete ? tip->GetBlockHash() : uint256();
        if (!privacypoolindex::Write(pool.birth, marks, rows, progress))
            throw JSONRPCError(RPC_DATABASE_ERROR, "Unable to write the privacy pool index");
        marks.clear();
        rows.clear();
    };
    for (;;) {
        Position next;
        unsigned int input;
        if (!Next(pool, position, tip, next, input)) break;
        position = next;
        marks.push_back({position.sequence, position.point});
        privacypoolindex::Row row;
        std::string unused;
        if (RowOf(position, input, row, unused)) rows.push_back(std::move(row));
        if (buried(position)) progress.buried = marks.back();
        if (marks.size() >= FOLLOW_BATCH) record(false);
    }
    // The end of the thread is only known for a tip that is still active.
    CheckSnapshot(tip);
    record(true);
    LogPrint(BCLog::RPC, "Privacy pool index: %s:%u followed from sequence %d to %d at height %d\n",
             pool.birth.hash.GetHex(), pool.birth.n, resumed, position.sequence, tip->nHeight);
}

Position Start(const Pool& pool, const UniValue& cursor, const CBlockIndex* snapshot)
{
    Position position{pool.birth, pool.origin, 0};
    Remember(pool, position);
    if (cursor.isNull()) return position;
    if (ParseHashV(find_value(cursor, "pool_id"), "cursor pool_id") != pool.id)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Cursor belongs to a different pool");
    const auto point = ReadPoint(find_value(cursor, "position"), true);
    const int64_t sequence = Integer(find_value(cursor, "sequence"), 0, std::numeric_limits<int64_t>::max() - 1, "cursor sequence");
    const auto& anchor = find_value(cursor, "anchor");
    ObjectFields(anchor, {"height", "hash"}, "cursor anchor");
    const int anchorHeight = Integer(find_value(anchor, "height"), 0, snapshot->nHeight, "cursor anchor height");
    const uint256 anchorHash = ParseHashV(find_value(anchor, "hash"), "cursor anchor hash");
    auto created = ReadConfirmed(point.hash, snapshot);
    if (created.block->nHeight != anchorHeight || created.block->GetBlockHash() != anchorHash)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Cursor position anchor mismatch");
    if (point.n != TERMINAL_VOUT && (point.n >= created.tx->vout.size() || !Matches(pool, created.tx->vout[point.n])))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Cursor position is not a matching pool state");
    {
        LOCK(cs_positions);
        const auto found = verifiedPositions.find({pool.birth, point});
        if (found != verifiedPositions.end()) {
            if (found->second != sequence) throw JSONRPCError(RPC_INVALID_PARAMETER, "Cursor sequence mismatch");
            return {point, created, sequence};
        }
    }
    if (privacypoolindex::Tracks(pool.birth)) {
        // Every state followed from a listed birth is on disk. A miss means the
        // thread has grown since it was last followed, or the state is foreign.
        int64_t known;
        if (!privacypoolindex::ReadPosition(pool.birth, point, known)) {
            Follow(pool);
            if (!privacypoolindex::ReadPosition(pool.birth, point, known))
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Cursor is not a descendant of pool birth");
        }
        if (known != sequence) throw JSONRPCError(RPC_INVALID_PARAMETER, "Cursor sequence mismatch");
        return {point, created, sequence};
    }
    // Never accept a caller-selected state just because its commitment matches.
    // Prove it descends from this exact birth, including for unregistered pools.
    for (size_t n = 0; n < MAX_CURSOR_WALK && position.point != point; ++n) {
        Position next;
        unsigned int input;
        if (!Next(pool, position, snapshot, next, input))
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Cursor is not a descendant of pool birth");
        position = next;
        if (position.sequence > sequence) break;
    }
    if (position.point != point || position.sequence != sequence)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Cursor is not a descendant of pool birth with the claimed sequence, or exceeds the 10000-step validation limit of pools without -privacypoolindex");
    return position;
}

UniValue StateJSON(const Position& position)
{
    if (position.Terminal()) return UniValue();
    UniValue state = PointJSON(position.point);
    const auto& output = position.created.tx->vout[position.point.n];
    state.pushKV("height", position.created.block->nHeight);
    state.pushKV("blockhash", position.created.block->GetBlockHash().GetHex());
    state.pushKV("script", HexStr(output.scriptPubKey));
    state.pushKV("value_satoshis", std::to_string(output.nValue));
    return state;
}

UniValue CursorJSON(const Pool& pool, const Position& position, const CBlockIndex* snapshot, bool complete)
{
    UniValue cursor(UniValue::VOBJ);
    cursor.pushKV("version", 1);
    cursor.pushKV("pool_id", pool.id.GetHex());
    cursor.pushKV("position", PointJSON(position.point));
    cursor.pushKV("sequence", position.sequence);
    cursor.pushKV("anchor", BlockJSON(position.created.block));
    cursor.pushKV("snapshot", BlockJSON(snapshot));
    cursor.pushKV("complete", UniValue(complete));
    return cursor;
}

// The block at this height of the chain that ends in `tip`, if it has this hash.
const CBlockIndex* InChain(int height, const uint256& hash, const CBlockIndex* tip)
{
    if (height < 0 || height > tip->nHeight) return nullptr;
    const CBlockIndex* block = tip->GetAncestor(height);
    return block && block->GetBlockHash() == hash ? block : nullptr;
}

// The block that confirmed a recorded row, if it is on the captured chain. A
// block holds the same transactions on every chain, so the row then stands for
// the transition that follows the state before it.
const CBlockIndex* OnSnapshot(const privacypoolindex::Row& row, const CBlockIndex* snapshot)
{
    return InChain(row.height, row.block, snapshot);
}

// A position taken from a recorded row has no transaction until it is needed.
void Load(Position& position, const CBlockIndex* snapshot)
{
    if (!position.created.tx) position.created = ReadConfirmed(position.point.hash, snapshot);
}

// Steps through the compact rows of a thread. The rows of a listed pool come
// from the index. A row that is not recorded, or whose block left the chain,
// is read from its transaction as a raw page would, and recorded.
class RowSource
{
public:
    RowSource(const Pool& pool, const CBlockIndex* snapshot)
        : m_pool(pool), m_snapshot(snapshot), m_tracked(privacypoolindex::Tracks(pool.birth)), m_recorded(pool.birth) {}

    /** Finds the transition that follows `position`. False at the end of the thread on the snapshot. */
    bool Find(Position& position)
    {
        m_block = nullptr;
        if (m_tracked && !position.Terminal() && m_recorded.Read(position.sequence + 1, m_row)) m_block = OnSnapshot(m_row, m_snapshot);
        if (m_block) {
            m_next = {m_row.state, {nullptr, m_block}, m_row.sequence};
            return true;
        }
        Load(position, m_snapshot);
        return Next(m_pool, position, m_snapshot, m_next, m_input);
    }

    /**
     * The row of the transition found, and `position` moved to the state it
     * created. Null, with the reason, when that transition has no row.
     */
    const privacypoolindex::Row* Take(Position& position, std::string& why)
    {
        if (m_block) {
            ++m_indexed;
        } else {
            if (!RowOf(m_next, m_input, m_row, why)) return nullptr;
            if (m_tracked && !privacypoolindex::WriteRow(m_pool.birth, m_row))
                throw JSONRPCError(RPC_DATABASE_ERROR, "Unable to write the privacy pool index");
        }
        position = m_next;
        return &m_row;
    }

    /** Rows taken from the index. */
    int Indexed() const { return m_indexed; }

private:
    const Pool& m_pool;
    const CBlockIndex* const m_snapshot;
    const bool m_tracked;
    privacypoolindex::RowReader m_recorded;
    privacypoolindex::Row m_row;
    Position m_next;
    unsigned int m_input = 0;
    const CBlockIndex* m_block = nullptr; //!< of the row, when the index had it
    int m_indexed = 0;
};

// A page of compact rows never reaches the byte limit of a page of transactions.
static_assert(MAX_PAGE_LIMIT * privacypoolrows::MAX_ROW_BYTES <= MAX_PAGE_BYTES, "compact rows need a byte limit");

// Fills a page with compact rows.
void Rows(const Pool& pool, Position& position, const CBlockIndex* snapshot, int limit, UniValue& updates, int& followed, bool& complete)
{
    RowSource source(pool, snapshot);
    const int64_t first = position.sequence + 1;
    for (;;) {
        boost::this_thread::interruption_point();
        if (!source.Find(position)) { complete = true; break; }
        // The limit comes before the row: a transition without one does not fail the page before it.
        if (followed >= limit) break;
        std::string why;
        const privacypoolindex::Row* taken = source.Take(position, why);
        if (!taken)
            throw JSONRPCError(RPC_MISC_ERROR, strprintf("Transition %d has no compact row (%s); read this pool in the raw format", position.sequence + 1, why));
        const privacypoolindex::Row& row = *taken;
        UniValue update(UniValue::VOBJ);
        update.pushKV("sequence", row.sequence);
        update.pushKV("txid", row.state.hash.GetHex());
        update.pushKV("height", row.height);
        // The block of the row is the one at its height on the chain of the snapshot.
        update.pushKV("blockhash", row.block.GetHex());
        update.pushKV("row", HexStr(row.payload));
        updates.push_back(update);
        ++followed;
    }
    LogPrint(BCLog::RPC, "Privacy pool rows: %s:%u, %d from sequence %d, %d of them from the index\n",
             pool.birth.hash.GetHex(), pool.birth.n, followed, first, source.Indexed());
    Load(position, snapshot);
    // A row on the captured chain binds its state to the birth as a followed
    // step does, so the cursor of this page needs no lookup on the next call.
    Remember(pool, position);
}

// The state that transition `sequence` of a listed pool created, when its row
// is recorded and its block is in the chain. Sequence 0 is the birth.
bool Recorded(const Pool& pool, int64_t sequence, const CBlockIndex* tip, privacypoolindex::RowReader& rows, Position& position)
{
    if (sequence == 0) {
        position = {pool.birth, pool.origin, 0};
        return true;
    }
    privacypoolindex::Row row;
    if (!rows.Read(sequence, row)) return false;
    const CBlockIndex* block = OnSnapshot(row, tip);
    if (!block) return false;
    position = {row.state, {nullptr, block}, sequence};
    return true;
}

// The rows of the chunk of transitions that follow `start`. False, with the
// reason, when one of them has no row.
bool RowsOf(const Pool& pool, Position start, const CBlockIndex* tip, std::vector<privacypoolrows::ChunkRow>& rows, std::string& why)
{
    RowSource source(pool, tip);
    rows.clear();
    rows.reserve(privacypoolrows::CHUNK_ROWS);
    while (rows.size() < privacypoolrows::CHUNK_ROWS) {
        boost::this_thread::interruption_point();
        if (!source.Find(start)) throw JSONRPCError(RPC_MISC_ERROR, "Chain reorganized during privacy-pool query; retry");
        const int64_t sequence = start.sequence + 1;
        std::string reason;
        const privacypoolindex::Row* row = source.Take(start, reason);
        if (!row || !privacypoolrows::WellFormed(row->payload)) {
            why = strprintf("transition %d has no compact row (%s)", sequence, row ? "recorded row of another layout" : reason);
            return false;
        }
        rows.push_back({row->height, row->state.hash, row->payload});
    }
    return true;
}

// The state of the pool before the first transition of a chunk, read from the
// transcript of that transition. `spent` is the state it consumes.
bool OpeningOf(const COutPoint& spent, const privacypoolrows::ChunkRow& first, const CBlockIndex* tip, std::vector<unsigned char>& opening, std::string& why)
{
    const ConfirmedTx confirmed = ReadConfirmed(first.txid, tip);
    for (unsigned int input = 0; input < confirmed.tx->vin.size(); ++input) {
        if (confirmed.tx->vin[input].prevout != spent) continue;
        std::vector<unsigned char> row;
        if (!privacypoolrows::Extract(*confirmed.tx, input, row, why, &opening)) return false;
        if (row != first.row) {
            why = "the recorded row differs from its transaction";
            return false;
        }
        return true;
    }
    why = "the first transition does not spend the state before it";
    return false;
}

struct Sealed {
    const CBlockIndex* tip;
    uint32_t chunks;
};

// Seals the chunks of a listed pool that are complete and buried, and says how
// many there are. A chunk is built once: the index keeps the hashes of its two
// parts and the state before it. The chunks of a thread end before the first
// transition that has no row.
Sealed Seal(const Pool& pool)
{
    if (!privacypoolindex::Tracks(pool.birth))
        throw JSONRPCError(RPC_MISC_ERROR, "Chunks are kept for the pools listed with -privacypoolindex");
    Follow(pool);
    LOCK(cs_follow);
    const CBlockIndex* tip;
    {
        LOCK(cs_main);
        tip = chainActive.Tip();
    }
    uint32_t chunks = 0;
    privacypoolindex::ReadSealed(pool.birth, chunks);
    // The block of the last transition of a chunk has every earlier transition
    // of the thread behind it. While it is in the chain the chunk holds, and so
    // do the chunks before it. Only a reorganisation deeper than the seal
    // takes a chunk back. A chunk is listed while that block is as deep as the
    // seal: when the tip goes back without taking the block (invalidateblock,
    // a reindex, a chain with more work and fewer blocks) the chunk is left out
    // and comes back, as it was, once the chain is long enough again.
    privacypoolindex::Chunk chunk;
    while (chunks > 0 && !(privacypoolindex::ReadChunk(pool.birth, chunks - 1, chunk) && InChain(chunk.height, chunk.block, tip) &&
                           tip->nHeight - chunk.height + 1 >= SEAL_CONFIRMATIONS)) --chunks;
    privacypoolindex::RowReader rows(pool.birth);
    const uint32_t before = chunks;
    for (;;) {
        boost::this_thread::interruption_point();
        privacypoolindex::Row last;
        Position start;
        if (!rows.Read((int64_t{chunks} + 1) * privacypoolrows::CHUNK_ROWS, last) || !OnSnapshot(last, tip) ||
            tip->nHeight - last.height + 1 < SEAL_CONFIRMATIONS ||
            !Recorded(pool, int64_t{chunks} * privacypoolrows::CHUNK_ROWS, tip, rows, start)) break;
        const uint256 previous = chunks ? chunk.state : uint256();
        std::vector<privacypoolrows::ChunkRow> transitions;
        std::vector<unsigned char> opening;
        std::string why;
        if (!RowsOf(pool, start, tip, transitions, why) || !OpeningOf(start.point, transitions.front(), tip, opening, why)) {
            LogPrint(BCLog::RPC, "Privacy pool chunks: %s:%u, chunk %d is not sealed: %s\n", pool.birth.hash.GetHex(), pool.birth.n, chunks, why);
            break;
        }
        chunk.state = privacypoolrows::ChunkHash(privacypoolrows::EncodeState(pool.id, chunks, previous, opening, transitions));
        chunk.records = privacypoolrows::ChunkHash(privacypoolrows::EncodeRecords(pool.id, chunks, chunk.state, transitions));
        chunk.opening = std::move(opening);
        chunk.first = transitions.front().height;
        chunk.height = last.height;
        chunk.block = last.block;
        if (!privacypoolindex::WriteChunk(pool.birth, chunks, chunk))
            throw JSONRPCError(RPC_DATABASE_ERROR, "Unable to write the privacy pool index");
        ++chunks;
    }
    if (chunks != before)
        LogPrint(BCLog::RPC, "Privacy pool chunks: %s:%u, sealed %d to %d at height %d\n",
                 pool.birth.hash.GetHex(), pool.birth.n, before, chunks - 1, tip->nHeight);
    return {tip, chunks};
}

UniValue Query(const JSONRPCRequest& request, bool info)
{
    const int maxParams = info ? 2 : 4;
    if (request.fHelp || request.params.size() < 1 || request.params.size() > static_cast<size_t>(maxParams))
        throw std::runtime_error(info ?
            "getprivacypoolinfo pool ( limit )\n"
            "\nRead public state-thread identity and confirmed state, without registering a pool.\n"
            "Requires -spentindex and -txindex and readable historical transactions.\n"
            "pool: {\"txid\": birth_txid, \"vout\": birth_output}\n"
            "limit: maximum transitions to follow (default 100, maximum 1000).\n"
            "history_complete=false means current_state is unknown; continue with next_cursor.\n"
            "The reported profile describes the transport, not an audited privacy circuit.\n" :
            "getprivacypoolupdates pool ( cursor limit options )\n"
            "\nReturn confirmed public pool transactions, including complete witnesses, in state-thread order.\n"
            "pool: {\"txid\": birth_txid, \"vout\": birth_output}; no registry or viewing key.\n"
            "cursor: null for birth, otherwise the unchanged next_cursor from a previous query.\n"
            "limit: maximum updates (default 100, maximum 1000); pages also have a 1 MiB raw-byte limit.\n"
            "options: {\"witness\": false} leaves out the witness member of every update. The same\n"
            "         bytes are inside raw, so the reply is about half the size (default true).\n"
            "         {\"format\": \"compact\"} returns, for each update, its sequence, txid, height,\n"
            "         blockhash and a row of 37 to 609 bytes with what a wallet of the XNA note pool\n"
            "         reads from the transaction: form, root index, nullifiers, commitments, the root of\n"
            "         the note tree after it and note records. The reply names the row layout in its\n"
            "         format member. A pool listed with -privacypoolindex has its rows on disk; others\n"
            "         are read from the transactions.\n"
            "Cursors of a pool listed with -privacypoolindex are checked against a disk index: they\n"
            "stay valid at any depth and across restarts. Other pools are limited to 10000 transitions\n"
            "beyond what the node remembers in memory.\n"
            "Pages pin one chain snapshot; a completed cursor refreshes to the current tip.\n"
            "A reorganized snapshot or foreign/tampered cursor is rejected. Mempool spends are excluded.\n"
            "No matching successor ends this transport; it does not prove the contract is closed.\n");
    const UniValue cursor = !info && request.params.size() > 1 ? request.params[1] : UniValue();
    const size_t limitParam = info ? 1 : 2;
    const int limit = request.params.size() > limitParam && !request.params[limitParam].isNull() ?
        Integer(request.params[limitParam], 1, MAX_PAGE_LIMIT, "limit") : DEFAULT_PAGE_LIMIT;
    bool witness = true, compact = false;
    if (!info && request.params.size() > 3 && !request.params[3].isNull()) {
        const UniValue& options = request.params[3];
        ObjectFields(options, {"witness", "format"}, "options");
        const UniValue& value = find_value(options, "witness");
        if (!value.isNull()) {
            if (!value.isBool()) throw JSONRPCError(RPC_INVALID_PARAMETER, "options witness must be boolean");
            witness = value.get_bool();
        }
        const UniValue& format = find_value(options, "format");
        if (!format.isNull()) {
            if (!format.isStr() || (format.get_str() != "raw" && format.get_str() != "compact"))
                throw JSONRPCError(RPC_INVALID_PARAMETER, "options format must be \"raw\" or \"compact\"");
            compact = format.get_str() == "compact";
        }
    }
    const CBlockIndex* snapshot = Snapshot(cursor);
    const Pool pool = ReadPool(request.params[0], snapshot);
    Position position = Start(pool, cursor, snapshot);
    UniValue updates(UniValue::VARR);
    size_t bytes = 0;
    int followed = 0;
    bool complete = false;
    if (compact) Rows(pool, position, snapshot, limit, updates, followed, complete);
    while (!compact) {
        Position next;
        unsigned int input;
        if (!Next(pool, position, snapshot, next, input)) { complete = true; break; }
        const size_t txBytes = GetSerializeSize(*next.created.tx, SER_NETWORK, PROTOCOL_VERSION);
        if (followed >= limit || (!info && bytes + txBytes > MAX_PAGE_BYTES)) {
            if (!followed && !info) throw JSONRPCError(RPC_MISC_ERROR, "Pool transaction exceeds the prototype page byte limit");
            break;
        }
        if (!info) {
            UniValue update(UniValue::VOBJ);
            update.pushKV("sequence", next.sequence);
            update.pushKV("txid", next.point.hash.GetHex());
            update.pushKV("wtxid", next.created.tx->GetWitnessHash().GetHex());
            update.pushKV("height", next.created.block->nHeight);
            update.pushKV("blockhash", next.created.block->GetBlockHash().GetHex());
            update.pushKV("input_index", static_cast<int64_t>(input));
            update.pushKV("spent", PointJSON(position.point));
            update.pushKV("state", StateJSON(next));
            update.pushKV("raw", EncodeHexTx(*next.created.tx));
            if (witness) {
                UniValue witnesses(UniValue::VARR);
                for (const auto& vin : next.created.tx->vin) {
                    UniValue stack(UniValue::VARR);
                    for (const auto& item : vin.scriptWitness.stack) stack.push_back(HexStr(item));
                    witnesses.push_back(stack);
                }
                update.pushKV("witness", witnesses);
            }
            updates.push_back(update);
        }
        bytes += txBytes;
        ++followed;
        position = next;
    }
    CheckSnapshot(snapshot);
    UniValue result(UniValue::VOBJ);
    result.pushKV("pool_id", pool.id.GetHex());
    result.pushKV("genesis", GetParams().GenesisBlock().GetHash().GetHex());
    result.pushKV("profile", "authscript-v1-state-thread");
    result.pushKV("privacy_profile", UniValue());
    result.pushKV("commitment", HexStr(pool.commitment));
    if (pool.hasAsset) result.pushKV("thread_asset", pool.asset);
    else result.pushKV("thread_asset", UniValue());
    result.pushKV("birth", StateJSON({pool.birth, pool.origin, 0}));
    result.pushKV("snapshot", BlockJSON(snapshot));
    result.pushKV("indexed_height", snapshot->nHeight);
    result.pushKV("history_complete", UniValue(complete));
    result.pushKV("has_more", UniValue(!complete));
    result.pushKV("continuation", position.Terminal() ? "not_found" : "matching_state");
    result.pushKV("current_state", complete ? StateJSON(position) : UniValue());
    result.pushKV("last_state", StateJSON(position));
    result.pushKV("transitions_followed", followed);
    result.pushKV("next_cursor", CursorJSON(pool, position, snapshot, complete));
    if (compact) result.pushKV("format", privacypoolrows::FORMAT);
    if (!info) result.pushKV("updates", updates);
    return result;
}

UniValue Chunks(const JSONRPCRequest& request)
{
    if (request.fHelp || request.params.size() < 1 || request.params.size() > 2)
        throw std::runtime_error(
            "getprivacypoolchunks pool ( sequence )\n"
            "\nList the sealed chunks of the compact rows of a pool listed with -privacypoolindex.\n"
            "A chunk holds 1024 consecutive transitions in two parts, each named by its SHA-256. The state\n"
            "part has the state of the pool before the chunk and the row of each transition without its note\n"
            "records; the records part has the height, the txid and the note records of each transition.\n"
            "A chunk is sealed when its last transition has 150 confirmations and does not change afterwards,\n"
            "so both parts can be kept and handed out as files. Read one with getprivacypoolchunk. A chunk\n"
            "whose last transition has fewer confirmations after the tip went back is left out until it has\n"
            "them again.\n"
            "pool: {\"txid\": birth_txid, \"vout\": birth_output}\n"
            "sequence: of the last transition the caller has (default 0). The chunks before the one that\n"
            "          holds the next transition are left out of the list.\n"
            "\nResult:\n"
            "{\n"
            "  \"pool_id\": \"hex\",\n"
            "  \"format\": \"c7-compact-v2\",   (string) layout of the rows\n"
            "  \"rows_per_chunk\": 1024,\n"
            "  \"confirmations\": 150,          (numeric) of the last transition of a chunk when it is sealed\n"
            "  \"snapshot\": {\"height\": n, \"hash\": \"hex\"},   (object) tip the list was made at\n"
            "  \"sealed\": n,                   (numeric) sealed chunks of the pool\n"
            "  \"first\": n,                    (numeric) index of the first chunk listed\n"
            "  \"chunks\": [                    (array) the sealed chunks from that index on\n"
            "    {\n"
            "      \"index\": n,\n"
            "      \"state\": \"hex\",            (string) SHA-256 of the state part\n"
            "      \"records\": \"hex\",          (string) SHA-256 of the records part\n"
            "      \"first_height\": n,         (numeric) block that confirmed the first transition of the chunk\n"
            "      \"last_height\": n,          (numeric) block that confirmed its last transition\n"
            "      \"last_block\": \"hex\"        (string) hash of that block\n"
            "    }, ...\n"
            "  ],\n"
            "  \"tail_cursor\": {...}           (object) cursor of the state after the last sealed chunk, null when\n"
            "                                 there is none: pass it to getprivacypoolupdates to read what follows\n"
            "}\n");
    const CBlockIndex* snapshot = Snapshot(UniValue());
    const Pool pool = ReadPool(request.params[0], snapshot);
    const int64_t sequence = request.params.size() > 1 && !request.params[1].isNull() ?
        Integer(request.params[1], 0, std::numeric_limits<int64_t>::max() - 1, "sequence") : 0;
    const int64_t from = sequence / static_cast<int64_t>(privacypoolrows::CHUNK_ROWS);
    const Sealed sealed = Seal(pool);
    UniValue chunks(UniValue::VARR);
    for (int64_t index = from; index < sealed.chunks; ++index) {
        privacypoolindex::Chunk chunk;
        if (!privacypoolindex::ReadChunk(pool.birth, index, chunk))
            throw JSONRPCError(RPC_DATABASE_ERROR, "Unable to read the privacy pool index");
        // Every chunk listed is on the chain of the snapshot.
        if (!InChain(chunk.height, chunk.block, sealed.tip))
            throw JSONRPCError(RPC_MISC_ERROR, "Chain reorganized during privacy-pool query; retry");
        UniValue descriptor(UniValue::VOBJ);
        descriptor.pushKV("index", index);
        descriptor.pushKV("state", privacypoolrows::ChunkHashHex(chunk.state));
        descriptor.pushKV("records", privacypoolrows::ChunkHashHex(chunk.records));
        descriptor.pushKV("first_height", chunk.first);
        descriptor.pushKV("last_height", chunk.height);
        descriptor.pushKV("last_block", chunk.block.GetHex());
        chunks.push_back(descriptor);
    }
    UniValue result(UniValue::VOBJ);
    result.pushKV("pool_id", pool.id.GetHex());
    result.pushKV("format", privacypoolrows::FORMAT);
    result.pushKV("rows_per_chunk", static_cast<int64_t>(privacypoolrows::CHUNK_ROWS));
    result.pushKV("confirmations", SEAL_CONFIRMATIONS);
    result.pushKV("snapshot", BlockJSON(sealed.tip));
    result.pushKV("sealed", static_cast<int64_t>(sealed.chunks));
    result.pushKV("first", from);
    result.pushKV("chunks", chunks);
    privacypoolindex::RowReader rows(pool.birth);
    Position end;
    if (sealed.chunks && !Recorded(pool, int64_t{sealed.chunks} * privacypoolrows::CHUNK_ROWS, sealed.tip, rows, end))
        throw JSONRPCError(RPC_MISC_ERROR, "Chain reorganized during privacy-pool query; retry");
    // The block of that state is buried, so the cursor does not expire.
    result.pushKV("tail_cursor", sealed.chunks ? CursorJSON(pool, end, end.created.block, true) : UniValue());
    return result;
}

// A hot part is public, immutable and named by its verified SHA-256. Cache
// only its encoding, never the decision that it is still sealed on this chain.
// No disk access, hashing or response serialization under the cache lock.
class PartCache
{
    static constexpr size_t MAX_BYTES = 8 * 1024 * 1024;
    using Part = std::shared_ptr<const std::string>;
    CCriticalSection mutex;
    std::list<std::pair<uint256, Part>> parts;
    size_t bytes = 0;

public:
    Part Get(const uint256& hash)
    {
        LOCK(mutex);
        for (auto it = parts.begin(); it != parts.end(); ++it) {
            if (it->first != hash) continue;
            parts.splice(parts.begin(), parts, it);
            return parts.front().second;
        }
        return {};
    }

    void Put(const uint256& hash, const Part& part)
    {
        LOCK(mutex);
        for (const auto& entry : parts) {
            if (entry.first == hash) return; // Concurrent first reads.
        }
        parts.emplace_front(hash, part);
        bytes += part->capacity();
        while (bytes > MAX_BYTES) {
            bytes -= parts.back().second->capacity();
            parts.pop_back();
        }
    }
};

UniValue ChunkData(const JSONRPCRequest& request)
{
    if (request.fHelp || request.params.size() != 3)
        throw std::runtime_error(
            "getprivacypoolchunk pool index part\n"
            "\nReturn one part of a sealed chunk of the compact rows of a pool listed with -privacypoolindex.\n"
            "pool: {\"txid\": birth_txid, \"vout\": birth_output}\n"
            "index: of the chunk, from 0; getprivacypoolchunks lists them.\n"
            "part: \"state\" for what every wallet keeps: the state of the pool before the chunk and, for each\n"
            "      transition, its form, root index, nullifiers, commitments and note root; or \"records\" for\n"
            "      the height, the txid and the note records of each transition.\n"
            "\nResult:\n"
            "{\n"
            "  \"index\": n,\n"
            "  \"part\": \"state\",          (string) \"state\" or \"records\"\n"
            "  \"hash\": \"hex\",            (string) SHA-256 of the part, the name it is published under\n"
            "  \"first_sequence\": n,      (numeric) sequence of the first transition of the chunk\n"
            "  \"rows\": 1024,\n"
            "  \"data\": \"hex\"             (string) the part\n"
            "}\n");
    const CBlockIndex* snapshot = Snapshot(UniValue());
    const Pool pool = ReadPool(request.params[0], snapshot);
    const int64_t index = Integer(request.params[1], 0, std::numeric_limits<uint32_t>::max(), "index");
    const UniValue& part = request.params[2];
    if (!part.isStr() || (part.get_str() != "state" && part.get_str() != "records"))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "part must be \"state\" or \"records\"");
    const bool state = part.get_str() == "state";
    const Sealed sealed = Seal(pool);
    if (index >= sealed.chunks)
        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("Chunk %d is not sealed: the pool has %d sealed chunks", index, sealed.chunks));
    privacypoolindex::Chunk chunk, before;
    privacypoolindex::RowReader rows(pool.birth);
    Position start;
    if (!privacypoolindex::ReadChunk(pool.birth, index, chunk) || (index && !privacypoolindex::ReadChunk(pool.birth, index - 1, before)))
        throw JSONRPCError(RPC_DATABASE_ERROR, "Unable to read the privacy pool index");
    // Both chunks are on the chain of the snapshot: another call may have sealed
    // them again for another chain since the list was made.
    if (!InChain(chunk.height, chunk.block, sealed.tip) || (index && !InChain(before.height, before.block, sealed.tip)) ||
        !Recorded(pool, index * static_cast<int64_t>(privacypoolrows::CHUNK_ROWS), sealed.tip, rows, start))
        throw JSONRPCError(RPC_MISC_ERROR, "Chain reorganized during privacy-pool query; retry");
    const uint256& hash = state ? chunk.state : chunk.records;
    static PartCache cache;
    auto encoded = cache.Get(hash);
    if (!encoded) {
        std::vector<privacypoolrows::ChunkRow> transitions;
        std::string why;
        if (!RowsOf(pool, start, sealed.tip, transitions, why))
            throw JSONRPCError(RPC_DATABASE_ERROR, strprintf("Chunk %d cannot be put together again: %s", index, why));
        std::vector<unsigned char> data;
        if (chunk.opening.size() == privacypoolrows::OPENING_BYTES) {
            data = state ? privacypoolrows::EncodeState(pool.id, index, before.state, chunk.opening, transitions) :
                           privacypoolrows::EncodeRecords(pool.id, index, chunk.state, transitions);
        }
        if (data.empty() || privacypoolrows::ChunkHash(data) != hash)
            throw JSONRPCError(RPC_DATABASE_ERROR, "Chunk differs from the one that was sealed; delete the privacy pool index to rebuild it");
        encoded = std::make_shared<const std::string>(HexStr(data));
        cache.Put(hash, encoded);
    }
    CheckSnapshot(sealed.tip);
    UniValue result(UniValue::VOBJ);
    result.pushKV("index", index);
    result.pushKV("part", part.get_str());
    result.pushKV("hash", privacypoolrows::ChunkHashHex(hash));
    result.pushKV("first_sequence", index * static_cast<int64_t>(privacypoolrows::CHUNK_ROWS) + 1);
    result.pushKV("rows", static_cast<int64_t>(privacypoolrows::CHUNK_ROWS));
    result.pushKV("data", *encoded);
    return result;
}
} // namespace

static UniValue getprivacypoolinfo(const JSONRPCRequest& request) { return Query(request, true); }
static UniValue getprivacypoolupdates(const JSONRPCRequest& request) { return Query(request, false); }
static UniValue getprivacypoolchunks(const JSONRPCRequest& request) { return Chunks(request); }
static UniValue getprivacypoolchunk(const JSONRPCRequest& request) { return ChunkData(request); }

static const CRPCCommand commands[] = {
    { "blockchain", "getprivacypoolinfo", &getprivacypoolinfo, {"pool", "limit"} },
    { "blockchain", "getprivacypoolupdates", &getprivacypoolupdates, {"pool", "cursor", "limit", "options"} },
    { "blockchain", "getprivacypoolchunks", &getprivacypoolchunks, {"pool", "sequence"} },
    { "blockchain", "getprivacypoolchunk", &getprivacypoolchunk, {"pool", "index", "part"} },
};

void RegisterPrivacyPoolRPCCommands(CRPCTable& table)
{
    for (const auto& command : commands) table.appendCommand(command.name, &command);
}
