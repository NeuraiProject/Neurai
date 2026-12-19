// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
// Store immutable branch checkpoints in the block index.
// The active coins best block selects the checkpoint, including after a crash.
#ifndef NEURAI_SELDON_INDEX_H
#define NEURAI_SELDON_INDEX_H
#include "accounting.h"
#include "active_ids.h"
#include "pending.h"
#include <consensus/merkle.h>
#include <consensus/validation.h>
#include <hash.h>
#include <random.h>
#include <txdb.h>
#include <validation.h>
#include <utiltime.h>
#include <algorithm>
#include <cstdlib>
#include <limits>
#include <memory>
extern "C" int32_t neurai_seldon_recheck(const unsigned char*, size_t,
    const unsigned char*, size_t, const unsigned char*, size_t, unsigned char*, size_t, uint32_t*);

extern "C" int32_t neurai_seldon_advance(const unsigned char*, size_t,
    const unsigned char*, size_t, const unsigned char*, size_t, unsigned char*, size_t, uint8_t, uint8_t);

namespace seldon {
static constexpr unsigned char CONFIG = 0xd0;
static constexpr unsigned char CHECKPOINT = 0xd1;
// Prefixes 0xe1, 0xe2 and 0xe3 identify funding, nullifiers and commitments.
using Occurrence = std::pair<Identifier, uint256>;

inline bool ReadError(CValidationState& state, const dbwrapper_error& e)
{
    LogPrintf("Seldon v1 index read error: %s\n", e.what());
    return state.Error("seldon-index-read-error");
}

inline uint256 Fingerprint()
{
    static const uint256 digest = (CHashWriter(SER_GETHASH, 0)
        << std::string(Settings().ProfileDomain()) << GetParams().GetConsensus().hashGenesisBlock
        << ActivationHeight() << Settings().Keys()).GetHash();
    return digest;
}

// The Rust checkpoint deliberately excludes historical identifiers. Seal the
// exact typed set emitted for each block next to the fixed-size public state.
// The order is LevelDB's raw key order (domain byte, then 32 identifier bytes).
inline uint256 IdentifierDigest(const std::vector<Identifier>& sorted)
{
    return (CHashWriter(SER_GETHASH, 0) << std::string("Neurai/Seldon/ids/v1") << sorted).GetHash();
}

struct Record {
    uint256 checksum;
    uint256 digest;
    Bytes state;

    uint256 Seal(const uint256& block) const
    {
        return (CHashWriter(SER_GETHASH, 0) << std::string("Neurai/Seldon/index/v1")
                << Fingerprint() << block << digest << state).GetHash();
    }

    void Serialize(CDataStream& s) const
    {
        assert(state.size() == CHECKPOINT_SIZE);
        s << checksum << digest;
        s.write(reinterpret_cast<const char*>(state.data()), CHECKPOINT_SIZE);
    }
    void Unserialize(CDataStream& s)
    {
        // Reject old, truncated or padded records without allocating from disk lengths.
        if (s.size() != 64 + CHECKPOINT_SIZE) throw std::ios_base::failure("Seldon v1 index record size");
        s >> checksum >> digest;
        state.resize(CHECKPOINT_SIZE);
        s.read(reinterpret_cast<char*>(state.data()), CHECKPOINT_SIZE);
    }
};

// CDBWrapper::Read normally accepts a successfully decoded prefix.
template <typename T>
struct Exact {
    T value;
    void Unserialize(CDataStream& s)
    {
        s >> value;
        if (!s.empty()) throw std::ios_base::failure("Seldon v1 trailing index bytes");
    }
};

inline bool ConfigMatches(const CBlockTreeDB& db)
{
    if (!Configured()) return !db.Exists(CONFIG);
    if (!Settings().valid()) return false;
    if (!db.Exists(CONFIG)) return true;
    Exact<uint256> stored;
    return Settings().valid() && db.Read(CONFIG, stored) && stored.value == Fingerprint();
}

inline bool Indexed(const CBlockIndex* index)
{
    return index && index->nHeight && Enabled(index->nHeight);
}

inline bool Load(const CBlockTreeDB& db, const uint256& hash, Record& record)
{
    return db.Read(Identifier{CHECKPOINT, hash}, record) && record.checksum == record.Seal(hash);
}

inline bool Load(const CBlockIndex* index, Record& record)
{
    return Load(*pblocktree, index->GetBlockHash(), record);
}

// This local resource guard must never classify a block as invalid.
inline uint64_t IndexLimit()
{
    if (!gArgs.IsArgSet("-seldonindexlimit")) return UINT64_MAX;
    const int64_t limit = gArgs.GetArg("-seldonindexlimit", 0);
    return limit > 0 && limit <= UINT32_MAX ? static_cast<uint64_t>(limit) : 0;
}

// The mirror contains one selected branch only. It is built before admitting
// transactions and advanced under cs_main only after the synchronous write.
// Only the audited chain contributes to the in-memory negative filter.
class VerifiedIndex {
    uint256 head;
    ActiveIds active;

    // All passes use the same LevelDB iterator snapshot under cs_main.
    // The full typed key order also makes active duplicates adjacent.
    template <typename Visit>
    static bool Scan(CDBIterator& it, Visit visit)
    {
        Identifier previous{};
        it.Seek(static_cast<unsigned char>(0xe1));
        while (it.Valid()) {
            std::array<unsigned char, 65> key;
            std::array<unsigned char, 4> value;
            if (!it.GetFixedBytes(key, value)) {
                unsigned char domain;
                if (it.GetKey(domain) && domain > 0xe3) break;
                return error("Seldon v1 malformed occurrence");
            }
            if (key[0] > 0xe3) break;
            const auto rawHeight = ReadLE32(value.data());
            if (key[0] < 0xe1 || rawHeight > std::numeric_limits<int>::max())
                return error("Seldon v1 malformed occurrence");
            const int height = static_cast<int>(rawHeight);
            const auto* block = chainActive[height];
            if (Indexed(block) && std::equal(key.begin() + 33, key.end(), block->GetBlockHash().begin())) {
                Identifier id;
                id.first = key[0];
                std::copy_n(key.begin() + 1, 32, id.second.begin());
                if (!(previous < id))
                    return error("Seldon v1 duplicate or excessive identifiers at height %d", height);
                previous = id;
                if (!visit(id, height)) return false;
            }
            it.Next();
        }
        it.CheckStatus();
        return true;
    }

    bool At(const CBlockIndex* index) const
    {
        return Indexed(index) ? head == index->GetBlockHash() : head.IsNull();
    }

public:
    bool Restore(const CBlockIndex* tip)
    {
        AssertLockHeld(cs_main);
        if (tip != chainActive.Tip() || !Indexed(tip)) return false;
        const int64_t start = GetTimeMicros();
        const auto limit = IndexLimit();
        if (!limit) return error("Seldon v1 requires -seldonindexlimit in 1..4294967295");
        // A digest starts with CompactSize(count). Retain bounded height
        // windows, count then hash each window in the same iterator snapshot.
        // Validate every height, including those with no occurrences.
        struct Audit {
            uint16_t pos{0}, end{0};
            uint16_t counts[3]{};
            CHashWriter digest{SER_GETHASH, 0};
        };
        static_assert(MAX_BLOCK_IDS < UINT16_MAX);
        constexpr size_t window = (60U << 20) / sizeof(Audit);
        static_assert(window > 0);
        const int first = std::max(1, ActivationHeight());
        if (!Indexed(chainActive[first])) return error("Seldon v1 missing activation block");
        const int64_t stop = int64_t(tip->nHeight) + 1;
        const bool overlap = size_t(stop - first) <= ActiveIds::AUDIT_OVERLAP / sizeof(Audit);
        uint64_t count = 0;
        size_t passes = 0;
        const uint256 empty = IdentifierDigest({});
        Totals previous;
        std::unique_ptr<CDBIterator> it(pblocktree->NewIterator());
        for (int64_t startHeight = first; startHeight < stop; startHeight += window) {
            const int64_t endHeight = std::min(stop, startHeight + int64_t(window));
            std::unique_ptr<Audit[]> audits(new Audit[endHeight - startHeight]);
            ++passes;
            if (!Scan(*it, [&](const Identifier&, int height) {
                if (startHeight == first) {
                    if (count >= limit)
                        return error("Seldon v1 local index capacity reached at height %d. Increase -seldonindexlimit", height);
                    ++count;
                }
                if (height >= startHeight && height < endHeight &&
                    ++audits[height - startHeight].end > MAX_BLOCK_IDS)
                    return error("Seldon v1 excessive identifiers at height %d", height);
                return true;
            })) return false;

            ++passes;
            if (!Scan(*it, [&](const Identifier& id, int height) {
                if (height < startHeight || height >= endHeight) return true;
                auto& audit = audits[height - startHeight];
                if (audit.pos >= audit.end)
                    return error("Seldon v1 identifier mismatch at height %d", height);
                if (!audit.pos) {
                    audit.digest << std::string("Neurai/Seldon/ids/v1");
                    WriteCompactSize(audit.digest, audit.end);
                }
                audit.digest << id;
                ++audit.counts[id.first - 0xe1];
                ++audit.pos;
                return !overlap || active.Append(id, height);
            })) return false;

            for (int64_t h = startHeight; h < endHeight; ++h) {
                const auto* block = chainActive[static_cast<int>(h)];
                Record stored;
                if (!block || !Load(block, stored))
                    return error("Seldon v1 missing, corrupt or legacy checkpoint at height %d", h);
                Totals totals;
                if (!totals.Read(stored.state)) return error("Seldon v1 inconsistent monetary state at height %d", h);
                auto& audit = audits[h - startHeight];
                if (audit.pos != audit.end || stored.digest != (audit.end ? audit.digest.GetHash() : empty))
                    return error("Seldon v1 identifier mismatch at height %d", h);
                if (!totals.Follows(previous, audit.counts[0], audit.counts[1], audit.counts[2]))
                    return error("Seldon v1 inconsistent monetary transition at height %d", h);
                previous = totals;
            }
        }
        // Large audits release the full array before allocating the filter.
        if (!overlap && count) {
            ++passes;
            if (!Scan(*it, [&](const Identifier& id, int height) {
                return active.Append(id, height);
            })) return false;
        }
        it.reset();
        LogPrint(BCLog::MEMPOOL, "Seldon v1 restore audit_bytes=%u row_bytes=%u passes=%u overlap=%d\n",
                 std::min(window, size_t(stop - first)) * sizeof(Audit), sizeof(Audit), passes, overlap);
        if (active.Size() != count) return error("Seldon v1 restored count mismatch");
        head = tip->GetBlockHash();
        LogPrintf("Seldon v1 verified %u identifiers through height %d in %d us\n",
                  active.Size(), tip->nHeight, GetTimeMicros() - start);
        return true;
    }

    bool Covers(const CBlockIndex* parent) const
    {
        // VerifyDB may reconnect an older prefix without publishing it.
        return (At(parent) || (At(chainActive.Tip()) && (!Indexed(parent) || chainActive.Contains(parent))));
    }

    bool Unused(CValidationState& state, const CBlockIndex* parent, const Identifier& id, int* found = nullptr) const
    {
        if (found) *found = 0;
        if (!Indexed(parent)) return true;
        int expected;
        if (!active.Maybe(id, expected)) return true;
        const CBlockIndex* tip = At(parent) ? parent : chainActive.Tip();
        if (!tip || !At(tip)) return state.Error("seldon-index-wrong-branch");
        // Seek the entire serialized (domain, id) prefix. Different suffixes
        // are blocks that have previously been connected, including forks.
        std::unique_ptr<CDBIterator> it(pblocktree->NewIterator());
        it->Seek(id);
        int height = 0;
        size_t rows = 0;
        while (it->Valid()) {
            std::array<unsigned char, 65> key;
            std::array<unsigned char, 4> value;
            if (!it->GetFixedBytes(key, value)) {
                unsigned char domain;
                if (it->GetKey(domain) && domain > 0xe3) break;
                return state.Error("seldon-index-occurrence");
            }
            if (key[0] != id.first || !std::equal(id.second.begin(), id.second.end(), key.begin() + 1)) break;
            ++rows;
            const auto h = ReadLE32(value.data());
            if (!h || h > std::numeric_limits<int>::max()) return state.Error("seldon-index-height");
            const auto* block = tip->GetAncestor(static_cast<int>(h));
            if (Indexed(block) && std::equal(key.begin() + 33, key.end(), block->GetBlockHash().begin())) {
                if (height) return state.Error("seldon-index-duplicate");
                height = block->nHeight;
            }
            it->Next();
        }
        it->CheckStatus();
        LogPrint(BCLog::MEMPOOL, "Seldon v1 occurrence rows=%u active=%d\n", rows, height != 0);
        if (expected && expected != height) return state.Error("seldon-index-occurrence");
        if (found && height && height <= parent->nHeight) *found = height;
        if (height && height <= parent->nHeight) return state.Invalid(false, REJECT_INVALID, "bad-seldon-history");
        return true;
    }

    bool Fits(const CBlockIndex* parent, size_t count) const
    {
        const auto limit = IndexLimit();
        return limit && (!At(parent) || (active.Size() <= limit && count <= limit - active.Size()));
    }

    bool CanAppend(const CBlockIndex* index) const { return At(index->pprev); }

    bool Append(const CBlockIndex* index, const std::vector<Identifier>& ids)
    {
        assert(At(index->pprev));
        for (const auto& id : ids)
            if (!active.Append(id, index->nHeight)) return false;
        head = index->GetBlockHash();
        return true;
    }

    bool ReadDisconnect(const CBlockIndex* index, const CBlock& block, Work& work) const try
    {
        if (!Indexed(index)) return true;
        if (!At(index)) return false;
        for (const auto& tx : block.vtx) {
            Bytes row;
            if (!Row(*tx, row) || (!row.empty() && !work.Add(row, true, false))) return false;
        }
        std::sort(work.checked.begin(), work.checked.end());
        Record record;
        for (const auto& id : work.checked) {
            int height;
            Exact<int> value;
            if (!active.Maybe(id, height) || (height && height != index->nHeight) ||
                !pblocktree->Read(Occurrence{id, index->GetBlockHash()}, value) || value.value != index->nHeight)
                return false;
        }
        return work.checked.size() <= active.Size() && Load(index, record) &&
               record.digest == IdentifierDigest(work.checked);
    } catch (const dbwrapper_error&) {
        return false;
    }

    bool Disconnect(const CBlockIndex* index, const Work& work)
    {
        AssertLockHeld(cs_main);
        if (!Indexed(index)) return true;
        assert(At(index));
        for (const auto& id : work.checked)
            if (!active.Remove(id, index->nHeight)) return false;
        head = Indexed(index->pprev) ? index->pprev->GetBlockHash() : uint256();
        return true;
    }
};

inline VerifiedIndex& Verified()
{
    static VerifiedIndex verified;
    return verified;
}

inline bool CheckTip(const CBlockIndex* tip) try
{
    LOCK(cs_main);
    if (!ConfigMatches(*pblocktree)) return error("Seldon v1 configuration does not match the indexed chain");
    if (!Configured()) return true;
    // Restoration runs with cs_main held. Discard the old lookup first so
    // rebuilding never keeps two full lookup structures resident together.
    Verified() = VerifiedIndex();
    VerifiedIndex candidate;
    if (Indexed(tip)) {
        if (!candidate.Restore(tip))
            return error("Seldon v1 index restore failed. Check the preceding log before rebuilding with the original keys");
        LogPrintf("%s loaded checkpoint at height %d from block index\n", Settings().Marker(), tip->nHeight);
    }
    Verified() = std::move(candidate);
    return true;
} catch (const dbwrapper_error& e) {
    return error("Seldon v1 storage error restoring index: %s", e.what());
}

struct RecheckOptions {
    const int mode{static_cast<int>(gArgs.GetArg("-seldonrecheck", 0))};
    uint32_t reused{0};
};

struct Update {
    Bytes checkpoint;
    std::vector<Identifier> ids;
    // Only the scratch update in Recheck can request the policy verifier.
    RecheckOptions* recheck{nullptr};

    bool Prepare(CValidationState& state, const CBlockIndex* parent, const Bytes& frame, const Work& work,
                 const Accounting& accounting, bool admission = false, const PendingTotals* pending = nullptr) try
    {
        AssertLockHeld(cs_main);
        if (!Verified().Covers(parent)) return state.Error("seldon-index-wrong-branch");
        // Check the independently decoded identifiers before loading a
        // checkpoint or spending CPU on any proof in the frame.
        auto sorted = work.checked;
        std::sort(sorted.begin(), sorted.end());
        if (std::adjacent_find(sorted.begin(), sorted.end()) != sorted.end())
            return state.Invalid(false, REJECT_INVALID, "bad-seldon-history");
        for (const auto& id : sorted)
            if (!Verified().Unused(state, parent, id)) return false;
        const auto required = pending ? pending->ids : admission ? work.identifiers : sorted.size();
        if (!Verified().Fits(parent, required))
            return state.Error("seldon-local-index-capacity: increase -seldonindexlimit");
        Record stored;
        if (Indexed(parent)) {
            if (!Load(parent, stored)) return state.Error("seldon-checkpoint-unavailable");
        }
        const auto& base = stored.state;
        if (pending) {
            Totals before;
            if (!base.empty() && !before.Read(base)) return state.Error("seldon-accounting-mismatch");
            if (!pending->Fits(before)) return state.Invalid(false, REJECT_INVALID, "bad-seldon-history");
        }
        Bytes result(CHECKPOINT_SIZE + 33 * sorted.size());
        const auto& keys = Settings().Keys();
        // FFI mode 0 checks a block, 1 admits with full pending rows and
        // 2 admits using Seldon v1 headers for existing reservations.
        const uint8_t mode = !admission ? 0 : 2;
        const auto* key = reinterpret_cast<const unsigned char*>(keys.data());
        auto full = [&](Bytes& out) {
            return neurai_seldon_advance(key, keys.size(), base.data(), base.size(),
                frame.data(), frame.size(), out.data(), out.size(), mode, true);
        };
        int32_t size;
        if (recheck && recheck->mode && !admission) {
            size = neurai_seldon_recheck(key, keys.size(), base.data(), base.size(),
                frame.data(), frame.size(), result.data(), result.size(), &recheck->reused);
            if (recheck->mode == 2) {
                Bytes reference(result.size());
                if (full(reference) != size || result != reference) {
                    LogPrintf("Seldon v1 recheck disagreement at height %d\n", parent->nHeight);
                    return state.Error("seldon_storage-recheck-disagreement");
                }
            }
        } else {
            size = full(result);
        }
        const auto status = TransitionResult(size, CHECKPOINT_SIZE, result.size());
        if (status == Result::Invalid) return state.Invalid(false, REJECT_INVALID, "bad-seldon-history");
        if (status == Result::LocalError) return state.Error("seldon-index-transition");
        // Admission results never become a publishable state. Full block
        // validation and tip-change rechecks process all rows.
        if (!accounting.Matches(base, result)) return state.Error("seldon-accounting-mismatch");
        if (!work.Matches(result.data() + CHECKPOINT_SIZE, size - CHECKPOINT_SIZE))
            return state.Error("seldon-index-id-mismatch");
        if (recheck) return true; // Never publish a policy result.
        if (!admission) {
            ids = std::move(sorted);
            checkpoint.assign(result.begin(), result.begin() + CHECKPOINT_SIZE);
        }
        return true;
    } catch (const dbwrapper_error& e) {
        return ReadError(state, e);
    }

    bool Publish(const CBlockIndex* index, bool verifyOnly) const try
    {
        if (checkpoint.empty()) return true;
        const auto hash = index->GetBlockHash();
        Record record{uint256(), IdentifierDigest(ids), checkpoint};
        record.checksum = record.Seal(hash);
        if (verifyOnly) {
            Record stored;
            if (!Load(index, stored) || stored.state != checkpoint || stored.digest != record.digest) return false;
            for (const auto& id : ids) {
                Exact<int> height;
                if (!pblocktree->Read(Occurrence{id, hash}, height) || height.value != index->nHeight) return false;
            }
            return true;
        }
        if (!Verified().CanAppend(index)) return false;
        CDBBatch batch(*pblocktree);
        batch.Write(CONFIG, Fingerprint());
        batch.Write(Identifier{CHECKPOINT, hash}, record);
        for (const auto& id : ids) batch.Write(Occurrence{id, hash}, index->nHeight);
        // Durable before the coins view can advance. If the process dies in
        // between, the old tip ignores the orphaned immutable entries.
        if (!pblocktree->WriteBatch(batch, true)) return false;
        return Verified().Append(index, ids);
    } catch (const dbwrapper_error& e) {
        return error("Seldon v1 storage error during index publication: %s", e.what());
    }
};
} // namespace seldon
#endif
