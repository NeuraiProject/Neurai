// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
// Store immutable branch checkpoints in the block index.
// The active coins best block selects the checkpoint, including after a crash.
#ifndef NEURAI_C8P1_INDEX_H
#define NEURAI_C8P1_INDEX_H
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
#include <map>
#include <memory>
extern "C" int32_t neurai_c8p1_recheck(const unsigned char*, size_t,
    const unsigned char*, size_t, const unsigned char*, size_t, unsigned char*, size_t, uint32_t*);

extern "C" int32_t neurai_c8p1_advance(const unsigned char*, size_t,
    const unsigned char*, size_t, const unsigned char*, size_t, unsigned char*, size_t, uint8_t, uint8_t);

namespace c8p1 {
static constexpr unsigned char CONFIG = 0xd0;
static constexpr unsigned char CHECKPOINT = 0xd1;
// Prefixes 0xe1, 0xe2 and 0xe3 identify funding, nullifiers and commitments.
using Occurrence = std::pair<Identifier, uint256>;

inline bool ReadError(CValidationState& state, const dbwrapper_error& e)
{
    LogPrintf("C8P1 index read error: %s\n", e.what());
    return state.Error("c8p1-index-read-error");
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
    return (CHashWriter(SER_GETHASH, 0) << std::string("Neurai/C8B/ids/v1") << sorted).GetHash();
}

struct Record {
    uint256 checksum;
    uint256 digest;
    Bytes state;

    uint256 Seal(const uint256& block) const
    {
        return (CHashWriter(SER_GETHASH, 0) << std::string("Neurai/C8B/index/v2")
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
        if (s.size() != 64 + CHECKPOINT_SIZE) throw std::ios_base::failure("C8P1 index record size");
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
        if (!s.empty()) throw std::ios_base::failure("C8P1 trailing index bytes");
    }
};

inline bool ConfigMatches(const CBlockTreeDB& db)
{
    if (!LabNetwork()) return true;
    if (Configured() && !Settings().valid()) return false;
    if (!db.Exists(CONFIG)) return true;
    Exact<uint256> stored;
    return Settings().valid() && db.Read(CONFIG, stored) && stored.value == Fingerprint();
}

inline bool Indexed(const CBlockIndex* index)
{
    return index && index->nHeight && Enabled(index->nHeight);
}

inline bool Load(const CBlockIndex* index, Record& record)
{
    const auto hash = index->GetBlockHash();
    return pblocktree->Read(Identifier{CHECKPOINT, hash}, record) && record.checksum == record.Seal(hash);
}

// This local resource guard must never classify a block as invalid.
inline uint64_t IndexLimit()
{
    const int64_t limit = gArgs.GetArg("-c8bindexlimit", 4000000);
    return limit > 0 && limit <= UINT32_MAX ? static_cast<uint64_t>(limit) : 0;
}

// The mirror contains one selected branch only. It is built before admitting
// transactions and advanced under cs_main only after the synchronous write.
// A negative LevelDB lookup can never by itself authorize an identifier.
class VerifiedIndex {
    uint256 head;
    ActiveIds active;
    uint64_t k0{GetRand(UINT64_MAX)}, k1{GetRand(UINT64_MAX)};

    uint64_t Tag(const Identifier& id) const
    {
        return SipHashUint256Extra(k0, k1, id.second, id.first);
    }

    // A missing occurrence can mean either a tag collision or local damage.
    // Only the original block, checked against its sealed identifiers, can
    // distinguish the two. Fail locally if that evidence is unavailable.
    bool Collision(const CBlockIndex* ancestor, const Identifier& id) const
    {
        Record stored;
        CBlock block;
        if (!Load(ancestor, stored) || !(ancestor->nStatus & BLOCK_HAVE_DATA) ||
            !ReadBlockFromDisk(block, ancestor, GetParams().GetConsensus())) return false;
        bool mutated = false;
        if (BlockMerkleRoot(block, &mutated) != block.hashMerkleRoot || mutated) return false;
        Work work;
        for (const auto& tx : block.vtx) {
            Bytes row;
            if (!Row(*tx, row) || (!row.empty() && !work.Add(row, true, false))) return false;
        }
        auto& ids = work.checked;
        std::sort(ids.begin(), ids.end());
        const auto tag = Tag(id);
        return IdentifierDigest(ids) == stored.digest && !std::binary_search(ids.begin(), ids.end(), id) &&
               std::any_of(ids.begin(), ids.end(), [&](const Identifier& other) { return Tag(other) == tag; });
    }

    // Both passes use the same LevelDB iterator snapshot under cs_main.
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
                return error("C8P1 malformed occurrence");
            }
            if (key[0] > 0xe3) break;
            const auto rawHeight = ReadLE32(value.data());
            if (key[0] < 0xe1 || rawHeight > std::numeric_limits<int>::max())
                return error("C8P1 malformed occurrence");
            const int height = static_cast<int>(rawHeight);
            const auto* block = chainActive[height];
            if (Indexed(block) && std::equal(key.begin() + 33, key.end(), block->GetBlockHash().begin())) {
                Identifier id;
                id.first = key[0];
                std::copy_n(key.begin() + 1, 32, id.second.begin());
                if (!(previous < id))
                    return error("C8P1 duplicate or excessive identifiers at height %d", height);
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
        if (!limit) return error("C8P1 requires -c8bindexlimit in 1..4294967295");
        // The v2 digest commits to CompactSize(count) before the IDs. Count
        // first, then stream the ordered bytes directly into each digest.
        struct Audit {
            uint32_t pos{0}, end{0};
            uint32_t counts[3]{};
            CHashWriter digest{SER_GETHASH, 0};
        };
        std::map<int, Audit> audits;
        uint32_t count = 0;
        std::unique_ptr<CDBIterator> it(pblocktree->NewIterator());
        if (!Scan(*it, [&](const Identifier&, int height) {
            if (count >= limit)
                return error("C8P1 local index capacity reached at height %d. Increase -c8bindexlimit", height);
            if (++audits[height].end > MAX_BLOCK_IDS)
                return error("C8P1 duplicate or excessive identifiers at height %d", height);
            ++count;
            return true;
        })) return false;

        uint32_t offset = 0;
        for (auto& item : audits) {
            auto& audit = item.second;
            audit.digest << std::string("Neurai/C8B/ids/v1");
            WriteCompactSize(audit.digest, audit.end);
            audit.pos = offset;
            audit.end += offset;
            offset = audit.end;
        }
        active.Allocate(count);
        if (!Scan(*it, [&](const Identifier& id, int height) {
            auto found = audits.find(height);
            if (found == audits.end() || found->second.pos >= found->second.end)
                return error("C8P1 identifier mismatch at height %d", height);
            auto& audit = found->second;
            audit.digest << id;
            ++audit.counts[id.first - 0xe1];
            active.Place(audit.pos++, Tag(id), height);
            return true;
        })) return false;
        it.reset();
        const uint256 empty = IdentifierDigest({});
        // Walk from activation to the selected tip so even a well-formed
        // checkpoint must agree with the preceding state and local IDs.
        Totals previous;
        const int first = std::max(1, ActivationHeight());
        if (!Indexed(chainActive[first])) return error("C8P1 missing activation block");
        for (auto block = chainActive[first]; block; block = chainActive.Next(block)) {
            Record stored;
            if (!Load(block, stored)) return error("C8P1 missing, corrupt or legacy checkpoint at height %d", block->nHeight);
            Totals totals;
            if (!totals.Read(stored.state)) return error("C8P1 inconsistent monetary state at height %d", block->nHeight);
            const auto found = audits.find(block->nHeight);
            uint32_t counts[3]{};
            if (found != audits.end()) {
                auto& audit = found->second;
                if (audit.pos != audit.end || stored.digest != audit.digest.GetHash())
                    return error("C8P1 identifier mismatch at height %d", block->nHeight);
                std::copy_n(audit.counts, 3, counts);
            } else if (stored.digest != empty) {
                return error("C8P1 identifier mismatch at height %d", block->nHeight);
            }
            if (!totals.Follows(previous, counts[0], counts[1], counts[2]))
                return error("C8P1 inconsistent monetary transition at height %d", block->nHeight);
            previous = totals;
        }
        active.Finish();
        head = tip->GetBlockHash();
        LogPrintf("C8P1 verified %u identifiers through height %d in %d us\n",
                  active.Size(), tip->nHeight, GetTimeMicros() - start);
        return true;
    }

    bool Covers(const CBlockIndex* parent) const
    {
        // VerifyDB may reconnect an older prefix without publishing it.
        return At(parent) || (At(chainActive.Tip()) && (!Indexed(parent) || chainActive.Contains(parent)));
    }

    bool Unused(CValidationState& state, const CBlockIndex* parent, const Identifier& id) const
    {
        if (!Indexed(parent)) return true;
        return active.ForEachHeight(Tag(id), parent->nHeight, [&](int seen) {
            const auto* ancestor = parent->GetAncestor(seen);
            if (!ancestor) return state.Error("c8p1-index-occurrence");
            Exact<int> height;
            const Occurrence key{id, ancestor->GetBlockHash()};
            if (pblocktree->Read(key, height)) {
                if (height.value != seen) return state.Error("c8p1-index-occurrence");
                return state.Invalid(false, REJECT_INVALID, "bad-c8p1-history");
            }
            return Collision(ancestor, id) || state.Error("c8p1-index-occurrence");
        });
    }

    bool Fits(const CBlockIndex* parent, size_t count) const
    {
        // VerifyDB can replay an older prefix without adding any entries.
        const auto limit = IndexLimit();
        return limit && (!At(parent) || active.Fits(count, limit));
    }

    bool CanAppend(const CBlockIndex* index) const { return At(index->pprev); }

    void Append(const CBlockIndex* index, const std::vector<Identifier>& ids)
    {
        assert(At(index->pprev));
        for (const auto& id : ids) active.Append(Tag(id), index->nHeight);
        head = index->GetBlockHash();
    }

    void Disconnect(const CBlockIndex* index)
    {
        AssertLockHeld(cs_main);
        if (!Indexed(index)) return;
        assert(At(index));
        active.Disconnect(index->nHeight);
        head = Indexed(index->pprev) ? index->pprev->GetBlockHash() : uint256();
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
    if (!ConfigMatches(*pblocktree)) return error("C8P1 configuration does not match the indexed chain");
    if (!LabNetwork()) return true;
    VerifiedIndex candidate;
    if (Indexed(tip)) {
        if (!candidate.Restore(tip))
            return error("C8P1 index restore failed. Check the preceding log before rebuilding with the original keys");
        LogPrintf("%s loaded checkpoint at height %d from block index\n", Settings().Marker(), tip->nHeight);
    }
    Verified() = std::move(candidate);
    return true;
} catch (const dbwrapper_error& e) {
    return error("C8P1 storage error restoring index: %s", e.what());
}

struct RecheckOptions {
    const int mode{static_cast<int>(gArgs.GetArg("-c8precheck", 0))};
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
        if (!Verified().Covers(parent)) return state.Error("c8p1-index-wrong-branch");
        // Check the independently decoded identifiers before loading a
        // checkpoint or spending CPU on any proof in the frame.
        auto sorted = work.checked;
        std::sort(sorted.begin(), sorted.end());
        if (std::adjacent_find(sorted.begin(), sorted.end()) != sorted.end())
            return state.Invalid(false, REJECT_INVALID, "bad-c8p1-history");
        for (const auto& id : sorted)
            if (!Verified().Unused(state, parent, id)) return false;
        const auto required = pending ? pending->ids : admission ? work.identifiers : sorted.size();
        if (!Verified().Fits(parent, required))
            return state.Error("c8p1-local-index-capacity: increase -c8bindexlimit");
        Record stored;
        if (Indexed(parent)) {
            if (!Load(parent, stored)) return state.Error("c8p1-checkpoint-unavailable");
        }
        const auto& base = stored.state;
        if (pending) {
            Totals before;
            if (!base.empty() && !before.Read(base)) return state.Error("c8p1-accounting-mismatch");
            if (!pending->Fits(before)) return state.Invalid(false, REJECT_INVALID, "bad-c8p1-history");
        }
        Bytes result(CHECKPOINT_SIZE + 33 * sorted.size());
        const auto& keys = Settings().Keys();
        // FFI mode 0 checks a block, 1 admits with full pending rows and
        // 2 admits using C8P1 headers for existing reservations.
        const uint8_t mode = !admission ? 0 : 2;
        const auto* key = reinterpret_cast<const unsigned char*>(keys.data());
        auto full = [&](Bytes& out) {
            return neurai_c8p1_advance(key, keys.size(), base.data(), base.size(),
                frame.data(), frame.size(), out.data(), out.size(), mode, true);
        };
        int32_t size;
        if (recheck && recheck->mode && !admission) {
            size = neurai_c8p1_recheck(key, keys.size(), base.data(), base.size(),
                frame.data(), frame.size(), result.data(), result.size(), &recheck->reused);
            if (recheck->mode == 2) {
                Bytes reference(result.size());
                if (full(reference) != size || result != reference) {
                    LogPrintf("C8P1 recheck disagreement at height %d\n", parent->nHeight);
                    return state.Error("c8p-recheck-disagreement");
                }
            }
        } else {
            size = full(result);
        }
        if (size == 0) return state.Invalid(false, REJECT_INVALID, "bad-c8p1-history");
        if (size < 0 || static_cast<size_t>(size) < CHECKPOINT_SIZE ||
            static_cast<size_t>(size) > result.size() || (size - CHECKPOINT_SIZE) % 33 != 0)
            return state.Error("c8p1-index-transition");
        // Admission results never become a publishable state. Full block
        // validation and tip-change rechecks process all rows.
        if (!accounting.Matches(base, result)) return state.Error("c8p1-accounting-mismatch");
        if (!work.Matches(result.data() + CHECKPOINT_SIZE, size - CHECKPOINT_SIZE))
            return state.Error("c8p1-index-id-mismatch");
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
        Verified().Append(index, ids);
        return true;
    } catch (const dbwrapper_error& e) {
        return error("C8P1 storage error during index publication: %s", e.what());
    }
};
} // namespace c8p1
#endif
