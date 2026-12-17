// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
#ifndef NEURAI_C8C_WALLET_SCAN_H
#define NEURAI_C8C_WALLET_SCAN_H

#ifndef ENABLE_C8P1
#error "This adapter is only for isolated IPA wallet builds"
#endif

#include <index.h>
#include <init.h>
#include <wallet_layout.h>
#include <wallet/rpcwallet.h>
#include <wallet/wallet.h>
#include <wallet/walletdb.h>
#include <mutex>
#include <httpserver.h>
#include <optional>
#include <span>
#include "../../native/discovery_budget.h"
#include "../../native/payment_client.h"
#include "../../native/payment_queue.h"
#include "../../native/witness_db.h"

extern UniValue sendrawtransaction(const JSONRPCRequest& request);

namespace c8c {
using Bytes = std::vector<unsigned char>;

inline Bytes Scope()
{
    const auto& params = GetParams().GetConsensus();
    if (!IsolatedWallet() || !c8p1::Settings().valid() || c8p1::ActivationHeight() < 1)
        throw JSONRPCError(RPC_INVALID_PARAMETER, C8_IPA_MARKER " " C8C_NETWORK_LABEL " wallet is not enabled");
    Bytes result(params.hashGenesisBlock.begin(), params.hashGenesisBlock.end());
    result.resize(36);
    WriteLE32(result.data() + 32, c8p1::ActivationHeight());
    const auto key = ParseHex(c8p1::Settings().Keys());
    result.insert(result.end(), key.begin(), key.end());
    return result;
}

inline SecureVector Seed(CWallet& wallet)
{
    AssertLockHeld(wallet.cs_wallet);
    EnsureWalletIsUnlocked(&wallet);
    if (!wallet.IsBip44Enabled())
        throw JSONRPCError(RPC_WALLET_ERROR, C8_IPA_MARKER " requires a BIP39 wallet");
    uint256 hash;
    SecureVector words, passphrase, seed;
    wallet.GetBip39Data(hash, words, passphrase, seed);
    if (seed.size() != 64)
        throw JSONRPCError(RPC_WALLET_ERROR, C8_IPA_MARKER " wallet seed unavailable");
    return seed;
}

struct WalletCall {
    void* scan{nullptr};
    const unsigned char* input{nullptr};
    size_t size{0};
    const unsigned char* output{nullptr};
    size_t length{0};
    uint32_t first{0}, second{0};
};
extern "C" int32_t neurai_c8p1_wallet(WalletCall*, uint32_t);

class Scan {
    enum Op : uint32_t { CREATE, DROP, RESTORE, START, BLOCK, PENDING, FINISH, BALANCE, LIST, PROVE,
                         LOAD_PATHS, SAVE_PATHS, LOAD_SEGMENTS, SAVE_SEGMENTS, READ_CURSOR,
                         RESUME_JOURNAL, WRITE_CURSOR, FINISH_SEGMENTED, READ_DIRECTORY,
                         PLAN_RECEIPTS, LOAD_RECEIPTS, STAGE_CHANGES, COMMIT_CHANGES,
                         SAVE_RECEIPTS, SEAL_RECEIPTS, RECEIPT_SUMMARY, PLAN_REMAINDER,
                         RECEIPT_INVENTORY, SEGMENT_INVENTORY, BEGIN_EDGE, CHECK_EDGE_RECORD,
                         CHECK_EDGE_BATCH, DEFER_EDGES, PUBLISH_EDGE,
                         BEGIN_ARCHIVE, ARCHIVE_PAGE, FINISH_WINDOW,
                         BEGIN_PATHS, PATH_BLOCK, FINISH_PATHS, BEGIN_INDEXED_PATHS,
                         BEGIN_DISCOVERY, LOAD_DISCOVERY, DISCOVER_BLOCK, SAVE_DISCOVERY };
    struct Registry {
        std::mutex guard;
        std::map<CWallet*, Scan*> active;
        c8p::PaymentQueue payments;
    };
    static Registry& Jobs()
    {
        static Registry jobs;
        return jobs;
    }

    CWallet& wallet;
    const Bytes scope;
    WalletCall call;
    std::atomic<bool> cancel{false};
    std::atomic<bool> proving{false};
    std::atomic<int> scanned{-1};
    std::atomic<int> target{-1};
    uint32_t accounts{0};
    const CBlockIndex* tip{nullptr};
    unsigned int revision{0};
    c8p::PaymentQueue::Ticket ticket;
    bool monitorClient{false};
    bool depositReads{false};
    bool depositEdge{false};
    bool depositPublish{false};
    bool depositStream{false};
    uint32_t depositBatch{0};
    bool canRefresh{false};
    const CBlockIndex* refreshTip{nullptr};
    uint32_t refreshAccounts{0};
    bool following{false};
    static constexpr int MAX_CATCHUP_BLOCKS = 4096;
    static constexpr unsigned MAX_CATCHUP_STEPS = 16;
    const CBlockIndex* recoveryAnchor{nullptr};
    const CBlockIndex* recoveryBase{nullptr};
    uint32_t recoveryAccounts{0};
    unsigned advances{0};
    struct Extended {};

    // Only read-only RPCs may follow a verified extension. While scanning
    // historical pages the original endpoint must stay on the active chain.
    bool ExtendedTip() const
    {
        AssertLockHeld(cs_main);
        const auto* next = chainActive.Tip();
        return following && tip && next && next != tip && !fReindex &&
               chainActive.Contains(tip) && c8p1::Verified().Covers(next);
    }

    void CheckAdvance()
    {
        AssertLockHeld(cs_main);
        Check();
        if (!recoveryBase) {
            recoveryBase = tip;
            recoveryAccounts = accounts;
        }
        recoveryAnchor = chainActive.Tip();
        if (++advances > MAX_CATCHUP_STEPS || chainActive.Height() - recoveryBase->nHeight > MAX_CATCHUP_BLOCKS)
            throw JSONRPCError(RPC_WALLET_ERROR, "C8P1 catch-up limit reached, resume the scan");
    }

    // This private signal is only raised by stale snapshot checks before
    // signing. RPC errors, including any from submission, always propagate.
    struct StaleDeposit {
        const CBlockIndex* next;
    };

    void RefreshIfEligible() const
    {
        AssertLockHeld(cs_main);
        const auto* next = chainActive.Tip();
        if (canRefresh && tip && next && (next == tip || next->pprev == tip) &&
            !fReindex && c8p1::Verified().Covers(next)) {
            Check();
            throw StaleDeposit{next};
        }
    }

    template<typename Buffer>
    void Send(Op op, const Buffer& input, uint32_t first = 0, uint32_t second = 0)
    {
        call.input = input.data();
        call.size = input.size();
        call.first = first;
        call.second = second;
        const auto result = neurai_c8p1_wallet(&call, op);
        call.input = nullptr;
        call.size = 0;
        if (result != 1)
            throw JSONRPCError(RPC_WALLET_ERROR, C8_IPA_MARKER " wallet operation failed, no partial result available");
    }

    void Check() const
    {
        if (cancel || ShutdownRequested())
            throw JSONRPCError(RPC_WALLET_ERROR, C8_IPA_MARKER " wallet scan cancelled");
#ifdef __linux__
        if (monitorClient && c8p::PaymentClient::Disconnected())
            throw JSONRPCError(RPC_WALLET_ERROR, "C8P1 payment caller disconnected");
#endif
    }

    void CheckChain(bool historical = false) const
    {
        AssertLockHeld(cs_main);
        if (following && recoveryBase &&
            (!chainActive.Contains(recoveryAnchor) || accounts != recoveryAccounts ||
             chainActive.Height() - recoveryBase->nHeight > MAX_CATCHUP_BLOCKS))
            throw JSONRPCError(RPC_WALLET_ERROR, "C8P1 recovery scope or chain changed, retry the scan");
        if (ExtendedTip()) {
            if (historical) return;
            throw Extended{};
        }
        if (!tip || tip != chainActive.Tip() || fReindex || !c8p1::Verified().Covers(tip)) {
            RefreshIfEligible();
            throw JSONRPCError(RPC_WALLET_ERROR, C8_IPA_MARKER " chain changed or unavailable, retry the scan");
        }
    }

    static void Add(Bytes& page, const CTransaction& tx)
    {
        Bytes row;
        if (!c8p1::Row(tx, row))
            throw JSONRPCError(RPC_DATABASE_ERROR, "Unexpected " C8_IPA_MARKER " carrier");
        if (row.empty()) return;
        const auto& hash = tx.GetHash();
        page.insert(page.end(), hash.begin(), hash.end());
        page.push_back(row.size() & 255);
        page.push_back(row.size() >> 8);
        page.insert(page.end(), row.begin(), row.end());
    }

    static void Checkpoint(Bytes& page, const CBlockIndex* index)
    {
        c8p1::Record record;
        if (!c8p1::Load(index, record))
            throw JSONRPCError(RPC_DATABASE_ERROR, C8_IPA_MARKER " wallet checkpoint unavailable");
        page.insert(page.end(), record.state.begin(), record.state.end());
    }

    bool paged{false}, sparse{false};
    bool archive{false}, rebuilding{false}, indexedPaths{false};
    bool discovering{false};
    c8p::DiscoveryBudget discoveryBudget;
    const bool resumable{gArgs.GetBoolArg("-c8presume", false) && gArgs.GetBoolArg("-c8pincremental", true)};
    uint32_t audited{0}, nextReceipt{0};

    void VerifyEdge(CWalletDB& db, uint32_t parts)
    {
        CDataStream record(SER_DISK, CLIENT_VERSION);
        Bytes batch;
        if (depositBatch > 1)
            batch.reserve(std::min(parts, depositBatch) * (4 + c8p::MAX_RECORD));
        uint32_t first = 0;
        for (uint32_t i = 0; i < parts; ++i) {
            if (!db.ReadC8PSegment(scope, i, record, c8p::MAX_RECORD) || record.size() < 60)
                throw JSONRPCError(RPC_DATABASE_ERROR, "C8P1 missing or malformed deposit edge record");
            const auto bytes = std::span<const unsigned char>(
                reinterpret_cast<const unsigned char*>(record.data()), record.size());
            if (depositBatch > 1) {
                unsigned char size[4];
                WriteLE32(size, bytes.size());
                batch.insert(batch.end(), size, size + 4);
                batch.insert(batch.end(), bytes.begin(), bytes.end());
                if (i + 1 - first < depositBatch && i + 1 < parts) continue;
            }
            // Same cancellation cadence for all detached batch sizes.
            if (depositBatch && (i + 1) % 64 == 0) Check();
            if (depositBatch > 1) Send(CHECK_EDGE_BATCH, batch, first);
            else Send(CHECK_EDGE_RECORD, bytes, first);
            const bool final = i + 1 == parts;
            if (final ? call.length != 1 || call.output[0] != 2 : call.length != 0)
                throw JSONRPCError(RPC_WALLET_ERROR, "C8P1 incomplete deposit edge verification");
            batch.clear();
            first = i + 1;
        }
    }

    // Rust authenticates the plan and only installs paths on the last row.
    bool ReadSegments(CWalletDB& db, Bytes& saved, bool& streamed)
    {
        uint32_t parts;
        if (!c8p::ReadManifest(db, scope, saved, parts)) return false;
        if (depositStream && parts) {
            Send(BEGIN_EDGE, saved);
            if (call.length) {
                if (call.length != 4 || ReadLE32(call.output) != parts)
                    throw JSONRPCError(RPC_WALLET_ERROR, "C8P1 inconsistent deposit edge plan");
                VerifyEdge(db, parts);
                streamed = true;
                return true;
            }
        }
        saved.reserve(saved.size() + parts * c8p::MAX_RECORD);
        Bytes record;
        for (uint32_t i = 0; i < parts; ++i) {
            if (!db.ReadC8P(scope, c8p::Record::Segment, record, i) ||
                record.size() < 60 || record.size() > c8p::MAX_RECORD) return false;
            saved.insert(saved.end(), record.begin(), record.end());
        }
        return true;
    }

    bool ReadLocal(c8p::Record kind, uint32_t index, Bytes& data)
    {
        Check();
        LOCK(wallet.cs_wallet);
        EnsureWalletIsUnlocked(&wallet);
        CWalletDB db(wallet.GetDBHandle(), "r", false);
        return db.ReadC8P(scope, kind, data, index);
    }

    c8p::Inventory ReceiptInventory()
    {
        Send(RECEIPT_INVENTORY, Bytes{});
        c8p::Inventory rows;
        if (!c8p::ParseInventory(rows, call.output, call.length, c8p::NOTE_BUCKETS, c8p::MAX_NOTE_BYTES))
            throw JSONRPCError(RPC_DATABASE_ERROR, "Invalid C8P1 receipt inventory");
        return rows;
    }

    // At most one pass over the populated slots. Advance the in-memory
    // cursor only after publishing this scan, including any pending changes.
    void AuditReceipts()
    {
        uint32_t limit;
        if (!ParseUInt32(gArgs.GetArg("-c8paudit", "8"), &limit) || limit > 32)
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Expected -c8paudit between 0 and 32");
        if (!limit) return;
        const auto rows = ReceiptInventory();
        if (nextReceipt == UINT32_MAX) {
            // A short-lived process must not repeatedly check just the
            // first few buckets. Publish the cursor only on scan success.
            nextReceipt = 0;
            limit = c8p::NOTE_BUCKETS;
        }
        auto it = rows.lower_bound(nextReceipt);
        while (audited < limit && audited < rows.size()) {
            if (it == rows.end()) it = rows.begin();
            Bytes data;
            if (!ReadLocal(c8p::Record::Receipts, it->first, data) || !it->second.Matches(data))
                throw JSONRPCError(RPC_DATABASE_ERROR, "C8P1 receipt integrity check failed, use rescanprivatewallet check");
            nextReceipt = (it->first + 1) % c8p::NOTE_BUCKETS;
            ++it;
            ++audited;
        }
    }

    UniValue Inspect(const CWalletDB::C8CJournal& journal, const Bytes& parent, bool reuse,
                     bool hasCursor, bool repair)
    {
        using Kind = c8p::Record;
        Send(READ_DIRECTORY, journal.second.second, reuse);
        const auto notes = ReceiptInventory();
        c8p::Inventory segments;
        bool witness = false;
        if (reuse) {
            Send(RESUME_JOURNAL, Bytes{}, hasCursor);
            Send(START, parent);
            Bytes manifest;
            if (ReadLocal(Kind::Manifest, 0, manifest) && manifest.size() <= 36 + 32 * c8p::MAX_PARTS) {
                Send(SEGMENT_INVENTORY, manifest);
                witness = call.length && call.output[0] == 1;
                if (witness && !c8p::ParseInventory(segments, call.output + 1, call.length - 1,
                                                    c8p::MAX_PARTS, c8p::MAX_RECORD))
                    throw JSONRPCError(RPC_DATABASE_ERROR, "Invalid C8P1 segment inventory");
            }
        }
        c8p::Recovery plan;
        const auto read = [&](Kind kind, uint32_t index, Bytes& data) {
            return ReadLocal(kind, index, data);
        };
        plan.Inspect(notes, Kind::Receipts, Kind::ReceiptParity, read);
        plan.Inspect(segments, Kind::Segment, Kind::SegmentParity, read);
        // A detached snapshot still has authenticated receipt hashes. Its
        // witnesses require an active checkpoint and are left for replay.
        const bool apply = repair && plan.damaged == plan.recoverable;
        {
            LOCK2(cs_main, wallet.cs_wallet);
            Check();
            CheckChain();
            EnsureWalletIsUnlocked(&wallet);
            CWalletDB db(wallet.GetDBHandle());
            if (db.C8CAccounts(scope) != accounts)
                throw JSONRPCError(RPC_WALLET_ERROR, "C8P1 wallet changed during integrity check");
            if (apply && !plan.Commit(db, scope))
                throw JSONRPCError(RPC_DATABASE_ERROR, "C8P1 snapshot repair failed");
        }
        UniValue report(UniValue::VOBJ);
        report.pushKV("ok", witness && (apply || (!plan.damaged && !plan.unprotected)));
        report.pushKV("witness_checked", witness);
        report.pushKV("pages", int(notes.size()));
        report.pushKV("segments", int(segments.size()));
        report.pushKV("damaged", int(plan.damaged));
        report.pushKV("recoverable", int(plan.recoverable));
        report.pushKV("unprotected", int(plan.unprotected));
        report.pushKV("repaired", apply ? int(plan.recoverable) : 0);
        report.pushKV("parity_written", apply ? int(plan.unprotected) : 0);
        report.pushKV("parity_bytes", int64_t(plan.parityBytes));
        return report;
    }

    // Rust returns bounded page IDs only. Copy the request before the next
    // FFI call invalidates the borrowed result. No DB lock during decoding.
    void LoadReceipts()
    {
        if (!call.length) return;
        if (call.length % 4 || call.length > 4 * c8p::NOTE_BUCKETS)
            throw JSONRPCError(RPC_DATABASE_ERROR, "Invalid C8P1 receipt page request");
        const Bytes keys(call.output, call.output + call.length);
        for (size_t offset = 0; offset < keys.size(); offset += 4) {
            Check();
            const auto id = ReadLE32(keys.data() + offset);
            Bytes record;
            if (id >= c8p::NOTE_BUCKETS || !ReadLocal(c8p::Record::Receipts, id, record)
                || record.size() > c8p::MAX_NOTE_BYTES)
                throw JSONRPCError(RPC_DATABASE_ERROR, "Missing C8P1 receipt page");
            Send(LOAD_RECEIPTS, record, id);
        }
    }

    void ApplyPage(const Bytes& page, bool pending)
    {
        if (discovering) {
            assert(!pending);
            Send(DISCOVER_BLOCK, page);
            return;
        }
        if (rebuilding) {
            Send(PATH_BLOCK, page);
            return;
        }
        if (archive) {
            Send(ARCHIVE_PAGE, page, pending);
            return;
        }
        if (sparse) {
            Send(STAGE_CHANGES, page, pending);
            LoadReceipts();
            Send(COMMIT_CHANGES, Bytes{});
            return;
        }
        Send(pending ? PENDING : BLOCK, page);
    }

    void ReadPage(int height)
    {
        Check();
        Bytes page(4);
        WriteLE32(page.data(), height);
        CBlock block;
        {
            LOCK(cs_main);
            CheckChain(true);
            const auto* index = chainActive[height];
            if (!index || !(index->nStatus & BLOCK_HAVE_DATA) ||
                !ReadBlockFromDisk(block, index, GetParams().GetConsensus()))
                throw JSONRPCError(RPC_DATABASE_ERROR, "Missing " C8_IPA_MARKER " block data, rescan from an archival node");
            const auto& hash = index->GetBlockHash();
            page.insert(page.end(), block.hashPrevBlock.begin(), block.hashPrevBlock.end());
            page.insert(page.end(), hash.begin(), hash.end());
            Checkpoint(page, index);
            if (rebuilding && indexedPaths) {
                if (!index->pprev || index->pprev->GetBlockHash() != block.hashPrevBlock)
                    throw JSONRPCError(RPC_DATABASE_ERROR, "C8P1 path block parent mismatch");
                if (height > c8p1::ActivationHeight()) Checkpoint(page, index->pprev);
            }
        }
        bool mutated = false;
        if (BlockMerkleRoot(block, &mutated) != block.hashMerkleRoot || mutated)
            throw JSONRPCError(RPC_DATABASE_ERROR, C8_IPA_MARKER " block data does not match the header");
        for (const auto& tx : block.vtx) Add(page, *tx);
        {
            LOCK(wallet.cs_wallet);
            EnsureWalletIsUnlocked(&wallet);
        }
        ApplyPage(page, false);
        scanned = height;
    }

    bool LoadDiscovery(uint32_t slot, uint32_t limit)
    {
        CDataStream record(SER_DISK, CLIENT_VERSION);
        {
            LOCK(wallet.cs_wallet);
            EnsureWalletIsUnlocked(&wallet);
            CWalletDB db(wallet.GetDBHandle(), "r", false);
            if (!db.ReadC8PBounded(scope, c8p::Record::Discovery, slot, record, limit)) return false;
        }
        Send(LOAD_DISCOVERY, std::span<const unsigned char>(
            reinterpret_cast<const unsigned char*>(record.data()), record.size()));
        return call.length == 1 && call.output[0] == 1;
    }

    size_t SaveDiscovery(uint32_t slot, uint32_t limit)
    {
        Send(SAVE_DISCOVERY, Bytes{});
        if (call.length < 28 || call.length > limit)
            throw JSONRPCError(RPC_WALLET_ERROR, "Invalid C8P1 discovery record");
        Check();
        {
            LOCK(cs_main);
            CheckChain(true);
        }
        // A chain change during the write leaves an unusable slot. The
        // final view still requires the pinned tip. Keep I/O outside cs_main.
        const Bytes record(call.output, call.output + call.length);
        LOCK(wallet.cs_wallet);
        EnsureWalletIsUnlocked(&wallet);
        CWalletDB db(wallet.GetDBHandle(), "r+", false);
        if (db.C8CAccounts(scope) != accounts)
            throw JSONRPCError(RPC_WALLET_ERROR, "C8P1 account scope changed during discovery");
        return discoveryBudget.Store(db, scope, slot, record) ? record.size() : 0;
    }

    // The slot number is only a lookup hint. Rust binds each interval to
    // its actual parent, endpoint, account set and verified checkpoint.
    // A cold scan never stores partial balances or mempool effects.
    void Discover(bool force)
    {
        if (!discoveryBudget.Ready()) {
            Check();
            LOCK(wallet.cs_wallet);
            EnsureWalletIsUnlocked(&wallet);
            CWalletDB db(wallet.GetDBHandle(), "r+", false);
            if (db.C8CAccounts(scope) != accounts)
                throw JSONRPCError(RPC_WALLET_ERROR, "C8P1 account scope changed before discovery");
            discoveryBudget.Open(db, scope);
        }
        static constexpr int interval = 32;
        const int start = c8p1::ActivationHeight();
        const int last = target;
        for (int first = start; first <= last;) {
            Check();
            const int end = first + std::min(last - first, interval - 1);
            const uint32_t slot = (first - start) / interval;
            Bytes header(4);
            WriteLE32(header.data(), end);
            {
                LOCK(cs_main);
                CheckChain(true);
                const auto* index = chainActive[end];
                const auto& hash = index->GetBlockHash();
                header.insert(header.end(), hash.begin(), hash.end());
                Checkpoint(header, index);
            }
            Send(BEGIN_DISCOVERY, header);
            if (call.length) {
                if (call.length != 4 || ReadLE32(call.output) > 5 * 1024 * 1024)
                    throw JSONRPCError(RPC_WALLET_ERROR, "Invalid C8P1 discovery limit");
                const auto limit = ReadLE32(call.output);
                if (force || !LoadDiscovery(slot, limit)) {
                    discovering = true;
                    for (int h = first;; ++h) {
                        ReadPage(h);
                        if (h == end) break;
                    }
                    discovering = false;
                    SaveDiscovery(slot, limit);
                }
            }
            scanned = end;
            if (end == last) break;
            first = end + 1;
        }
    }

    void Pending()
    {
        std::vector<CTransactionRef> entries;
        {
            LOCK(cs_main);
            LOCK(mempool.cs);
            CheckChain();
            revision = mempool.GetTransactionsUpdated();
            if (mempool.size() > 100000)
                throw JSONRPCError(RPC_WALLET_ERROR, C8_IPA_MARKER " pending scan exceeds local limit");
            entries.reserve(mempool.size());
            for (const auto& entry : mempool.mapTx) entries.push_back(entry.GetSharedTx());
        }
        Bytes page;
        unsigned int count = 0;
        for (const auto& tx : entries) {
            Check();
            const auto size = page.size();
            Add(page, *tx);
            if (page.size() != size && ++count == 256) {
                ApplyPage(page, true);
                page.clear();
                count = 0;
            }
        }
        if (!page.empty()) ApplyPage(page, true);
    }

public:
    Scan(const Scan&) = delete;
    Scan& operator=(const Scan&) = delete;
    explicit Scan(CWallet& walletIn) : wallet(walletIn), scope(Scope())
    {
        auto& jobs = Jobs();
        std::lock_guard<std::mutex> lock(jobs.guard);
        if (!jobs.active.emplace(&wallet, this).second)
            throw JSONRPCError(RPC_WALLET_ERROR, C8_IPA_MARKER " wallet busy");
    }
    ~Scan()
    {
        neurai_c8p1_wallet(&call, DROP);
        auto& jobs = Jobs();
        std::lock_guard<std::mutex> lock(jobs.guard);
        jobs.active.erase(&wallet);
    }

    void AwaitPayment()
    {
        if (!gArgs.GetBoolArg("-c8ppaymentqueue", false)) return;
        {
            LOCK(wallet.cs_wallet);
            EnsureWalletIsUnlocked(&wallet);
        }
        monitorClient = true;
        using Queue = c8p::PaymentQueue;
        const auto capacity = Queue::Capacity(gArgs.GetArg("-rpcthreads", DEFAULT_HTTP_THREADS));
        const auto wait = std::chrono::milliseconds(gArgs.GetArg("-c8pqueuewaitms", 5000));
        const auto result = Jobs().payments.Enter(ticket, capacity, wait, [this] { Check(); });
        if (result == Queue::Result::Full)
            throw JSONRPCError(RPC_WALLET_ERROR, "C8P1 payment queue full");
        if (result == Queue::Result::Timeout)
            throw JSONRPCError(RPC_WALLET_ERROR, "C8P1 payment queue timeout");
        Check();
    }

    static UniValue Progress(CWallet& wallet, bool abort)
    {
        Scope();
        auto& jobs = Jobs();
        std::lock_guard<std::mutex> lock(jobs.guard);
        const auto it = jobs.active.find(&wallet);
        UniValue out(UniValue::VOBJ);
        out.push_back(Pair("running", it != jobs.active.end()));
        if (it != jobs.active.end()) {
            auto& job = *it->second;
            if (abort) job.cancel = true;
            if (abort) jobs.payments.Wake();
            if (gArgs.GetBoolArg("-c8ppaymentqueue", false))
                out.pushKV("queue_position", int(jobs.payments.Position(job.ticket)));
            out.push_back(Pair("height", job.scanned.load()));
            out.push_back(Pair("target", job.target.load()));
            out.push_back(Pair("cancelling", job.cancel.load()));
            out.push_back(Pair("proving", job.proving.load()));
        }
        return out;
    }

    enum class Mode {
        Resume, Full, Balance, History, Send, Withdraw,
        CheckStorage, RepairStorage,
    };

private:
    // A late extension invalidates the entire pending view. Archive windows
    // also have to agree on a single endpoint, including all earlier spends.
    // Only confirmed, authenticated intervals survive a retry.
    template<typename Read>
    UniValue CatchUp(Read read)
    {
        following = resumable;
        for (;;) {
            try {
                UniValue result = read();
                following = false;
                return result;
            } catch (const Extended&) {
                {
                    LOCK(cs_main);
                    if (!ExtendedTip())
                        throw JSONRPCError(RPC_WALLET_ERROR, "C8P1 chain changed, retry the scan");
                    CheckAdvance();
                }
                Send(DROP, Bytes{});
                call = WalletCall{};
                tip = nullptr;
                revision = accounts = audited = nextReceipt = 0;
                paged = sparse = discovering = false;
                scanned = target = -1;
            }
        }
    }

    // An ordinary scan can append the new suffix to the live session until
    // pending processing starts. Do not assign new slots to partial intervals.
    void FollowTail()
    {
        while (following) {
            const int last = target;
            {
                LOCK(cs_main);
                CheckChain(true);
                if (!ExtendedTip()) return;
                CheckAdvance();
                tip = chainActive.Tip();
                target = tip->nHeight;
            }
            for (int h = last; h < target;) ReadPage(++h);
        }
    }

public:
    UniValue Archive(uint32_t depth, uint32_t owner, CAmount amount = 0)
    {
        if (amount) return ArchiveOnce(depth, owner, amount);
        return CatchUp([&] { return ArchiveOnce(depth, owner, 0); });
    }

private:
    // Archive mode derives its entire view from the active branch. Use it
    // for recovery when the wallet has outgrown its local receipt journal.
    // Never mix windows captured at different tips or mempool revisions.
    UniValue ArchiveOnce(uint32_t depth, uint32_t owner, CAmount amount)
    {
        archive = true;
        {
            LOCK(wallet.cs_wallet);
            const auto seed = Seed(wallet);
            CWalletDB db(wallet.GetDBHandle(), "r");
            accounts = db.C8CAccounts(scope);
            if (!accounts || (owner != UINT32_MAX && owner >= accounts))
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Expected an issued C8P1 account");
            SecureVector material(scope.begin(), scope.end());
            material.insert(material.end(), seed.begin(), seed.end());
            Send(CREATE, material, accounts);
        }
        const int start = c8p1::ActivationHeight();
        Bytes input(48);
        {
            LOCK(cs_main);
            tip = chainActive.Tip();
            if (!c8p1::Indexed(tip))
                throw JSONRPCError(RPC_WALLET_ERROR, "C8P1 is inactive");
            CheckChain();
            target = tip->nHeight;
            const auto& parent = chainActive[start - 1]->GetBlockHash();
            std::copy(parent.begin(), parent.end(), input.begin());
        }
        WriteLE32(input.data() + 32, depth);
        WriteLE32(input.data() + 36, owner);
        WriteLE64(input.data() + 40, amount);
        Send(BEGIN_ARCHIVE, input);
        const auto& hash = tip->GetBlockHash();
        const Bytes end(hash.begin(), hash.end());
        std::optional<unsigned int> firstRevision;
        do {
            scanned = start - 1;
            if (resumable) {
                Discover(false);
            } else {
                for (int h = start; h <= target; ++h) ReadPage(h);
            }
            Pending();
            if (following) {
                LOCK(cs_main);
                CheckChain();
            }
            if (firstRevision && *firstRevision != revision)
                throw JSONRPCError(RPC_WALLET_ERROR, "C8P1 mempool changed, retry archival recovery");
            firstRevision = revision;
            Send(FINISH_WINDOW, end, target);
        } while (!call.length);
        UniValue response;
        if (!response.read(std::string(call.output, call.output + call.length)))
            throw JSONRPCError(RPC_WALLET_ERROR, "Invalid C8P1 archive result");
        LOCK2(cs_main, wallet.cs_wallet);
        Check();
        CheckChain();
        EnsureWalletIsUnlocked(&wallet);
        CWalletDB db(wallet.GetDBHandle(), "r");
        if (accounts != db.C8CAccounts(scope) || revision != mempool.GetTransactionsUpdated())
            throw JSONRPCError(RPC_WALLET_ERROR, "C8P1 wallet or mempool changed, retry archival recovery");
        response.pushKV("archive", UniValue(true));
        return response;
    }

public:
    // Locate the first checkpoint containing a zero-based leaf position.
    // Heights with no new commitments are common. Release cs_main between
    // probes and require the same verified active tip on every read.
    int PathHeight(uint64_t position, int low, int high)
    {
        while (low < high) {
            Check();
            const int mid = low + (high - low) / 2;
            c8p1::Record record;
            c8p1::Totals totals;
            {
                LOCK(cs_main);
                CheckChain();
                if (!chainActive[mid] || !c8p1::Load(chainActive[mid], record) || !totals.Read(record.state))
                    throw JSONRPCError(RPC_DATABASE_ERROR, "C8P1 path checkpoint unavailable");
            }
            if (totals.leaves > position) high = mid;
            else low = mid + 1;
        }
        return low;
    }

    void RecoverPaths(uint32_t account, CAmount amount, bool withdraw)
    {
        const int start = c8p1::ActivationHeight();
        Bytes request(41);
        {
            LOCK(cs_main);
            CheckChain();
            const auto& hash = chainActive[start - 1]->GetBlockHash();
            std::copy(hash.begin(), hash.end(), request.begin());
        }
        WriteLE64(request.data() + 32, amount);
        request[40] = withdraw;
        indexedPaths = gArgs.GetBoolArg("-c8pindexedpaths", true) && gArgs.GetBoolArg("-c8pincremental", true);
        Send(indexedPaths ? BEGIN_INDEXED_PATHS : BEGIN_PATHS, request, account);
        if (!call.length) return;
        rebuilding = true;
        scanned = start - 1;
        unsigned int blocks = 0;
        if (indexedPaths) {
            // At most a birth and one completed right sibling per level,
            // for each of the two possible inputs. Rust verifies coverage.
            while (call.length) {
                if (call.length != 12 || blocks >= 2 * (1 + 32) || scanned >= target)
                    throw JSONRPCError(RPC_WALLET_ERROR, "Invalid C8P1 path request");
                const auto position = ReadLE64(call.output);
                const auto birth = ReadLE32(call.output + 8);
                if (birth && (birth <= uint32_t(scanned.load()) || birth > uint32_t(target.load())))
                    throw JSONRPCError(RPC_WALLET_ERROR, "Invalid C8P1 receipt height");
                const int h = birth ? int(birth) : PathHeight(position, scanned + 1, target);
                ReadPage(h);
                ++blocks;
            }
        } else {
            for (int h = start; h <= target; ++h) ReadPage(h);
        }
        Send(FINISH_PATHS, Bytes{});
        rebuilding = false;
        LOCK2(cs_main, wallet.cs_wallet);
        Check();
        CheckChain();
        EnsureWalletIsUnlocked(&wallet);
        CWalletDB db(wallet.GetDBHandle(), "r");
        if (accounts != db.C8CAccounts(scope) || revision != mempool.GetTransactionsUpdated())
            throw JSONRPCError(RPC_WALLET_ERROR, "C8P1 wallet or mempool changed, retry path recovery");
    }

    UniValue Recover(Mode mode)
    {
        return CatchUp([&] { return Run(mode); });
    }

    UniValue Run(Mode mode, CAmount exact = 0, uint32_t owner = 0)
    {
        const bool paths = mode == Mode::Send || mode == Mode::Withdraw;
        bool full = paths || mode == Mode::Full;
        const bool incremental = gArgs.GetBoolArg("-c8pincremental", true);
        const bool segmented = incremental && gArgs.GetBoolArg("-c8psegments", true);
        bool cursor = segmented && gArgs.GetBoolArg("-c8pcursor", true);
        bool hasDirectory = false;
        bool hasCursor = false, migrate = false;
        Bytes binding;
        c8p::Snapshot snapshot;
        if (incremental && paths) full = false;
        bool restoredPaths = false;
        CWalletDB::C8CJournal journal;
        bool existing;
        {
            LOCK(wallet.cs_wallet);
            const auto seed = Seed(wallet);
            // Read-only batches retain Berkeley DB's normal size/time based
            // checkpoint policy. Never change the flush policy for a writer.
            CWalletDB db(wallet.GetDBHandle(), depositReads ? "r" : "r+");
            accounts = db.C8CAccounts(scope);
            if (!accounts)
                throw JSONRPCError(RPC_WALLET_ERROR, "Issue or restore a " C8_IPA_MARKER " address before scanning");
            existing = db.ReadC8CJournal(scope, journal);
            SecureVector material(scope.begin(), scope.end());
            material.insert(material.end(), seed.begin(), seed.end());
            Send(CREATE, material, accounts);
            if (segmented && depositPublish) Send(DEFER_EDGES, Bytes{});
            hasDirectory = existing && (journal.second.first & c8p::PAGED);
            if (hasDirectory) {
                journal.second.first &= ~c8p::PAGED;
                cursor = true;
            }
            paged = hasDirectory || (cursor && gArgs.GetBoolArg("-c8pnotes", true));
            nextReceipt = wallet.c8pNextReceipt;
            snapshot.protect = paged;
            const auto& encrypted = journal.second.second;
            if (cursor && !full && existing && accounts == journal.second.first && encrypted.size() >= 28) {
                const size_t offset = hasDirectory ? 4 : 0;
                binding.assign(encrypted.begin() + offset, encrypted.begin() + offset + 12);
                binding.insert(binding.end(), encrypted.end() - 16, encrypted.end());
                Bytes hint;
                if (db.ReadC8P(scope, c8p::Record::Cursor, hint) && hint.size() == 64) {
                    hint.insert(hint.begin(), binding.begin(), binding.end());
                    Send(READ_CURSOR, hint);
                    if (call.length == 36 && ReadLE32(call.output) <= INT_MAX &&
                        static_cast<int>(ReadLE32(call.output)) > journal.first.first) {
                        journal.first.first = ReadLE32(call.output);
                        std::copy(call.output + 4, call.output + 36, journal.first.second.begin());
                        hasCursor = true;
                    }
                }
            }
        }
        int start = c8p1::ActivationHeight();
        bool reuse = false;
        Bytes parent;
        {
            LOCK(cs_main);
            tip = chainActive.Tip();
            if (!c8p1::Indexed(tip))
                throw JSONRPCError(RPC_WALLET_ERROR, C8_IPA_MARKER " is inactive");
            CheckChain();
            target = tip->nHeight;
            if (refreshTip && (tip != refreshTip || accounts != refreshAccounts))
                throw JSONRPCError(RPC_WALLET_ERROR, "C8P1 wallet or chain changed during deposit refresh");
            const auto saved = journal.first.first;
            if (!full && existing && accounts == journal.second.first && saved >= start &&
                saved <= target && chainActive[saved]->GetBlockHash() == journal.first.second) {
                reuse = true;
                start = saved + 1;
            }
            const auto* prior = chainActive[start - 1];
            // Never repeat a cold wallet restore inside a single FIFO turn.
            if (!reuse) {
                canRefresh = false;
                if (refreshTip)
                    throw JSONRPCError(RPC_WALLET_ERROR, "C8P1 deposit refresh requires a current journal");
            }
            const auto& hash = prior->GetBlockHash();
            parent.assign(hash.begin(), hash.end());
            if (reuse) Checkpoint(parent, prior);
        }
        if (mode == Mode::CheckStorage || mode == Mode::RepairStorage) {
            if (!hasDirectory)
                throw JSONRPCError(RPC_WALLET_ERROR, "C8P1 integrity checks require a paged journal");
            return Inspect(journal, parent, reuse, hasCursor, mode == Mode::RepairStorage);
        }
        // Reads at an unchanged tip need only the note journal. For an
        // extension restore the matching tree before appending new leaves.
        // The parent is the saved block hash followed by its checkpoint.
        // Above the cache budget, reuse authenticated receipts and replay
        // just the selected paths. START still verifies the full checkpoint.
        const bool pastCache = reuse && parent.size() == 32 + c8p1::CHECKPOINT_SIZE &&
                               ReadLE64(parent.data() + 32 + 4) > c8p::MAX_LEAVES;
        if (incremental && reuse && !pastCache && (paths || start <= target)) {
            Bytes saved;
            bool parts = false, streamed = false;
            const auto read = [&](CWalletDB& db) {
                if (segmented) {
                    saved.assign(parent.begin() + 32, parent.end());
                    parts = ReadSegments(db, saved, streamed);
                }
                if (!parts) {
                    saved.clear();
                    if (!db.ReadC8P(scope, c8p::Record::Legacy, saved)) saved.clear();
                }
            };
            // The scan registry excludes other snapshot publishers and
            // repairs on this wallet. Pin a read-only handle under cs_wallet,
            // then use only that handle, the immutable scope and local data.
            // Drop it before any lock re-entry (including the backup path).
            std::optional<CWalletDB> reader;
            {
                LOCK(wallet.cs_wallet);
                EnsureWalletIsUnlocked(&wallet);
                if (depositBatch && segmented) {
                    reader.emplace(wallet.GetDBHandle(), "r");
                } else {
                    CWalletDB db(wallet.GetDBHandle(), depositReads ? "r" : "r+");
                    read(db);
                }
            }
            if (reader) {
                Check();
                read(*reader);
                reader.reset();
                Check();
            }
            if (parts) {
                if (!streamed) Send(LOAD_SEGMENTS, saved, depositEdge);
                restoredPaths = call.length == 1;
            } else if (!saved.empty() && saved.size() <= c8p::MAX_SNAPSHOT) {
                saved.insert(saved.end(), parent.begin() + 32, parent.end());
                Send(LOAD_PATHS, saved);
                restoredPaths = call.length == 1;
                migrate = segmented && restoredPaths;
            }
            if (!restoredPaths && paths) {
                // Older wallets and stale or damaged caches replay once.
                // Keep the authenticated journal for disconnected receipts.
                LOCK(cs_main);
                CheckChain();
                reuse = false;
                start = c8p1::ActivationHeight();
                const auto& hash = chainActive[start - 1]->GetBlockHash();
                parent.assign(hash.begin(), hash.end());
            }
        }
        bool buildPaths = !reuse && (incremental || paths);
        if (!reuse && resumable) {
            // Avoid constructing a million leaves only to discard the
            // entire cache before the scan completes.
            LOCK(cs_main);
            CheckChain();
            c8p1::Record record;
            c8p1::Totals totals;
            if (!c8p1::Load(tip, record) || !totals.Read(record.state))
                throw JSONRPCError(RPC_DATABASE_ERROR, "C8P1 discovery checkpoint unavailable");
            buildPaths = totals.leaves <= c8p::MAX_LEAVES;
        }
        if (hasDirectory) {
            Send(READ_DIRECTORY, journal.second.second, reuse);
            LoadReceipts();
            sparse = reuse;
            if (reuse && (mode == Mode::Balance || nextReceipt == UINT32_MAX)) AuditReceipts();
            if (reuse && (mode == Mode::History || exact)) {
                Bytes selection;
                if (exact) {
                    selection.resize(8);
                    WriteLE64(selection.data(), exact);
                }
                Send(PLAN_RECEIPTS, selection, owner);
                LoadReceipts();
            }
        } else if (existing) {
            Send(RESTORE, journal.second.second, reuse);
        }
        if (cursor && reuse) Send(RESUME_JOURNAL, Bytes{}, hasCursor);
        Send(START, parent, buildPaths);
        scanned = start - 1;
        if (!reuse && resumable) Discover(mode == Mode::Full);
        else
        {
            for (int height = start; height <= target; ++height) ReadPage(height);
        }
        if (start <= target) FollowTail();
        Check();
        const auto& hash = tip->GetBlockHash();
        const Bytes tipBytes(hash.begin(), hash.end());
        journal.first = std::make_pair(target.load(), hash);
        journal.second.first = accounts;
        bool changed;
        if (paged) {
            // Persist only confirmed receipts. Reservations and unconfirmed
            // deliveries are reconstructed locally from this mempool view.
            Send(SAVE_RECEIPTS, tipBytes, target);
            changed = call.length != 0;
            if (changed && !snapshot.SetReceipts(call.output, call.length, journal.second.second))
                throw JSONRPCError(RPC_DATABASE_ERROR, "Invalid C8P1 receipt batch");
            if (changed && !snapshot.notes.Prepare(sparse ? ReceiptInventory() : c8p::Inventory{},
                    snapshot.receipts, [&](uint32_t id, Bytes& data) {
                        return ReadLocal(c8p::Record::Receipts, id, data);
                    }))
                throw JSONRPCError(RPC_DATABASE_ERROR, "C8P1 receipt stripe damaged, use rescanprivatewallet check");
            journal.second.first |= c8p::PAGED;
            Pending();
            Check();
            if (sparse && mode == Mode::Send) {
                Bytes selection(8);
                WriteLE64(selection.data(), exact);
                Send(PLAN_REMAINDER, selection, owner);
                LoadReceipts();
            }
            Send(SEAL_RECEIPTS, tipBytes, target);
        } else
        {
            Pending();
            Check();
            Op finish = FINISH;
            if (cursor && reuse) finish = FINISH_SEGMENTED;
            Send(finish, tipBytes, target);
            changed = call.length != 0;
            if (changed) journal.second.second.assign(call.output, call.output + call.length);
        }
        if (cursor && reuse && !changed && start <= target) {
            Send(WRITE_CURSOR, binding);
            snapshot.cursor.assign(call.output, call.output + call.length);
        }
        const bool savePaths = incremental && (buildPaths || migrate || (restoredPaths && start <= target));
        if (savePaths) {
            if (segmented) Send(SAVE_SEGMENTS, parent, depositEdge);
            else Send(SAVE_PATHS, parent, reuse);
            snapshot.data = call.output;
            snapshot.size = call.length;
        }
        LOCK(cs_main);
        if (following) CheckChain();
        if (revision != mempool.GetTransactionsUpdated()) {
            RefreshIfEligible();
            throw JSONRPCError(RPC_WALLET_ERROR, C8_IPA_MARKER " mempool changed, retry the scan");
        }
        LOCK(wallet.cs_wallet);
        Check();
        CheckChain();
        EnsureWalletIsUnlocked(&wallet);
        const bool writes = snapshot.NeedsWrite(changed);
        CWalletDB db(wallet.GetDBHandle(), depositReads && !writes ? "r" : "r+");
        if (db.C8CAccounts(scope) != accounts)
            throw JSONRPCError(RPC_WALLET_ERROR, C8_IPA_MARKER " wallet or mempool changed, retry the scan");
        {
            if (!snapshot.Publish(db, scope, changed ? &journal : nullptr, existing, segmented))
                throw JSONRPCError(RPC_DATABASE_ERROR, "C8P1 wallet snapshot update failed");
            if (savePaths && segmented && depositPublish) {
                // Publish consumed the borrowed Rust batch. Only now may
                // the next call release it and replace the old cache entry.
                // Cache admission is best effort after database success.
                const auto status = neurai_c8p1_wallet(&call, PUBLISH_EDGE);
                if (status != 1 || call.length != 1) {
                    LogPrintf("C8P1 deposit edge publication unavailable\n");
                }
            }
        }
        if (audited) wallet.c8pNextReceipt = nextReceipt;
        return NullUniValue;
    }

    void BeginDeposit()
    {
        depositReads = gArgs.GetBoolArg("-c8pdepositreads", false);
        depositEdge = gArgs.GetBoolArg("-c8pdepositedge", false);
        depositPublish = depositEdge && gArgs.GetBoolArg("-c8pedgepublish", false);
        depositStream = depositEdge && gArgs.GetBoolArg("-c8pdepositstream", false);
        if (depositStream && depositReads)
            depositBatch = gArgs.GetArg("-c8pdepositbatch", 0);
    }

    UniValue QueuedDeposit(const COutPoint& point, CAmount amount, CAmount fee, uint32_t account)
    {
        // Keep the original FIFO ticket, cancellation flag and client monitor.
        // One replacement attempt is the absolute limit, even under heavy churn.
        canRefresh = monitorClient;
        try {
            Run(Mode::Resume);
            return Payment(point, amount, fee, account, 1, "");
        } catch (const StaleDeposit& stale) {
            canRefresh = false;
            refreshTip = stale.next;
            refreshAccounts = accounts;
        }
        // Discard the Rust scan and any proof. Reload the latest authenticated
        // journal and reconstruct all pending entries using the original input.
        Check();
        Send(DROP, Bytes{});
        call = WalletCall{};
        tip = nullptr;
        revision = accounts = audited = nextReceipt = 0;
        paged = sparse = false;
        scanned = target = -1;
        Run(Mode::Resume);
        return Payment(point, amount, fee, account, 1, "");
    }

    UniValue Payment(const COutPoint& point, CAmount amount, CAmount fee, uint32_t account,
                     uint32_t op, const std::string& destination)
    {
        if (account >= accounts)
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Unknown " C8_IPA_MARKER " account");
        const auto expected = op == 1 ? amount + fee : fee;
        // The spend descriptor has zeroed funding fields and carries the
        // fee at offset 36. Only deposits select and sign a real UTXO.
        Bytes descriptor(44, 0);
        WriteLE64(descriptor.data() + 36, expected);
        if (op == 1) {
            std::copy(point.hash.begin(), point.hash.end(), descriptor.begin());
            WriteLE32(descriptor.data() + 32, point.n);
            LOCK(cs_main);
            LOCK(wallet.cs_wallet);
            CheckChain();
            EnsureWalletIsUnlocked(&wallet);
            const auto& coin = pcoinsTip->AccessCoin(point);
            if (coin.IsSpent() || coin.out.nValue != expected || !coin.out.scriptPubKey.IsPayToPublicKeyHash() ||
                !(wallet.IsMine(coin.out) & ISMINE_SPENDABLE) || wallet.IsSpent(point.hash, point.n) ||
                wallet.IsLockedCoin(point.hash, point.n))
                throw JSONRPCError(RPC_WALLET_ERROR, "Expected an available confirmed wallet P2PKH input of the exact value");
            const auto& script = coin.out.scriptPubKey;
            descriptor.insert(descriptor.end(), script.begin(), script.end());
        }
        descriptor.resize(77);
        WriteLE64(descriptor.data() + 69, amount);
        CScript payout;
        if (op == 2) {
            if (destination.size() != 2597)
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid " C8_IPA_MARKER " recipient length");
            descriptor.insert(descriptor.end(), destination.begin(), destination.end());
        } else if (op == 3) {
            payout = GetScriptForDestination(DecodeDestination(destination));
            if (!payout.IsPayToPublicKeyHash())
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Expected an isolated testnet P2PKH payout address");
            std::array<unsigned char, 32> digest;
            CSHA256().Write(payout.data(), payout.size()).Finalize(digest.data());
            descriptor.insert(descriptor.end(), digest.begin(), digest.end());
        }
        Check();
        if (op != 1) RecoverPaths(account, amount + fee, op == 3);
        proving = true;
        Send(PROVE, descriptor, op, account);
        proving = false;
        Check();
        if (!call.length)
            throw JSONRPCError(RPC_WALLET_INSUFFICIENT_FUNDS, "No available " C8_IPA_MARKER " notes covering the net amount plus fee in one action");
        const std::string marker = c8p1::Settings().Marker();
        Bytes envelope(marker.begin(), marker.end());
        envelope.insert(envelope.end(), call.output, call.output + call.length);
        CMutableTransaction tx;
        tx.nVersion = op == 1 ? 2 : C8P_SPEND_VERSION;
        if (op == 1) {
            tx.vin.emplace_back(point);
        } else {
            const auto pos = envelope.size();
            envelope.resize(pos + 8);
            WriteLE64(envelope.data() + pos, fee);
        }
        tx.vout.emplace_back(op == 1 ? amount : 0, CScript() << OP_RETURN << envelope);
        if (op == 3) tx.vout.emplace_back(amount, payout);
        LOCK(cs_main);
        CheckChain();
        Check();
        if (mempool.GetTransactionsUpdated() != revision) {
            RefreshIfEligible();
            throw JSONRPCError(RPC_WALLET_ERROR, C8_IPA_MARKER " mempool changed, retry the payment");
        }
        canRefresh = false;
        {
            LOCK(wallet.cs_wallet);
            EnsureWalletIsUnlocked(&wallet);
            if (op == 1 && (wallet.IsLockedCoin(point.hash, point.n) || wallet.IsSpent(point.hash, point.n) ||
                !wallet.SignTransaction(tx)))
                throw JSONRPCError(RPC_WALLET_ERROR, C8_IPA_MARKER " funding input unavailable for signing");
        }
        JSONRPCRequest submit;
        submit.params = UniValue(UniValue::VARR);
        submit.params.push_back(EncodeHexTx(CTransaction(tx)));
        Check();
        return sendrawtransaction(submit);
    }

    UniValue View(bool list, uint32_t first, uint32_t second)
    {
        LOCK(wallet.cs_wallet);
        EnsureWalletIsUnlocked(&wallet);
        if (paged && !list) {
            Bytes owner(4);
            WriteLE32(owner.data(), second);
            Send(RECEIPT_SUMMARY, owner, first);
        } else
        {
            Send(list ? LIST : BALANCE, Bytes(), first, second);
        }
        UniValue out;
        if (!out.read(std::string(call.output, call.output + call.length)))
            throw JSONRPCError(RPC_WALLET_ERROR, "Invalid " C8_IPA_MARKER " wallet response");
        return out;
    }
};
} // namespace c8c
#endif
