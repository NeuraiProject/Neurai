// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
#ifndef NEURAI_SELDON_WALLET_SCAN_H
#define NEURAI_SELDON_WALLET_SCAN_H

#ifndef ENABLE_SELDON
#error "This adapter is only for IPA wallet builds"
#endif

#include <history.h>
#include <depinecies.h>
#include <crypto/hmac_sha256.h>
#include <random.h>
#include <support/cleanse.h>
#include <init.h>
#include <wallet_layout.h>
#include <wallet/rpcwallet.h>
#include <wallet/wallet.h>
#include <wallet/walletdb.h>
#include <mutex>
#include <httpserver.h>
#include <optional>
#include <span>
#include "../../native/payment_client.h"
#include "../../native/payment_queue.h"
#include "../../native/witness_db.h"

extern UniValue sendrawtransaction(const JSONRPCRequest& request);

namespace seldon_wallet {
using Bytes = std::vector<unsigned char>;

inline Bytes Scope()
{
    const auto& params = GetParams().GetConsensus();
    if (!WalletEnabled() || !seldon::Settings().valid() || seldon::ActivationHeight() < 1)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Seldon v1 " SELDON_NETWORK_LABEL " wallet is not enabled");
    Bytes result(params.hashGenesisBlock.begin(), params.hashGenesisBlock.end());
    result.resize(36);
    WriteLE32(result.data() + 32, seldon::ActivationHeight());
    const auto key = ParseHex(seldon::Settings().Keys());
    result.insert(result.end(), key.begin(), key.end());
    return result;
}

inline SecureVector Seed(CWallet& wallet)
{
    AssertLockHeld(wallet.cs_wallet);
    EnsureWalletIsUnlocked(&wallet);
    if (!wallet.IsBip44Enabled())
        throw JSONRPCError(RPC_WALLET_ERROR, "Seldon v1 requires a BIP39 wallet");
    uint256 hash;
    SecureVector words, passphrase, seed;
    wallet.GetBip39Data(hash, words, passphrase, seed);
    if (seed.size() != 64)
        throw JSONRPCError(RPC_WALLET_ERROR, "Seldon v1 wallet seed unavailable");
    return seed;
}

} // namespace seldon_wallet
#include "wallet_intent.h"
namespace seldon_wallet {

struct WalletCall {
    void* scan{nullptr};
    const unsigned char* input{nullptr};
    size_t size{0};
    const unsigned char* output{nullptr};
    size_t length{0};
    uint32_t first{0}, second{0};
};
extern "C" int32_t neurai_seldon_wallet(WalletCall*, uint32_t);

class Scan {
    enum Op : uint32_t { CREATE, DROP, RESTORE, START, BLOCK, PENDING, FINISH, BALANCE, LIST, PROVE,
                         LOAD_PATHS, SAVE_PATHS, LOAD_SEGMENTS, SAVE_SEGMENTS, READ_CURSOR,
                         RESUME_JOURNAL, WRITE_CURSOR, FINISH_SEGMENTED, READ_DIRECTORY,
                         PLAN_RECEIPTS, LOAD_RECEIPTS, STAGE_CHANGES, COMMIT_CHANGES,
                         SAVE_RECEIPTS, SEAL_RECEIPTS, RECEIPT_SUMMARY, PLAN_REMAINDER,
                         RECEIPT_INVENTORY, SEGMENT_INVENTORY, BEGIN_EDGE, CHECK_EDGE_RECORD,
                         CHECK_EDGE_BATCH, DEFER_EDGES, PUBLISH_EDGE,
                         // 34 to 36 and 41 to 44 are retired. Keep the FFI numbering stable.
                         BEGIN_PATHS = 37, PATH_BLOCK, FINISH_PATHS, BEGIN_INDEXED_PATHS,
                         PIN_PAYMENT = 45 };
    struct Registry {
        std::mutex guard;
        std::map<CWallet*, Scan*> active;
        seldon_storage::PaymentQueue payments;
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
    seldon_storage::PaymentQueue::Ticket ticket;
    bool monitorClient{false};
    bool depositReads{false};
    bool depositEdge{false};
    bool depositPublish{false};
    bool depositStream{false};
    uint32_t depositBatch{0};
    template<typename Buffer>
    void Send(Op op, const Buffer& input, uint32_t first = 0, uint32_t second = 0)
    {
        call.input = input.data();
        call.size = input.size();
        call.first = first;
        call.second = second;
        const auto result = neurai_seldon_wallet(&call, op);
        call.input = nullptr;
        call.size = 0;
        if (result != 1)
            throw JSONRPCError(RPC_WALLET_ERROR, "Seldon v1 wallet operation failed, no partial result available");
    }

    void Check() const
    {
        if (cancel || ShutdownRequested())
            throw JSONRPCError(RPC_WALLET_ERROR, "Seldon v1 wallet scan cancelled");
#ifdef __linux__
        if (monitorClient && seldon_storage::PaymentClient::Disconnected())
            throw JSONRPCError(RPC_WALLET_ERROR, "Seldon v1 payment caller disconnected");
#endif
    }

    void CheckChain() const
    {
        AssertLockHeld(cs_main);
        if (!tip || tip != chainActive.Tip() || fReindex || !seldon::Verified().Covers(tip)) {
            throw JSONRPCError(RPC_WALLET_ERROR, "Seldon v1 chain changed or unavailable, retry the scan");
        }
    }

    static void Add(Bytes& page, const CTransaction& tx)
    {
        Bytes row;
        if (!seldon::Row(tx, row))
            throw JSONRPCError(RPC_DATABASE_ERROR, "Unexpected Seldon v1 carrier");
        if (row.empty()) return;
        const auto& hash = tx.GetHash();
        page.insert(page.end(), hash.begin(), hash.end());
        page.push_back(row.size() & 255);
        page.push_back(row.size() >> 8);
        page.insert(page.end(), row.begin(), row.end());
    }

    static void Checkpoint(Bytes& page, const CBlockIndex* index)
    {
        seldon::Record record;
        if (!seldon::Load(index, record))
            throw JSONRPCError(RPC_DATABASE_ERROR, "Seldon v1 wallet checkpoint unavailable");
        page.insert(page.end(), record.state.begin(), record.state.end());
    }

    bool sparse{false};
    bool rebuilding{false}, indexedPaths{false};
    uint32_t audited{0}, nextReceipt{0};

    void VerifyEdge(CWalletDB& db, uint32_t parts)
    {
        CDataStream record(SER_DISK, CLIENT_VERSION);
        Bytes batch;
        if (depositBatch > 1)
            batch.reserve(std::min(parts, depositBatch) * (4 + seldon_storage::MAX_RECORD));
        uint32_t first = 0;
        for (uint32_t i = 0; i < parts; ++i) {
            if (!db.ReadSeldonSegment(scope, i, record, seldon_storage::MAX_RECORD) || record.size() < 60)
                throw JSONRPCError(RPC_DATABASE_ERROR, "Seldon v1 missing or malformed deposit edge record");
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
                throw JSONRPCError(RPC_WALLET_ERROR, "Seldon v1 incomplete deposit edge verification");
            batch.clear();
            first = i + 1;
        }
    }

    // Rust authenticates the plan and only installs paths on the last row.
    bool ReadSegments(CWalletDB& db, Bytes& saved, bool& streamed)
    {
        uint32_t parts;
        if (!seldon_storage::ReadManifest(db, scope, saved, parts)) return false;
        if (depositStream && parts) {
            Send(BEGIN_EDGE, saved);
            if (call.length) {
                if (call.length != 4 || ReadLE32(call.output) != parts)
                    throw JSONRPCError(RPC_WALLET_ERROR, "Seldon v1 inconsistent deposit edge plan");
                VerifyEdge(db, parts);
                streamed = true;
                return true;
            }
        }
        saved.reserve(saved.size() + parts * seldon_storage::MAX_RECORD);
        Bytes record;
        for (uint32_t i = 0; i < parts; ++i) {
            if (!db.ReadSeldon(scope, seldon_storage::Record::Segment, record, i) ||
                record.size() < 60 || record.size() > seldon_storage::MAX_RECORD) return false;
            saved.insert(saved.end(), record.begin(), record.end());
        }
        return true;
    }

    bool ReadLocal(seldon_storage::Record kind, uint32_t index, Bytes& data)
    {
        Check();
        LOCK(wallet.cs_wallet);
        EnsureWalletIsUnlocked(&wallet);
        CWalletDB db(wallet.GetDBHandle(), "r", false);
        return db.ReadSeldon(scope, kind, data, index);
    }

    seldon_storage::Inventory ReceiptInventory()
    {
        Send(RECEIPT_INVENTORY, Bytes{});
        seldon_storage::Inventory rows;
        if (!seldon_storage::ParseInventory(rows, call.output, call.length, seldon_storage::NOTE_BUCKETS, seldon_storage::MAX_NOTE_BYTES))
            throw JSONRPCError(RPC_DATABASE_ERROR, "Invalid Seldon v1 receipt inventory");
        return rows;
    }

    // At most one pass over the populated slots. Advance the in-memory
    // cursor only after publishing this scan, including any pending changes.
    void AuditReceipts()
    {
        uint32_t limit = 8;
        const auto rows = ReceiptInventory();
        if (nextReceipt == UINT32_MAX) {
            // A short-lived process must not repeatedly check just the
            // first few buckets. Publish the cursor only on scan success.
            nextReceipt = 0;
            limit = seldon_storage::NOTE_BUCKETS;
        }
        auto it = rows.lower_bound(nextReceipt);
        while (audited < limit && audited < rows.size()) {
            if (it == rows.end()) it = rows.begin();
            Bytes data;
            if (!ReadLocal(seldon_storage::Record::Receipts, it->first, data) || !it->second.Matches(data))
                throw JSONRPCError(RPC_DATABASE_ERROR, "Seldon v1 receipt integrity check failed, use rescanprivatewallet check");
            nextReceipt = (it->first + 1) % seldon_storage::NOTE_BUCKETS;
            ++it;
            ++audited;
        }
    }

    UniValue Inspect(const CWalletDB::SeldonJournal& journal, const Bytes& parent, bool reuse,
                     bool hasCursor, bool repair)
    {
        using Kind = seldon_storage::Record;
        Send(READ_DIRECTORY, journal.second.second, reuse);
        const auto notes = ReceiptInventory();
        seldon_storage::Inventory segments;
        bool witness = false;
        if (reuse) {
            Send(RESUME_JOURNAL, Bytes{}, hasCursor);
            Send(START, parent);
            Bytes manifest;
            if (ReadLocal(Kind::Manifest, 0, manifest) && manifest.size() <= 36 + 32 * seldon_storage::MAX_PARTS) {
                Send(SEGMENT_INVENTORY, manifest);
                witness = call.length && call.output[0] == 1;
                if (witness && !seldon_storage::ParseInventory(segments, call.output + 1, call.length - 1,
                                                    seldon_storage::MAX_PARTS, seldon_storage::MAX_RECORD))
                    throw JSONRPCError(RPC_DATABASE_ERROR, "Invalid Seldon v1 segment inventory");
            }
        }
        seldon_storage::Recovery plan;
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
            if (db.SeldonAccounts(scope) != accounts)
                throw JSONRPCError(RPC_WALLET_ERROR, "Seldon v1 wallet changed during integrity check");
            if (apply && !plan.Commit(db, scope))
                throw JSONRPCError(RPC_DATABASE_ERROR, "Seldon v1 snapshot repair failed");
        }
        UniValue report(UniValue::VOBJ);
        report.pushKV("ok", witness && (apply || (!plan.damaged && !plan.unprotected)));
        if (!plan.damaged && (!witness || (!apply && plan.unprotected)))
            report.pushKV("advice", "Verification incomplete. Back up the wallet, run rescanprivatewallet start, then check again.");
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
        if (call.length % 4 || call.length > 4 * seldon_storage::NOTE_BUCKETS)
            throw JSONRPCError(RPC_DATABASE_ERROR, "Invalid Seldon v1 receipt page request");
        const Bytes keys(call.output, call.output + call.length);
        for (size_t offset = 0; offset < keys.size(); offset += 4) {
            Check();
            const auto id = ReadLE32(keys.data() + offset);
            Bytes record;
            if (id >= seldon_storage::NOTE_BUCKETS || !ReadLocal(seldon_storage::Record::Receipts, id, record)
                || record.size() > seldon_storage::MAX_NOTE_BYTES)
                throw JSONRPCError(RPC_DATABASE_ERROR, "Missing Seldon v1 receipt page");
            Send(LOAD_RECEIPTS, record, id);
        }
    }

    void ApplyPage(const Bytes& page, bool pending)
    {
        if (rebuilding) {
            Send(PATH_BLOCK, page);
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
            CheckChain();
            const auto* index = chainActive[height];
            if (!index || !(index->nStatus & BLOCK_HAVE_DATA) ||
                !ReadBlockFromDisk(block, index, GetParams().GetConsensus()))
                throw JSONRPCError(RPC_DATABASE_ERROR, "Missing Seldon v1 block data, rescan from an archival node");
            const auto& hash = index->GetBlockHash();
            page.insert(page.end(), block.hashPrevBlock.begin(), block.hashPrevBlock.end());
            page.insert(page.end(), hash.begin(), hash.end());
            Checkpoint(page, index);
            if (rebuilding && indexedPaths) {
                if (!index->pprev || index->pprev->GetBlockHash() != block.hashPrevBlock)
                    throw JSONRPCError(RPC_DATABASE_ERROR, "Seldon v1 path block parent mismatch");
                if (height > seldon::ActivationHeight()) Checkpoint(page, index->pprev);
            }
        }
        bool mutated = false;
        if (BlockMerkleRoot(block, &mutated) != block.hashMerkleRoot || mutated)
            throw JSONRPCError(RPC_DATABASE_ERROR, "Seldon v1 block data does not match the header");
        for (const auto& tx : block.vtx) Add(page, *tx);
        {
            LOCK(wallet.cs_wallet);
            EnsureWalletIsUnlocked(&wallet);
        }
        ApplyPage(page, false);
        scanned = height;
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
                throw JSONRPCError(RPC_WALLET_ERROR, "Seldon v1 pending scan exceeds local limit");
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
            throw JSONRPCError(RPC_WALLET_ERROR, "Seldon v1 wallet busy");
    }
    ~Scan()
    {
        neurai_seldon_wallet(&call, DROP);
        auto& jobs = Jobs();
        std::lock_guard<std::mutex> lock(jobs.guard);
        jobs.active.erase(&wallet);
    }

    void AwaitPayment()
    {
        {
            LOCK(wallet.cs_wallet);
            EnsureWalletIsUnlocked(&wallet);
        }
        monitorClient = true;
        using Queue = seldon_storage::PaymentQueue;
        const auto capacity = Queue::Capacity(gArgs.GetArg("-rpcthreads", DEFAULT_HTTP_THREADS));
        const auto wait = std::chrono::milliseconds(5000);
        const auto result = Jobs().payments.Enter(ticket, capacity, wait, [this] { Check(); });
        if (result == Queue::Result::Full)
            throw JSONRPCError(RPC_WALLET_ERROR, "Seldon v1 payment queue full");
        if (result == Queue::Result::Timeout)
            throw JSONRPCError(RPC_WALLET_ERROR, "Seldon v1 payment queue timeout");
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

    // Locate the first checkpoint containing a zero-based leaf position.
    // Heights with no new commitments are common. Release cs_main between
    // probes and require the same verified active tip on every read.
    int PathHeight(uint64_t position, int low, int high)
    {
        while (low < high) {
            Check();
            const int mid = low + (high - low) / 2;
            seldon::Record record;
            seldon::Totals totals;
            {
                LOCK(cs_main);
                CheckChain();
                if (!chainActive[mid] || !seldon::Load(chainActive[mid], record) || !totals.Read(record.state))
                    throw JSONRPCError(RPC_DATABASE_ERROR, "Seldon v1 path checkpoint unavailable");
            }
            if (totals.leaves > position) high = mid;
            else low = mid + 1;
        }
        return low;
    }

    void RecoverPaths(uint32_t account, CAmount amount, bool withdraw)
    {
        const int start = seldon::ActivationHeight();
        Bytes request(41);
        {
            LOCK(cs_main);
            CheckChain();
            const auto& hash = chainActive[start - 1]->GetBlockHash();
            std::copy(hash.begin(), hash.end(), request.begin());
        }
        WriteLE64(request.data() + 32, amount);
        request[40] = withdraw;
        indexedPaths = true;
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
                    throw JSONRPCError(RPC_WALLET_ERROR, "Invalid Seldon v1 path request");
                const auto position = ReadLE64(call.output);
                const auto birth = ReadLE32(call.output + 8);
                if (birth && (birth <= uint32_t(scanned.load()) || birth > uint32_t(target.load())))
                    throw JSONRPCError(RPC_WALLET_ERROR, "Invalid Seldon v1 receipt height");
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
        if (accounts != db.SeldonAccounts(scope) || revision != mempool.GetTransactionsUpdated())
            throw JSONRPCError(RPC_WALLET_ERROR, "Seldon v1 wallet or mempool changed, retry path recovery");
    }

    UniValue Recover(Mode mode)
    {
        return Run(mode);
    }

    UniValue Run(Mode mode, CAmount exact = 0, uint32_t owner = 0,
                 const PaymentIntent* retry = nullptr)
    {
        const bool paths = mode == Mode::Send || mode == Mode::Withdraw;
        const bool full = mode == Mode::Full;
        bool hasDirectory = false;
        bool hasCursor = false, migrate = false;
        Bytes binding;
        seldon_storage::Snapshot snapshot;
        bool restoredPaths = false;
        CWalletDB::SeldonJournal journal;
        bool existing;
        {
            LOCK(wallet.cs_wallet);
            const auto seed = Seed(wallet);
            // Read-only batches retain Berkeley DB's normal size/time based
            // checkpoint policy. Never change the flush policy for a writer.
            CWalletDB db(wallet.GetDBHandle(), depositReads ? "r" : "r+");
            accounts = db.SeldonAccounts(scope);
            if (!accounts)
                throw JSONRPCError(RPC_WALLET_ERROR, "Issue or restore a Seldon v1 address before scanning");
            existing = db.ReadSeldonJournal(scope, journal);
            SecureVector material(scope.begin(), scope.end());
            material.insert(material.end(), seed.begin(), seed.end());
            Send(CREATE, material, accounts);
            if (retry) {
                // Use the authenticated wallet record, never caller-provided note IDs.
                const PaymentIntent::Sources prior{CTransaction(retry->latest)};
                Bytes retryBinding{prior.row.front()};
                for (const auto& source : prior.inputs)
                    retryBinding.insert(retryBinding.end(), source.second.begin(), source.second.end());
                Send(PIN_PAYMENT, retryBinding);
            }
            if (depositPublish) Send(DEFER_EDGES, Bytes{});
            hasDirectory = existing && (journal.second.first & seldon_storage::PAGED);
            if (hasDirectory) {
                journal.second.first &= ~seldon_storage::PAGED;
            }
            nextReceipt = wallet.seldonNextReceipt;
            const auto& encrypted = journal.second.second;
            if (!full && existing && accounts == journal.second.first && encrypted.size() >= 28) {
                const size_t offset = hasDirectory ? 4 : 0;
                binding.assign(encrypted.begin() + offset, encrypted.begin() + offset + 12);
                binding.insert(binding.end(), encrypted.end() - 16, encrypted.end());
                Bytes hint;
                if (db.ReadSeldon(scope, seldon_storage::Record::Cursor, hint) && hint.size() == 64) {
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
        int start = seldon::ActivationHeight();
        bool firstBlockDeposit = false;
        bool reuse = false;
        Bytes parent;
        {
            LOCK(cs_main);
            tip = chainActive.Tip();
            // Admission targets the next block. Only a transparent deposit
            // can be prepared before the first confirmed pool checkpoint.
            firstBlockDeposit = depositReads && mode == Mode::Resume && tip &&
                                tip->nHeight == start - 1 && seldon::Enabled(start);
            if (!seldon::Indexed(tip) && !firstBlockDeposit)
                throw JSONRPCError(RPC_WALLET_ERROR, "Seldon v1 is inactive");
            CheckChain();
            target = tip->nHeight;
            const auto saved = journal.first.first;
            if (!full && existing && accounts == journal.second.first && saved >= start &&
                saved <= target && chainActive[saved]->GetBlockHash() == journal.first.second) {
                reuse = true;
                start = saved + 1;
            }
            const auto* prior = chainActive[start - 1];
            const auto& hash = prior->GetBlockHash();
            parent.assign(hash.begin(), hash.end());
            if (reuse) Checkpoint(parent, prior);
        }
        if (mode == Mode::CheckStorage || mode == Mode::RepairStorage) {
            if (!hasDirectory)
                throw JSONRPCError(RPC_WALLET_ERROR, "Seldon v1 integrity checks require a paged journal");
            return Inspect(journal, parent, reuse, hasCursor, mode == Mode::RepairStorage);
        }
        // Reads at an unchanged tip need only the note journal. For an
        // extension restore the matching tree before appending new leaves.
        // The parent is the saved block hash followed by its checkpoint.
        // Above the cache budget, reuse authenticated receipts and replay
        // just the selected paths. START still verifies the full checkpoint.
        const bool pastCache = reuse && parent.size() == 32 + seldon::CHECKPOINT_SIZE &&
                               ReadLE64(parent.data() + 32 + 4) > seldon_storage::MAX_LEAVES;
        if (reuse && !pastCache && (paths || start <= target)) {
            Bytes saved;
            bool parts = false, streamed = false;
            const auto read = [&](CWalletDB& db) {
                saved.assign(parent.begin() + 32, parent.end());
                parts = ReadSegments(db, saved, streamed);
                if (!parts) {
                    saved.clear();
                    if (!db.ReadSeldon(scope, seldon_storage::Record::Legacy, saved)) saved.clear();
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
                if (depositBatch) {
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
            } else if (!saved.empty() && saved.size() <= seldon_storage::MAX_SNAPSHOT) {
                saved.insert(saved.end(), parent.begin() + 32, parent.end());
                Send(LOAD_PATHS, saved);
                restoredPaths = call.length == 1;
                migrate = restoredPaths;
            }
            if (!restoredPaths && paths) {
                // Older wallets and stale or damaged caches replay once.
                // Keep the authenticated journal for disconnected receipts.
                LOCK(cs_main);
                CheckChain();
                reuse = false;
                start = seldon::ActivationHeight();
                const auto& hash = chainActive[start - 1]->GetBlockHash();
                parent.assign(hash.begin(), hash.end());
            }
        }
        bool buildPaths = !reuse;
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
        if (reuse) Send(RESUME_JOURNAL, Bytes{}, hasCursor);
        Send(START, parent, buildPaths);
        scanned = start - 1;
        for (int height = start; height <= target; ++height) ReadPage(height);
        Check();
        const auto& hash = tip->GetBlockHash();
        const Bytes tipBytes(hash.begin(), hash.end());
        journal.first = std::make_pair(target.load(), hash);
        journal.second.first = accounts;
        bool changed;
        // Persist only confirmed receipts. Reservations and unconfirmed
        // deliveries are reconstructed locally from this mempool view.
        Send(SAVE_RECEIPTS, tipBytes, target);
        changed = call.length != 0;
        if (changed && !snapshot.SetReceipts(call.output, call.length, journal.second.second))
            throw JSONRPCError(RPC_DATABASE_ERROR, "Invalid Seldon v1 receipt batch");
        if (changed && !snapshot.notes.Prepare(sparse ? ReceiptInventory() : seldon_storage::Inventory{},
                snapshot.receipts, [&](uint32_t id, Bytes& data) {
                    return ReadLocal(seldon_storage::Record::Receipts, id, data);
                }))
            throw JSONRPCError(RPC_DATABASE_ERROR, "Seldon v1 receipt stripe damaged, use rescanprivatewallet check");
        journal.second.first |= seldon_storage::PAGED;
        Pending();
        Check();
        if (sparse && mode == Mode::Send && !retry) {
            Bytes selection(8);
            WriteLE64(selection.data(), exact);
            Send(PLAN_REMAINDER, selection, owner);
            LoadReceipts();
        }
        Send(SEAL_RECEIPTS, tipBytes, target);
        // Keep this empty parent in memory only. Payment rechecks the tip,
        // mempool revision and funding coin before signing.
        if (firstBlockDeposit) return NullUniValue;
        if (reuse && !changed && start <= target) {
            Send(WRITE_CURSOR, binding);
            snapshot.cursor.assign(call.output, call.output + call.length);
        }
        const bool savePaths = buildPaths || migrate || (restoredPaths && start <= target);
        if (savePaths) {
            Send(SAVE_SEGMENTS, parent, depositEdge);
            snapshot.data = call.output;
            snapshot.size = call.length;
        }
        LOCK(cs_main);
        if (revision != mempool.GetTransactionsUpdated()) {
            throw JSONRPCError(RPC_WALLET_ERROR, "Seldon v1 mempool changed, retry the scan");
        }
        LOCK(wallet.cs_wallet);
        Check();
        CheckChain();
        EnsureWalletIsUnlocked(&wallet);
        const bool writes = snapshot.NeedsWrite(changed);
        CWalletDB db(wallet.GetDBHandle(), depositReads && !writes ? "r" : "r+");
        if (db.SeldonAccounts(scope) != accounts)
            throw JSONRPCError(RPC_WALLET_ERROR, "Seldon v1 wallet or mempool changed, retry the scan");
        {
            if (!snapshot.Publish(db, scope, changed ? &journal : nullptr, existing))
                throw JSONRPCError(RPC_DATABASE_ERROR, "Seldon v1 wallet snapshot update failed");
            if (savePaths && depositPublish) {
                // Publish consumed the borrowed Rust batch. Only now may
                // the next call release it and replace the old cache entry.
                // Cache admission is best effort after database success.
                const auto status = neurai_seldon_wallet(&call, PUBLISH_EDGE);
                if (status != 1 || call.length != 1) {
                    LogPrintf("Seldon v1 deposit edge publication unavailable\n");
                }
            }
        }
        if (audited) wallet.seldonNextReceipt = nextReceipt;
        return NullUniValue;
    }

    void BeginDeposit()
    {
        depositReads = depositEdge = depositPublish = depositStream = true;
        depositBatch = 16;
    }

    UniValue Payment(const COutPoint& point, CAmount amount, CAmount fee, uint32_t account,
                     uint32_t op, const std::string& destination, PaymentIntent* retry = nullptr,
                     bool unsignedDeposit = false)
    {
        if (unsignedDeposit && op != 1)
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Only a deposit can be prepared for external signing");
        if (account >= accounts)
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Unknown Seldon v1 account");
        const auto expected = op == 1 ? amount + fee : fee;
        // Match wallet.rs: outpoint, value/fee, net amount, then the full
        // funding script (23 or 34 bytes), private recipient or payout hash.
        Bytes descriptor(52, 0);
        WriteLE64(descriptor.data() + 36, expected);
        WriteLE64(descriptor.data() + 44, amount);
        if (op == 1) {
            std::copy(point.hash.begin(), point.hash.end(), descriptor.begin());
            WriteLE32(descriptor.data() + 32, point.n);
            LOCK(cs_main);
            LOCK(wallet.cs_wallet);
            CheckChain();
            EnsureWalletIsUnlocked(&wallet);
            const auto& coin = pcoinsTip->AccessCoin(point);
            if (coin.IsSpent() || coin.out.nValue != expected ||
                !seldon::IsActivePoolScript(coin.out.scriptPubKey, chainActive.Height() + 1) ||
                (!unsignedDeposit && !(wallet.IsMine(coin.out) & ISMINE_SPENDABLE)) ||
                wallet.IsSpent(point.hash, point.n) || wallet.IsLockedCoin(point.hash, point.n) || mempool.isSpent(point))
                throw JSONRPCError(RPC_WALLET_ERROR, "Expected an available confirmed P2SH or AuthScript v1/v2/v3 wallet input of the exact value");
            const auto& script = coin.out.scriptPubKey;
            descriptor.insert(descriptor.end(), script.begin(), script.end());
        }
        CScript payout;
        if (op == 2) {
            if (destination.size() != seldon_ipa::ADDRESS_LEN)
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid Seldon v1 recipient length");
            descriptor.insert(descriptor.end(), destination.begin(), destination.end());
        } else if (op == 3) {
            payout = GetScriptForDestination(DecodeDestination(destination));
            if (!seldon::IsActivePoolScript(payout, target.load() + 1))
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Expected a P2SH or AuthScript v1/v2/v3 payout address on the selected network");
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
        if (!call.length && retry)
            throw JSONRPCError(RPC_WALLET_ERROR, "Original payment notes unavailable. Reconcile this payment before taking further action");
        if (!call.length)
            throw JSONRPCError(RPC_WALLET_INSUFFICIENT_FUNDS, "No available Seldon v1 notes covering the net amount plus fee in one action");
        const std::string marker = seldon::Settings().Marker();
        Bytes envelope(marker.begin(), marker.end());
        envelope.insert(envelope.end(), call.output, call.output + call.length);
        CMutableTransaction tx;
        tx.nVersion = op == 1 ? 2 : SELDON_SPEND_VERSION;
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
            throw JSONRPCError(RPC_WALLET_ERROR, "Seldon v1 mempool changed, retry the payment");
        }
        // Generic AuthScript v1 contracts are managed by external tooling.
        // Return only an unsigned template. The normal signing path still
        // requires a spendable wallet coin and never broadcasts a template.
        if (unsignedDeposit) return EncodeHexTx(CTransaction(tx));
        {
            LOCK(wallet.cs_wallet);
            EnsureWalletIsUnlocked(&wallet);
            if (op == 1 && (wallet.IsLockedCoin(point.hash, point.n) || wallet.IsSpent(point.hash, point.n) ||
                !wallet.SignTransaction(tx)))
                throw JSONRPCError(RPC_WALLET_ERROR, "Seldon v1 funding input unavailable for signing");
            if (op != 1) {
                if (retry) {
                    retry->Save(wallet, tx);
                } else {
                    PaymentIntent intent;
                    intent.amount = amount;
                    intent.fee = fee;
                    intent.account = account;
                    intent.destination = destination;
                    intent.Save(wallet, tx);
                }
            }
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
        if (!list) {
            Bytes owner(4);
            WriteLE32(owner.data(), second);
            Send(RECEIPT_SUMMARY, owner, first);
        } else {
            Send(LIST, Bytes(), first, second);
        }
        UniValue out;
        if (!out.read(std::string(call.output, call.output + call.length)))
            throw JSONRPCError(RPC_WALLET_ERROR, "Invalid Seldon v1 wallet response");
        return out;
    }
};
} // namespace seldon_wallet
#endif
