// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
#ifndef NEURAI_C8P_WITNESS_DB_H
#define NEURAI_C8P_WITNESS_DB_H

#include "recovery.h"

namespace c8p {
static constexpr uint32_t LEAVES = 256;
static constexpr uint32_t MAX_LEAVES = 1000000;
static constexpr uint32_t MAX_PARTS = (MAX_LEAVES + LEAVES - 1) / LEAVES;
static constexpr size_t MAX_RECORD = 28 + (2 * LEAVES + 32) * 32;
static constexpr size_t MAX_SNAPSHOT = 32 + 2 * 200000 * 32; // Legacy single-record snapshots only

inline bool ManifestSize(const unsigned char* data, size_t size, uint32_t& parts)
{
    if (size < 36 || std::memcmp(data, "P1W2", 4) != 0) return false;
    const auto count = ReadLE32(data + 4);
    if (count > MAX_LEAVES) return false;
    const auto n = (count + LEAVES - 1) / LEAVES;
    if (size != 36 + 32 * n) return false;
    parts = n;
    return true;
}

// The count here is only a bounded I/O hint. Rust derives the actual shape
// from the node's verified checkpoint and checks the manifest and all records.
inline bool ReadManifest(CWalletDB& db, const Bytes& scope, Bytes& input, uint32_t& parts)
{
    Bytes manifest;
    if (!db.ReadC8P(scope, Record::Manifest, manifest) ||
        !ManifestSize(manifest.data(), manifest.size(), parts)) return false;
    input.insert(input.end(), manifest.begin(), manifest.end());
    return true;
}

// The stored count field has spare bits. Mark the new format explicitly so
// random nonce bytes in an old encrypted journal cannot select a new codec.
static constexpr uint32_t PAGED = 1U << 31;
static constexpr uint32_t NOTE_BUCKETS = 512;
static constexpr uint32_t MAX_NOTES = 150000;
static constexpr size_t MAX_NOTE_BYTES = 28 + 189 * MAX_NOTES;
static constexpr size_t MAX_RECEIPT_BATCH = 189 * MAX_NOTES + (8 + 28) * NOTE_BUCKETS + 4 + 160000;
static_assert(MAX_RECEIPT_BATCH < 0x02000000);

struct Snapshot {
    bool protect{false};
    Protection notes, witnesses;
    std::vector<std::pair<uint32_t, Bytes>> receipts;
    size_t receiptBytes{0};

    bool SetReceipts(const unsigned char* input, size_t length, Bytes& directory)
    {
        if (length > MAX_RECEIPT_BATCH) return false;
        while (length >= 4) {
            const auto id = ReadLE32(input);
            input += 4;
            length -= 4;
            if (id == UINT32_MAX) {
                if (length < 96 || length > 160000 || std::memcmp(input, "P1J2", 4) != 0) return false;
                directory.assign(input, input + length);
                return true;
            }
            if (id >= NOTE_BUCKETS || length < 4 || (!receipts.empty() && id <= receipts.back().first))
                return false;
            const auto bytes = ReadLE32(input);
            input += 4;
            length -= 4;
            if (bytes < 217 || bytes > MAX_NOTE_BYTES || bytes > length) return false;
            receipts.emplace_back(id, Bytes(input, input + bytes));
            receiptBytes += bytes;
            input += bytes;
            length -= bytes;
        }
        return false;
    }

    bool WriteReceipts(CWalletDB& db, const Bytes& scope)
    {
        for (const auto& page : receipts) {
            if (!db.WriteC8P(scope, Record::Receipts, page.second, page.first)) return false;
        }
        return true;
    }

    Bytes cursor;
    // Borrow the Rust result until the next wallet call.
    const unsigned char* data{nullptr};
    size_t size{0};
    uint32_t changed{0};
    size_t stored{0};

    bool WriteSegments(CWalletDB& db, const Bytes& scope)
    {
        if (size < 8) return false;
        const auto first = ReadLE32(data);
        const auto total = ReadLE32(data + 4);
        if (first > total || total > MAX_PARTS) return false;
        const auto* at = data + 8;
        const auto* end = data + size;
        Bytes previous;
        uint32_t prior = 0;
        if (db.ReadC8P(scope, Record::Manifest, previous))
            ManifestSize(previous.data(), previous.size(), prior);
        if (first > prior) return false;
        // A nonzero prefix was authenticated when Rust restored the tree.
        // Only the last partial stripe can overlap this new suffix.
        if (protect && first < total) {
            for (auto i = first - first % STRIPE; i < first; ++i) {
                Bytes old;
                if (!db.ReadC8P(scope, Record::Segment, old, i) ||
                    old.size() < 60 || old.size() > MAX_RECORD) return false;
                Accumulate(witnesses.groups[i / STRIPE], old);
            }
        }
        for (auto i = first; i < total; ++i) {
            if (end - at < 4) return false;
            const auto len = ReadLE32(at);
            at += 4;
            if (len < 60 || len > MAX_RECORD || size_t(end - at) < len) return false;
            const Bytes record(at, at + len);
            if (!db.WriteC8P(scope, Record::Segment, record, i)) return false;
            if (protect) Accumulate(witnesses.groups[i / STRIPE], record);
            at += len;
            stored += len;
            ++changed;
        }
        uint32_t declared;
        if (!ManifestSize(at, end - at, declared) || declared != total) return false;
        for (auto i = total; i < prior; ++i)
            if (!db.EraseC8P(scope, Record::Segment, i)) return false;
        if (protect) {
            for (auto i = (total + STRIPE - 1) / STRIPE; i < (prior + STRIPE - 1) / STRIPE; ++i)
                if (!db.EraseC8P(scope, Record::SegmentParity, i)) return false;
            if (!witnesses.Write(db, scope, Record::SegmentParity)) return false;
        }
        if (first == 0 && !db.EraseC8P(scope, Record::Legacy)) return false;
        stored += end - at;
        return db.WriteC8P(scope, Record::Manifest, Bytes(at, end));
    }

    bool NeedsWrite(bool journal) const
    {
        return size || !cursor.empty() || journal || !receipts.empty();
    }

    // The checked tip, journal and witness advance together. An exception
    // also rolls back the batch through the wallet database RAII wrapper.
    bool Publish(CWalletDB& db, const Bytes& scope, const CWalletDB::C8CJournal* journal,
                 bool existing, bool segmented)
    {
        if (!NeedsWrite(journal != nullptr)) return true;
        if (!journal && !receipts.empty()) return false;
        if (!size && cursor.empty() && !segmented && receipts.empty())
            return db.WriteC8CJournal(scope, *journal, existing);
        if (!db.TxnBegin()) return false;
        bool ok = WriteReceipts(db, scope);
        if (ok) ok = notes.Write(db, scope, Record::ReceiptParity);
        if (ok && journal) ok = db.WriteC8CJournal(scope, *journal, existing);
        if (ok && segmented && journal && existing) ok = db.EraseC8P(scope, Record::Cursor);
        if (ok && !cursor.empty()) ok = db.WriteC8P(scope, Record::Cursor, cursor);
        if (ok && size) {
            if (segmented) {
                ok = WriteSegments(db, scope);
            } else {
                stored = size;
                ok = size <= MAX_SNAPSHOT && db.WriteC8P(scope, Record::Legacy, Bytes(data, data + size));
            }
        }
        if (!ok) {
            db.TxnAbort();
            return false;
        }
        return db.TxnCommit();
    }
};
} // namespace c8p
#endif
