// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
// Only linked in the SQLite wallet build. Existing serializers are shared.
#ifndef NEURAI_WALLET_BATCH_H
#define NEURAI_WALLET_BATCH_H

#include <wallet/db.h>
#include <wallet/sqlite.h>
#include <cstring>

namespace walletdb {
class WalletBatch {
    std::unique_ptr<CDB> bdb;
    std::shared_ptr<sqlite::Database> database;
    std::unique_ptr<sqlite::Batch> sqlite;

    struct Cursor {
        Dbc* legacy{nullptr};
        std::unique_ptr<sqlite::Database::Cursor> rows;
        void close()
        {
            if (legacy) legacy->close();
            legacy = nullptr;
            rows.reset();
        }
        ~Cursor() { close(); }
    };

public:
    WalletBatch(CWalletDBWrapper& handle, const char* mode, bool flush) : database(handle.sqlite)
    {
        if (database) sqlite = std::make_unique<sqlite::Batch>(*database, std::strpbrk(mode, "+w") != nullptr);
        else bdb = std::make_unique<CDB>(handle, mode, flush);
    }

    template<typename K, typename T> bool Read(const K& key, T& value)
    {
        return sqlite ? sqlite->Read(key, value) : bdb->Read(key, value);
    }
#ifdef ENABLE_SELDON
    template<typename Visit> bool ForEachKeySize(const CDataStream& prefix, Visit visit)
    {
        if (bdb) return bdb->ForEachKeySize(prefix, visit);
        return sqlite::Database::Cursor(*database).ForEachKeySize(prefix, visit);
    }

    template<typename K> bool ReadBounded(const K& key, CDataStream& result, uint32_t limit)
    {
        return sqlite ? sqlite->ReadBounded(key, result, limit) : bdb->ReadBounded(key, result, limit);
    }
#endif
    template<typename K, typename T> bool Write(const K& key, const T& value, bool overwrite)
    {
        return sqlite ? sqlite->Write(key, value, overwrite) : bdb->Write(key, value, overwrite);
    }
    template<typename K> bool Erase(const K& key) { return sqlite ? sqlite->Erase(key) : bdb->Erase(key); }

    bool ReadVersion(int& version)
    {
        version = 0;
        return Read(std::string("version"), version);
    }
    bool WriteVersion(int version) { return Write(std::string("version"), version, true); }
    bool TxnBegin() { return sqlite ? sqlite->TxnBegin() : bdb->TxnBegin(); }
    bool TxnAbort() { return sqlite ? sqlite->TxnAbort() : bdb->TxnAbort(); }
#ifdef ENABLE_SELDON
    bool CommitPayment() { return sqlite ? sqlite->TxnCommit() : bdb->CommitPayment(); }
#endif
    bool TxnCommit() { return sqlite ? sqlite->TxnCommit() : bdb->TxnCommit(); }

    std::unique_ptr<Cursor> GetCursor()
    {
        auto cursor = std::make_unique<Cursor>();
        if (database) cursor->rows = std::make_unique<sqlite::Database::Cursor>(*database);
        else if (!(cursor->legacy = bdb->GetCursor())) return nullptr;
        return cursor;
    }

    int ReadAtCursor(const std::unique_ptr<Cursor>& cursor, CDataStream& key, CDataStream& value, bool range = false)
    {
        if (cursor->legacy) return bdb->ReadAtCursor(cursor->legacy, key, value, range);
        return cursor->rows->Next(key, value, range) ? 0 : DB_NOTFOUND;
    }
};
} // namespace walletdb
#endif
