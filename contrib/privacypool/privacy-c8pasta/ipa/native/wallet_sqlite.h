// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
// Experimental Linux isolated testnet wallet only. No public chain or format migration.
#ifndef NEURAI_C8C_WALLET_SQLITE_H
#define NEURAI_C8C_WALLET_SQLITE_H
#if !defined(ENABLE_C8P1_SQLITE) || !defined(ENABLE_C8P1)
#error "Use the dedicated SQLite wallet makefile"
#endif

#include "../../core/native/ipa_profile.h"
#include <clientversion.h>
#include <streams.h>
#include <sqlite3.h>
#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <condition_variable>
#include <thread>
#include <fcntl.h>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

#if SQLITE_VERSION_NUMBER < 3051003
#error "Use a SQLite build with the WAL-reset fix"
#endif

namespace c8c::sql {

inline void Check(int rc)
{
    // Do not log statement parameters or database contents.
    if (rc != SQLITE_OK) throw std::runtime_error(std::string("SQLite wallet: ") + sqlite3_errstr(rc));
}

inline void Require(bool ok)
{
    if (!ok) throw std::runtime_error("Invalid " C8_IPA_MARKER " SQLite wallet or database settings");
}

class Statement {
    sqlite3_stmt* stmt{nullptr};
public:
    Statement(sqlite3* db, const char* text) { Check(sqlite3_prepare_v2(db, text, -1, &stmt, nullptr)); }
    Statement(const Statement&) = delete;
    Statement& operator=(const Statement&) = delete;
    ~Statement() { sqlite3_finalize(stmt); }

    void Bind(int slot, const CDataStream& bytes)
    {
        const void* ptr = bytes.empty() ? static_cast<const void*>("") : bytes.data();
        Check(sqlite3_bind_blob64(stmt, slot, ptr, bytes.size(), SQLITE_TRANSIENT));
    }
    bool Next()
    {
        const int rc = sqlite3_step(stmt);
        if (rc == SQLITE_ROW) return true;
        if (rc != SQLITE_DONE) Check(rc);
        return false;
    }
    bool Write()
    {
        const int rc = sqlite3_step(stmt);
        if (rc == SQLITE_CONSTRAINT) return false;
        if (rc != SQLITE_DONE) Check(rc);
        return true;
    }
    void Copy(int col, CDataStream& out, uint32_t limit = UINT32_MAX)
    {
        Require(sqlite3_column_type(stmt, col) == SQLITE_BLOB);
        const auto* data = static_cast<const char*>(sqlite3_column_blob(stmt, col));
        const int bytes = sqlite3_column_bytes(stmt, col);
        if (!data && sqlite3_errcode(sqlite3_db_handle(stmt)) == SQLITE_NOMEM) Check(SQLITE_NOMEM);
        Require(bytes >= 0 && (bytes == 0 || data));
        if (static_cast<uint32_t>(bytes) > limit) throw std::ios_base::failure("Oversized wallet value");
        out.clear();
        if (bytes) out.write(data, bytes);
    }
    std::string Text()
    {
        Require(Next());
        const auto* value = sqlite3_column_text(stmt, 0);
        Require(value != nullptr);
        return std::string(reinterpret_cast<const char*>(value), sqlite3_column_bytes(stmt, 0));
    }
    uint32_t Size(int col)
    {
        Require(sqlite3_column_type(stmt, col) == SQLITE_INTEGER);
        const auto size = sqlite3_column_int64(stmt, col);
        Require(size >= 0 && size <= UINT32_MAX);
        return static_cast<uint32_t>(size);
    }
    void Reset() noexcept
    {
        sqlite3_reset(stmt);
        sqlite3_clear_bindings(stmt);
    }
};

class Connection {
    struct Closer {
        void operator()(sqlite3* db) const { sqlite3_close_v2(db); }
    };
    std::unique_ptr<sqlite3, Closer> db;
public:
    sqlite3* Get() const { return db.get(); }
    void Exec(const char* sql) { Check(sqlite3_exec(Get(), sql, nullptr, nullptr, nullptr)); }
    std::string Scalar(const char* sql) { return Statement(Get(), sql).Text(); }
    void Open(const std::string& path, bool writer)
    {
        sqlite3* handle = nullptr;
        const int flags = writer ? SQLITE_OPEN_READWRITE : SQLITE_OPEN_READONLY;
        const int rc = sqlite3_open_v2(path.c_str(), &handle, flags | SQLITE_OPEN_NOMUTEX | SQLITE_OPEN_NOFOLLOW, nullptr);
        db.reset(handle);
        Check(rc);
        Check(sqlite3_busy_timeout(Get(), 5000));
        Check(sqlite3_db_config(Get(), SQLITE_DBCONFIG_DEFENSIVE, 1, nullptr));
        Exec("PRAGMA trusted_schema=OFF; PRAGMA mmap_size=0; PRAGMA temp_store=MEMORY");
        Exec(writer ? "PRAGMA cache_size=-8192" : "PRAGMA cache_size=-1024");
    }
};

// A single coalescing worker, only when explicitly selected. The hook runs
// after COMMIT and never waits on disk or queues one job per transaction.
// SQLite still performs the FULL WAL sync on the committing connection.
class CheckpointWorker {
    Connection connection;
    sqlite3* writer;
    int threshold;
    std::mutex signal;
    std::condition_variable wake;
    bool pending{false};
    bool stop{false};
    std::mutex& checkpoint;
    std::thread worker;

    static int Committed(void* ctx, sqlite3*, const char*, int pages)
    {
        auto& self = *static_cast<CheckpointWorker*>(ctx);
        self.frames = pages;
        if (pages >= self.threshold) {
            std::lock_guard lock(self.signal);
            self.pending = true;
            self.wake.notify_one();
        }
        return SQLITE_OK;
    }

    void Run()
    {
        for (;;) {
            {
                std::unique_lock lock(signal);
                wake.wait(lock, [&] { return pending || stop; });
                if (stop) return;
                pending = false;
            }
            std::lock_guard guard(checkpoint);
            const int rc = sqlite3_wal_checkpoint_v2(connection.Get(), "main", SQLITE_CHECKPOINT_PASSIVE,
                                                      nullptr, nullptr);
            // Readers may pin frames. A subsequent commit will retry. Surface
            // other I/O failures to the next writer, never undo a past commit.
            if (rc != SQLITE_OK && rc != SQLITE_BUSY) failed = true;
        }
    }

public:
    // Only the writer touches these counters, always under writeMutex.
    int frames{0};
    int RestartAt() const { return std::max(4096, 4 * threshold); }
    std::atomic<bool> failed{false};
    CheckpointWorker(const std::string& path, sqlite3* handle, int pages, std::mutex& lock)
        : writer(handle), threshold(pages), checkpoint(lock)
    {
        connection.Open(path, true);
        connection.Exec("PRAGMA cache_size=-256; PRAGMA synchronous=FULL");
        Require(connection.Scalar("PRAGMA journal_mode") == "wal");
        worker = std::thread(&CheckpointWorker::Run, this);
        sqlite3_wal_hook(writer, Committed, this);
    }
    ~CheckpointWorker()
    {
        sqlite3_wal_hook(writer, nullptr, nullptr);
        {
            std::lock_guard lock(signal);
            stop = true;
            wake.notify_one();
        }
        worker.join();
    }
};

// A single writer and eight independent, bounded read connections. Readers
// never borrow the writer or retain a read snapshot across RPC calls.
class Database {
    friend class Batch;
    static constexpr const char* SCHEMA = "CREATE TABLE main(key BLOB PRIMARY KEY NOT NULL, value BLOB NOT NULL)";
    static constexpr const char* LOOKUP = "SELECT value FROM main WHERE key=?1";
    struct Reader {
        std::mutex lock;
        Connection conn;
        std::unique_ptr<Statement> lookup;
    };
    std::string path;
    Connection writer;
    std::recursive_mutex writeMutex;
    std::mutex maintenance;
    bool transaction{false};
    bool poisoned{false};
    std::array<Reader, 8> readers;
    std::atomic<unsigned> next{0};
    std::mutex checkpoint;
    std::unique_ptr<CheckpointWorker> worker;
    bool Healthy() const { return !poisoned && (!worker || !worker->failed); }

    struct Pin {
        Connection source;
        std::mutex copying;
        std::atomic<bool> expired{false};
        off_t initialSize{0};
    };
    std::weak_ptr<Pin> pinned;

    // Passive checkpoints can copy pages indefinitely without a chance to
    // reuse the WAL. Apply backpressure between transactions, never after
    // reporting a commit error or while a group is partially written.
    void BeforeWrite()
    {
        auto pin = pinned.lock();
        if (pin) {
            // An optional backup can hold old frames even when the ordinary
            // inline checkpoint policy is selected. Prefer live deposits.
            struct stat wal;
            const bool large = worker ? worker->frames >= 16384 :
                (stat((path + "-wal").c_str(), &wal) == 0 && wal.st_size - pin->initialSize >= 64 * 1024 * 1024);
            if (large && !pin->expired) {
                pin->expired = true;
                std::unique_lock lock(pin->copying, std::try_to_lock);
                if (!lock) return; // A running backup checks between page groups.
                pin->source = Connection{};
            } else if (!pin->expired) {
                return;
            }
        }
        if (!worker || worker->frames < worker->RestartAt()) return;
        std::lock_guard lock(checkpoint);
        Require(Healthy());
        Check(sqlite3_busy_timeout(writer.Get(), 50));
        const int rc = sqlite3_wal_checkpoint_v2(writer.Get(), "main", SQLITE_CHECKPOINT_TRUNCATE,
                                                 nullptr, nullptr);
        Check(sqlite3_busy_timeout(writer.Get(), 5000));
        if (rc == SQLITE_OK) worker->frames = 0;
        else if (rc != SQLITE_BUSY) {
            poisoned = true;
            Check(rc);
        }
    }

    static void CheckSidecars(const std::string& file)
    {
        struct stat st;
        for (const auto* suffix : {"-wal", "-shm", "-journal"}) {
            Require(lstat((file + suffix).c_str(), &st) < 0 && errno == ENOENT);
        }
    }
    static bool Reserve(const std::string& file)
    {
        CheckSidecars(file);
        const int fd = open(file.c_str(), O_CREAT | O_EXCL | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd < 0) return false;
        return close(fd) == 0;
    }
    static void CheckFile(const std::string& file, bool sidecar = false)
    {
        struct stat st;
        if (lstat(file.c_str(), &st) != 0) {
            Require(sidecar && errno == ENOENT);
            return;
        }
        Require(S_ISREG(st.st_mode) && st.st_nlink == 1 && st.st_uid == geteuid() &&
                !(st.st_mode & 0077) && (sidecar || st.st_size > 0));
    }
    static void Verify(Connection& conn)
    {
        Require(conn.Scalar("PRAGMA application_id") == "1127760689" &&
                conn.Scalar("PRAGMA user_version") == "1" &&
                conn.Scalar("SELECT count(*) FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*'") == "1" &&
                conn.Scalar("SELECT sql FROM sqlite_schema WHERE type='table' AND name='main'") == SCHEMA &&
                conn.Scalar("PRAGMA quick_check") == "ok");
        Statement version(conn.Get(), LOOKUP);
        version.Bind(1, CDataStream(SER_DISK, CLIENT_VERSION, std::string("version")));
        Require(version.Next());
        CDataStream value(SER_DISK, CLIENT_VERSION);
        version.Copy(0, value);
        Require(value.size() == sizeof(int32_t));
    }
    static bool Lookup(Statement& stmt, const CDataStream& key, CDataStream& result, uint32_t limit)
    {
        struct Clear {
            Statement& stmt;
            ~Clear() { stmt.Reset(); }
        } clear{stmt};
        stmt.Bind(1, key);
        if (!stmt.Next()) return false;
        stmt.Copy(0, result, limit);
        return true;
    }
    bool Read(const CDataStream& key, CDataStream& result, uint32_t limit)
    {
        auto& reader = readers[next.fetch_add(1, std::memory_order_relaxed) % readers.size()];
        std::lock_guard guard(reader.lock);
        return Lookup(*reader.lookup, key, result, limit);
    }

public:
    bool created{false};
    explicit Database(const std::string& file, int walPages = 1000, int cacheMiB = 16, bool background = false) : path(file)
    {
        Require((walPages == 1000 || walPages == 4096 || walPages == 16384) &&
                (cacheMiB == 4 || cacheMiB == 8 || cacheMiB == 16));
        Require(sqlite3_libversion_number() >= 3051003 && sqlite3_threadsafe());
        struct stat st;
        if (lstat(path.c_str(), &st) == 0) {
            CheckFile(path);
            for (const auto* suffix : {"-wal", "-shm", "-journal"}) CheckFile(path + suffix, true);
        } else {
            Require(errno == ENOENT && Reserve(path));
            created = true;
        }
        writer.Open(path, true);
        if (created) writer.Exec("PRAGMA page_size=4096");
        else Verify(writer);
        Require(writer.Scalar("PRAGMA journal_mode=WAL") == "wal");
        writer.Exec("PRAGMA synchronous=FULL; PRAGMA secure_delete=ON");
        Require(writer.Scalar("PRAGMA synchronous") == "2" && writer.Scalar("PRAGMA secure_delete") == "1");
        Check(sqlite3_wal_autocheckpoint(writer.Get(), walPages));
        writer.Exec(("PRAGMA cache_size=-" + std::to_string(cacheMiB * 512)).c_str());
        if (created) {
            writer.Exec("BEGIN IMMEDIATE");
            writer.Exec("PRAGMA application_id=1127760689; PRAGMA user_version=1");
            writer.Exec(SCHEMA);
            Statement s(writer.Get(), "INSERT INTO main VALUES(?1,?2)");
            s.Bind(1, CDataStream(SER_DISK, CLIENT_VERSION, std::string("version")));
            s.Bind(2, CDataStream(SER_DISK, CLIENT_VERSION, int32_t(CLIENT_VERSION)));
            Require(s.Write());
            writer.Exec("COMMIT");
        }
        for (auto& reader : readers) {
            reader.conn.Open(path, false);
            reader.conn.Exec(("PRAGMA cache_size=-" + std::to_string(cacheMiB * 64)).c_str());
            reader.lookup = std::make_unique<Statement>(reader.conn.Get(), LOOKUP);
        }
        if (background) worker = std::make_unique<CheckpointWorker>(path, writer.Get(), walPages, checkpoint);
    }

    class Cursor {
        Connection conn;
        std::unique_ptr<Statement> scan;
    public:
        explicit Cursor(const Database& db) { conn.Open(db.path, false); }
        template<typename Visit>
        bool ForEachKeySize(const CDataStream& prefix, Visit visit)
        {
            Statement sizes(conn.Get(), "SELECT key,length(value) FROM main WHERE key>=?1 ORDER BY key");
            sizes.Bind(1, prefix);
            while (sizes.Next()) {
                CDataStream key(SER_DISK, CLIENT_VERSION);
                sizes.Copy(0, key, 256);
                if (key.size() < prefix.size() || std::memcmp(key.data(), prefix.data(), prefix.size())) break;
                if (!visit(key, sizes.Size(1))) return false;
            }
            return true;
        }
        bool Next(CDataStream& key, CDataStream& value, bool range)
        {
            if (!scan || range) {
                scan = std::make_unique<Statement>(conn.Get(), range ?
                    "SELECT key,value FROM main WHERE key>=?1 ORDER BY key" : "SELECT key,value FROM main ORDER BY key");
                if (range) scan->Bind(1, key);
            }
            if (!scan->Next()) return false;
            scan->Copy(0, key);
            scan->Copy(1, value);
            return true;
        }
    };

    bool Flush(bool shutdown)
    {
        std::lock_guard guard(writeMutex);
        if (transaction || !Healthy()) return false;
        std::lock_guard checkpointLock(checkpoint);
        const int mode = shutdown ? SQLITE_CHECKPOINT_TRUNCATE : SQLITE_CHECKPOINT_PASSIVE;
        const int rc = sqlite3_wal_checkpoint_v2(writer.Get(), "main", mode, nullptr, nullptr);
        if (worker && shutdown && rc == SQLITE_OK) worker->frames = 0;
        return rc == SQLITE_OK;
    }

    // Only one snapshot, encryption or passphrase change at a time.
    std::unique_lock<std::mutex> TryMaintenance()
    {
        return std::unique_lock(maintenance, std::try_to_lock);
    }

private:
    static bool BackupFrom(Connection& source, const std::string& dest, Pin* pin = nullptr)
    {
        // Publish only a closed, verified single-file backup. A hard link in
        // the same directory fails atomically if another file won the race.
        std::string tmp = dest + ".partial-XXXXXX";
        if (dest.empty() || dest.find('\0') != std::string::npos) return false;
        const int fd = mkstemp(tmp.data());
        if (fd < 0) return false;
        struct Cleanup {
            const std::string& file;
            ~Cleanup() { unlink(file.c_str()); }
        } cleanup{tmp};
        if (close(fd) != 0) return false;
        try {
            CheckSidecars(tmp);
            CheckSidecars(dest);
            Connection target;
            target.Open(tmp, true);
            {
                std::unique_lock<std::mutex> lock;
                if (pin) {
                    lock = std::unique_lock(pin->copying);
                    Require(!pin->expired && source.Get());
                }
                auto* copy = sqlite3_backup_init(target.Get(), "main", source.Get(), "main");
                Require(copy != nullptr);
                int rc;
                do {
                    rc = sqlite3_backup_step(copy, pin ? 128 : -1);
                } while (rc == SQLITE_OK && pin && !pin->expired);
                const int finish = sqlite3_backup_finish(copy);
                if (pin) source = Connection{};
                Check(finish);
                Require(rc == SQLITE_DONE);
            }
            Require(target.Scalar("PRAGMA journal_mode=DELETE") == "delete");
            Verify(target);
            target = Connection{};
            CheckFile(tmp);
            CheckSidecars(tmp);
            CheckSidecars(dest);
            return link(tmp.c_str(), dest.c_str()) == 0;
        } catch (const std::exception&) {
            return false;
        }
    }

public:
    // Wallet record names are CompactSize-prefixed byte strings. Walk only
    // the matching primary key ranges, including compound key records.
    bool CheckKeys(bool allowEncrypted)
    {
        std::lock_guard guard(writeMutex);
        auto has = [&](std::string name) {
            Statement query(writer.Get(), "SELECT 1 FROM main WHERE key>=?1 AND key<?2 LIMIT 1");
            query.Bind(1, CDataStream(SER_DISK, CLIENT_VERSION, name));
            ++name.back();
            query.Bind(2, CDataStream(SER_DISK, CLIENT_VERSION, name));
            return query.Next();
        };
        const bool encrypted = has("mkey");
        if (encrypted) {
            Require(allowEncrypted && has("ckey") && has("cbip39words") && has("cbip39vchseed"));
            for (const auto* tag : {"key", "wkey", "spkey", "spviewkey", "bip39words",
                                    "bip39passphrase", "bip39vchseed"}) Require(!has(tag));
        } else {
            for (const auto* tag : {"ckey", "spckey", "cbip39words", "cbip39passphrase",
                                    "cbip39vchseed", "encryptedrewrite"}) Require(!has(tag));
        }
        return encrypted;
    }

    bool RewriteEncrypted()
    {
        std::lock_guard guard(writeMutex);
        try {
            Require(CheckKeys(true) && Flush(true));
            writer.Exec("VACUUM");
            Require(Flush(true));
            Verify(writer);
            return writer.Scalar("PRAGMA integrity_check") == "ok";
        } catch (const std::exception&) {
            return false;
        }
    }

    bool Backup(const std::string& dest)
    {
        std::lock_guard guard(writeMutex);
        if (transaction || !Healthy()) return false;
        return BackupFrom(writer, dest);
    }

    class Snapshot {
        std::unique_lock<std::mutex> exclusion;
        std::shared_ptr<Pin> pin{std::make_shared<Pin>()};
    public:
        explicit Snapshot(Database& db) : exclusion(db.TryMaintenance())
        {
            Require(exclusion.owns_lock());
            std::lock_guard guard(db.writeMutex);
            Require(!db.transaction && db.Healthy());
            pin->source.Open(db.path, false);
            pin->source.Exec("BEGIN");
            // BEGIN alone is deferred. Read a row before releasing the locks.
            pin->source.Scalar("SELECT length(value) FROM main LIMIT 1");
            struct stat wal;
            if (stat((db.path + "-wal").c_str(), &wal) == 0) pin->initialSize = wal.st_size;
            db.pinned = pin;
        }
        bool Copy(const std::string& dest) { return BackupFrom(pin->source, dest, pin.get()); }
    };
};

// Keep the writer for the duration of explicit wallet transactions. Calls
// through the same batch see their own changes. Independent readers see
// committed snapshots and other batches cannot join the open transaction.
class Batch {
    Database& db;
    bool writable;
    std::unique_lock<std::recursive_mutex> tx;
    void Finish()
    {
        db.transaction = false;
        tx.unlock();
    }
    bool WriteBytes(const CDataStream& key, const CDataStream* value, bool overwrite)
    {
        std::lock_guard guard(db.writeMutex);
        // SQLite can roll back automatically on I/O errors. Do not silently
        // autocommit subsequent writes belonging to that transaction.
        Require(writable && db.Healthy() && db.transaction == tx.owns_lock() &&
                db.transaction == !sqlite3_get_autocommit(db.writer.Get()));
        if (!db.transaction) db.BeforeWrite();
        Statement stmt(db.writer.Get(), !value ? "DELETE FROM main WHERE key=?1" :
                       overwrite ? "INSERT OR REPLACE INTO main VALUES(?1,?2)" : "INSERT INTO main VALUES(?1,?2)");
        stmt.Bind(1, key);
        if (value) stmt.Bind(2, *value);
        return stmt.Write();
    }

public:
    Batch(Database& database, bool canWrite) : db(database), writable(canWrite) {}
    Batch(const Batch&) = delete;
    Batch& operator=(const Batch&) = delete;
    ~Batch() { if (tx.owns_lock()) TxnAbort(); }

    bool TxnBegin()
    {
        std::unique_lock guard(db.writeMutex);
        if (!writable || db.transaction || !db.Healthy()) return false;
        db.BeforeWrite();
        db.writer.Exec("BEGIN IMMEDIATE");
        tx = std::move(guard);
        db.transaction = true;
        return true;
    }
    bool TxnCommit()
    {
        if (!tx.owns_lock()) return false;
        if (sqlite3_exec(db.writer.Get(), "COMMIT", nullptr, nullptr, nullptr) != SQLITE_OK) {
            TxnAbort();
            return false;
        }
        Finish();
        return true;
    }
    bool TxnAbort() noexcept
    {
        if (!tx.owns_lock()) return false;
        if (!sqlite3_get_autocommit(db.writer.Get()) &&
            sqlite3_exec(db.writer.Get(), "ROLLBACK", nullptr, nullptr, nullptr) != SQLITE_OK)
            db.poisoned = true;
        Finish();
        return !db.poisoned;
    }

    template<typename K, typename T>
    bool Write(const K& key, const T& value, bool overwrite)
    {
        CDataStream encoded(SER_DISK, CLIENT_VERSION, value);
        return WriteBytes(CDataStream(SER_DISK, CLIENT_VERSION, key), &encoded, overwrite);
    }
    template<typename K>
    bool Erase(const K& key)
    {
        return WriteBytes(CDataStream(SER_DISK, CLIENT_VERSION, key), nullptr, false);
    }
    template<typename K>
    bool ReadBounded(const K& key, CDataStream& result, uint32_t limit)
    {
        CDataStream encoded(SER_DISK, CLIENT_VERSION, key);
        if (tx.owns_lock()) {
            Require(!sqlite3_get_autocommit(db.writer.Get()));
            Statement get(db.writer.Get(), Database::LOOKUP);
            return Database::Lookup(get, encoded, result, limit);
        }
        return db.Read(encoded, result, limit);
    }
    template<typename K, typename T>
    bool Read(const K& key, T& value)
    {
        CDataStream result(SER_DISK, CLIENT_VERSION);
        if (!ReadBounded(key, result, UINT32_MAX)) return false;
        result >> value;
        return true;
    }
};
} // namespace c8c::sql
#endif
