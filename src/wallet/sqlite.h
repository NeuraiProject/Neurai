// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
// Local SQLite storage for serialized wallet records.
#ifndef NEURAI_WALLET_SQLITE_H
#define NEURAI_WALLET_SQLITE_H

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

namespace walletdb::sqlite {

// This is an on-disk discriminator, independent of consensus deployments.
int ApplicationId();

// Only a keyless wallet can be retried as a fresh creation. No recovery
// words, passphrase or fingerprint are stored in the retry marker.
enum Initialization : uint8_t { EMPTY = 1, REFILL_AND_SCAN = 2, RESTORE = 3, RESTORE_WITH_PASSPHRASE = 4, RECOVERING = 5 };

inline void Check(int rc)
{
    // Do not log statement parameters or database contents.
    if (rc != SQLITE_OK) throw std::runtime_error(std::string("SQLite wallet: ") + sqlite3_errstr(rc));
}

inline void Require(bool ok, const char* message = "Inconsistent SQLite wallet data or settings")
{
    if (!ok) throw std::runtime_error(message);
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
    void Open(const std::string& path, bool writer, bool memory = false)
    {
        sqlite3* handle = nullptr;
        int flags = writer ? SQLITE_OPEN_READWRITE : SQLITE_OPEN_READONLY;
        if (memory) flags |= SQLITE_OPEN_MEMORY | SQLITE_OPEN_CREATE;
        const int rc = sqlite3_open_v2(path.c_str(), &handle, flags | SQLITE_OPEN_NOMUTEX | SQLITE_OPEN_NOFOLLOW, nullptr);
        db.reset(handle);
        Check(rc);
        Check(sqlite3_busy_timeout(Get(), 5000));
        Check(sqlite3_db_config(Get(), SQLITE_DBCONFIG_DEFENSIVE, 1, nullptr));
        Exec("PRAGMA trusted_schema=OFF; PRAGMA mmap_size=0; PRAGMA temp_store=MEMORY");
        Exec(writer ? "PRAGMA cache_size=-8192" : "PRAGMA cache_size=-1024");
#ifdef __APPLE__
        if (writer && !memory) {
            Exec("PRAGMA fullfsync=ON");
            Require(Scalar("PRAGMA fullfsync") == "1", "Could not enable SQLite fullfsync");
        }
#endif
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

// Ordinary wallets hold an exclusive SQLite lock and serialize all access.
// Only the isolated pool uses WAL and independent read snapshots.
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
    const bool isolated;
    bool transaction{false};
    bool grouped{false};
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
            Require(lstat((file + suffix).c_str(), &st) < 0 && errno == ENOENT,
                    "Unexpected SQLite sidecar file, check the wallet and its recovery files together");
        }
    }
    static void CheckFile(const std::string& file, bool sidecar = false)
    {
        struct stat st;
        if (lstat(file.c_str(), &st) != 0) {
            Require(sidecar && errno == ENOENT, "Could not inspect the SQLite wallet or its sidecar");
            return;
        }
        Require(S_ISREG(st.st_mode), "SQLite wallet and sidecars must be regular files");
        Require(st.st_nlink == 1, "SQLite wallet and sidecars must not have additional hard links");
        Require(st.st_uid == geteuid(), "SQLite wallet and sidecars must belong to the current user");
        Require(!(st.st_mode & 0077), "SQLite wallet and sidecars must be private (permissions 0600)");
        Require(sidecar || st.st_size > 0, "Empty SQLite wallet file, check the filename or restore a backup");
    }
    static void Verify(Connection& conn)
    {
        Require(conn.Scalar("PRAGMA application_id") == std::to_string(ApplicationId()),
                "SQLite wallet belongs to a different network, application or wallet profile");
        Require(conn.Scalar("PRAGMA user_version") == "1", "Unsupported SQLite wallet format version");
        Require(conn.Scalar("SELECT count(*) FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*'") == "1" &&
                conn.Scalar("SELECT sql FROM sqlite_schema WHERE type='table' AND name='main'") == SCHEMA,
                "Unexpected SQLite wallet schema");
        Require(conn.Scalar("PRAGMA integrity_check") == "ok", "SQLite wallet integrity check failed");
        Statement version(conn.Get(), LOOKUP);
        version.Bind(1, CDataStream(SER_DISK, CLIENT_VERSION, std::string("version")));
        Require(version.Next(), "Missing SQLite wallet version record");
        CDataStream value(SER_DISK, CLIENT_VERSION);
        version.Copy(0, value);
        Require(value.size() == sizeof(int32_t), "Invalid SQLite wallet version record");
    }

    // Publish a verified, keyless database without ever exposing an empty
    // file at the requested path. The temporary file contains no wallet keys.
    void Create(const std::string& marker, Initialization phase)
    {
        CheckSidecars(path);
        Connection schema;
        schema.Open(":memory:", true, true);
        schema.Exec(("PRAGMA application_id=" + std::to_string(ApplicationId()) + "; PRAGMA user_version=1").c_str());
        schema.Exec(SCHEMA);
        auto insert = [&](const std::string& name, auto value) {
            Statement stmt(schema.Get(), "INSERT INTO main VALUES(?1,?2)");
            stmt.Bind(1, CDataStream(SER_DISK, CLIENT_VERSION, name));
            stmt.Bind(2, CDataStream(SER_DISK, CLIENT_VERSION, value));
            Require(stmt.Write());
        };
        insert("version", int32_t(CLIENT_VERSION));
        insert(marker, static_cast<uint8_t>(phase));
        Require(BackupFrom(schema, path), "Could not create SQLite wallet without overwriting an existing file");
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
        if (!isolated) {
            std::lock_guard guard(writeMutex);
            Require(!transaction || grouped);
            Statement stmt(writer.Get(), LOOKUP);
            return Lookup(stmt, key, result, limit);
        }
        auto& reader = readers[next.fetch_add(1, std::memory_order_relaxed) % readers.size()];
        std::lock_guard guard(reader.lock);
        return Lookup(*reader.lookup, key, result, limit);
    }

public:
    explicit Database(const std::string& file, const std::string& marker, Initialization phase, bool pool,
                      int walPages = 1000, int cacheMiB = 16, bool background = false)
        : path(file), isolated(pool)
    {
        Require((walPages == 1000 || walPages == 4096 || walPages == 16384) &&
                (cacheMiB == 4 || cacheMiB == 8 || cacheMiB == 16));
        Require(sqlite3_libversion_number() >= 3051003 && sqlite3_threadsafe(),
                "SQLite wallet requires a thread-safe SQLite library version 3.51.3 or later");
        struct stat st;
        if (lstat(path.c_str(), &st) != 0) {
            Require(errno == ENOENT, "Could not inspect the SQLite wallet file");
            Require(phase != RECOVERING, "Missing SQLite recovery copy");
            Create(marker, phase);
        }
        CheckFile(path);
        for (const auto* suffix : {"-wal", "-shm", "-journal"}) CheckFile(path + suffix, true);
        writer.Open(path, true);
        if (!isolated) {
            Require(writer.Scalar("PRAGMA locking_mode=EXCLUSIVE") == "exclusive",
                    "Could not enable exclusive SQLite wallet locking");
            // Acquire the lock before validation, including recovery of old WAL files.
            writer.Exec("BEGIN EXCLUSIVE; COMMIT");
        }
        Verify(writer);
        writer.Exec("PRAGMA synchronous=FULL; PRAGMA secure_delete=ON");
        Require(writer.Scalar("PRAGMA synchronous") == "2" && writer.Scalar("PRAGMA secure_delete") == "1");
        if (!isolated) {
            Require(writer.Scalar("PRAGMA journal_mode=TRUNCATE") == "truncate",
                    "Could not switch the SQLite wallet to a rollback journal");
            writer.Exec("PRAGMA journal_size_limit=0; BEGIN EXCLUSIVE; COMMIT");
            return;
        }
        Require(writer.Scalar("PRAGMA journal_mode=WAL") == "wal");
        Check(sqlite3_wal_autocheckpoint(writer.Get(), walPages));
        writer.Exec(("PRAGMA cache_size=-" + std::to_string(cacheMiB * 512)).c_str());
        for (auto& reader : readers) {
            reader.conn.Open(path, false);
            reader.conn.Exec(("PRAGMA cache_size=-" + std::to_string(cacheMiB * 64)).c_str());
            reader.lookup = std::make_unique<Statement>(reader.conn.Get(), LOOKUP);
        }
        if (background) worker = std::make_unique<CheckpointWorker>(path, writer.Get(), walPages, checkpoint);
    }

    // A group holds writeMutex throughout. Another thread can only observe
    // this flag after the owner has committed or rolled back.
    bool NeedsWriteGroup()
    {
        std::lock_guard guard(writeMutex);
        return !isolated && !grouped;
    }

    bool Isolated() const { return isolated; }

    // An incomplete key update leaves the keystore in memory ahead of the
    // file, and a failed block callback leaves the file behind the chain.
    // Refuse every later write so the file stays as it is.
    // Returns false while a transaction is still open on the calling thread:
    // the writer mutex is then held and an orderly shutdown would block.
    bool FailStop()
    {
        std::lock_guard guard(writeMutex);
        poisoned = true;
        return !transaction;
    }

    // Verify() and the caller already read the version and marker. Older
    // builds could also have written minversion and addresstype before
    // validating the mnemonic. Neither contains a key or derivation state.
    bool IsEmptyInitialization()
    {
        std::lock_guard guard(writeMutex);
        Statement count(writer.Get(), "SELECT count(*) FROM main WHERE key NOT IN (?1,?2)");
        count.Bind(1, CDataStream(SER_DISK, CLIENT_VERSION, std::string("minversion")));
        count.Bind(2, CDataStream(SER_DISK, CLIENT_VERSION, std::string("addresstype")));
        return count.Text() == "2";
    }

    class Cursor {
        std::unique_lock<std::recursive_mutex> guard;
        Connection reader;
        sqlite3* handle;
        std::unique_ptr<Statement> scan;
    public:
        explicit Cursor(Database& db)
        {
            if (db.isolated) {
                reader.Open(db.path, false);
                handle = reader.Get();
            } else {
                guard = std::unique_lock(db.writeMutex);
                Require(!db.transaction);
                handle = db.writer.Get();
            }
        }
        template<typename Visit>
        bool ForEachKeySize(const CDataStream& prefix, Visit visit)
        {
            Statement sizes(handle, "SELECT key,length(value) FROM main WHERE key>=?1 ORDER BY key");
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
                scan = std::make_unique<Statement>(handle, range ?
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
        if (!isolated) return true;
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
            return true;
        } catch (const std::exception&) {
            return false;
        }
    }

    // Never open the recovery source for writing or create it if missing.
    // Pin one verified snapshot for the copy, including committed WAL data.
    static void CopyForRecovery(const std::string& file, const std::string& dest, const std::string& marker)
    {
        CheckFile(file);
        for (const auto* suffix : {"-wal", "-shm", "-journal"}) CheckFile(file + suffix, true);
        Connection source;
        try {
            source.Open(file, false);
            source.Exec("BEGIN");
            Verify(source);
        } catch (const std::exception&) {
            // Applying the journal of an interrupted write would modify the source.
            Require(!source.Get() || sqlite3_extended_errcode(source.Get()) != SQLITE_READONLY_ROLLBACK,
                    "The SQLite recovery source has an unfinished journal. Open that wallet normally once "
                    "to apply it, then retry");
            throw;
        }
        Statement unfinished(source.Get(), LOOKUP);
        unfinished.Bind(1, CDataStream(SER_DISK, CLIENT_VERSION, marker));
        Require(!unfinished.Next(), "Cannot recover from an unfinished SQLite wallet. Use a completed backup");
        Require(BackupFrom(source, dest), "SQLite recovery needs a new, writable destination with no sidecars");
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
            Require(db.isolated && exclusion.owns_lock());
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

// A missing record and an unreadable record must remain distinguishable.
// Only callers with a safe reconstruction path may handle the latter.
struct UnreadableValue : std::runtime_error {
    UnreadableValue() : std::runtime_error("Unreadable SQLite wallet record. Restore a verified backup.") {}
};

// Explicit transactions are private to the batch. Wallet operations holding
// cs_wallet (or an unpublished wallet at startup) can group nested writes.
class Batch {
    Database& db;
    bool writable;
    std::unique_lock<std::recursive_mutex> tx;
    void Finish()
    {
        db.grouped = false;
        db.transaction = false;
        tx.unlock();
    }
    bool WriteBytes(const CDataStream& key, const CDataStream* value, bool overwrite)
    {
        std::lock_guard guard(db.writeMutex);
        // SQLite can roll back automatically on I/O errors. Do not silently
        // autocommit subsequent writes belonging to that transaction.
        Require(writable && db.Healthy() && (db.grouped || db.transaction == tx.owns_lock()) &&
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
    bool BeginGroup()
    {
        if (!TxnBegin()) return false;
        // The recursive writer mutex is held until commit or rollback. Only
        // this thread can reach WriteBytes through a nested CWalletDB.
        db.grouped = true;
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
        try {
            result >> value;
        } catch (const std::ios_base::failure&) {
            throw UnreadableValue();
        }
        return true;
    }
};
} // namespace walletdb::sqlite
#endif
