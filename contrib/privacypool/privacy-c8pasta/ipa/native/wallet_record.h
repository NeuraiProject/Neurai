// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
// Only used by the experimental C8P1 wallet on isolated testnet.
#ifndef NEURAI_C8C_WALLET_RECORD_H
#define NEURAI_C8C_WALLET_RECORD_H

#include <wallet/wallet.h>
#include <cstdlib>
#include <cstring>
#include <memory>

namespace c8c {
// A borrowed record is valid only until ReadView returns. Read using the
// wallet's ordinary serializers, checking every requested byte range first.
class WalletRecordView {
    const char* data;
    size_t left;
public:
    WalletRecordView(const void* ptr, size_t size) : data(static_cast<const char*>(ptr)), left(size) {}
    int GetType() const { return SER_DISK; }
    int GetVersion() const { return CLIENT_VERSION; }
    void read(char* out, size_t size)
    {
        if (size > left) throw std::ios_base::failure("End of wallet record");
        if (size == 0) return;
        std::memcpy(out, data, size);
        data += size;
        left -= size;
    }
    template <typename T> WalletRecordView& operator>>(T& object)
    {
        ::Unserialize(*this, object);
        return *this;
    }
};

// Allow Berkeley DB to fill the deserializer's own buffer. CDataStream uses
// the zero-after-free allocator, including on errors and short-buffer retries.
class WalletRecordReader final : public CDB {
public:
    static constexpr unsigned CAPACITY = 4608;

    explicit WalletRecordReader(CWalletDBWrapper& db) : CDB(db, "r", false) {}

    bool ReadView(const std::pair<std::string, uint256>& key, CWalletTx& row)
    {
        if (!pdb) return false;
        CDataStream encoded(SER_DISK, CLIENT_VERSION);
        encoded.reserve(35);
        encoded << key;
        Dbt dbKey(encoded.data(), encoded.size());
        Dbt value;
        value.set_flags(DB_DBT_MALLOC);
        const int ret = pdb->get(activeTxn, &dbKey, &value, 0);
        const auto clean = [size = value.get_size()](void* data) {
            memory_cleanse(data, size);
            std::free(data);
        };
        std::unique_ptr<void, decltype(clean)> owned(value.get_data(), clean);
        if (ret != 0 || !owned) return false;
        try {
            WalletRecordView stream(owned.get(), value.get_size());
            stream >> row;
        } catch (const std::exception&) {
            return false;
        }
        return true;
    }

    bool ReadBuffered(const std::pair<std::string, uint256>& key, CWalletTx& row, bool& fallback)
    {
        fallback = false;
        if (!pdb) return false;
        CDataStream encoded(SER_DISK, CLIENT_VERSION);
        encoded.reserve(35);
        encoded << key;
        Dbt dbKey(encoded.data(), encoded.size());
        CDataStream record(SER_DISK, CLIENT_VERSION);
        record.resize(CAPACITY);
        Dbt value;
        value.set_flags(DB_DBT_USERMEM);
        value.set_data(record.data());
        value.set_ulen(CAPACITY);

        // CDBEnv uses DB_CXX_NO_EXCEPTIONS. Only a short buffer permits
        // another read. Larger metadata must still be decoded in full.
        const int ret = pdb->get(activeTxn, &dbKey, &value, 0);
        if (ret == DB_BUFFER_SMALL) {
            fallback = true;
            return Read(key, row);
        }
        if (ret != 0 || value.get_size() > CAPACITY) return false;

        // Shrink before reading. Unwritten buffer space must never complete
        // a truncated wallet record. Use the same decoder as CDB::Read.
        record.resize(value.get_size());
        try {
            record >> row;
        } catch (const std::exception&) {
            return false;
        }
        return true;
    }
};
} // namespace c8c
#endif
