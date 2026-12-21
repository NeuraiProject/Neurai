// Copyright (c) 2019-2022 The Ravencoin developers
// Copyright (c) 2023 The Neurai developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <util.h>
#include <consensus/params.h>
#include <script/ismine.h>
#include <tinyformat.h>
#include "assetdb.h"
#include "assets.h"
#include "validation.h"

#include <boost/thread.hpp>

#include <algorithm>
#include <limits>
#include <memory>

static const char ASSET_FLAG = 'A';
static const char ASSET_ADDRESS_QUANTITY_FLAG = 'B';
static const char ADDRESS_ASSET_QUANTITY_FLAG = 'C';
static const char MY_ASSET_FLAG = 'M';
static const char BLOCK_ASSET_UNDO_DATA = 'U';
static const char BLOCK_QUALIFIER_UNDO_DATA = 'J';
static const char BLOCK_DEPIN_RESTRICTION_UNDO_DATA = 'D';
static const char MEMPOOL_REISSUED_TX = 'Z';
static const char BEST_BLOCK_FLAG = 'H';
static const std::string BEST_BLOCK_KEY = "bestblock";

static size_t MAX_DATABASE_RESULTS = 50000;

CAssetsDB::CAssetsDB(size_t nCacheSize, bool fMemory, bool fWipe) : CDBWrapper(GetDataDir() / "assets", nCacheSize, fMemory, fWipe) {
}

bool CAssetsDB::WriteAssetData(const CNewAsset &asset, const int nHeight, const uint256& blockHash)
{
    CDatabasedAssetData data(asset, nHeight, blockHash);
    return Write(std::make_pair(ASSET_FLAG, asset.strName), data);
}

bool CAssetsDB::WriteAssetAddressQuantity(const std::string &assetName, const std::string &address, const CAmount &quantity)
{
    return Write(std::make_pair(ASSET_ADDRESS_QUANTITY_FLAG, std::make_pair(assetName, address)), quantity);
}

bool CAssetsDB::WriteAddressAssetQuantity(const std::string &address, const std::string &assetName, const CAmount& quantity) {
    return Write(std::make_pair(ADDRESS_ASSET_QUANTITY_FLAG, std::make_pair(address, assetName)), quantity);
}

bool CAssetsDB::ReadAssetData(const std::string& strName, CNewAsset& asset, int& nHeight, uint256& blockHash)
{

    CDatabasedAssetData data;
    bool ret =  Read(std::make_pair(ASSET_FLAG, strName), data);

    if (ret) {
        asset = data.asset;
        nHeight = data.nHeight;
        blockHash = data.blockHash;
    }

    return ret;
}

bool CAssetsDB::ReadAssetAddressQuantity(const std::string& assetName, const std::string& address, CAmount& quantity)
{
    return Read(std::make_pair(ASSET_ADDRESS_QUANTITY_FLAG, std::make_pair(assetName, address)), quantity);
}

bool CAssetsDB::ReadAddressAssetQuantity(const std::string &address, const std::string &assetName, CAmount& quantity) {
    return Read(std::make_pair(ADDRESS_ASSET_QUANTITY_FLAG, std::make_pair(address, assetName)), quantity);
}

bool CAssetsDB::ReadAddressAssets(const std::string& address, size_t& remainingRows,
                                 std::vector<std::pair<std::string, CAmount>>& rows, bool& limited)
{
    AssertLockHeld(cs_main);
    rows.clear();
    limited = false;
    std::unique_ptr<CDBIterator> cursor(NewIterator());
    cursor->Seek(std::make_pair(ADDRESS_ASSET_QUANTITY_FLAG, std::make_pair(address, std::string())));
    while (cursor->Valid()) {
        std::pair<char, std::pair<std::string, std::string>> key;
        if (!cursor->GetKey(key)) return false;
        if (key.first != ADDRESS_ASSET_QUANTITY_FLAG || key.second.first != address) break;
        if (!remainingRows) { limited = true; break; }
        CAmount amount;
        if (!cursor->GetValue(amount)) return false;
        --remainingRows;
        rows.emplace_back(key.second.second, amount);
        cursor->Next();
    }
    return true;
}

bool CAssetsDB::EraseAssetData(const std::string& assetName)
{
    return Erase(std::make_pair(ASSET_FLAG, assetName));
}

bool CAssetsDB::EraseMyAssetData(const std::string& assetName)
{
    return Erase(std::make_pair(MY_ASSET_FLAG, assetName));
}

bool CAssetsDB::EraseAssetAddressQuantity(const std::string &assetName, const std::string &address) {
    return Erase(std::make_pair(ASSET_ADDRESS_QUANTITY_FLAG, std::make_pair(assetName, address)));
}

bool CAssetsDB::EraseAddressAssetQuantity(const std::string &address, const std::string &assetName) {
    return Erase(std::make_pair(ADDRESS_ASSET_QUANTITY_FLAG, std::make_pair(address, assetName)));
}

bool EraseAddressAssetQuantity(const std::string &address, const std::string &assetName);

bool CAssetsDB::WriteBlockUndoAssetData(const uint256& blockhash, const std::vector<std::pair<std::string, CBlockAssetUndo> >& assetUndoData)
{
    return Write(std::make_pair(BLOCK_ASSET_UNDO_DATA, blockhash), assetUndoData);
}

bool CAssetsDB::ReadBlockUndoAssetData(const uint256 &blockhash, std::vector<std::pair<std::string, CBlockAssetUndo> > &assetUndoData)
{
    // If it exists, return the read value.
    if (Exists(std::make_pair(BLOCK_ASSET_UNDO_DATA, blockhash)))
           return Read(std::make_pair(BLOCK_ASSET_UNDO_DATA, blockhash), assetUndoData);

    // If it doesn't exist, we just return true because we don't want to fail just because it didn't exist in the db
    return true;
}

bool CAssetsDB::WriteQualifierUndo(const uint256& hash, const QualifierUndo& undo)
{
    return Write(std::make_pair(BLOCK_QUALIFIER_UNDO_DATA, hash), undo);
}

bool CAssetsDB::ReadQualifierUndo(const uint256& hash, const std::set<QualifierPair>& expected,
                                  QualifierUndo& undo, bool& found) const
{
    const auto key = std::make_pair(BLOCK_QUALIFIER_UNDO_DATA, hash);
    undo.clear();
    found = Exists(key);
    if (!found)
        return true;
    QualifierUndo rows;
    if (!Read(key, rows, /*exact=*/true) || rows.size() != expected.size())
        return false;
    auto pair = expected.begin();
    for (const auto& row : rows) {
        if (row.first != *pair++ || row.second > 1)
            return false;
    }
    undo.swap(rows);
    return true;
}

bool CAssetsDB::WriteBlockUndoDepinRestrictions(const uint256& blockhash, const std::vector<CDepinRestrictionUndo>& depinUndoData)
{
    return Write(std::make_pair(BLOCK_DEPIN_RESTRICTION_UNDO_DATA, blockhash), depinUndoData);
}

bool CAssetsDB::ReadBlockUndoDepinRestrictions(const uint256& blockhash, std::vector<CDepinRestrictionUndo>& depinUndoData)
{
    // Unlike the asset undo data, a missing record is an error for the caller:
    // the block's restriction changes cannot be undone without it.
    return Read(std::make_pair(BLOCK_DEPIN_RESTRICTION_UNDO_DATA, blockhash), depinUndoData);
}

bool CAssetsDB::WriteBestBlock(const uint256& hashBlock)
{
    return Write(std::make_pair(BEST_BLOCK_FLAG, BEST_BLOCK_KEY), hashBlock);
}

bool CAssetsDB::ReadBestBlock(uint256& hashBlock)
{
    return Read(std::make_pair(BEST_BLOCK_FLAG, BEST_BLOCK_KEY), hashBlock);
}

bool CAssetsDB::ResetReissuedMempoolState()
{
    // The pending reissues are a view of the mempool. Mempool admission
    // rebuilds them as the mempool loads; a copy read back from disk would
    // describe a mempool that may not be the one loaded. Earlier versions
    // stored that copy: drop it so nothing reads it again.
    mapReissuedAssets.clear();
    mapReissuedTx.clear();
    if (!Exists(MEMPOOL_REISSUED_TX))
        return true;
    return Erase(MEMPOOL_REISSUED_TX);
}

bool CAssetsDB::LoadAssets()
{
    std::unique_ptr<CDBIterator> pcursor(NewIterator());

    pcursor->Seek(std::make_pair(ASSET_FLAG, std::string()));

    // Load assets
    while (pcursor->Valid()) {
        boost::this_thread::interruption_point();
        std::pair<char, std::string> key;
        if (pcursor->GetKey(key) && key.first == ASSET_FLAG) {
            CDatabasedAssetData data;
            if (pcursor->GetValue(data)) {
                passetsCache->Put(data.asset.strName, data);
                pcursor->Next();

                // Loaded enough from database to have in memory.
                // No need to load everything if it is just going to be removed from the cache
                if (passetsCache->Size() == (passetsCache->MaxSize() / 2))
                    break;
            } else {
                return error("%s: failed to read asset", __func__);
            }
        } else {
            break;
        }
    }


    if (fAssetIndex) {
        std::unique_ptr<CDBIterator> pcursor3(NewIterator());
        pcursor3->Seek(std::make_pair(ASSET_ADDRESS_QUANTITY_FLAG, std::make_pair(std::string(), std::string())));

        // Load mapAssetAddressAmount
        while (pcursor3->Valid()) {
            boost::this_thread::interruption_point();
            std::pair<char, std::pair<std::string, std::string> > key; // <Asset Name, Address> -> Quantity
            if (pcursor3->GetKey(key) && key.first == ASSET_ADDRESS_QUANTITY_FLAG) {
                CAmount value;
                if (pcursor3->GetValue(value)) {
                    passets->mapAssetsAddressAmount.insert(
                            std::make_pair(std::make_pair(key.second.first, key.second.second), value));
                    if (passets->mapAssetsAddressAmount.size() > MAX_CACHE_ASSETS_SIZE)
                        break;
                    pcursor3->Next();
                } else {
                    return error("%s: failed to read my address quantity from database", __func__);
                }
            } else {
                break;
            }
        }
    }

    return true;
}

bool CAssetsDB::AssetDir(std::vector<CDatabasedAssetData>& assets, const std::string filter, const size_t count, const long start, bool flush)
{
    if (!flush) AssertLockHeld(cs_main);
    // Flush and open the iterator under one cs_main: no full flush can be
    // halfway through writing these rows, and the iterator reads a fixed
    // snapshot from then on, so the scan below needs no lock.
    std::unique_ptr<CDBIterator> pcursor;
    {
        LOCK(cs_main);
        if (flush) FlushStateForDatabaseReads();
        pcursor.reset(NewIterator());
    }
    pcursor->Seek(std::make_pair(ASSET_FLAG, std::string()));

    auto prefix = filter;
    bool wildcard = !prefix.empty() && prefix.back() == '*';
    if (wildcard)
        prefix.pop_back();

    size_t skip = 0;
    if (start >= 0) {
        skip = start;
    }
    else {
        // compute table size for backwards offset
        long table_size = 0;
        while (pcursor->Valid()) {
            boost::this_thread::interruption_point();

            std::pair<char, std::string> key;
            if (pcursor->GetKey(key) && key.first == ASSET_FLAG) {
                if (prefix == "" ||
                    (wildcard && key.second.find(prefix) == 0) ||
                    (!wildcard && key.second == prefix)) {
                    table_size += 1;
                }
            } else {
                // Past the last asset row: stop, as the load loop below does.
                break;
            }
            pcursor->Next();
        }
        skip = std::max<long>(table_size + start, 0);
        // Back to the first asset row. SeekToFirst() landed on the first key of
        // the whole database, so a negative start always returned nothing.
        pcursor->Seek(std::make_pair(ASSET_FLAG, std::string()));
    }


    size_t loaded = 0;
    size_t offset = 0;

    // Load assets
    while (pcursor->Valid() && loaded < count) {
        boost::this_thread::interruption_point();

        std::pair<char, std::string> key;
        if (pcursor->GetKey(key) && key.first == ASSET_FLAG) {
            if (prefix == "" ||
                    (wildcard && key.second.find(prefix) == 0) ||
                    (!wildcard && key.second == prefix)) {
                if (offset < skip) {
                    offset += 1;
                }
                else {
                    CDatabasedAssetData data;
                    if (pcursor->GetValue(data)) {
                        assets.push_back(data);
                        loaded += 1;
                    } else {
                        return error("%s: failed to read asset", __func__);
                    }
                }
            }
            pcursor->Next();
        } else {
            break;
        }
    }

    return true;
}

// A reorganization under 1.0.7 could leave zero balances in both directions.
// Exclude them before counting or paging so a retained index and a replay
// return the same holders and balances without rewriting historical rows.
static bool ReadBalanceDirectory(CAssetsDB& db, char direction, const std::string& name,
                                 std::vector<std::pair<std::string, CAmount>>& rows,
                                 int& totalEntries, bool getTotal, size_t count, long start)
{
    // Both passes for a negative offset must see the same flushed snapshot.
    std::unique_ptr<CDBIterator> cursor;
    {
        LOCK(cs_main);
        FlushStateForDatabaseReads();
        cursor.reset(db.NewIterator());
    }

    const auto first = std::make_pair(direction, std::make_pair(name, std::string()));
    int64_t matches = 0;
    size_t skip = start > 0 ? start : 0;
    const auto scan = [&](bool countOnly) {
        size_t loaded = 0;
        cursor->Seek(first);
        while (cursor->Valid() && (countOnly || loaded < std::min(count, MAX_DATABASE_RESULTS))) {
            boost::this_thread::interruption_point();
            std::pair<char, std::pair<std::string, std::string>> key;
            if (!cursor->GetKey(key) || key.first != direction || key.second.first != name) break;
            CAmount amount;
            if (!cursor->GetValue(amount)) return error("%s: failed to read asset balance", __func__);
            if (amount != 0) {
                if (countOnly) {
                    ++matches;
                } else if (skip) {
                    --skip;
                } else {
                    rows.emplace_back(key.second.second, amount);
                    ++loaded;
                }
            }
            cursor->Next();
        }
        cursor->CheckStatus();
        return true;
    };

    if (getTotal || start < 0) {
        if (!scan(true)) return false;
        if (getTotal) {
            if (matches > std::numeric_limits<int>::max()) return error("%s: too many balances", __func__);
            totalEntries = static_cast<int>(matches);
            return true;
        }
        skip = std::max<int64_t>(0, matches + start);
    }
    return scan(false);
}

bool CAssetsDB::AddressDir(std::vector<std::pair<std::string, CAmount>>& rows, int& totalEntries,
                           const bool& getTotal, const std::string& address, size_t count, long start)
{
    return ReadBalanceDirectory(*this, ADDRESS_ASSET_QUANTITY_FLAG, address, rows, totalEntries, getTotal, count, start);
}

bool CAssetsDB::AssetAddressDir(std::vector<std::pair<std::string, CAmount>>& rows, int& totalEntries,
                                const bool& getTotal, const std::string& assetName, size_t count, long start)
{
    return ReadBalanceDirectory(*this, ASSET_ADDRESS_QUANTITY_FLAG, assetName, rows, totalEntries, getTotal, count, start);
}

// Holders of several assets in one pass. See assetdb.h for the contract; the
// two things worth repeating at the implementation site are that this function
// must never flush (that is the whole reason it exists rather
// than N calls to AssetAddressDir above), and that names are matched by exact
// equality rather than by prefix.
bool CAssetsDB::AssetAddressDirMulti(const std::vector<std::string>& assetNames,
                                     std::map<std::string, std::vector<std::pair<std::string, CAmount> > >& out,
                                     size_t maxRowsTotal,
                                     bool& hitRowLimit)
{
    out.clear();
    hitRowLimit = false;

    size_t rowsAccepted = 0;

    for (const std::string& assetName : assetNames) {
        // A repeated name would otherwise append its rows twice; ancestor
        // chains are unique, but the guard keeps the contract simple.
        if (out.count(assetName))
            continue;

        std::vector<std::pair<std::string, CAmount> >& rows = out[assetName];

        std::unique_ptr<CDBIterator> pcursor(NewIterator());
        pcursor->Seek(std::make_pair(ASSET_ADDRESS_QUANTITY_FLAG, std::make_pair(assetName, std::string())));

        while (pcursor->Valid()) {
            boost::this_thread::interruption_point();

            std::pair<char, std::pair<std::string, std::string> > key;
            if (!pcursor->GetKey(key) || key.first != ASSET_ADDRESS_QUANTITY_FLAG ||
                key.second.first != assetName) {
                break;
            }

            // This row is one past the budget: the working set can no longer be
            // collected in full, so report it instead of silently cutting.
            if (rowsAccepted == maxRowsTotal) {
                hitRowLimit = true;
                break;
            }

            CAmount amount;
            if (!pcursor->GetValue(amount)) {
                return error("%s: failed to read Asset Address Quantity for %s", __func__, assetName);
            }

            rows.emplace_back(key.second.second, amount);
            rowsAccepted += 1;
            pcursor->Next();
        }

        std::sort(rows.begin(), rows.end());

        if (hitRowLimit)
            break;
    }

    return true;
}
