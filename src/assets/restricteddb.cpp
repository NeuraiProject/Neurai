// Copyright (c) 2019 The Neurai developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "restricteddb.h"
#include "validation.h"

#include <boost/thread.hpp>

#include <memory>

static const char DB_FLAG = 'D';
static const char VERIFIER_FLAG = 'V';
static const char ADDRESS_QULAIFIER_FLAG = 'T';
static const char QULAIFIER_ADDRESS_FLAG = 'Q';
static const char RESTRICTED_ADDRESS_FLAG = 'R';
static const char GLOBAL_RESTRICTION_FLAG = 'G';
static const char SELF_RESTRICTED_FLAG = 'S';  // DEPIN self-revocation
static const char DEPIN_TRANSFER_STATE_FLAG = 'P';  // DEPIN transfer state (own prefix, never collides with 'G')
static const char BEST_BLOCK_FLAG = 'H';
static const std::string BEST_BLOCK_KEY = "bestblock";



CRestrictedDB::CRestrictedDB(size_t nCacheSize, bool fMemory, bool fWipe) : CDBWrapper(GetDataDir() / "assets" / "restricted", nCacheSize, fMemory, fWipe) {
}

bool CRestrictedDB::WriteBestBlock(const uint256& hashBlock)
{
    return Write(std::make_pair(BEST_BLOCK_FLAG, BEST_BLOCK_KEY), hashBlock);
}

bool CRestrictedDB::ReadBestBlock(uint256& hashBlock)
{
    return Read(std::make_pair(BEST_BLOCK_FLAG, BEST_BLOCK_KEY), hashBlock);
}

// Restricted Verifier Strings
bool CRestrictedDB::WriteVerifier(const std::string& assetName, const std::string& verifier)
{
    return Write(std::make_pair(VERIFIER_FLAG, assetName), verifier);
}

bool CRestrictedDB::ReadVerifier(const std::string& assetName, std::string& verifier)
{
    return Read(std::make_pair(VERIFIER_FLAG, assetName), verifier);
}

bool CRestrictedDB::EraseVerifier(const std::string& assetName)
{
    return Erase(std::make_pair(VERIFIER_FLAG, assetName));
}

// Address Tags
bool CRestrictedDB::WriteAddressQualifier(const std::string &address, const std::string &tag)
{
    int8_t i = 1;
    return Write(std::make_pair(ADDRESS_QULAIFIER_FLAG, std::make_pair(address, tag)), i);
}

bool CRestrictedDB::ReadAddressQualifier(const std::string &address, const std::string &tag)
{
    int8_t i;
    return Read(std::make_pair(ADDRESS_QULAIFIER_FLAG, std::make_pair(address, tag)), i);
}

bool CRestrictedDB::EraseAddressQualifier(const std::string &address, const std::string &tag)
{
    return Erase(std::make_pair(ADDRESS_QULAIFIER_FLAG, std::make_pair(address, tag)));
}

// Address Tags
bool CRestrictedDB::WriteQualifierAddress(const std::string &address, const std::string &tag)
{
    int8_t i = 1;
    return Write(std::make_pair(QULAIFIER_ADDRESS_FLAG, std::make_pair(tag, address)), i);
}

bool CRestrictedDB::ReadQualifierAddress(const std::string &address, const std::string &tag)
{
    int8_t i;
    return Read(std::make_pair(QULAIFIER_ADDRESS_FLAG, std::make_pair(tag, address)), i);
}

bool CRestrictedDB::EraseQualifierAddress(const std::string &address, const std::string &tag)
{
    return Erase(std::make_pair(QULAIFIER_ADDRESS_FLAG, std::make_pair(tag, address)));
}


// Address Restriction
bool CRestrictedDB::WriteRestrictedAddress(const std::string& address, const std::string& assetName)
{
    int8_t i = 1;
    return Write(std::make_pair(RESTRICTED_ADDRESS_FLAG, std::make_pair(address, assetName)), i);
}

bool CRestrictedDB::ReadRestrictedAddress(const std::string& address, const std::string& assetName)
{
    int8_t i;
    return Read(std::make_pair(RESTRICTED_ADDRESS_FLAG, std::make_pair(address, assetName)), i);
}

bool CRestrictedDB::EraseRestrictedAddress(const std::string& address, const std::string& assetName)
{
    return Erase(std::make_pair(RESTRICTED_ADDRESS_FLAG, std::make_pair(address, assetName)));
}

// Global Restriction
bool CRestrictedDB::WriteGlobalRestriction(const std::string& assetName)
{
    int8_t i = 1;
    return Write(std::make_pair(GLOBAL_RESTRICTION_FLAG, assetName), i);
}

bool CRestrictedDB::ReadGlobalRestriction(const std::string& assetName)
{
    int8_t i;
    return Read(std::make_pair(GLOBAL_RESTRICTION_FLAG, assetName), i);
}

bool CRestrictedDB::EraseGlobalRestriction(const std::string& assetName)
{
    return Erase(std::make_pair(GLOBAL_RESTRICTION_FLAG, assetName));
}

// DEPIN transfer state
bool CRestrictedDB::WriteDepinTransferState(const std::string& assetName, int8_t state)
{
    return Write(std::make_pair(DEPIN_TRANSFER_STATE_FLAG, assetName), state);
}

bool CRestrictedDB::ReadDepinTransferState(const std::string& assetName, int8_t& state)
{
    return Read(std::make_pair(DEPIN_TRANSFER_STATE_FLAG, assetName), state);
}

bool CRestrictedDB::EraseDepinTransferState(const std::string& assetName)
{
    return Erase(std::make_pair(DEPIN_TRANSFER_STATE_FLAG, assetName));
}

bool CRestrictedDB::WriteFlag(const std::string &name, bool fValue)
{
    return Write(std::make_pair(DB_FLAG, name), fValue ? '1' : '0');
}

bool CRestrictedDB::ReadFlag(const std::string &name, bool &fValue)
{
    char ch;
    if (!Read(std::make_pair(DB_FLAG, name), ch))
        return false;
    fValue = ch == '1';
    return true;
}

bool CRestrictedDB::GetQualifierAddresses(std::string& qualifier, std::vector<std::string>& addresses)
{
    // Flush and open the iterator under one cs_main: no full flush can be
    // halfway through writing these rows, and the iterator reads a fixed
    // snapshot from then on, so the scan below needs no lock.
    std::unique_ptr<CDBIterator> pcursor;
    {
        LOCK(cs_main);
        FlushStateForDatabaseReads();
        pcursor.reset(NewIterator());
    }

    pcursor->Seek(std::make_pair(QULAIFIER_ADDRESS_FLAG, std::make_pair(qualifier, std::string())));

    // Load all qualifiers related to that given address
    while (pcursor->Valid()) {
        boost::this_thread::interruption_point();
        std::pair<char, std::pair<std::string, std::string> > key;
        if (pcursor->GetKey(key) && key.first == QULAIFIER_ADDRESS_FLAG && key.second.first == qualifier) {
            addresses.emplace_back(key.second.second);
            pcursor->Next();
        } else {
            break;
        }
    }

    return true;
}

bool CRestrictedDB::HasMatchingChild(CDBIterator& cursor, const std::string& address,
                                      const std::string& root, const std::function<bool(const std::string&)>& matches)
{
    // Strings are length-prefixed. Children of a root need not be consecutive.
    const std::string prefix = root + "/";
    cursor.Seek(std::make_pair(ADDRESS_QULAIFIER_FLAG, std::make_pair(address, std::string())));
    bool found = false;
    while (cursor.Valid()) {
        boost::this_thread::interruption_point();
        std::pair<char, std::string> group;
        char table;
        if (!cursor.GetKey(table))
            throw dbwrapper_error("Cannot decode qualifier table");
        if (table != ADDRESS_QULAIFIER_FLAG)
            break;
        if (!cursor.GetKey(group))
            throw dbwrapper_error("Cannot decode qualifier address");
        if (group.second != address)
            break;
        std::pair<char, std::pair<std::string, std::string>> key;
        if (!cursor.GetKey(key))
            throw dbwrapper_error("Cannot decode address qualifier");
        const auto& tag = key.second.second;
        if (tag.compare(0, prefix.size(), prefix) == 0 && matches(tag)) {
            found = true;
            break;
        }
        cursor.Next();
    }
    cursor.CheckStatus();
    return found;
}

bool CRestrictedDB::GetAddressQualifiers(std::string& address, std::vector<std::string>& qualifiers)
{
    // Flush and open the iterator under one cs_main: no full flush can be
    // halfway through writing these rows, and the iterator reads a fixed
    // snapshot from then on, so the scan below needs no lock.
    std::unique_ptr<CDBIterator> pcursor;
    {
        LOCK(cs_main);
        FlushStateForDatabaseReads();
        pcursor.reset(NewIterator());
    }

    pcursor->Seek(std::make_pair(ADDRESS_QULAIFIER_FLAG, std::make_pair(address, std::string())));

    // Load all qualifiers related to that given address
    while (pcursor->Valid()) {
        boost::this_thread::interruption_point();
        std::pair<char, std::pair<std::string, std::string> > key;
        if (pcursor->GetKey(key) && key.first == ADDRESS_QULAIFIER_FLAG && key.second.first == address) {
            qualifiers.emplace_back(key.second.second);
            pcursor->Next();
        } else {
            break;
        }
    }

    return true;
}

bool CRestrictedDB::GetAddressRestrictions(std::string& address, std::vector<std::string>& restrictions)
{
    // Flush and open the iterator under one cs_main: no full flush can be
    // halfway through writing these rows, and the iterator reads a fixed
    // snapshot from then on, so the scan below needs no lock.
    std::unique_ptr<CDBIterator> pcursor;
    {
        LOCK(cs_main);
        FlushStateForDatabaseReads();
        pcursor.reset(NewIterator());
    }

    pcursor->Seek(std::make_pair(RESTRICTED_ADDRESS_FLAG, std::make_pair(address, std::string())));

    // Load all restrictions related to the given address
    while (pcursor->Valid()) {
        boost::this_thread::interruption_point();
        std::pair<char, std::pair<std::string, std::string> > key;
        if (pcursor->GetKey(key) && key.first == RESTRICTED_ADDRESS_FLAG && key.second.first == address) {
            restrictions.emplace_back(key.second.second);
            pcursor->Next();
        } else {
            break;
        }
    }

    return true;
}

bool CRestrictedDB::GetGlobalRestrictions(std::vector<std::string>& restrictions)
{
    // Flush and open the iterator under one cs_main: no full flush can be
    // halfway through writing these rows, and the iterator reads a fixed
    // snapshot from then on, so the scan below needs no lock.
    std::unique_ptr<CDBIterator> pcursor;
    {
        LOCK(cs_main);
        FlushStateForDatabaseReads();
        pcursor.reset(NewIterator());
    }

    pcursor->Seek(std::make_pair(GLOBAL_RESTRICTION_FLAG, std::string()));

    // Load all restrictions related to the given address
    while (pcursor->Valid()) {
        boost::this_thread::interruption_point();
        std::pair<char, std::string> key;
        if (pcursor->GetKey(key) && key.first == GLOBAL_RESTRICTION_FLAG) {
            restrictions.emplace_back(key.second);
            pcursor->Next();
        } else {
            break;
        }
    }

    return true;
}

namespace {

// Collect the second half of every (flag, (address, assetName)) key that belongs
// to `address`. One ranged seek; the iterator is reusable across flags because
// Seek() repositions it.
void SeekAddressFlag(CDBIterator& cursor, char flag, const std::string& address,
                     std::set<std::string>& out)
{
    cursor.Seek(std::make_pair(flag, std::make_pair(address, std::string())));

    while (cursor.Valid()) {
        boost::this_thread::interruption_point();
        std::pair<char, std::pair<std::string, std::string> > key;
        if (cursor.GetKey(key) && key.first == flag && key.second.first == address) {
            out.insert(key.second.second);
            cursor.Next();
        } else {
            break;
        }
    }
}

} // namespace

// See restricteddb.h for the contract. Two points bear repeating here: there is
// no flush on purpose (GetAddressRestrictions above has one, and
// copying its body would reintroduce a global flush per address), and the two
// flags are separate ranges -- the flag is the first component of the key, so
// 'R' and 'S' are never contiguous with one another.
bool CRestrictedDB::GetAddressDepinRestrictions(const std::string& address,
                                                std::set<std::string>& ownerFrozen,
                                                std::set<std::string>& selfRevoked)
{
    ownerFrozen.clear();
    selfRevoked.clear();

    std::unique_ptr<CDBIterator> pcursor(NewIterator());

    SeekAddressFlag(*pcursor, RESTRICTED_ADDRESS_FLAG, address, ownerFrozen);
    SeekAddressFlag(*pcursor, SELF_RESTRICTED_FLAG, address, selfRevoked);

    return true;
}

// Self-Restriction (DEPIN self-revocation)
bool CRestrictedDB::WriteSelfRestriction(const std::string& address, const std::string& assetName)
{
    int8_t i = 1;
    return Write(std::make_pair(SELF_RESTRICTED_FLAG, std::make_pair(address, assetName)), i);
}

bool CRestrictedDB::ReadSelfRestriction(const std::string& address, const std::string& assetName)
{
    int8_t i;
    return Read(std::make_pair(SELF_RESTRICTED_FLAG, std::make_pair(address, assetName)), i);
}

bool CRestrictedDB::EraseSelfRestriction(const std::string& address, const std::string& assetName)
{
    return Erase(std::make_pair(SELF_RESTRICTED_FLAG, std::make_pair(address, assetName)));
}