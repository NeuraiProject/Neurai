// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
// Bind a block index to one chain, activation height and verifier.
#ifndef NEURAI_SELDON_INDEX_RECOVERY_H
#define NEURAI_SELDON_INDEX_RECOVERY_H
#include "index.h"

namespace seldon {
void RetryPending();
bool FlushImportedBlocks(const CChainParams& params);

// A disconnected branch still owns its immutable records. Inspect both
// key ranges, even when the active tip is below activation or unavailable.
inline bool HasPoolRecords(CBlockTreeDB& db)
{
    std::unique_ptr<CDBIterator> it(db.NewIterator());
    for (unsigned char prefix : {CHECKPOINT, static_cast<unsigned char>(0xe1)}) {
        it->Seek(prefix);
        it->CheckStatus();
        unsigned char domain;
        if (it->Valid() && (!it->GetKey(domain) || domain == CHECKPOINT ||
                            (domain >= 0xe1 && domain <= 0xe3)))
            return true;
    }
    return false;
}

// Older builds wrote CONFIG during -reindex, even before activation. Only
// discard such a binding after checking the genesis and both record ranges.
inline std::string CheckStoredProfile(CBlockTreeDB& db, bool clearUnused)
{
    const auto& cfg = Settings();
    if (!cfg.valid() || neurai_seldon_profile(
            reinterpret_cast<const unsigned char*>(cfg.Keys().data()), cfg.Keys().size()) != 1)
        return "Configuration does not match the Seldon v1 " SELDON_NETWORK_LABEL " profile";

    const bool bound = db.Exists(CONFIG);
    Exact<uint256> stored;
    if (bound && !db.Read(CONFIG, stored))
        return "Cannot read the Seldon v1 index configuration. Check storage and restore a verified backup.";
    if (HasPoolRecords(db)) {
        if (!bound)
            return "Seldon v1 records have no index configuration. Restore a verified backup.";
        if (!Configured() || stored.value != Fingerprint())
            return "Seldon v1 records already exist. Use the original activation height and verifier "
                   "or a separate data directory. Reindexing cannot change this binding.";
    } else if (bound && clearUnused) {
        if (!db.Erase(CONFIG, true))
            return "Could not clear the unused Seldon v1 index configuration. Check storage.";
        LogPrintf("Seldon v1 cleared an unused pre-activation index binding\n");
    }
    return {};
}

// Check the old binding before either rebuild can reset the block index,
// coins or derived asset databases. A retry already has the index open.
inline std::string CheckBeforeRebuild(size_t cache, size_t maxFileSize) try
{
    if (pblocktree) return CheckStoredProfile(*pblocktree, false);
    CBlockTreeDB previous(cache, false, false, maxFileSize);
    return CheckStoredProfile(previous, false);
} catch (const dbwrapper_error& e) {
    return strprintf("Seldon v1 storage error before rebuild: %s", e.what());
}

inline std::string CheckImportProfile() try
{
    // Update::Publish binds the first checkpoint and CONFIG atomically.
    return CheckStoredProfile(*pblocktree, true);
} catch (const dbwrapper_error& e) {
    return strprintf("Seldon v1 storage error checking configuration: %s", e.what());
}
} // namespace seldon
#endif
