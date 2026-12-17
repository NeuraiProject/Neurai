// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
// Only linked in the opt-in isolated Positronic build.
#ifndef NEURAI_SELDON_INDEX_RECOVERY_H
#define NEURAI_SELDON_INDEX_RECOVERY_H
#include "index.h"

namespace seldon {
void RetryPending();
bool FlushImportedBlocks(const CChainParams& params);

// An empty or rebuilt chainstate can skip the normal tip check.
inline bool CheckStoredProfile(CBlockTreeDB& db)
{
    if (!LabNetwork()) return true;
    // Reject a wrong fingerprint even on the first start, before a fresh
    // import can write a configuration or reset any existing database.
    const auto& cfg = Settings();
    if (!cfg.valid() || neurai_seldon_profile(
            reinterpret_cast<const unsigned char*>(cfg.Keys().data()), cfg.Keys().size()) != 1)
        return error("Configuration does not match the Seldon v1 " SELDON_NETWORK_LABEL " profile");
    if (!ConfigMatches(db)) return error("Seldon v1 configuration does not match the indexed chain");
    if (db.Exists(CONFIG)) return true;

    std::unique_ptr<CDBIterator> it(db.NewIterator());
    for (unsigned char prefix : {CHECKPOINT, static_cast<unsigned char>(0xe1)}) {
        it->Seek(prefix);
        unsigned char domain;
        if (it->Valid() && (!it->GetKey(domain) || domain == CHECKPOINT ||
                            (domain >= 0xe1 && domain <= 0xe3)))
            return error("Seldon v1 missing index configuration");
        it->CheckStatus();
    }
    return true;
}

// Check the old binding before either rebuild can reset the block index,
// coins or derived asset databases. A retry already has the index open.
inline bool CheckBeforeRebuild(size_t cache, size_t maxFileSize) try
{
    if (!LabNetwork()) return true;
    if (pblocktree) return CheckStoredProfile(*pblocktree);
    CBlockTreeDB previous(cache, false, false, maxFileSize);
    return CheckStoredProfile(previous);
} catch (const dbwrapper_error& e) {
    return error("Seldon v1 storage error before rebuild: %s", e.what());
}

inline bool CheckImportProfile() try
{
    if (!CheckStoredProfile(*pblocktree)) return false;
    // Pin a fresh import before the first Seldon block can be connected.
    if (fReindex && Configured() && !pblocktree->Exists(CONFIG))
        return pblocktree->Write(CONFIG, Fingerprint(), true);
    return true;
} catch (const dbwrapper_error& e) {
    return error("Seldon v1 storage error checking configuration: %s", e.what());
}
} // namespace seldon
#endif
