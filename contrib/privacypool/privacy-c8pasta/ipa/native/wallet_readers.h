// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
// Bound simultaneous deferred wallet reads across RPC workers.
#ifndef NEURAI_C8C_WALLET_READERS_H
#define NEURAI_C8C_WALLET_READERS_H

#include <sync.h>
#include <optional>

namespace c8c {
// One budget across wallets sharing the process's Berkeley DB environment.
// Wait only after releasing the wallet lock. Release the grant before
// encoding the output or acquiring either wallet or chain locks again.
class WalletReaders {
    CSemaphore slots;
public:
    const int limit;
    explicit WalletReaders(int count) : slots(count), limit(count) {}

    class Permit {
        std::optional<CSemaphoreGrant> grant;

    public:
        explicit Permit(WalletReaders& pool)
        {
            if (pool.limit) grant.emplace(pool.slots);
        }
        Permit(const Permit&) = delete;
        Permit& operator=(const Permit&) = delete;
    };
};
} // namespace c8c
#endif
