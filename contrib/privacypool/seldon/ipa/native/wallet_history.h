// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
// Only used in the dedicated Seldon v1 wallet build. No partial transaction
// object is ever exposed. A deferred reference holds a wallet DB locator.
#ifndef NEURAI_SELDON_WALLET_HISTORY_H
#define NEURAI_SELDON_WALLET_HISTORY_H

#include <primitives/transaction.h>
#include <map>
#include <memory>
#include <set>
#include <utility>

class CWallet;
class CWalletDBWrapper;
class CWalletTx;
namespace seldon_wallet {
class HistoryRef {
    struct Deposit;
    CTransactionRef full;
    std::shared_ptr<Deposit> deposit;

    // Legacy callers may keep a raw reference. Pin its owner for the life
    // of the entry. Scoped reads and serialization do not take this path.
    const CTransactionRef& Pin() const;

    // Staging allocates a locator without publishing it or counting it as live.
    friend class ::CWallet;
    bool PrepareDeferred(const std::shared_ptr<CWalletDBWrapper>& database);

public:
    HistoryRef& operator=(CTransactionRef tx)
    {
        full = std::move(tx);
        deposit.reset();
        return *this;
    }
    void Defer(const std::shared_ptr<CWalletDBWrapper>& database);
    explicit operator bool() const { return bool(full) || Deferred(); }
    bool Deferred() const { return bool(deposit); }
    // A snapshot owns its locator. Even a reinsert of the same txid gets
    // a different locator while this snapshot is alive.
    bool SameDeposit(const HistoryRef& other) const { return deposit && deposit == other.deposit; }
    bool operator==(std::nullptr_t) const { return !*this; }
    bool MayMatch(const std::set<CScript>& watched) const;
    const COutPoint& Funding() const;
    const uint256& Hash() const;
    CTransactionRef Read() const;
    operator CTransactionRef() const { return Read(); }
    const CTransaction* get() const { return Pin().get(); }
    const CTransaction* operator->() const { return get(); }
    const CTransaction& operator*() const { return *Pin(); }

    template<typename Stream>
    void Serialize(Stream& stream) const { ::Serialize(stream, Read()); }

    template<typename Stream>
    void Unserialize(Stream& stream)
    {
        CTransactionRef tx;
        ::Unserialize(stream, tx);
        *this = std::move(tx);
    }
};
// The zap operation removes the source records. Preserve the metadata
// needed by the rescan directly, without retaining a dangling DB locator.
class RescanRows {
public:
    struct Metadata {
        uint256 id;
        std::map<std::string, std::string> mapValue;
        std::vector<std::pair<std::string, std::string>> vOrderForm;
        unsigned int nTimeReceived, nTimeSmart;
        bool fFromMe;
        std::string strFromAccount;
        int64_t nOrderPos;

        const uint256& GetHash() const { return id; }
    };
    std::vector<CWalletTx> full;
    std::vector<Metadata> deposits;
    void push_back(const CWalletTx& row);
};

std::string EncodeHistoryHex(const CTransaction& tx, int flags);
} // namespace seldon_wallet
#endif
