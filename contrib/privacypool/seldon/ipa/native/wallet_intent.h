// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
#ifndef NEURAI_SELDON_WALLET_INTENT_H
#define NEURAI_SELDON_WALLET_INTENT_H

// Included by wallet_scan.h after the isolated wallet's Scope and Seed.
#ifdef ENABLE_WALLET_SQLITE
#include <wallet/batch.h>
#endif

namespace seldon_wallet {
#ifdef ENABLE_WALLET_SQLITE
using PaymentDB = walletdb::WalletBatch;
#else
using PaymentDB = CDB;
#endif

// The database retains an opaque lookup key and an authenticated receipt.
// The zero lookup is the last original id, for a lost RPC response.
class PaymentStore {
    CWallet& wallet;
    Bytes scope;
    Bytes key, lookupKey;
    using Key = std::pair<std::string, uint256>;
    static constexpr uint32_t LIMIT = 32768;

    Key Lookup(const uint256& id) const
    {
        uint256 index;
        CHMAC_SHA256(lookupKey.data(), lookupKey.size()).Write(id.begin(), id.size()).Finalize(index.begin());
        return {"seldon-v1-payment", index};
    }

    Bytes Context(const Key& index) const
    {
        Bytes context = scope;
        context.insert(context.end(), index.second.begin(), index.second.end());
        return context;
    }

    struct Clear {
        Bytes bytes;
        ~Clear() { memory_cleanse(bytes.data(), bytes.size()); }
    };

    Bytes Seal(const Key& index, const CDataStream& stream) const
    {
        Clear clear;
        clear.bytes.assign(stream.begin(), stream.end());
        Bytes nonce(12), cipher, tag;
        GetStrongRandBytes(nonce.data(), nonce.size());
        if (clear.bytes.size() > LIMIT - 32 ||
            !AES256_GCM_Encrypt(clear.bytes, key, nonce, cipher, tag, Context(index)) || tag.size() != 16)
            throw JSONRPCError(RPC_WALLET_ERROR, "Cannot protect private payment");
        nonce.insert(nonce.end(), tag.begin(), tag.end());
        nonce.insert(nonce.end(), cipher.begin(), cipher.end());
        return nonce;
    }

    void Open(const uint256& id, CDataStream& out) const
    {
        PaymentDB db(wallet.GetDBHandle(), "r", false);
        CDataStream data(SER_DISK, CLIENT_VERSION);
        const auto index = Lookup(id);
        if (!db.ReadBounded(index, data, LIMIT))
            throw JSONRPCError(RPC_WALLET_ERROR, "Private payment record unavailable");
        const auto size = ReadCompactSize(data);
        if (size != data.size() || data.size() <= 28)
            throw JSONRPCError(RPC_WALLET_ERROR, "Private payment record unavailable");
        Clear clear;
        if (!AES256_GCM_Decrypt(Bytes(data.begin()+28, data.end()), key, Bytes(data.begin(), data.begin()+12),
                                Bytes(data.begin()+12, data.begin()+28), clear.bytes, Context(index)))
            throw JSONRPCError(RPC_WALLET_ERROR, "Cannot authenticate private payment");
        out.write(reinterpret_cast<const char*>(clear.bytes.data()), clear.bytes.size());
    }

public:
    explicit PaymentStore(CWallet& w) : wallet(w), scope(Scope()), key(32), lookupKey(32)
    {
        const auto seed = Seed(wallet);
        static const unsigned char domain[] = "Neurai/Seldon/wallet-payment/v1";
        auto derive = [&](unsigned char purpose, Bytes& result) {
            CHMAC_SHA256(seed.data(), seed.size()).Write(domain, sizeof(domain)-1)
                .Write(&purpose, 1).Write(scope.data(), scope.size()).Finalize(result.data());
        };
        derive(1, key);
        derive(2, lookupKey);
    }
    PaymentStore(const PaymentStore&) = delete;
    ~PaymentStore()
    {
        memory_cleanse(key.data(), key.size());
        memory_cleanse(lookupKey.data(), lookupKey.size());
    }

    uint256 Read(uint256 id, CDataStream& out) const
    {
        if (id.IsNull()) {
            CDataStream latest(SER_DISK, CLIENT_VERSION);
            Open(id, latest);
            latest >> id;
            if (!latest.empty() || id.IsNull()) throw JSONRPCError(RPC_WALLET_ERROR, "Invalid last payment");
        }
        Open(id, out);
        uint256 original;
        out >> original;
        if (original != id) throw JSONRPCError(RPC_WALLET_ERROR, "Wrong private payment");
        return id;
    }

    void Write(const uint256& id, const CDataStream& data, bool replace)
    {
        const auto index = Lookup(id), last = Lookup(uint256());
        CDataStream latest(SER_DISK, CLIENT_VERSION);
        latest << id;
        const auto sealed = Seal(index, data), pointer = Seal(last, latest);
        PaymentDB db(wallet.GetDBHandle(), "r+", true);
        if (id.IsNull() || !db.TxnBegin() || !db.Write(index, sealed, replace) ||
            !db.Write(last, pointer, true) || !db.CommitPayment())
            throw JSONRPCError(RPC_WALLET_ERROR, "Cannot persist private payment before relay");
        wallet.GetDBHandle().IncrementUpdateCounter();
    }
};

struct PaymentIntent {
    CAmount amount{0}, fee{0};
    uint32_t account{0};
    std::string destination;
    std::vector<uint256> attempts;
    CMutableTransaction latest;
    uint256 approval;

    struct Sources {
        Bytes row;
        std::vector<seldon::Identifier> inputs;
        explicit Sources(const CTransaction& tx)
        {
            seldon::Work work;
            if (!seldon::Row(tx, row) || !work.Add(row, true, false))
                throw JSONRPCError(RPC_DATABASE_ERROR, "Private payment inputs unavailable");
            for (const auto& id : work.checked)
                if (id.first == 0xe2) inputs.push_back(id);
            // Preserve the authenticated input order for a two-note join.
            // The first input also determines the source of the new note.
        }
    };

    static PaymentIntent Load(CWallet& wallet, const uint256& original)
    {
        PaymentIntent p;
        CDataStream data(SER_DISK, CLIENT_VERSION);
        const auto id = PaymentStore(wallet).Read(original, data);
        data >> p.amount >> p.fee >> p.account >> p.destination >> p.attempts >> p.latest;
        const CTransaction tx(p.latest);
        if (!data.empty() || p.attempts.empty() || p.attempts.size() > 64 ||
            p.attempts.front() != id ||
            tx.GetHash() != p.attempts.back() || !IsSeldonSpend(tx) || p.account >= 64 ||
            !seldon::FeeQuote(p.fee) || seldon::PoolFee(tx) != p.fee ||
            p.amount <= 0 || p.amount > MAX_MONEY - p.fee || Sources(tx).inputs.empty())
            throw JSONRPCError(RPC_WALLET_ERROR, "Invalid private payment record");
        return p;
    }

    // Reconcile all attempts against the active branch on every query. A
    // previously expired attempt can still confirm after a reorganization.
    std::string State(uint256& settled) const
    {
        AssertLockHeld(cs_main);
        const auto* tip = chainActive.Tip();
        seldon::Record rec;
        if (!tip || fReindex || !seldon::Indexed(tip) || seldon::RecheckIncomplete() ||
            !seldon::Verified().Covers(tip) || !seldon::Load(tip, rec))
            throw JSONRPCError(RPC_DATABASE_ERROR, "Private payment history unavailable");
        const Sources own{CTransaction(latest)};
        auto known = [&](const uint256& id) {
            return std::find(attempts.begin(), attempts.end(), id) != attempts.end();
        };
        for (const auto& input : own.inputs) {
            CValidationState state;
            int height = 0;
            if (seldon::Verified().Unused(state, tip, input, &height)) continue;
            CBlock block;
            if (!state.IsInvalid() || !height ||
                !ReadBlockFromDisk(block, chainActive[height], GetParams().GetConsensus()))
                throw JSONRPCError(RPC_DATABASE_ERROR, "Cannot reconcile private payment");
            for (const auto& tx : block.vtx) {
                if (known(tx->GetHash())) {
                    settled = tx->GetHash();
                    return "confirmed";
                }
            }
            return "spent";
        }
        LOCK(mempool.cs);
        for (const auto& item : seldon::Pending().Rows()) {
            const Sources other(*item.second);
            for (const auto& input : other.inputs)
                if (std::find(own.inputs.begin(), own.inputs.end(), input) != own.inputs.end())
                    return known(item.first) ? "pending" : "reserved";
        }
        return seldon::MissingAnchor(rec.state, own.row) ? "expired" : "absent";
    }

    void CheckApproval(const std::string& action) const
    {
        uint256 settled;
        const std::string state = State(settled);
        if (approval != chainActive.Tip()->GetBlockHash() ||
            !((state == "expired" && action == "reprove") || (state == "absent" && action == "relay")))
            throw JSONRPCError(RPC_WALLET_ERROR, "Review the current private payment and tip before approval");
    }

    void Save(CWallet& wallet, const CMutableTransaction& draft)
    {
        AssertLockHeld(cs_main);
        AssertLockHeld(wallet.cs_wallet);
        const CTransaction tx(draft);
        const Sources next(tx);
        const bool replace = !attempts.empty();
        if (replace) {
            CheckApproval("reprove");
            const Sources old{CTransaction(latest)};
            if (old.inputs != next.inputs || old.row.front() != next.row.front() ||
                std::find(attempts.begin(), attempts.end(), tx.GetHash()) != attempts.end())
                throw JSONRPCError(RPC_WALLET_ERROR, "Cannot reproduce the original payment with the same notes");
        }
        if (!IsSeldonSpend(tx) || next.inputs.empty() || seldon::PoolFee(tx) != fee || attempts.size() >= 64)
            throw JSONRPCError(RPC_WALLET_ERROR, "Cannot record this private payment attempt");
        attempts.push_back(tx.GetHash());
        CDataStream data(SER_DISK, CLIENT_VERSION);
        data << attempts.front() << amount << fee << account << destination << attempts << draft;
        PaymentStore(wallet).Write(attempts.front(), data, replace);
    }
};
} // namespace seldon_wallet
#endif
