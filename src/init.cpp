// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2016 The Bitcoin Core developers
// Copyright (c) 2017-2021 The Neurai developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#if defined(HAVE_CONFIG_H)
#include "config/neurai-config.h"
#endif

#include "init.h"

#include "addrman.h"
#include "amount.h"
#include "chain.h"
#include "chainparams.h"
#include "checkpoints.h"
#include "compat/sanity.h"
#include "consensus/validation.h"
#include "crypto/mlkem.h"
#include "crypto/pq_sanity.h"
#include "crypto/mcl_backend.h"
#include "fs.h"
#include "httpserver.h"
#include "httprpc.h"
#include "key.h"
#include "validation.h"
#ifdef ENABLE_SELDON
#include <index_recovery.h>
#endif
#include "miner.h"
#include "netbase.h"
#include "net.h"
#include "net_processing.h"
#include "policy/feerate.h"
#include "policy/fees.h"
#include "policy/policy.h"
#include "rpc/server.h"
#include "rpc/register.h"
#include "rpc/safemode.h"
#include "rpc/blockchain.h"
#include "rpc/mining.h"
#include "script/standard.h"
#include "script/sigcache.h"
#include "scheduler.h"
#include "silentpaymentindex.h"
#include "channelmessageindex.h"
#include "depinkemindex.h"
#include "timedata.h"
#include "txdb.h"
#include "txmempool.h"
#include "torcontrol.h"
#include "ui_interface.h"
#include "util.h"
#include "utilmoneystr.h"
#include "validationinterface.h"
#include "assets/assets.h"
#include "assets/assetdb.h"
#include "assets/snapshotrequestdb.h"
#include "depinmsgpool.h"
#include "depinchallenge.h"
#include "depinpoolkey.h"
#ifdef ENABLE_WALLET
#include "wallet/depinpoolkeyload.h"
#endif
#include "depinmcpworker.h"
#ifdef ENABLE_WALLET
#include "wallet/init.h"
#include <wallet/wallet.h>
#endif
#include "warnings.h"
#include "tinyformat.h"
#include <stdint.h>
#include <stdio.h>
#include <memory>

#ifndef WIN32
#include <signal.h>
#endif

#include <boost/algorithm/string/classification.hpp>
#include <boost/algorithm/string/replace.hpp>
#include <boost/algorithm/string/split.hpp>
// Fixing Boost 1.73 compile errors
#include <boost/bind/bind.hpp>
using namespace boost::placeholders;
#include <boost/interprocess/sync/file_lock.hpp>
#include <boost/thread.hpp>
#include <openssl/crypto.h>

#if ENABLE_ZMQ
#include "zmq/zmqnotificationinterface.h"
#endif

bool fFeeEstimatesInitialized = false;
static const bool DEFAULT_PROXYRANDOMIZE = true;
static const bool DEFAULT_REST_ENABLE = false;
static const bool DEFAULT_STOPAFTERBLOCKIMPORT = false;

std::unique_ptr<CConnman> g_connman;
std::unique_ptr<PeerLogicValidation> peerLogic;

#if ENABLE_ZMQ
static CZMQNotificationInterface* pzmqNotificationInterface = nullptr;
#endif

#ifdef WIN32
// Win32 LevelDB doesn't use filedescriptors, and the ones used for
// accessing block files don't count towards the fd_set size limit
// anyway.
#define MIN_CORE_FILEDESCRIPTORS 0
#else
#define MIN_CORE_FILEDESCRIPTORS 150
#endif

static const char* FEE_ESTIMATES_FILENAME="fee_estimates.dat";

//////////////////////////////////////////////////////////////////////////////
//
// Shutdown
//

//
// Thread management and startup/shutdown:
//
// The network-processing threads are all part of a thread group
// created by AppInit() or the Qt main() function.
//
// A clean exit happens when StartShutdown() or the SIGTERM
// signal handler sets fRequestShutdown, which makes main thread's
// WaitForShutdown() interrupts the thread group.
// And then, WaitForShutdown() makes all other on-going threads
// in the thread group join the main thread.
// Shutdown() is then called to clean up database connections, and stop other
// threads that should only be stopped after the main network-processing
// threads have exited.
//
// Shutdown for Qt is very similar, only it uses a QTimer to detect
// fRequestShutdown getting set, and then does the normal Qt
// shutdown thing.
//

std::atomic<bool> fRequestShutdown(false);
std::atomic<bool> fRequestRestart(false);
std::atomic<bool> fDumpMempoolLater(false);

void StartShutdown()
{
    fRequestShutdown = true;
}
void StartRestart()
{
    fRequestShutdown = fRequestRestart = true;
}
bool ShutdownRequested()
{
    return fRequestShutdown;
}

/**
 * This is a minimally invasive approach to shutdown on LevelDB read errors from the
 * chainstate, while keeping user interface out of the common library, which is shared
 * between neuraid, and neurai-qt and non-server tools.
*/
class CCoinsViewErrorCatcher final : public CCoinsViewBacked
{
public:
    explicit CCoinsViewErrorCatcher(CCoinsView* view) : CCoinsViewBacked(view) {}
    bool GetCoin(const COutPoint &outpoint, Coin &coin) const override {
        try {
            return CCoinsViewBacked::GetCoin(outpoint, coin);
        } catch(const std::runtime_error& e) {
            uiInterface.ThreadSafeMessageBox(_("Error reading from database, shutting down."), "", CClientUIInterface::MSG_ERROR);
            LogPrintf("Error reading from database: %s\n", e.what());
            // Starting the shutdown sequence and returning false to the caller would be
            // interpreted as 'entry not found' (as opposed to unable to read data), and
            // could lead to invalid interpretation. Just exit immediately, as we can't
            // continue anyway, and all writes should be atomic.
            abort();
        }
    }
    // Writes do not need similar protection, as failure to write is handled by the caller.
};

static CCoinsViewErrorCatcher *pcoinscatcher = nullptr;
static std::unique_ptr<ECCVerifyHandle> globalVerifyHandle;

void Interrupt(boost::thread_group& threadGroup)
{
    InterruptHTTPServer();
    InterruptHTTPRPC();
    InterruptRPC();
    InterruptREST();
    InterruptTorControl();
    if (g_connman)
        g_connman->Interrupt();
    threadGroup.interrupt_all();
}

/** Preparing steps before shutting down or restarting the wallet */
void PrepareShutdown()
{
    LogPrintf("%s: In progress...\n", __func__);
    static CCriticalSection cs_Shutdown;
    TRY_LOCK(cs_Shutdown, lockShutdown);
    if (!lockShutdown)
        return;

    /// Note: Shutdown() must be able to handle cases in which initialization failed part of the way,
    /// for example if the data directory was found to be locked.
    /// Be sure that anything that writes files or flushes caches only does this if the respective
    /// module was initialized.
    RenameThread("neurai-shutoff");
    mempool.AddTransactionsUpdated(1);

    StopHTTPRPC();
    StopREST();
    StopRPC();
    StopHTTPServer();
#ifdef ENABLE_WALLET
    FlushWallets();
#endif
    GenerateNeurais(false, 0, GetParams());

    MapPort(false);

    // Because these depend on each-other, we make sure that neither can be
    // using the other before destroying them.
    UnregisterValidationInterface(peerLogic.get());
    if(g_connman) g_connman->Stop();
    peerLogic.reset();
    g_connman.reset();

    if (fDumpMempoolLater && gArgs.GetArg("-persistmempool", DEFAULT_PERSIST_MEMPOOL)) {
        DumpMempool();
    }

    // Stop DePIN MCP worker if running
    if (g_depinMCPWorker) {
        LogPrintf("Stopping DePIN MCP worker...\n");
        g_depinMCPWorker->Stop();
        g_depinMCPWorker.reset();
        LogPrintf("DePIN MCP worker stopped\n");
    }

    // Save DePIN pool to disk if enabled
    if (pDepinMsgPool && pDepinMsgPool->IsEnabled() &&
        gArgs.GetBoolArg("-depinpoolpersist", DEFAULT_DEPINPOOL_PERSIST)) {
        LogPrintf("Saving DePIN message pool...\n");
        if (!pDepinMsgPool->SaveToDisk()) {
            LogPrintf("WARNING: Failed to save DePIN pool to disk\n");
        }
    }

    // Release the pool only after all its consumers are stopped: the DePIN
    // server and MCP worker (above) and the scheduler thread, which both the
    // daemon and Qt paths join before calling PrepareShutdown().
    pDepinMsgPool.reset();

    if (fFeeEstimatesInitialized)
    {
        ::feeEstimator.FlushUnconfirmed(::mempool);
        fs::path est_path = GetDataDir() / FEE_ESTIMATES_FILENAME;
        CAutoFile est_fileout(fsbridge::fopen(est_path, "wb"), SER_DISK, CLIENT_VERSION);
        if (!est_fileout.IsNull())
            ::feeEstimator.Write(est_fileout);
        else
            LogPrintf("%s: Failed to write fee estimates to %s\n", __func__, est_path.string());
        fFeeEstimatesInitialized = false;
    }

    // A wallet error can stop startup before the first block is connected.
    // An empty coin view has no tip to persist or announce to wallets.
    const auto flushChainstate = [] {
        LOCK(cs_main);
        if (pcoinsTip && !pcoinsTip->GetBestBlock().IsNull()) FlushStateToDisk();
    };
    flushChainstate();

    // After there are no more peers/RPC left to give us new data which may generate
    // CValidationInterface callbacks, flush them...
    GetMainSignals().FlushBackgroundCallbacks();

    // Any future callbacks will be dropped. This should absolutely be safe - if
    // missing a callback results in an unrecoverable situation, unclean shutdown
    // would too. The only reason to do the above flushes is to let the wallet catch
    // up with our current chain to avoid any strange pruning edge cases and make
    // next startup faster by avoiding rescan.

    {
        LOCK(cs_main);
        flushChainstate();
        delete pcoinsTip;
        pcoinsTip = nullptr;

        delete pcoinscatcher;
        pcoinscatcher = nullptr;

        delete pcoinsdbview;
        pcoinsdbview = nullptr;

        delete pblocktree;
        pblocktree = nullptr;

        channelmessages::ShutdownIndex();
        depinkem::ShutdownIndex();

        /** XNA START */
        delete passets;
        passets = nullptr;

        delete passetsdb;
        passetsdb = nullptr;

        delete passetsCache;
        passetsCache = nullptr;

        delete pMessagesCache;
        pMessagesCache = nullptr;

        delete pMessageSubscribedChannelsCache;
        pMessageSubscribedChannelsCache = nullptr;

        delete pMessagesSeenAddressCache;
        pMessagesSeenAddressCache = nullptr;

        delete pmessagechanneldb;
        pmessagechanneldb = nullptr;

        delete pmessagedb;
        pmessagedb = nullptr;

        delete pmyrestricteddb;
        pmyrestricteddb = nullptr;

        delete passetsVerifierCache;
        passetsVerifierCache = nullptr;

        delete passetsQualifierCache;
        passetsQualifierCache = nullptr;

        delete passetsRestrictionCache;
        passetsRestrictionCache = nullptr;

        delete passetsSelfRestrictionCache;
        passetsSelfRestrictionCache = nullptr;

        delete passetsGlobalRestrictionCache;
        passetsGlobalRestrictionCache = nullptr;

        delete passetsDepinTransferStateCache;
        passetsDepinTransferStateCache = nullptr;

        delete prestricteddb;
        prestricteddb = nullptr;

        delete pmessagechanneldb;
        pmessagechanneldb = nullptr;

        delete pSnapshotRequestDb;
        pSnapshotRequestDb = nullptr;

        delete pAssetSnapshotDb;
        pAssetSnapshotDb = nullptr;

        delete pDistributeSnapshotDb;
        pDistributeSnapshotDb = nullptr;

        /** XNA END */
    }
#ifdef ENABLE_WALLET
    StopWallets();
#endif

#if ENABLE_ZMQ
    if (pzmqNotificationInterface) {
        UnregisterValidationInterface(pzmqNotificationInterface);
        delete pzmqNotificationInterface;
        pzmqNotificationInterface = nullptr;
    }
#endif

#ifndef WIN32
    try {
        fs::remove(GetPidFile());
    } catch (const fs::filesystem_error& e) {
        LogPrintf("%s: Unable to remove pidfile: %s\n", __func__, e.what());
    }
#endif
    UnregisterAllValidationInterfaces();
    GetMainSignals().UnregisterBackgroundSignalScheduler();
}

/**
* Shutdown is split into 2 parts:
* Part 1: shut down everything but the main wallet instance (done in PrepareShutdown() )
* Part 2: delete wallet instance
*
* In case of a restart PrepareShutdown() was already called before, but this method here gets
* called implicitly when the parent object is deleted. In this case we have to skip the
* PrepareShutdown() part because it was already executed and just delete the wallet instance.
*/
void Shutdown()
{
    // Shutdown part 1: prepare shutdown
    if(!fRequestRestart) {
        PrepareShutdown();
    }
    // Shutdown part 2: Stop TOR thread and close wallets
    StopTorControl();
 #ifdef ENABLE_WALLET
    CloseWallets();
 #endif
    globalVerifyHandle.reset();
    ECC_Stop();
    LogPrintf("%s: done\n", __func__);
}

/**
 * Signal handlers are very limited in what they are allowed to do.
 * The execution context the handler is invoked in is not guaranteed,
 * so we restrict handler operations to just touching variables:
 */
static void HandleSIGTERM(int)
{
    fRequestShutdown = true;
}

static void HandleSIGHUP(int)
{
    fReopenDebugLog = true;
}

#ifndef WIN32
static void registerSignalHandler(int signal, void(*handler)(int))
{
    struct sigaction sa;
    sa.sa_handler = handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(signal, &sa, nullptr);
}
#endif

void OnRPCStarted()
{
    uiInterface.NotifyBlockTip.connect(&RPCNotifyBlockChange);
}

void OnRPCStopped()
{
    uiInterface.NotifyBlockTip.disconnect(&RPCNotifyBlockChange);
    RPCNotifyBlockChange(false, nullptr);
    cvBlockChange.notify_all();
    LogPrint(BCLog::RPC, "RPC stopped.\n");
}

std::string HelpMessage(HelpMessageMode mode)
{
    const auto defaultBaseParams = CreateBaseChainParams(CBaseChainParams::MAIN);
    const auto testnetBaseParams = CreateBaseChainParams(CBaseChainParams::TESTNET);
    const auto defaultChainParams = CreateTemporaryChainParams(CBaseChainParams::MAIN);
    const auto testnetChainParams = CreateTemporaryChainParams(CBaseChainParams::TESTNET);

    const bool showDebug = gArgs.GetBoolArg("-help-debug", false);

    // When adding new options to the categories, please keep and ensure alphabetical ordering.
    // Do not translate _(...) -help-debug options, Many technical terms, and only a very small audience, so is unnecessary stress to translators.
    std::string strUsage = HelpMessageGroup(_("Options:"));
    strUsage += HelpMessageOpt("-?", _("Print this help message and exit"));
    strUsage += HelpMessageOpt("-version", _("Print version and exit"));
    strUsage += HelpMessageOpt("-alertnotify=<cmd>", _("Execute command when a relevant alert is received or we see a really long fork (%s in cmd is replaced by message)"));
    strUsage += HelpMessageOpt("-blocknotify=<cmd>", _("Execute command when the best block changes (%s in cmd is replaced by block hash)"));
    if (showDebug)
        strUsage += HelpMessageOpt("-blocksonly", strprintf(_("Whether to operate in a blocks only mode (default: %u)"), DEFAULT_BLOCKSONLY));
    strUsage +=HelpMessageOpt("-assumevalid=<hex>", strprintf(_("If this block is in the chain assume that it and its ancestors are valid and potentially skip their script verification (0 to verify all, default: %s, testnet: %s)"), defaultChainParams->GetConsensus().defaultAssumeValid.GetHex(), testnetChainParams->GetConsensus().defaultAssumeValid.GetHex()));
    strUsage += HelpMessageOpt("-conf=<file>", strprintf(_("Specify configuration file (default: %s)"), NEURAI_CONF_FILENAME));
    if (mode == HMM_NEURAID)
    {
#if HAVE_DECL_DAEMON
        strUsage += HelpMessageOpt("-daemon", _("Run in the background as a daemon and accept commands"));
#endif
    }
    strUsage += HelpMessageOpt("-datadir=<dir>", _("Specify data directory"));
    if (showDebug) {
        strUsage += HelpMessageOpt("-dbbatchsize", strprintf("Maximum database write batch size in bytes (default: %u)", nDefaultDbBatchSize));
    }
    strUsage += HelpMessageOpt("-dbcache=<n>", strprintf(_("Set database cache size in megabytes (%d to %d, default: %d)"), nMinDbCache, nMaxDbCache, nDefaultDbCache));
    strUsage += HelpMessageOpt("-disablemessaging", strprintf(_("Same as -assetmessages=0, kept for compatibility. DePIN messaging is controlled by -depinmsg (default: %u)"), false));
    if (showDebug)
        strUsage += HelpMessageOpt("-feefilter", strprintf("Tell other nodes to filter invs to us by our mempool min fee (default: %u)", DEFAULT_FEEFILTER));
    strUsage += HelpMessageOpt("-loadblock=<file>", _("Imports blocks from external blk000??.dat file on startup"));
    // NIP-028: report the legacy (pre-activation) default in the help text.
    strUsage += HelpMessageOpt("-maxreorg=<n>", strprintf(_("Set the Maximum reorg depth (default: %u)"), defaultChainParams->MaxReorganizationDepth(0)));
    strUsage += HelpMessageOpt("-minreorgpeers=<n>", strprintf(_("Set the Minimum amount of peers required to disallow reorg of chains of depth >= maxreorg. Peers must be greater than. (default: %u)"), defaultChainParams->MinReorganizationPeers()));
    strUsage += HelpMessageOpt("-minreorgage=<n>", strprintf(_("Set the Minimum tip age (in seconds) required to allow reorg of a chain of depth >= maxreorg on a node with more than minreorgpeers peers. (default: %u)"), defaultChainParams->MinReorganizationAge()));
    strUsage += HelpMessageOpt("-maxorphantx=<n>", strprintf(_("Keep at most <n> unconnectable transactions in memory (default: %u)"), DEFAULT_MAX_ORPHAN_TRANSACTIONS));
    strUsage += HelpMessageOpt("-maxmempool=<n>", strprintf(_("Keep the transaction memory pool below <n> megabytes (default: %u)"), DEFAULT_MAX_MEMPOOL_SIZE));
    strUsage += HelpMessageOpt("-maxmempoolchaincontext=<n>", strprintf(_("Keep the total weight of mempool transactions that read the chain position (OP_CHAINCONTEXT), re-validated on every new block, below <n> (default: %u)"), DEFAULT_MAX_MEMPOOL_CHAINCONTEXT_WEIGHT));
    strUsage += HelpMessageOpt("-mempoolexpiry=<n>", strprintf(_("Do not keep transactions in the mempool longer than <n> hours (default: %u)"), DEFAULT_MEMPOOL_EXPIRY));
    if (showDebug) {
        strUsage += HelpMessageOpt("-minimumchainwork=<hex>", strprintf("Minimum work assumed to exist on a valid chain in hex (default: %s, testnet: %s)", defaultChainParams->GetConsensus().nMinimumChainWork.GetHex(), testnetChainParams->GetConsensus().nMinimumChainWork.GetHex()));
    }
    strUsage += HelpMessageOpt("-persistmempool", strprintf(_("Whether to save the mempool on shutdown and load on restart (default: %u)"), DEFAULT_PERSIST_MEMPOOL));

    strUsage += HelpMessageOpt("-blockreconstructionextratxn=<n>", strprintf(_("Extra transactions to keep in memory for compact block reconstructions (default: %u)"), DEFAULT_BLOCK_RECONSTRUCTION_EXTRA_TXN));
    strUsage += HelpMessageOpt("-par=<n>", strprintf(_("Set the number of script verification threads (%u to %d, 0 = auto, <0 = leave that many cores free, default: %d)"),
        -GetNumCores(), MAX_SCRIPTCHECK_THREADS, DEFAULT_SCRIPTCHECK_THREADS));
    strUsage += HelpMessageOpt("-autofixmempool", strprintf(_("When set, if the CreateNewBlock fails because of a transaction. The mempool will be cleared. (default: %d)"), false));
    strUsage += HelpMessageOpt("-bypassdownload", strprintf(_("When set, if the chain is in initialblockdownload the getblocktemplate rpc call will still return block data (default: %d)"), false));
#ifndef WIN32
    strUsage += HelpMessageOpt("-pid=<file>", strprintf(_("Specify pid file (default: %s)"), NEURAI_PID_FILENAME));
#endif
    strUsage += HelpMessageOpt("-prune=<n>", strprintf(_("Reduce storage requirements by enabling pruning (deleting) of old blocks. This allows the pruneblockchain RPC to be called to delete specific blocks, and enables automatic pruning of old blocks if a target size in MiB is provided. This mode is incompatible with -txindex, -rescan and -reindex-chainstate. "
            "Warning: Reverting this setting requires re-downloading the entire blockchain. "
            "(default: 0 = disable pruning blocks, 1 = allow manual pruning via RPC, >%u = automatically prune block files to stay under the specified target size in MiB)"), MIN_DISK_SPACE_FOR_BLOCK_FILES / 1024 / 1024));
    strUsage += HelpMessageOpt("-reindex-chainstate", _("Rebuild chain state from the currently indexed blocks (requires complete block history and -prune=0)"));
    strUsage += HelpMessageOpt("-reindex", _("Rebuild chain state and block index from the blk*.dat files on disk"));
#ifndef WIN32
    strUsage += HelpMessageOpt("-sysperms", _("Create new files with system default permissions, instead of umask 077 (only effective with disabled wallet functionality)"));
#endif
    strUsage += HelpMessageOpt("-txindex", strprintf(_("Maintain a full transaction index, used by the getrawtransaction rpc call (default: %u)"), DEFAULT_TXINDEX));
    strUsage += HelpMessageOpt("-assetindex", _("Keep an index of assets, used by the requestsnapshot rpc call. Requires a -reindex."));
    strUsage += HelpMessageOpt("-assetmessages", _("Store the legacy asset messages of the wallet's channels (default: 1 if the data directory already has a messages store, 0 otherwise)"));
    strUsage += HelpMessageOpt("-assetrewards", _("Keep the snapshot stores used by requestsnapshot and the reward RPCs (default: 1 with -assetindex or if the data directory already has a rewards store, 0 otherwise)"));
    strUsage += HelpMessageOpt("-minrewardheight=<n>", strprintf(_("Blocks the chain must be past a snapshot before a distribution plan is computed (default: %u)"), MINIMUM_REWARDS_PAYOUT_HEIGHT));
    strUsage += HelpMessageOpt("-minsnapshotnotice=<n>", strprintf(_("Blocks a snapshot height must be announced in advance for a plan to count as independently verifiable (default: %u)"), DEFAULT_MIN_SNAPSHOT_NOTICE));
    strUsage += HelpMessageOpt("-maxsnapshotrequests=<n>", strprintf(_("Snapshot requests accepted at one block height, 0 for no limit (default: %u)"), DEFAULT_MAX_SNAPSHOT_REQUESTS));

    strUsage += HelpMessageOpt("-addressindex", strprintf(_("Maintain a full address index, used to query for the balance, txids and unspent outputs for addresses (default: %u)"), DEFAULT_ADDRESSINDEX));
    strUsage += HelpMessageOpt("-timestampindex", strprintf(_("Maintain a timestamp index for block hashes, used to query blocks hashes by a range of timestamps (default: %u)"), DEFAULT_TIMESTAMPINDEX));
    strUsage += HelpMessageOpt("-spentindex", strprintf(_("Maintain a full spent index, used to query the spending txid and input index for an outpoint (default: %u)"), DEFAULT_SPENTINDEX));
    strUsage += HelpMessageOpt("-pubkeyindex", strprintf(_("Maintain an index of revealed public keys from spending transactions, used for encryption purposes (default: %u)"), DEFAULT_PUBKEYINDEX));
    strUsage += HelpMessageOpt("-silentpaymentindex", strprintf(_("Maintain the NIP-047 silent payment index for light clients: public tweaks and v3 outputs of eligible transactions, served by getsilentpaymenttweaks and REST (default: %u)"), DEFAULT_SILENTPAYMENTINDEX));
    strUsage += HelpMessageOpt("-channelmessageindex", strprintf(_("Maintain an index of every asset channel message (owner and message channel tokens), independent of the wallet, served by getchannelmessages and REST (default: %u)"), DEFAULT_CHANNELMESSAGEINDEX));
    strUsage += HelpMessageOpt("-checksilentpaymentindex=<n>", strprintf(_("How many of the last blocks the startup check of -silentpaymentindex rebuilds and compares byte by byte (default: %u)"), DEFAULT_CHECKSILENTPAYMENTINDEX));

    strUsage += HelpMessageGroup(_("DePIN options:"));
    strUsage += HelpMessageOpt("-depinmsg", _("Enable DePIN messaging system (default: 0)"));
    strUsage += HelpMessageOpt("-depinmsgtoken=<token>", _("DEPIN token name to monitor for messaging, must start with '&' (required when -depinmsg=1; DEPIN assets are testnet/regtest only)"));
    strUsage += HelpMessageOpt("-depinwallet=<file>", _("Wallet the DePIN pool key is derived from (required only when more than one wallet is loaded). Must be an unencrypted BIP44 wallet: legacy in the classic mode, PQ in the PQ mode"));
    strUsage += HelpMessageOpt("-depinmode=<mode>", _("Mode of the DePIN pool: classic (ECDH secp256k1 envelopes, RPC protocol 6) or pq (ML-KEM-768 envelopes, RPC protocol 7, doc/depin-pq-mode.md) (default: classic)"));
    strUsage += HelpMessageOpt("-depinidentityslot=<n>", _("PQ mode: the pool address is the strict PQ address of m_pq/100'/C'/200'/0'/n' of the service wallet (default: 0)"));
    strUsage += HelpMessageOpt("-depinratelimit=<n>", strprintf(_("Maximum DePIN challenges issued and messages accepted per address and minute, 0 = unlimited (default: %u)"), DEFAULT_DEPIN_RATE_LIMIT));
    strUsage += HelpMessageOpt("-depinmsgmaxusers=<n>", strprintf(_("Maximum number of DePIN message recipients (default: %u)"), DEFAULT_MAX_DEPIN_RECIPIENTS));
    strUsage += HelpMessageOpt("-depinpoolsendersize=<n>", strprintf(_("Maximum DePIN pool space for the messages of one sender, in MB; 0 for no limit of its own (default: %u)"), DEFAULT_DEPIN_POOL_SENDER_SIZE_MB));
    strUsage += HelpMessageOpt("-depinpoolrolling", strprintf(_("When the DePIN pool or the space of a sender is full, drop the oldest messages to admit a new one instead of refusing it (default: %u)"), DEFAULT_DEPIN_POOL_ROLLING));
    strUsage += HelpMessageOpt("-depinpoolpersist", strprintf(_("Synchronously retain DePIN messages across restarts; moderation hashes are always durable (default: %u)"), DEFAULT_DEPINPOOL_PERSIST));
    strUsage += HelpMessageOpt("-depintombstonelimit=<n>", strprintf(_("Maximum retained DePIN moderation hashes; a full store rejects further deletions (default: %u, max: %u)"), DEFAULT_DEPIN_TOMBSTONE_LIMIT, MAX_DEPIN_TOMBSTONE_LIMIT));
    strUsage += HelpMessageOpt("-depinmaxtipage=<n>", strprintf(_("Maximum active-tip age in seconds for DePIN authorization (positive; default: %d)"), DEFAULT_DEPIN_MAX_TIP_AGE));
    strUsage += HelpMessageOpt("-depinmaxheaderlag=<n>", strprintf(_("Maximum known header lead in blocks for DePIN authorization (nonnegative; default: %d)"), DEFAULT_DEPIN_MAX_HEADER_LAG));
    strUsage += HelpMessageOpt("-depinmsgsize=<n>", strprintf(_("Maximum DePIN content plaintext bytes, excluding ECIES/key overhead (default: %u, max: %u)"), DEFAULT_DEPIN_MESSAGE_SIZE, MAX_DEPIN_MESSAGE_SIZE));
    strUsage += HelpMessageOpt("-depinmsgexpire=<n>", strprintf(_("DePIN message expiry time in hours (default: %u, max: %u)"), DEFAULT_DEPIN_MESSAGE_EXPIRY_HOURS, MAX_DEPIN_MESSAGE_EXPIRY_HOURS));
    strUsage += HelpMessageOpt("-depinpoolsize=<n>", strprintf(_("Maximum DePIN pool size in MB (default: %u, max: %u)"), DEFAULT_DEPIN_POOL_SIZE_MB, MAX_DEPIN_POOL_SIZE_MB));
    strUsage += HelpMessageOpt("-depinmsgcleanupinterval=<n>", _("Interval in seconds to automatically remove expired DePIN messages (default: 300)"));

    strUsage += HelpMessageGroup(_("DePIN MCP options:"));
    strUsage += HelpMessageOpt("-depinmcp", _("Enable DePIN MCP worker for AI integration (default: 0)"));
    strUsage += HelpMessageOpt("-depinmcpurl=<url>", _("URL of the MCP server (default: http://localhost:1234)"));
    strUsage += HelpMessageOpt("-depinmcpendpoint=<endpoint>", _("MCP API endpoint (default: /v1/chat/completions)"));
    strUsage += HelpMessageOpt("-depinmcpkey=<prefix>", _("Command prefix to trigger AI (default: /ai)"));
    strUsage += HelpMessageOpt("-depinmcpaddress=<address>", _("Neurai address to sign bot responses (required when -depinmcp=1)"));
    strUsage += HelpMessageOpt("-depinmcpinterval=<n>", _("Polling interval in seconds (default: 10)"));
    strUsage += HelpMessageOpt("-depinmcpprefix=<prefix>", _("Prefix added to bot responses (default: [BOT]:)"));
    strUsage += HelpMessageOpt("-depinmcptimeout=<n>", strprintf(_("HTTP timeout for MCP requests in seconds (default: %u)"), DEFAULT_DEPIN_MCP_TIMEOUT));
    strUsage += HelpMessageOpt("-depinmcpapikey=<key>", _("Optional API key for MCP server authentication"));
    strUsage += HelpMessageOpt("-depinmcpratelimit=<n>", _("Max commands per minute per sender, 0=unlimited (default: 0)"));
    strUsage += HelpMessageOpt("-depinmcpglobalratelimit=<n>", _("Max commands per minute across all senders, 0=unlimited (default: 0)"));
    strUsage += HelpMessageOpt("-depinmcpconcurrency=<n>", strprintf(_("Number of AI requests processed in parallel (default: %u)"), DEFAULT_DEPIN_MCP_CONCURRENCY));
    strUsage += HelpMessageOpt("-depinmcpcontext=<n>", strprintf(_("Conversation history entries kept per sender, 0=disabled (default: %u)"), DEFAULT_DEPIN_MCP_CONTEXT));
    strUsage += HelpMessageOpt("-depinmcpmaxtokens=<n>", strprintf(_("max_tokens passed to the AI model (default: %u)"), DEFAULT_DEPIN_MCP_MAX_TOKENS));
    strUsage += HelpMessageOpt("-depinmcptemperature=<n>", _("Sampling temperature passed to the AI model (default: 0.7)"));
    strUsage += HelpMessageOpt("-depinmcpfragsize=<n>", strprintf(_("Plaintext characters per response fragment (default: %u)"), DEFAULT_DEPIN_MCP_FRAG_SIZE));
    strUsage += HelpMessageOpt("-depinmcpmaxfragments=<n>", strprintf(_("Maximum number of fragments per response (default: %u)"), DEFAULT_DEPIN_MCP_MAX_FRAGMENTS));

    strUsage += HelpMessageGroup(_("Connection options:"));
    strUsage += HelpMessageOpt("-addnode=<ip>", _("Add a node to connect to and attempt to keep the connection open (see the `addnode` RPC command help for more info)"));
    strUsage += HelpMessageOpt("-banscore=<n>", strprintf(_("Threshold for disconnecting misbehaving peers (default: %u)"), DEFAULT_BANSCORE_THRESHOLD));
    strUsage += HelpMessageOpt("-bantime=<n>", strprintf(_("Number of seconds to keep misbehaving peers from reconnecting (default: %u)"), DEFAULT_MISBEHAVING_BANTIME));
    strUsage += HelpMessageOpt("-bind=<addr>", _("Bind to given address and always listen on it. Use [host]:port notation for IPv6"));
    strUsage += HelpMessageOpt("-connect=<ip>", _("Connect only to the specified node(s); -connect=0 disables automatic connections (the rules for this peer are the same as for -addnode)"));
    strUsage += HelpMessageOpt("-discover", _("Discover own IP addresses (default: 1 when listening and no -externalip or -proxy)"));
    strUsage += HelpMessageOpt("-dns", _("Allow DNS lookups for -addnode, -seednode and -connect") + " " + strprintf(_("(default: %u)"), DEFAULT_NAME_LOOKUP));
    strUsage += HelpMessageOpt("-dnsseed", _("Query for peer addresses via DNS lookup, if low on addresses (default: 1 unless -connect used)"));
    strUsage += HelpMessageOpt("-externalip=<ip>", _("Specify your own public address"));
    strUsage += HelpMessageOpt("-forcednsseed", strprintf(_("Always query for peer addresses via DNS lookup (default: %u)"), DEFAULT_FORCEDNSSEED));
    strUsage += HelpMessageOpt("-listen", _("Accept connections from outside (default: 1 if no -proxy or -connect)"));
    strUsage += HelpMessageOpt("-listenonion", strprintf(_("Automatically create Tor hidden service (default: %d)"), DEFAULT_LISTEN_ONION));
    strUsage += HelpMessageOpt("-maxconnections=<n>", strprintf(_("Maintain at most <n> connections to peers (default: %u)"), DEFAULT_MAX_PEER_CONNECTIONS));
    strUsage += HelpMessageOpt("-maxreceivebuffer=<n>", strprintf(_("Maximum per-connection receive buffer, <n>*1000 bytes (default: %u)"), DEFAULT_MAXRECEIVEBUFFER));
    strUsage += HelpMessageOpt("-maxsendbuffer=<n>", strprintf(_("Maximum per-connection send buffer, <n>*1000 bytes (default: %u)"), DEFAULT_MAXSENDBUFFER));
    strUsage += HelpMessageOpt("-maxtimeadjustment", strprintf(_("Maximum allowed median time offset from persistent outbound peers. Set to 0 to use only the system clock. (default: %u seconds)"), DEFAULT_MAX_TIME_ADJUSTMENT));
    strUsage += HelpMessageOpt("-onion=<ip:port>", strprintf(_("Use separate SOCKS5 proxy to reach peers via Tor hidden services (default: %s)"), "-proxy"));
    strUsage += HelpMessageOpt("-onlynet=<net>", _("Only connect to nodes in network <net> (ipv4, ipv6 or onion)"));
    strUsage += HelpMessageOpt("-permitbaremultisig", strprintf(_("Relay non-P2SH multisig (default: %u)"), DEFAULT_PERMIT_BAREMULTISIG));
    strUsage += HelpMessageOpt("-peerbloomfilters", strprintf(_("Support filtering of blocks and transaction with bloom filters (default: %u)"), DEFAULT_PEERBLOOMFILTERS));
    strUsage += HelpMessageOpt("-port=<port>", strprintf(_("Listen for connections on <port> (default: %u or testnet: %u)"), defaultChainParams->GetDefaultPort(), testnetChainParams->GetDefaultPort()));
    strUsage += HelpMessageOpt("-proxy=<ip:port>", _("Connect through SOCKS5 proxy"));
    strUsage += HelpMessageOpt("-proxyrandomize", strprintf(_("Randomize credentials for every proxy connection. This enables Tor stream isolation (default: %u)"), DEFAULT_PROXYRANDOMIZE));
    strUsage += HelpMessageOpt("-seednode=<ip>", _("Connect to a node to retrieve peer addresses, and disconnect"));
    strUsage += HelpMessageOpt("-timeout=<n>", strprintf(_("Specify connection timeout in milliseconds (minimum: 1, default: %d)"), DEFAULT_CONNECT_TIMEOUT));
    strUsage += HelpMessageOpt("-torcontrol=<ip>:<port>", strprintf(_("Tor control port to use if onion listening enabled (default: %s)"), DEFAULT_TOR_CONTROL));
    strUsage += HelpMessageOpt("-torpassword=<pass>", _("Tor control port password (default: empty)"));
#ifdef USE_UPNP
#if USE_UPNP
    strUsage += HelpMessageOpt("-upnp", _("Use UPnP to map the listening port (default: 1 when listening and no -proxy)"));
#else
    strUsage += HelpMessageOpt("-upnp", strprintf(_("Use UPnP to map the listening port (default: %u)"), 0));
#endif
#endif
    strUsage += HelpMessageOpt("-whitebind=<addr>", _("Bind to given address and whitelist peers connecting to it. Use [host]:port notation for IPv6"));
    strUsage += HelpMessageOpt("-whitelist=<IP address or network>", _("Whitelist peers connecting from the given IP address (e.g. 1.2.3.4) or CIDR notated network (e.g. 1.2.3.0/24). Can be specified multiple times.") +
        " " + _("Whitelisted peers cannot be DoS banned and their transactions are always relayed, even if they are already in the mempool, useful e.g. for a gateway"));
    strUsage += HelpMessageOpt("-maxuploadtarget=<n>", strprintf(_("Tries to keep outbound traffic under the given target (in MiB per 24h), 0 = no limit (default: %d)"), DEFAULT_MAX_UPLOAD_TARGET));

#ifdef ENABLE_WALLET
    strUsage += GetWalletHelpString(showDebug);
#endif

#if ENABLE_ZMQ
    strUsage += HelpMessageGroup(_("ZeroMQ notification options:"));
    strUsage += HelpMessageOpt("-zmqpubhashblock=<address>", _("Enable publish hash block in <address>"));
    strUsage += HelpMessageOpt("-zmqpubhashtx=<address>", _("Enable publish hash transaction in <address>"));
    strUsage += HelpMessageOpt("-zmqpubrawblock=<address>", _("Enable publish raw block in <address>"));
    strUsage += HelpMessageOpt("-zmqpubrawtx=<address>", _("Enable publish raw transaction in <address>"));
    strUsage += HelpMessageOpt("-zmqpubrawmessage=<address>", _("Enable publish raw asset messages in <address>"));
#endif

    strUsage += HelpMessageGroup(_("Debugging/Testing options:"));
    strUsage += HelpMessageOpt("-uacomment=<cmt>", _("Append comment to the user agent string"));
    if (showDebug)
    {
        strUsage += HelpMessageOpt("-checkblocks=<n>", strprintf(_("How many blocks to check at startup (default: %u, 0 = all)"), DEFAULT_CHECKBLOCKS));
        strUsage += HelpMessageOpt("-checklevel=<n>", strprintf(_("How thorough the block verification of -checkblocks is (0-4, default: %u)"), DEFAULT_CHECKLEVEL));
        strUsage += HelpMessageOpt("-checkblockindex", strprintf("Do a full consistency check for mapBlockIndex, setBlockIndexCandidates, chainActive and mapBlocksUnlinked occasionally. Also sets -checkmempool (default: %u)", defaultChainParams->DefaultConsistencyChecks()));
        strUsage += HelpMessageOpt("-checkmempool=<n>", strprintf("Run checks every <n> transactions (default: %u)", defaultChainParams->DefaultConsistencyChecks()));
        strUsage += HelpMessageOpt("-checkpoints", strprintf("Disable expensive verification for known chain history (default: %u)", DEFAULT_CHECKPOINTS_ENABLED));
        strUsage += HelpMessageOpt("-disablesafemode", strprintf("Disable safemode, override a real safe mode event (default: %u)", DEFAULT_DISABLE_SAFEMODE));
        strUsage += HelpMessageOpt("-deprecatedrpc=<method>", "Allows deprecated RPC method(s) to be used");
        strUsage += HelpMessageOpt("-testsafemode", strprintf("Force safe mode (default: %u)", DEFAULT_TESTSAFEMODE));
        strUsage += HelpMessageOpt("-dropmessagestest=<n>", "Randomly drop 1 of every <n> network messages");
        strUsage += HelpMessageOpt("-fuzzmessagestest=<n>", "Randomly fuzz 1 of every <n> network messages");
        strUsage += HelpMessageOpt("-stopafterblockimport", strprintf("Stop running after importing blocks from disk (default: %u)", DEFAULT_STOPAFTERBLOCKIMPORT));
        strUsage += HelpMessageOpt("-stopatheight", strprintf("Stop running after reaching the given height in the main chain (default: %u)", DEFAULT_STOPATHEIGHT));

        strUsage += HelpMessageOpt("-limitancestorcount=<n>", strprintf("Do not accept transactions if number of in-mempool ancestors is <n> or more (default: %u)", DEFAULT_ANCESTOR_LIMIT));
        strUsage += HelpMessageOpt("-limitancestorsize=<n>", strprintf("Do not accept transactions whose size with all in-mempool ancestors exceeds <n> kilobytes (default: %u)", DEFAULT_ANCESTOR_SIZE_LIMIT));
        strUsage += HelpMessageOpt("-limitdescendantcount=<n>", strprintf("Do not accept transactions if any ancestor would have <n> or more in-mempool descendants (default: %u)", DEFAULT_DESCENDANT_LIMIT));
        strUsage += HelpMessageOpt("-limitdescendantsize=<n>", strprintf("Do not accept transactions if any ancestor would have more than <n> kilobytes of in-mempool descendants (default: %u).", DEFAULT_DESCENDANT_SIZE_LIMIT));
        strUsage += HelpMessageOpt("-vbparams=deployment:start:end", "Use given start/end times for specified version bits deployment (regtest-only)");
        strUsage += HelpMessageOpt("-forkheight=<n>", "Rehearse Positronic and, by default, Seldon at this height (regtest-only)");
#ifdef ENABLE_SELDON
        strUsage += HelpMessageOpt("-seldonheight=<n>", "Override the independent Seldon activation height (regtest-only, -1 disables)");
#endif
        strUsage += HelpMessageOpt("-announceversion=<n>", strprintf("Announce this protocol version, between %d and %d, to play a node that has not upgraded (regtest-only)", MIN_PEER_PROTO_VERSION, POSITRONIC_VERSION));
        strUsage += HelpMessageOpt("-nip040height=<n>", "Override the NIP-040 asset marker fork height (regtest-only)");
        strUsage += HelpMessageOpt("-zkverifyheight=<n>", "Override ZKVERIFY activation (regtest-only, -1 disables)");
        strUsage += HelpMessageOpt("-zkpublictreeheight=<n>", "Override experimental ZK public-tree activation (regtest-only, -1 disables)");
        strUsage += HelpMessageOpt("-zkportabletreeheight=<n>", "Override experimental C6 portable-tree activation (regtest-only, -1 disables)");
        strUsage += HelpMessageOpt("-poseidonworkheight=<n>", "Override Poseidon work activation (regtest-only, -1 disables)");
        strUsage += HelpMessageOpt("-authscriptbudgetheight=<n>", "Override NIP-046 activation height (regtest-only, -1 disables)");
        strUsage += HelpMessageOpt("-assetmessageheight=<n>", "Override NIP-043 AssetMessage activation height (regtest-only)");
        strUsage += HelpMessageOpt("-inputfieldheight=<n>", "Override NIP-043 InputField activation height (regtest-only)");
        strUsage += HelpMessageOpt("-authscripttreeheight=<n>", "Override NIP-044 activation height (regtest-only)");
        strUsage += HelpMessageOpt("-merkleposeidonheight=<n>", "Override NIP-043 MerklePoseidon activation height (regtest-only)");
        strUsage += HelpMessageOpt("-assetauthheight=<n>", "Override the NIP-054 OP_CHECKASSETAUTH activation height (regtest-only)");
        strUsage += HelpMessageOpt("-txhashheight=<n>", "Override NIP-042 TXHASH activation height (regtest-only)");
        strUsage += HelpMessageOpt("-signatureopcodesheight=<n>", "Override CSFS/Ed25519/CHECKSIGADD/P-256 activation height (regtest-only)");
        strUsage += HelpMessageOpt("-optinfeaturesheight=<n>", "Override the activation height of the opt-in feature switches (regtest-only)");
#ifdef ENABLE_SELDON
#ifdef ENABLE_SELDON_LAB
        strUsage += HelpMessageOpt("-seldonlabheight=<n>", "Activate Positronic and Seldon v1 at this positive height on the isolated testnet.");
        strUsage += HelpMessageOpt("-seldonprofile=<hex>", "Require the Seldon v1 verifier fingerprint for this isolated network.");
#endif
        strUsage += HelpMessageOpt("-seldonindexlimit=<n>", "Optional local Seldon v1 identifier cap (default: unlimited).");
        strUsage += HelpMessageOpt("-seldonminingage=<n>", "Prefer eligible Seldon v1 payments waiting since a previous block when mining (0 or 1, default 0).");
        strUsage += HelpMessageOpt("-seldonrecheck=<n>", "Recheck pending Seldon v1 deposits on tip changes (0 full, 1 reuse exact proofs, 2 compare both, default 0).");
#endif
        strUsage += HelpMessageOpt("-blocktimereductionheight=<n>", "Schedule the NIP-028 block-time reduction (60s -> 30s, 1000/700/350 XNA subsidy) at this height (regtest-only)");
        strUsage += HelpMessageOpt("-strictauthscriptheight=<n>", "Override the strict AuthScript (witness v2/v3) activation height (regtest-only)");
        strUsage += HelpMessageOpt("-depinstateheight=<n>", "Override the DEPIN transfer state (open/close/seal) activation height (regtest-only)");
        strUsage += HelpMessageOpt("-rbfbanheight=<n>", "Override the no-RBF sequence rule activation height (regtest-only)");
        strUsage += HelpMessageOpt("-consensuscleanupheight=<n>", "Override the consensus cleanup (BIP-54 port) activation height (regtest-only)");
        strUsage += HelpMessageOpt("-qualifierremoveexactheight=<n>", "Override the qualifier removal and subqualifier cutoff activation height (regtest-only)");
        strUsage += HelpMessageOpt("-minertemplatefailures=<n>", "Refuse the first <n> block templates the internal miner asks for (regtest-only)");
        strUsage += HelpMessageOpt("-assetflushcrashheight=<n>", "Block height for the asset flush crash simulation (regtest-only)");
        strUsage += HelpMessageOpt("-dbmaxfilesize=<n>", strprintf("Maximum database file size in MiB (default: %d)", DEFAULT_DB_MAX_FILE_SIZE));
        strUsage += HelpMessageOpt("-genproclimit=<n>", strprintf("Limit the number of mining threads (default: %d)", DEFAULT_GENERATE_THREADS));
        strUsage += HelpMessageOpt("-assetflushcrashpoint=<n>", "Simulate a crash while writing (1: before the asset databases, 2: between them, at -assetflushcrashheight) or recovering (3) the asset state (regtest-only)");
    }
    strUsage += HelpMessageOpt("-debug=<category>", strprintf(_("Output debugging information (default: %u, supplying <category> is optional)"), 0) + ". " +
        _("If <category> is not supplied or if <category> = 1, output all debugging information.") + " " + _("<category> can be:") + " " + ListLogCategories() + ".");
    strUsage += HelpMessageOpt("-debugexclude=<category>", strprintf(_("Exclude debugging information for a category. Can be used in conjunction with -debug=1 to output debug logs for all categories except one or more specified categories.")));
    strUsage += HelpMessageOpt("-help-debug", _("Show all debugging options (usage: --help -help-debug)"));
    strUsage += HelpMessageOpt("-logips", strprintf(_("Include IP addresses in debug output (default: %u)"), DEFAULT_LOGIPS));
    strUsage += HelpMessageOpt("-logtimestamps", strprintf(_("Prepend debug output with timestamp (default: %u)"), DEFAULT_LOGTIMESTAMPS));
    if (showDebug)
    {
        strUsage += HelpMessageOpt("-logtimemicros", strprintf("Add microsecond precision to debug timestamps (default: %u)", DEFAULT_LOGTIMEMICROS));
        strUsage += HelpMessageOpt("-mocktime=<n>", "Replace actual time with <n> seconds since epoch (default: 0)");
        strUsage += HelpMessageOpt("-maxsigcachesize=<n>", strprintf("Limit sum of signature cache and script execution cache sizes to <n> MiB (default: %u)", DEFAULT_MAX_SIG_CACHE_SIZE));
        strUsage += HelpMessageOpt("-maxtipage=<n>", strprintf("Maximum tip age in seconds to consider node in initial block download (default: %u)", DEFAULT_MAX_TIP_AGE));
    }
    strUsage += HelpMessageOpt("-maxtxfee=<amt>", strprintf(_("Maximum total fees (in %s) to use in a single wallet transaction or raw transaction; setting this too low may abort large transactions (default: %s)"),
        CURRENCY_UNIT, FormatMoney(DEFAULT_TRANSACTION_MAXFEE)));
    strUsage += HelpMessageOpt("-printtoconsole", _("Send trace/debug info to console instead of debug.log file"));
    if (showDebug)
    {
        strUsage += HelpMessageOpt("-printpriority", strprintf("Log transaction fee per kB when mining blocks (default: %u)", DEFAULT_PRINTPRIORITY));
    }
    strUsage += HelpMessageOpt("-shrinkdebugfile", _("Shrink debug.log file on client startup (default: 1 when no -debug)"));

    AppendParamsHelpMessages(strUsage, showDebug);

    strUsage += HelpMessageGroup(_("Node relay options:"));
    if (showDebug) {
        strUsage += HelpMessageOpt("-acceptnonstdtxn", "Relay and mine \"non-standard\" transactions (testnet/regtest only; default: 0)");
        strUsage += HelpMessageOpt("-incrementalrelayfee=<amt>", strprintf("Fee rate (in %s/kB) used to define cost of relay, used for mempool limiting. (default: %s)", CURRENCY_UNIT, FormatMoney(DEFAULT_INCREMENTAL_RELAY_FEE)));
        strUsage += HelpMessageOpt("-dustrelayfee=<amt>", strprintf("Fee rate (in %s/kB) used to defined dust, the value of an output such that it will cost more than its value in fees at this fee rate to spend it. (default: %s)", CURRENCY_UNIT, FormatMoney(DUST_RELAY_TX_FEE)));
    }
    strUsage += HelpMessageOpt("-bytespersigop", strprintf(_("Equivalent bytes per sigop in transactions for relay and mining (default: %u)"), DEFAULT_BYTES_PER_SIGOP));
    strUsage += HelpMessageOpt("-datacarrier", strprintf(_("Relay and mine data carrier transactions (default: %u)"), DEFAULT_ACCEPT_DATACARRIER));
    strUsage += HelpMessageOpt("-datacarriersize", strprintf(_("Maximum size of data in data carrier transactions we relay and mine (default: %u, %u from the unified fork height)"), MAX_OP_RETURN_RELAY, MAX_NULL_DATA_RELAY_FORK));
    strUsage += HelpMessageOpt("-minrelaytxfee=<amt>", strprintf(_("Fees (in %s/kB) smaller than this are considered zero fee for relaying, mining and transaction creation (default: %s)"),
        CURRENCY_UNIT, FormatMoney(DEFAULT_MIN_RELAY_TX_FEE)));
    strUsage += HelpMessageOpt("-whitelistrelay", strprintf(_("Accept relayed transactions received from whitelisted peers even when not relaying transactions (default: %d)"), DEFAULT_WHITELISTRELAY));
    strUsage += HelpMessageOpt("-whitelistforcerelay", strprintf(_("Force relay of transactions from whitelisted peers even if they violate local relay policy (default: %d)"), DEFAULT_WHITELISTFORCERELAY));

    strUsage += HelpMessageGroup(_("Block creation options:"));
    strUsage += HelpMessageOpt("-blockmaxweight=<n>", strprintf(_("Set maximum BIP141 block weight (default: %d)"), MAX_BLOCK_WEIGHT - 4000));
    strUsage += HelpMessageOpt("-blockmaxsize=<n>", _("Set maximum serialized block size in bytes, witness included, and maximum BIP141 block weight to this * 4"));
    strUsage += HelpMessageOpt("-blockmintxfee=<amt>", strprintf(_("Set lowest fee rate (in %s/kB) for transactions to be included in block creation. (default: %s)"), CURRENCY_UNIT, FormatMoney(DEFAULT_BLOCK_MIN_TX_FEE)));
    if (showDebug)
        strUsage += HelpMessageOpt("-blockversion=<n>", "Override block version to test forking scenarios");

    strUsage += HelpMessageGroup(_("RPC server options:"));
    strUsage += HelpMessageOpt("-server", _("Accept command line and JSON-RPC commands"));
    strUsage += HelpMessageOpt("-rest", strprintf(_("Accept public REST requests (default: %u)"), DEFAULT_REST_ENABLE));
    strUsage += HelpMessageOpt("-rpcbind=<addr>[:port]", _("Bind to given address to listen for JSON-RPC connections. This option is ignored unless -rpcallowip is also passed. Port is optional and overrides -rpcport. Use [host]:port notation for IPv6. This option can be specified multiple times (default: 127.0.0.1 and ::1 i.e., localhost, or if -rpcallowip has been specified, 0.0.0.0 and :: i.e., all addresses)"));
    strUsage += HelpMessageOpt("-rpccookiefile=<loc>", _("Location of the auth cookie (default: data dir)"));
    strUsage += HelpMessageOpt("-rpcuser=<user>", _("Username for JSON-RPC connections"));
    strUsage += HelpMessageOpt("-rpcpassword=<pw>", _("Password for JSON-RPC connections"));
    strUsage += HelpMessageOpt("-rpcauth=<userpw>", _("Username and hashed password for JSON-RPC connections. The field <userpw> comes in the format: <USERNAME>:<SALT>$<HASH>. A canonical python script is included in share/rpcuser. The client then connects normally using the rpcuser=<USERNAME>/rpcpassword=<PASSWORD> pair of arguments. This option can be specified multiple times"));
    strUsage += HelpMessageOpt("-rpcport=<port>", strprintf(_("Listen for JSON-RPC connections on <port> (default: %u or testnet: %u)"), defaultBaseParams->RPCPort(), testnetBaseParams->RPCPort()));
    strUsage += HelpMessageOpt("-rpcallowip=<ip>", _("Allow JSON-RPC connections from specified source. Valid for <ip> are a single IP (e.g. 1.2.3.4), a network/netmask (e.g. 1.2.3.4/255.255.255.0) or a network/CIDR (e.g. 1.2.3.4/24). This option can be specified multiple times"));
    strUsage += HelpMessageOpt("-rpcserialversion", strprintf(_("Sets the serialization of raw transaction or block hex returned in non-verbose mode, non-segwit(0) or segwit(1) (default: %d)"), DEFAULT_RPC_SERIALIZE_VERSION));
    strUsage += HelpMessageOpt("-rpcthreads=<n>", strprintf(_("Set the number of threads to service RPC calls (default: %d)"), DEFAULT_HTTP_THREADS));
    if (showDebug) {
        strUsage += HelpMessageOpt("-rpcworkqueue=<n>", strprintf("Set the depth of the work queue to service RPC calls (default: %d)", DEFAULT_HTTP_WORKQUEUE));
        strUsage += HelpMessageOpt("-rpcservertimeout=<n>", strprintf("Timeout during HTTP requests (default: %d)", DEFAULT_HTTP_SERVER_TIMEOUT));
    }

    return strUsage;
}

std::string LicenseInfo()
{
    const std::string URL_SOURCE_CODE = "<https://github.com/NeuraiProject/Neurai>";
    const std::string URL_WEBSITE = "<https://neurai.org>";

    return CopyrightHolders(strprintf(_("Copyright (C) %i-%i"), 2023, COPYRIGHT_YEAR) + " ") + "\n" +
           "\n" +
           strprintf(_("Please contribute if you find %s useful. "
                       "Visit %s for further information about the software."),
               PACKAGE_NAME, URL_WEBSITE) +
           "\n" +
           strprintf(_("The source code is available from %s."),
               URL_SOURCE_CODE) +
           "\n" +
           "\n" +
           _("This is experimental software.") + "\n" +
           strprintf(_("Distributed under the MIT software license, see the accompanying file %s or %s"), "COPYING", "<https://opensource.org/licenses/MIT>") + "\n" +
           "\n" +
           strprintf(_("This product includes software developed by the OpenSSL Project for use in the OpenSSL Toolkit %s and cryptographic software written by Eric Young and UPnP software written by Thomas Bernard."), "<https://www.openssl.org>") +
           "\n";
}

static void BlockNotifyCallback(bool initialSync, const CBlockIndex *pBlockIndex)
{
    if (initialSync || !pBlockIndex)
        return;

    std::string strCmd = gArgs.GetArg("-blocknotify", "");
    if (!strCmd.empty()) {
        boost::replace_all(strCmd, "%s", pBlockIndex->GetBlockHash().GetHex());
        boost::thread t(runCommand, strCmd); // thread runs free
    }
}

static bool fHaveGenesis = false;
static boost::mutex cs_GenesisWait;
static CConditionVariable condvar_GenesisWait;

static void BlockNotifyGenesisWait(bool, const CBlockIndex *pBlockIndex)
{
    if (pBlockIndex != nullptr) {
        {
            boost::unique_lock<boost::mutex> lock_GenesisWait(cs_GenesisWait);
            fHaveGenesis = true;
        }
        condvar_GenesisWait.notify_all();
    }
}

struct CImportingNow
{
    CImportingNow() {
        assert(fImporting == false);
        fImporting = true;
    }

    ~CImportingNow() {
        assert(fImporting == true);
        fImporting = false;
    }
};


// If we're using -prune with -reindex, then delete block files that will be ignored by the
// reindex.  Since reindexing works by starting at block file 0 and looping until a blockfile
// is missing, do the same here to delete any later block files after a gap.  Also delete all
// rev files since they'll be rewritten by the reindex anyway.  This ensures that vinfoBlockFile
// is in sync with what's actually on disk by the time we start downloading, so that pruning
// works correctly.
void CleanupBlockRevFiles()
{
    std::map<std::string, fs::path> mapBlockFiles;

    // Glob all blk?????.dat and rev?????.dat files from the blocks directory.
    // Remove the rev files immediately and insert the blk file paths into an
    // ordered map keyed by block file index.
    LogPrintf("Removing unusable blk?????.dat and rev?????.dat files for -reindex with -prune\n");
    fs::path blocksdir = GetDataDir() / "blocks";
    for (fs::directory_iterator it(blocksdir); it != fs::directory_iterator(); it++) {
        if (fs::is_regular_file(*it) &&
            it->path().filename().string().length() == 12 &&
            it->path().filename().string().substr(8,4) == ".dat")
        {
            if (it->path().filename().string().substr(0,3) == "blk")
                mapBlockFiles[it->path().filename().string().substr(3,5)] = it->path();
            else if (it->path().filename().string().substr(0,3) == "rev")
                remove(it->path());
        }
    }

    // Remove all block files that aren't part of a contiguous set starting at
    // zero by walking the ordered map (keys are block file indices) by
    // keeping a separate counter.  Once we hit a gap (or if 0 doesn't exist)
    // start removing block files.
    int nContigCounter = 0;
    for (const std::pair<std::string, fs::path>& item : mapBlockFiles) {
        if (atoi(item.first) == nContigCounter) {
            nContigCounter++;
            continue;
        }
        remove(item.second);
    }
}

void ThreadImport(std::vector<fs::path> vImportFiles)
{
    const CChainParams& chainparams = GetParams();
    RenameThread("neurai-loadblk");

    {
    CImportingNow imp;

    // -reindex
    if (fReindex) {
        int nFile = 0;
        while (true) {
            CDiskBlockPos pos(nFile, 0);
            if (!fs::exists(GetBlockPosFilename(pos, "blk")))
                break; // No block files left to reindex
            FILE *file = OpenBlockFile(pos, true);
#ifdef ENABLE_SELDON
            if (!file && seldon::Configured()) {
                StartShutdown();
                return;
            }
#endif
            if (!file)
                break; // This error is logged in OpenBlockFile
            LogPrintf("Reindexing block file blk%05u.dat...\n", (unsigned int)nFile);
            LoadExternalBlockFile(chainparams, file, &pos);
            nFile++;
        }
#ifdef ENABLE_SELDON
        if (!seldon::FlushImportedBlocks(chainparams)) {
            StartShutdown();
            return;
        }
#endif
        pblocktree->WriteReindexing(false);
        fReindex = false;
        LogPrintf("Reindexing finished\n");
        // To avoid ending up in a situation without genesis block, re-try initializing (no-op if reindexing worked):
        LoadGenesisBlock(chainparams);
    }

    // LoadGenesisBlock records genesis in the block index, but an empty coins
    // database still has no active tip. Bootstrap and -loadblock files need not
    // contain genesis, so activate the available chain before accepting a child.
    {
        CValidationState state;
        if (!ActivateBestChain(state, chainparams)) {
            LogPrintf("Failed to activate chain before block import\n");
            StartShutdown();
            return;
        }
    }

    // hardcoded $DATADIR/bootstrap.dat
    fs::path pathBootstrap = GetDataDir() / "bootstrap.dat";
    if (fs::exists(pathBootstrap)) {
        FILE *file = fsbridge::fopen(pathBootstrap, "rb");
        if (file) {
            fs::path pathBootstrapOld = GetDataDir() / "bootstrap.dat.old";
            LogPrintf("Importing bootstrap.dat...\n");
            LoadExternalBlockFile(chainparams, file);
            RenameOver(pathBootstrap, pathBootstrapOld);
        } else {
            LogPrintf("Warning: Could not open bootstrap file %s\n", pathBootstrap.string());
        }
    }

    // -loadblock=
    for (const fs::path& path : vImportFiles) {
        FILE *file = fsbridge::fopen(path, "rb");
        if (file) {
            LogPrintf("Importing blocks file %s...\n", path.string());
            LoadExternalBlockFile(chainparams, file);
        } else {
            LogPrintf("Warning: Could not open blocks file %s\n", path.string());
        }
    }

    // scan for better chains in the block chain database, that are not yet connected in the active best chain
    CValidationState state;
    if (!ActivateBestChain(state, chainparams)) {
        LogPrintf("Failed to connect best block");
        StartShutdown();
    }

    if (gArgs.GetBoolArg("-stopafterblockimport", DEFAULT_STOPAFTERBLOCKIMPORT)) {
        LogPrintf("Stopping after block import\n");
        StartShutdown();
    }
    } // End scope of CImportingNow
    if (gArgs.GetArg("-persistmempool", DEFAULT_PERSIST_MEMPOOL)) {
        LoadMempool();
        fDumpMempoolLater = !fRequestShutdown;
    }
}

/** Sanity checks
 *  Ensure that Neurai is running in a usable environment with all
 *  necessary library support.
 */
bool InitSanityCheck(void)
{
    if(!ECC_InitSanityCheck()) {
        InitError("Elliptic curve cryptography sanity check failure. Aborting.");
        return false;
    }

    if (!glibc_sanity_test() || !glibcxx_sanity_test())
        return false;

    if (!Random_SanityCheck()) {
        InitError("OS cryptographic RNG sanity check failure. Aborting.");
        return false;
    }

    if (!MCL_InitSanityCheck()) {
        InitError("BN254 cryptography sanity check failure. Aborting.");
        return false;
    }

    if (!PQ_InitSanityCheck()) {
        InitError("Post-quantum cryptography (ML-DSA-44) sanity check failure. Check liboqs. Aborting.");
        return false;
    }

    if (!mlkem768::SanityCheck()) {
        InitError("Post-quantum cryptography (ML-KEM-768) sanity check failure. Check liboqs. Aborting.");
        return false;
    }

    return true;
}

bool AppInitServers(boost::thread_group& threadGroup)
{
    RPCServer::OnStarted(&OnRPCStarted);
    RPCServer::OnStopped(&OnRPCStopped);
    if (!InitHTTPServer())
        return false;
    if (!StartRPC())
        return false;
    if (!StartHTTPRPC())
        return false;
    if (gArgs.GetBoolArg("-rest", DEFAULT_REST_ENABLE) && !StartREST())
        return false;
    if (!StartHTTPServer())
        return false;
    return true;
}

// Parameter interaction based on rules
void InitParameterInteraction()
{
    // when specifying an explicit binding address, you want to listen on it
    // even when -connect or -proxy is specified
    if (gArgs.IsArgSet("-bind")) {
        if (gArgs.SoftSetBoolArg("-listen", true))
            LogPrintf("%s: parameter interaction: -bind set -> setting -listen=1\n", __func__);
    }
    if (gArgs.IsArgSet("-whitebind")) {
        if (gArgs.SoftSetBoolArg("-listen", true))
            LogPrintf("%s: parameter interaction: -whitebind set -> setting -listen=1\n", __func__);
    }

    if (gArgs.IsArgSet("-connect")) {
        // when only connecting to trusted nodes, do not seed via DNS, or listen by default
        if (gArgs.SoftSetBoolArg("-dnsseed", false))
            LogPrintf("%s: parameter interaction: -connect set -> setting -dnsseed=0\n", __func__);
        if (gArgs.SoftSetBoolArg("-listen", false))
            LogPrintf("%s: parameter interaction: -connect set -> setting -listen=0\n", __func__);
    }

    if (gArgs.IsArgSet("-proxy")) {
        // to protect privacy, do not listen by default if a default proxy server is specified
        if (gArgs.SoftSetBoolArg("-listen", false))
            LogPrintf("%s: parameter interaction: -proxy set -> setting -listen=0\n", __func__);
        // to protect privacy, do not use UPNP when a proxy is set. The user may still specify -listen=1
        // to listen locally, so don't rely on this happening through -listen below.
        if (gArgs.SoftSetBoolArg("-upnp", false))
            LogPrintf("%s: parameter interaction: -proxy set -> setting -upnp=0\n", __func__);
        // to protect privacy, do not discover addresses by default
        if (gArgs.SoftSetBoolArg("-discover", false))
            LogPrintf("%s: parameter interaction: -proxy set -> setting -discover=0\n", __func__);
    }

    if (!gArgs.GetBoolArg("-listen", DEFAULT_LISTEN)) {
        // do not map ports or try to retrieve public IP when not listening (pointless)
        if (gArgs.SoftSetBoolArg("-upnp", false))
            LogPrintf("%s: parameter interaction: -listen=0 -> setting -upnp=0\n", __func__);
        if (gArgs.SoftSetBoolArg("-discover", false))
            LogPrintf("%s: parameter interaction: -listen=0 -> setting -discover=0\n", __func__);
        if (gArgs.SoftSetBoolArg("-listenonion", false))
            LogPrintf("%s: parameter interaction: -listen=0 -> setting -listenonion=0\n", __func__);
    }

    if (gArgs.IsArgSet("-externalip")) {
        // if an explicit public IP is specified, do not try to find others
        if (gArgs.SoftSetBoolArg("-discover", false))
            LogPrintf("%s: parameter interaction: -externalip set -> setting -discover=0\n", __func__);
    }

    // disable whitelistrelay in blocksonly mode
    if (gArgs.GetBoolArg("-blocksonly", DEFAULT_BLOCKSONLY)) {
        if (gArgs.SoftSetBoolArg("-whitelistrelay", false))
            LogPrintf("%s: parameter interaction: -blocksonly=1 -> setting -whitelistrelay=0\n", __func__);
    }

    // Forcing relay from whitelisted hosts implies we will accept relays from them in the first place.
    if (gArgs.GetBoolArg("-whitelistforcerelay", DEFAULT_WHITELISTFORCERELAY)) {
        if (gArgs.SoftSetBoolArg("-whitelistrelay", true))
            LogPrintf("%s: parameter interaction: -whitelistforcerelay=1 -> setting -whitelistrelay=1\n", __func__);
    }

    if (gArgs.IsArgSet("-blockmaxsize")) {
        unsigned int max_size = gArgs.GetArg("-blockmaxsize", 0);
        if (gArgs.SoftSetArg("-blockmaxweight", strprintf("%d", max_size * WITNESS_SCALE_FACTOR))) {
            LogPrintf("%s: parameter interaction: -blockmaxsize=%d -> setting -blockmaxweight=%d\n", __func__, max_size, max_size * WITNESS_SCALE_FACTOR);
        } else {
            LogPrintf("%s: -blockmaxweight is set, so -blockmaxsize=%d only limits the serialized size\n", __func__, max_size);
        }
    }
}

static std::string ResolveErrMsg(const char * const optname, const std::string& strBind)
{
    return strprintf(_("Cannot resolve -%s address: '%s'"), optname, strBind);
}

void InitLogging()
{
    fPrintToConsole = gArgs.GetBoolArg("-printtoconsole", false);
    fLogTimestamps = gArgs.GetBoolArg("-logtimestamps", DEFAULT_LOGTIMESTAMPS);
    fLogTimeMicros = gArgs.GetBoolArg("-logtimemicros", DEFAULT_LOGTIMEMICROS);
    fLogIPs = gArgs.GetBoolArg("-logips", DEFAULT_LOGIPS);

    LogPrintf("\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n");
    LogPrintf("Neurai version %s\n", FormatFullVersion());
}

namespace { // Variables internal to initialization process only

int nMaxConnections;
int nUserMaxConnections;
int nFD;
ServiceFlags nLocalServices = NODE_NETWORK;

} // namespace

[[noreturn]] static void new_handler_terminate()
{
    // Rather than throwing std::bad-alloc if allocation fails, terminate
    // immediately to (try to) avoid chain corruption.
    // Since LogPrintf may itself allocate memory, set the handler directly
    // to terminate first.
    std::set_new_handler(std::terminate);
    LogPrintf("Error: Out of memory. Terminating.\n");

    // The log was successful, terminate now.
    std::terminate();
};

bool AppInitBasicSetup()
{
    // ********************************************************* Step 1: setup
#ifdef _MSC_VER
    // Turn off Microsoft heap dump noise
    _CrtSetReportMode(_CRT_WARN, _CRTDBG_MODE_FILE);
    _CrtSetReportFile(_CRT_WARN, CreateFileA("NUL", GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, 0));
    // Disable confusing "helpful" text message on abort, Ctrl-C
    _set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
#endif
#ifdef WIN32
    // Enable Data Execution Prevention (DEP)
    // Minimum supported OS versions: WinXP SP3, WinVista >= SP1, Win Server 2008
    // A failure is non-critical and needs no further attention!
#ifndef PROCESS_DEP_ENABLE
    // We define this here, because GCCs winbase.h limits this to _WIN32_WINNT >= 0x0601 (Windows 7),
    // which is not correct. Can be removed, when GCCs winbase.h is fixed!
#define PROCESS_DEP_ENABLE 0x00000001
#endif
    typedef BOOL (WINAPI *PSETPROCDEPPOL)(DWORD);
    PSETPROCDEPPOL setProcDEPPol = (PSETPROCDEPPOL)GetProcAddress(GetModuleHandleA("Kernel32.dll"), "SetProcessDEPPolicy");
    if (setProcDEPPol != nullptr) setProcDEPPol(PROCESS_DEP_ENABLE);
#endif

    if (!SetupNetworking())
        return InitError("Initializing networking failed");

#ifndef WIN32
    if (!gArgs.GetBoolArg("-sysperms", false)) {
        umask(077);
    }

    // Clean shutdown on SIGTERM
    registerSignalHandler(SIGTERM, HandleSIGTERM);
    registerSignalHandler(SIGINT, HandleSIGTERM);

    // Reopen debug.log on SIGHUP
    registerSignalHandler(SIGHUP, HandleSIGHUP);

    // Ignore SIGPIPE, otherwise it will bring the daemon down if the client closes unexpectedly
    signal(SIGPIPE, SIG_IGN);
#endif

    std::set_new_handler(new_handler_terminate);

    return true;
}

/** The DePIN service is optional. A part of it that cannot start does not keep
 *  the node from starting: the node runs without the service and says which
 *  part failed, at start-up, in the warnings and in the answers of the depin
 *  commands. The first failure is the one reported. */
static void DepinServiceFailed(const std::string& strReason)
{
    if (!GetDepinServiceFailure().empty())
        return;
    SetDepinServiceFailure(strReason);
    g_depinMCPWorker.reset();
    pDepinMsgPool.reset();
    std::string strPart = strReason;
    while (!strPart.empty() && strPart.back() == '.')
        strPart.pop_back();
    const std::string strMessage = strprintf(_("The DePIN service is not running: %s. The node runs without it."), strPart);
    SetMiscWarning(strMessage);
    InitWarning(strMessage);
}

bool AppInitParameterInteraction()
{
    const CChainParams& chainparams = GetParams();
#ifdef ENABLE_SELDON
    for (const char* flag : {"-c8clabheight", "-c8cprofile", "-c8bindexlimit", "-c8pminingage", "-c8precheck"}) {
        if (gArgs.IsArgSet(flag))
            return InitError(std::string("Retired pool option, remove ") + flag);
    }
#ifdef ENABLE_SELDON_LAB
    int32_t labHeight = 0;
    if (chainparams.NetworkIDString() != CBaseChainParams::TESTNET ||
        !ParseInt32(gArgs.GetArg("-seldonlabheight", ""), &labHeight) ||
        labHeight < 1 || labHeight == Consensus::NO_ACTIVATION_HEIGHT || !seldon::Settings().valid() ||
        gArgs.GetArgs("-connect") != std::vector<std::string>{"0"} ||
        gArgs.GetBoolArg("-dnsseed", true) || gArgs.GetBoolArg("-discover", true) ||
        gArgs.IsArgSet("-addnode") || gArgs.IsArgSet("-seednode") || gArgs.IsArgSet("-whitebind") ||
        (gArgs.GetBoolArg("-listen", true) && gArgs.GetArgs("-bind") != std::vector<std::string>{"127.0.0.1"}))
        return InitError("Seldon v1 isolated testnet requires -testnet, an explicit -seldonlabheight and -seldonprofile, "
                         "-connect=0 -dnsseed=0 -discover=0 and loopback binding or -listen=0");
    if (seldon_ipa::neurai_seldon_isolated_testnet() != seldon_ipa::LAB_ABI)
        return InitError("Seldon v1 testnet lab requires a matching Rust build");
    UpdateUnifiedForkHeight(labHeight);
    UpdateSeldonHeight(labHeight);
#else
    if (gArgs.IsArgSet("-seldonlabheight") ||
        (gArgs.IsArgSet("-seldonheight") && !chainparams.MineBlocksOnDemand()) || gArgs.IsArgSet("-seldonprofile"))
        return InitError("Seldon activation and verifier are fixed by the network. Remove laboratory overrides.");
    if (seldon_ipa::neurai_seldon_public_network() != seldon_ipa::PUBLIC_ABI)
        return InitError("Seldon v1 requires a matching public verifier");
#endif
    const auto miningAge = gArgs.GetArg("-seldonminingage", "0");
    if (miningAge != "0" && miningAge != "1")
        return InitError("-seldonminingage must be 0 or 1");
#endif
    // ********************************************************* Step 2: parameter interactions

    // also see: InitParameterInteraction()

    // A chainstate-only rebuild needs every block, starting at genesis.
    if (gArgs.GetArg("-prune", 0)) {
        if (gArgs.GetBoolArg("-reindex-chainstate", false))
            return InitError(_("Prune mode is incompatible with -reindex-chainstate. Remove -reindex-chainstate to start normally. If a rebuild is required, use -reindex and expect a full blockchain download."));
        if (gArgs.GetBoolArg("-txindex", DEFAULT_TXINDEX))
            return InitError(_("Prune mode is incompatible with -txindex."));
    }

    // -disablemessaging means -assetmessages=0; refuse the contradiction (NIP-048 A2)
    if (gArgs.GetBoolArg("-disablemessaging", false) && gArgs.GetBoolArg("-assetmessages", false))
        return InitError(_("-disablemessaging cannot be combined with -assetmessages=1."));

    // -bind and -whitebind can't be set when not listening
    size_t nUserBind = gArgs.GetArgs("-bind").size() + gArgs.GetArgs("-whitebind").size();
    if (nUserBind != 0 && !gArgs.GetBoolArg("-listen", DEFAULT_LISTEN)) {
        return InitError("Cannot set -bind or -whitebind together with -listen=0");
    }

    // Make sure enough file descriptors are available
    int nBind = std::max(nUserBind, size_t(1));
    nUserMaxConnections = gArgs.GetArg("-maxconnections", DEFAULT_MAX_PEER_CONNECTIONS);
    nMaxConnections = std::max(nUserMaxConnections, 0);

    // Trim requested connection counts, to fit into system limitations
    nMaxConnections = std::max(std::min(nMaxConnections, (int)(FD_SETSIZE - nBind - MIN_CORE_FILEDESCRIPTORS - MAX_ADDNODE_CONNECTIONS)), 0);
    nFD = RaiseFileDescriptorLimit(nMaxConnections + MIN_CORE_FILEDESCRIPTORS + MAX_ADDNODE_CONNECTIONS);
    if (nFD < MIN_CORE_FILEDESCRIPTORS)
        return InitError(_("Not enough file descriptors available."));
    nMaxConnections = std::min(nFD - MIN_CORE_FILEDESCRIPTORS - MAX_ADDNODE_CONNECTIONS, nMaxConnections);

    if (nMaxConnections < nUserMaxConnections)
        InitWarning(strprintf(_("Reducing -maxconnections from %d to %d, because of system limitations."), nUserMaxConnections, nMaxConnections));

    // ********************************************************* Step 3: parameter-to-internal-flags
    if (gArgs.IsArgSet("-debug")) {
        // Special-case: if -debug=0/-nodebug is set, turn off debugging messages
        const std::vector<std::string> categories = gArgs.GetArgs("-debug");

        if (find(categories.begin(), categories.end(), std::string("0")) == categories.end()) {
            for (const auto& cat : categories) {
                uint32_t flag = 0;
                if (!GetLogCategory(&flag, &cat)) {
                    InitWarning(strprintf(_("Unsupported logging category %s=%s."), "-debug", cat));
                    continue;
                }
                logCategories |= flag;
            }
        }
    }

    // Now remove the logging categories which were explicitly excluded
    for (const std::string& cat : gArgs.GetArgs("-debugexclude")) {
        uint32_t flag = 0;
        if (!GetLogCategory(&flag, &cat)) {
            InitWarning(strprintf(_("Unsupported logging category %s=%s."), "-debugexclude", cat));
            continue;
        }
        logCategories &= ~flag;
    }

    // Check for -debugnet
    if (gArgs.GetBoolArg("-debugnet", false))
        InitWarning(_("Unsupported argument -debugnet ignored, use -debug=net."));
    // Check for -socks - as this is a privacy risk to continue, exit here
    if (gArgs.IsArgSet("-socks"))
        return InitError(_("Unsupported argument -socks found. Setting SOCKS version isn't possible anymore, only SOCKS5 proxies are supported."));
    // Check for -tor - as this is a privacy risk to continue, exit here
    if (gArgs.GetBoolArg("-tor", false))
        return InitError(_("Unsupported argument -tor found, use -onion."));

    if (gArgs.GetBoolArg("-benchmark", false))
        InitWarning(_("Unsupported argument -benchmark ignored, use -debug=bench."));

    if (gArgs.GetBoolArg("-whitelistalwaysrelay", false))
        InitWarning(_("Unsupported argument -whitelistalwaysrelay ignored, use -whitelistrelay and/or -whitelistforcerelay."));

    if (gArgs.IsArgSet("-blockminsize"))
        InitWarning("Unsupported argument -blockminsize ignored.");

    // Checkmempool and checkblockindex default to true in regtest mode
    int ratio = std::min<int>(std::max<int>(gArgs.GetArg("-checkmempool", chainparams.DefaultConsistencyChecks() ? 1 : 0), 0), 1000000);
    if (ratio != 0) {
        mempool.setSanityCheck(1.0 / ratio);
    }
    fCheckBlockIndex = gArgs.GetBoolArg("-checkblockindex", chainparams.DefaultConsistencyChecks());
    fCheckpointsEnabled = gArgs.GetBoolArg("-checkpoints", DEFAULT_CHECKPOINTS_ENABLED);

    hashAssumeValid = uint256S(gArgs.GetArg("-assumevalid", chainparams.GetConsensus().defaultAssumeValid.GetHex()));
    if (!hashAssumeValid.IsNull())
        LogPrintf("Assuming ancestors of block %s have valid signatures.\n", hashAssumeValid.GetHex());
    else
        LogPrintf("Validating signatures for all blocks.\n");

    if (gArgs.IsArgSet("-minimumchainwork")) {
        const std::string minChainWorkStr = gArgs.GetArg("-minimumchainwork", "");
        if (!IsHexNumber(minChainWorkStr)) {
            return InitError(strprintf("Invalid non-hex (%s) minimum chain work value specified", minChainWorkStr));
        }
        nMinimumChainWork = UintToArith256(uint256S(minChainWorkStr));
    } else {
        nMinimumChainWork = UintToArith256(chainparams.GetConsensus().nMinimumChainWork);
    }
    LogPrintf("Setting nMinimumChainWork=%s\n", nMinimumChainWork.GetHex());
    if (nMinimumChainWork < UintToArith256(chainparams.GetConsensus().nMinimumChainWork)) {
        LogPrintf("Warning: nMinimumChainWork set below default value of %s\n", chainparams.GetConsensus().nMinimumChainWork.GetHex());
    }

    // mempool limits
    int64_t nMempoolSizeMax = gArgs.GetArg("-maxmempool", DEFAULT_MAX_MEMPOOL_SIZE) * 1000000;
    int64_t nMempoolSizeMin = gArgs.GetArg("-limitdescendantsize", DEFAULT_DESCENDANT_SIZE_LIMIT) * 1000 * 40;
    if (nMempoolSizeMax < 0 || nMempoolSizeMax < nMempoolSizeMin)
        return InitError(strprintf(_("-maxmempool must be at least %d MB"), std::ceil(nMempoolSizeMin / 1000000.0)));
    // incremental relay fee sets the amount the mempool min fee increases above the feerate of txs evicted
    // due to mempool limiting.
    if (gArgs.IsArgSet("-incrementalrelayfee"))
    {
        CAmount n = 0;
        if (!ParseMoney(gArgs.GetArg("-incrementalrelayfee", ""), n))
            return InitError(AmountErrMsg("incrementalrelayfee", gArgs.GetArg("-incrementalrelayfee", "")));
        incrementalRelayFee = CFeeRate(n);
    }

    // -par=0 means autodetect, but nScriptCheckThreads==0 means no concurrency
    nScriptCheckThreads = gArgs.GetArg("-par", DEFAULT_SCRIPTCHECK_THREADS);
    if (nScriptCheckThreads <= 0)
        nScriptCheckThreads += GetNumCores();
    if (nScriptCheckThreads <= 1)
        nScriptCheckThreads = 0;
    else if (nScriptCheckThreads > MAX_SCRIPTCHECK_THREADS)
        nScriptCheckThreads = MAX_SCRIPTCHECK_THREADS;

    // block pruning; get the amount of disk space (in MiB) to allot for block & undo files
    int64_t nPruneArg = gArgs.GetArg("-prune", 0);
    if (nPruneArg < 0) {
        return InitError(_("Prune cannot be configured with a negative value."));
    }
    nPruneTarget = (uint64_t) nPruneArg * 1024 * 1024;
    if (nPruneArg == 1) {  // manual pruning: -prune=1
        LogPrintf("Block pruning enabled.  Use RPC call pruneblockchain(height) to manually prune block and undo files.\n");
        nPruneTarget = std::numeric_limits<uint64_t>::max();
        fPruneMode = true;
    } else if (nPruneTarget) {
        if (nPruneTarget < MIN_DISK_SPACE_FOR_BLOCK_FILES) {
            return InitError(strprintf(_("Prune configured below the minimum of %d MiB.  Please use a higher number."), MIN_DISK_SPACE_FOR_BLOCK_FILES / 1024 / 1024));
        }
        LogPrintf("Prune configured to target %uMiB on disk for block and undo files.\n", nPruneTarget / 1024 / 1024);
        fPruneMode = true;
    }

    RegisterAllCoreRPCCommands(tableRPC);
#ifdef ENABLE_WALLET
    RegisterWalletRPC(tableRPC);
#endif

    nConnectTimeout = gArgs.GetArg("-timeout", DEFAULT_CONNECT_TIMEOUT);
    if (nConnectTimeout <= 0)
        nConnectTimeout = DEFAULT_CONNECT_TIMEOUT;

    if (gArgs.IsArgSet("-minrelaytxfee")) {
        CAmount n = 0;
        if (!ParseMoney(gArgs.GetArg("-minrelaytxfee", ""), n)) {
            return InitError(AmountErrMsg("minrelaytxfee", gArgs.GetArg("-minrelaytxfee", "")));
        }
        // High fee check is done afterward in WalletParameterInteraction()
        ::minRelayTxFee = CFeeRate(n);
    } else if (incrementalRelayFee > ::minRelayTxFee) {
        // Allow only setting incrementalRelayFee to control both
        ::minRelayTxFee = incrementalRelayFee;
        LogPrintf("Increasing minrelaytxfee to %s to match incrementalrelayfee\n",::minRelayTxFee.ToString());
    }

    // Sanity check argument for min fee for including tx in block
    // TODO: Harmonize which arguments need sanity checking and where that happens
    if (gArgs.IsArgSet("-blockmintxfee"))
    {
        CAmount n = 0;
        if (!ParseMoney(gArgs.GetArg("-blockmintxfee", ""), n))
            return InitError(AmountErrMsg("blockmintxfee", gArgs.GetArg("-blockmintxfee", "")));
    }

    // Feerate used to define dust.  Shouldn't be changed lightly as old
    // implementations may inadvertently create non-standard transactions
    if (gArgs.IsArgSet("-dustrelayfee"))
    {
        CAmount n = 0;
        if (!ParseMoney(gArgs.GetArg("-dustrelayfee", ""), n) || 0 == n)
            return InitError(AmountErrMsg("dustrelayfee", gArgs.GetArg("-dustrelayfee", "")));
        dustRelayFee = CFeeRate(n);
    }

    fRequireStandard = !gArgs.GetBoolArg("-acceptnonstdtxn", false);
    if (chainparams.RequireStandard() && !fRequireStandard)
        return InitError(strprintf("acceptnonstdtxn is not currently supported for %s chain", chainparams.NetworkIDString()));
    // This defaults all chains to requiring standard transactions; testnet and regtest can use "-acceptnonstdtxn" to over-ride, but mainnet cannot
    // Note that as previously coded, the "-acceptnonstdtxn" switch was broken. Bitcoin fixed this differently in their PR#15891
    nBytesPerSigOp = gArgs.GetArg("-bytespersigop", nBytesPerSigOp);

#ifdef ENABLE_WALLET
    if (!WalletParameterInteraction())
        return false;
#endif

    fIsBareMultisigStd = gArgs.GetBoolArg("-permitbaremultisig", DEFAULT_PERMIT_BAREMULTISIG);
    fAcceptDatacarrier = gArgs.GetBoolArg("-datacarrier", DEFAULT_ACCEPT_DATACARRIER);
    // Without -datacarriersize the limit follows the unified fork (GetMaxNullDataRelay)
    fMaxDatacarrierBytesSet = gArgs.IsArgSet("-datacarriersize");
    nMaxDatacarrierBytes = gArgs.GetArg("-datacarriersize", MAX_OP_RETURN_RELAY);

    // Option to startup with mocktime set (used for regression testing):
    SetMockTime(gArgs.GetArg("-mocktime", 0)); // SetMockTime(0) is a no-op

    if (gArgs.GetBoolArg("-peerbloomfilters", DEFAULT_PEERBLOOMFILTERS))
        nLocalServices = ServiceFlags(nLocalServices | NODE_BLOOM);

    if (gArgs.GetArg("-rpcserialversion", DEFAULT_RPC_SERIALIZE_VERSION) < 0)
        return InitError("rpcserialversion must be non-negative.");

    if (gArgs.GetArg("-rpcserialversion", DEFAULT_RPC_SERIALIZE_VERSION) > 1)
        return InitError("unknown rpcserialversion requested.");

    nMaxTipAge = gArgs.GetArg("-maxtipage", DEFAULT_MAX_TIP_AGE);

    // Transaction replacement (BIP 125) was removed, and from nNoRbfHeight the
    // consensus rejects replaceability signals. Refuse a configuration that
    // asks for it, with the former syntax ("1" or a mode list naming "fee");
    // "0" is accepted and ignored so existing configuration files still load.
    if (gArgs.IsArgSet("-mempoolreplacement")) {
        const std::string strReplacementModeList = gArgs.GetArg("-mempoolreplacement", "");
        std::vector<std::string> vstrReplacementModes;
        boost::split(vstrReplacementModes, strReplacementModeList, boost::is_any_of(","));
        if (gArgs.GetBoolArg("-mempoolreplacement", false) ||
            std::find(vstrReplacementModes.begin(), vstrReplacementModes.end(), "fee") != vstrReplacementModes.end()) {
            return InitError(_("Transaction replacement (-mempoolreplacement) is no longer supported: conflicting transactions are always rejected."));
        }
    }

    if (gArgs.IsArgSet("-vbparams")) {
        // Allow overriding version bits parameters for testing
        if (!chainparams.MineBlocksOnDemand()) {
            return InitError("Version bits parameters may only be overridden on regtest.");
        }
        for (const std::string& strDeployment : gArgs.GetArgs("-vbparams")) {
            std::vector<std::string> vDeploymentParams;
            boost::split(vDeploymentParams, strDeployment, boost::is_any_of(":"));
            if (vDeploymentParams.size() != 3) {
                return InitError("Version bits parameters malformed, expecting deployment:start:end");
            }
            int64_t nStartTime, nTimeout;
            if (!ParseInt64(vDeploymentParams[1], &nStartTime)) {
                return InitError(strprintf("Invalid nStartTime (%s)", vDeploymentParams[1]));
            }
            if (!ParseInt64(vDeploymentParams[2], &nTimeout)) {
                return InitError(strprintf("Invalid nTimeout (%s)", vDeploymentParams[2]));
            }
            bool found = false;
            for (int j=0; j<(int)Consensus::MAX_VERSION_BITS_DEPLOYMENTS; ++j)
            {
                if (vDeploymentParams[0].compare(VersionBitsDeploymentInfo[j].name) == 0) {
                    UpdateVersionBitsParameters(Consensus::DeploymentPos(j), nStartTime, nTimeout);
                    found = true;
                    LogPrintf("Setting version bits activation parameters for %s to start=%ld, timeout=%ld\n", vDeploymentParams[0], nStartTime, nTimeout);
                    break;
                }
            }
            if (!found) {
                return InitError(strprintf("Invalid deployment (%s)", vDeploymentParams[0]));
            }
        }
    }

    if (gArgs.IsArgSet("-forkheight")) {
        // Unified fork: every rule at one height, as on mainnet. Applied before
        // the single-rule options, which can still move one rule away from it.
        if (!chainparams.MineBlocksOnDemand()) {
            return InitError("The unified fork height may only be overridden on regtest.");
        }
        int64_t nHeight;
        if (!ParseInt64(gArgs.GetArg("-forkheight", ""), &nHeight) || nHeight < 0 || nHeight > std::numeric_limits<int>::max()) {
            return InitError(strprintf("Invalid -forkheight (%s)", gArgs.GetArg("-forkheight", "")));
        }
        UpdateUnifiedForkHeight(static_cast<int>(nHeight));
        LogPrintf("Setting every Positronic activation height to %ld\n", nHeight);
#ifdef ENABLE_SELDON
        // Preserve the combined regtest rehearsal for existing callers.
        UpdateSeldonHeight(static_cast<int>(nHeight));
#endif
    }
    if (gArgs.IsArgSet("-seldonheight")) {
#if defined(ENABLE_SELDON) && !defined(ENABLE_SELDON_LAB)
        int32_t height;
        if (!chainparams.MineBlocksOnDemand() || !ParseInt32(gArgs.GetArg("-seldonheight", ""), &height) ||
            height < -1 || height == Consensus::NO_ACTIVATION_HEIGHT)
            return InitError("Invalid -seldonheight (regtest only, use -1 to disable)");
        UpdateSeldonHeight(height == -1 ? Consensus::NO_ACTIVATION_HEIGHT : height);
#else
        return InitError("-seldonheight requires a public verifier on regtest");
#endif
    }

    if (gArgs.IsArgSet("-announceversion")) {
        if (!chainparams.MineBlocksOnDemand()) {
            return InitError("The announced protocol version may only be overridden on regtest.");
        }
        int64_t nVersion;
        if (!ParseInt64(gArgs.GetArg("-announceversion", ""), &nVersion) || nVersion < MIN_PEER_PROTO_VERSION || nVersion > POSITRONIC_VERSION) {
            return InitError(strprintf("Invalid -announceversion (%s)", gArgs.GetArg("-announceversion", "")));
        }
        UpdateProtocolVersion(static_cast<int>(nVersion));
        LogPrintf("Announcing protocol version %ld\n", nVersion);
    }

    if (gArgs.IsArgSet("-nip040height")) {
        // NIP-040: allow overriding the asset marker fork height for testing
        if (!chainparams.MineBlocksOnDemand()) {
            return InitError("NIP-040 marker height may only be overridden on regtest.");
        }
        int64_t nHeight;
        if (!ParseInt64(gArgs.GetArg("-nip040height", ""), &nHeight) || nHeight < 0 || nHeight > std::numeric_limits<int>::max()) {
            return InitError(strprintf("Invalid -nip040height (%s)", gArgs.GetArg("-nip040height", "")));
        }
        UpdateAssetMarkerNip040Height(static_cast<int>(nHeight));
        LogPrintf("Setting NIP-040 asset marker fork height to %ld\n", nHeight);
    }

    if (gArgs.IsArgSet("-assetmessageheight")) {
        if (!chainparams.MineBlocksOnDemand()) return InitError("AssetMessage height may only be overridden on regtest.");
        int64_t height;
        if (!ParseInt64(gArgs.GetArg("-assetmessageheight", ""), &height) || height < 0 || height > std::numeric_limits<int>::max())
            return InitError("Invalid -assetmessageheight");
        UpdateAssetMessageHeight(static_cast<int>(height));
    }

    if (gArgs.IsArgSet("-inputfieldheight")) {
        if (!chainparams.MineBlocksOnDemand()) return InitError("InputField height may only be overridden on regtest.");
        int64_t height;
        if (!ParseInt64(gArgs.GetArg("-inputfieldheight", ""), &height) || height < 0 || height > std::numeric_limits<int>::max())
            return InitError("Invalid -inputfieldheight");
        UpdateInputFieldHeight(static_cast<int>(height));
    }

    if (gArgs.IsArgSet("-authscripttreeheight")) {
        if (!chainparams.MineBlocksOnDemand()) return InitError("AuthScript tree height may only be overridden on regtest.");
        int64_t height;
        if (!ParseInt64(gArgs.GetArg("-authscripttreeheight", ""), &height) || height < 0 || height > std::numeric_limits<int>::max())
            return InitError("Invalid -authscripttreeheight");
        UpdateAuthScriptTreeHeight(static_cast<int>(height));
    }
    if (gArgs.IsArgSet("-zkverifyheight")) {
        if (!chainparams.MineBlocksOnDemand()) return InitError("ZKVERIFY height may only be overridden on regtest.");
        int64_t height;
        if (!ParseInt64(gArgs.GetArg("-zkverifyheight", ""), &height) || height < -1 || height > std::numeric_limits<int>::max())
            return InitError("Invalid -zkverifyheight");
        UpdateZKVerifyHeight(height == -1 ? std::numeric_limits<int>::max() : static_cast<int>(height));
    }
    if (gArgs.IsArgSet("-zkpublictreeheight")) {
        if (!chainparams.MineBlocksOnDemand()) return InitError("ZK public-tree height may only be overridden on regtest.");
        int64_t height;
        if (!ParseInt64(gArgs.GetArg("-zkpublictreeheight", ""), &height) || height < -1 || height > std::numeric_limits<int>::max())
            return InitError("Invalid -zkpublictreeheight");
        UpdateZKPublicTreeHeight(height == -1 ? std::numeric_limits<int>::max() : static_cast<int>(height));
    }
    if (gArgs.IsArgSet("-zkportabletreeheight")) {
        if (!chainparams.MineBlocksOnDemand()) return InitError("ZK portable-tree height may only be overridden on regtest.");
        int64_t height;
        if (!ParseInt64(gArgs.GetArg("-zkportabletreeheight", ""), &height) || height < -1 || height > std::numeric_limits<int>::max())
            return InitError("Invalid -zkportabletreeheight");
        UpdateZKPortableTreeHeight(height == -1 ? std::numeric_limits<int>::max() : static_cast<int>(height));
    }
    if (gArgs.IsArgSet("-poseidonworkheight")) {
        if (!chainparams.MineBlocksOnDemand()) return InitError("Poseidon work height may only be overridden on regtest.");
        int64_t height;
        if (!ParseInt64(gArgs.GetArg("-poseidonworkheight", ""), &height) || height < -1 || height > std::numeric_limits<int>::max())
            return InitError("Invalid -poseidonworkheight");
        UpdatePoseidonWorkHeight(height == -1 ? std::numeric_limits<int>::max() : static_cast<int>(height));
    }
    if (gArgs.IsArgSet("-authscriptbudgetheight")) {
        if (!chainparams.MineBlocksOnDemand()) return InitError("AuthScript budget height may only be overridden on regtest.");
        int64_t height;
        if (!ParseInt64(gArgs.GetArg("-authscriptbudgetheight", ""), &height) || height < -1 || height > std::numeric_limits<int>::max())
            return InitError("Invalid -authscriptbudgetheight");
        UpdateAuthScriptBudgetHeight(height == -1 ? std::numeric_limits<int>::max() : static_cast<int>(height));
    }
    if (gArgs.IsArgSet("-merkleposeidonheight")) {
        if (!chainparams.MineBlocksOnDemand()) return InitError("MerklePoseidon height may only be overridden on regtest.");
        int64_t height;
        if (!ParseInt64(gArgs.GetArg("-merkleposeidonheight", ""), &height) || height < 0 || height > std::numeric_limits<int>::max())
            return InitError("Invalid -merkleposeidonheight");
        UpdateMerklePoseidonHeight(static_cast<int>(height));
    }

    if (gArgs.IsArgSet("-assetauthheight")) {
        if (!chainparams.MineBlocksOnDemand()) return InitError("OP_CHECKASSETAUTH height may only be overridden on regtest.");
        int64_t height;
        if (!ParseInt64(gArgs.GetArg("-assetauthheight", ""), &height) || height < 0 || height > std::numeric_limits<int>::max())
            return InitError("Invalid -assetauthheight");
        UpdateAssetAuthHeight(static_cast<int>(height));
    }

    if (gArgs.IsArgSet("-txhashheight")) {
        if (!chainparams.MineBlocksOnDemand()) return InitError("TXHASH height may only be overridden on regtest.");
        int64_t height;
        if (!ParseInt64(gArgs.GetArg("-txhashheight", ""), &height) || height < 0 || height > std::numeric_limits<int>::max())
            return InitError("Invalid -txhashheight");
        UpdateTxHashHeight(static_cast<int>(height));
        LogPrintf("Setting TXHASH activation height to %ld\n", height);
    }

    if (gArgs.IsArgSet("-signatureopcodesheight")) {
        if (!chainparams.MineBlocksOnDemand()) return InitError("Signature opcode height may only be overridden on regtest.");
        int64_t height;
        if (!ParseInt64(gArgs.GetArg("-signatureopcodesheight", ""), &height) || height < 0 || height > std::numeric_limits<int>::max())
            return InitError("Invalid -signatureopcodesheight");
        UpdateSignatureOpcodesHeight(static_cast<int>(height));
        LogPrintf("Setting signature opcode activation height to %ld\n", height);
    }

    if (gArgs.IsArgSet("-optinfeaturesheight")) {
        if (!chainparams.MineBlocksOnDemand()) return InitError("Opt-in feature height may only be overridden on regtest.");
        int64_t height;
        if (!ParseInt64(gArgs.GetArg("-optinfeaturesheight", ""), &height) || height < 0 || height > std::numeric_limits<int>::max())
            return InitError("Invalid -optinfeaturesheight");
        UpdateOptInFeaturesHeight(static_cast<int>(height));
        LogPrintf("Setting opt-in feature activation height to %ld\n", height);
    }

#ifdef ENABLE_SELDON
    // Check the effective height after the Positronic and single-rule overrides.
    const auto recheck = gArgs.GetArg("-seldonrecheck", "0");
    if (recheck != "0" && recheck != "1" && recheck != "2")
        return InitError("Invalid -seldonrecheck value, expected 0, 1 or 2");
    // Validation uses the block index. Wallet scans and payment recovery
    // also need the historical block bodies.
    if (fPruneMode && gArgs.GetBoolArg("-seldonwallet", false))
        return InitError("The Seldon v1 wallet requires unpruned block history. Use -prune=0 or -seldonwallet=0.");
    if (gArgs.GetBoolArg("-seldonwallet", false) && !seldon::Configured())
        return InitError("Seldon v1 has no activation height on this network");
#ifdef ENABLE_SELDON_LAB
    if (GetParams().GetConsensus().nOptInFeaturesHeight != labHeight || seldon::ActivationHeight() != labHeight)
        return InitError("Seldon v1 lab height must match Positronic");
#endif
#endif

    if (gArgs.IsArgSet("-blocktimereductionheight")) {
        if (!chainparams.MineBlocksOnDemand()) return InitError("The block-time reduction height may only be overridden on regtest.");
        int64_t height;
        if (!ParseInt64(gArgs.GetArg("-blocktimereductionheight", ""), &height) || height < 0 || height > std::numeric_limits<int>::max())
            return InitError("Invalid -blocktimereductionheight");
        UpdateBlockTimeReductionHeight(static_cast<int>(height));
        LogPrintf("Setting NIP-028 block-time reduction height to %ld\n", height);
    }

    if (gArgs.IsArgSet("-strictauthscriptheight")) {
        // Strict AuthScript families (witness v2/v3): allow overriding the activation height for testing
        if (!chainparams.MineBlocksOnDemand()) {
            return InitError("Strict AuthScript activation height may only be overridden on regtest.");
        }
        int64_t nHeight;
        if (!ParseInt64(gArgs.GetArg("-strictauthscriptheight", ""), &nHeight) || nHeight < 0 || nHeight > std::numeric_limits<int>::max()) {
            return InitError(strprintf("Invalid -strictauthscriptheight (%s)", gArgs.GetArg("-strictauthscriptheight", "")));
        }
        UpdateStrictAuthScriptHeight(static_cast<int>(nHeight));
        LogPrintf("Setting strict AuthScript activation height to %ld\n", nHeight);
    }

    if (gArgs.IsArgSet("-depinstateheight")) {
        // DEPIN transfer state: allow overriding the activation height for testing
        if (!chainparams.MineBlocksOnDemand()) {
            return InitError("DEPIN transfer state height may only be overridden on regtest.");
        }
        int64_t nHeight;
        if (!ParseInt64(gArgs.GetArg("-depinstateheight", ""), &nHeight) || nHeight < 0 || nHeight > std::numeric_limits<int>::max()) {
            return InitError(strprintf("Invalid -depinstateheight (%s)", gArgs.GetArg("-depinstateheight", "")));
        }
        UpdateDepinTransferStateHeight(static_cast<int>(nHeight));
        LogPrintf("Setting DEPIN transfer state activation height to %ld\n", nHeight);
    }

    if (gArgs.IsArgSet("-rbfbanheight")) {
        if (!chainparams.MineBlocksOnDemand()) {
            return InitError("The no-RBF sequence rule height may only be overridden on regtest.");
        }
        int64_t nHeight;
        if (!ParseInt64(gArgs.GetArg("-rbfbanheight", ""), &nHeight) || nHeight < 0 || nHeight > std::numeric_limits<int>::max()) {
            return InitError(strprintf("Invalid -rbfbanheight (%s)", gArgs.GetArg("-rbfbanheight", "")));
        }
        UpdateNoRbfHeight(static_cast<int>(nHeight));
        LogPrintf("Setting no-RBF sequence rule activation height to %ld\n", nHeight);
    }

    if (gArgs.IsArgSet("-consensuscleanupheight")) {
        if (!chainparams.MineBlocksOnDemand()) {
            return InitError("The consensus cleanup height may only be overridden on regtest.");
        }
        int64_t nHeight;
        if (!ParseInt64(gArgs.GetArg("-consensuscleanupheight", ""), &nHeight) || nHeight < 0 || nHeight > std::numeric_limits<int>::max()) {
            return InitError(strprintf("Invalid -consensuscleanupheight (%s)", gArgs.GetArg("-consensuscleanupheight", "")));
        }
        UpdateConsensusCleanupHeight(static_cast<int>(nHeight));
        LogPrintf("Setting consensus cleanup activation height to %ld\n", nHeight);
    }

    if (gArgs.IsArgSet("-qualifierremoveexactheight")) {
        if (!chainparams.MineBlocksOnDemand()) {
            return InitError("The qualifier rule height may only be overridden on regtest.");
        }
        int64_t nHeight;
        if (!ParseInt64(gArgs.GetArg("-qualifierremoveexactheight", ""), &nHeight) || nHeight < 0 || nHeight > std::numeric_limits<int>::max()) {
            return InitError(strprintf("Invalid -qualifierremoveexactheight (%s)", gArgs.GetArg("-qualifierremoveexactheight", "")));
        }
        UpdateQualifierRemoveExactHeight(static_cast<int>(nHeight));
        LogPrintf("Setting qualifier rule activation height to %ld\n", nHeight);
    }
    return true;
}

/** NIP-048 A2: whether a legacy asset module opens its stores. An explicit
 *  option wins; otherwise the module is active when its default says so or when
 *  the data directory already has its store, so existing nodes keep working and
 *  fresh nodes do not create stores they never use. Disabling never deletes. */
static bool LegacyAssetModuleActive(const std::string& strArg, bool fDefault, const char* pszDir)
{
    if (gArgs.IsArgSet(strArg))
        return gArgs.GetBoolArg(strArg, false);
    return fDefault || fs::exists(GetDataDir() / pszDir);
}

static bool LockDataDirectory(bool probeOnly)
{
    std::string strDataDir = GetDataDir().string();

    // Make sure only a single Neurai process is using the data directory.
    fs::path pathLockFile = GetDataDir() / ".lock";
    FILE* file = fsbridge::fopen(pathLockFile, "a"); // empty lock file; created if it doesn't exist.
    if (file) fclose(file);

    try {
        static boost::interprocess::file_lock lock(pathLockFile.string().c_str());
        if (!lock.try_lock()) {
            return InitError(strprintf(_("Cannot obtain a lock on data directory %s. %s is probably already running."), strDataDir, _(PACKAGE_NAME)));
        }
        if (probeOnly) {
            lock.unlock();
        }
    } catch(const boost::interprocess::interprocess_exception& e) {
        return InitError(strprintf(_("Cannot obtain a lock on data directory %s. %s is probably already running.") + " %s.", strDataDir, _(PACKAGE_NAME), e.what()));
    }

    // ********************************************************* Chat Mempool validation
    if (gArgs.GetBoolArg("-depinmsg", false)) {
        if (!gArgs.GetBoolArg("-assetindex", false)) {
            DepinServiceFailed(_("DePIN messaging requires -assetindex to be enabled. "
                            "Please add assetindex=1 to your configuration and restart with -reindex"));
        }

        std::string token = gArgs.GetArg("-depinmsgtoken", "");
        if (token.empty()) {
            DepinServiceFailed(_("DePIN messaging enabled but no token specified. "
                            "Use -depinmsgtoken=&TOKENNAME"));
        }

        // Fail fast here (Step 4) rather than inside CDepinMsgPool::Initialize()
        // (Step 11): an operator with a pending reindex would otherwise wait for
        // the whole block index load before learning the token is unusable.
        // Safe to call GetParams() indirectly: SelectParams() already ran.
        std::string tokenError;
        if (!IsValidDepinMessagingToken(token, tokenError)) {
            DepinServiceFailed(strprintf(_("Invalid -depinmsgtoken '%s': %s"), token, tokenError));
        }

        // One pool, one mode, fixed for the life of the process
        DepinMode mode;
        if (!ParseDepinMode(gArgs.GetArg("-depinmode", "classic"), mode)) {
            DepinServiceFailed(strprintf(_("Invalid -depinmode '%s': use classic or pq"), gArgs.GetArg("-depinmode", "")));
        } else {
            SetDepinMode(mode);
        }
        const int64_t slot = gArgs.GetArg("-depinidentityslot", 0);
        if (slot < 0 || slot > 0x7fffffff) {
            DepinServiceFailed(_("Invalid -depinidentityslot: must be 0..2147483647"));
        } else if (gArgs.IsArgSet("-depinidentityslot") && mode != DepinMode::PQ) {
            DepinServiceFailed(_("-depinidentityslot is only used with -depinmode=pq"));
        }
    }

    return true;
}

bool AppInitSanityChecks()
{
    // ********************************************************* Step 4: sanity checks

    // Initialize elliptic curve code
    std::string sha256_algo = SHA256AutoDetect();
    LogPrintf("Using the '%s' SHA256 implementation\n", sha256_algo);
    RandomInit();
    ECC_Start();
    globalVerifyHandle.reset(new ECCVerifyHandle());

    // Sanity check
    if (!InitSanityCheck())
        return InitError(strprintf(_("Initialization sanity check failed. %s is shutting down."), _(PACKAGE_NAME)));

    // Probe the data directory lock to give an early error message, if possible
    // We cannot hold the data directory lock here, as the forking for daemon() hasn't yet happened,
    // and a fork will cause weird behavior to it.
    return LockDataDirectory(true);
}

bool AppInitLockDataDirectory()
{
    // After daemonization get the data directory lock again and hold on to it until exit
    // This creates a slight window for a race condition to happen, however this condition is harmless: it
    // will at most make us exit without printing a message to console.
    if (!LockDataDirectory(false)) {
        // Detailed error printed inside LockDataDirectory
        return false;
    }
    return true;
}

// Called before a partial rebuild can wipe assets or coins. The best header
// may be far ahead of the actual index writer. Use only durable coins heads.
static std::string CheckDestinationIndexes(const CChainParams& params, CBlockTreeDB& db, bool& writeSchema)
{
    bool address = false, spent = false, pubkey = false;
    db.ReadFlag("addressindex", address);
    db.ReadFlag("spentindex", spent);
    db.ReadFlag("pubkeyindex", pubkey);
    if (!address && !spent && !pubkey) return {};

    const bool mainnet = params.NetworkIDString() == CBaseChainParams::MAIN;
    const auto& consensus = params.GetConsensus();
    bool legacy = false;
    int previous = Consensus::NO_ACTIVATION_HEIGHT;
    if (!db.ReadDestinationIndexSchema(legacy, previous) || (legacy && (!mainnet || pubkey)))
        return _("Incompatible or unreadable destination index format");

    writeSchema = legacy || previous != consensus.nStrictAuthScriptHeight;
    // Only a Mainnet directory can be reopened by 1.0.7, which connects blocks
    // from H without updating the marker. No 1.0.7 node runs the reset testnet.
    const bool verifyCheckpoints = mainnet && consensus.nSeldonHeight != Consensus::NO_ACTIVATION_HEIGHT;
    if (!writeSchema && !verifyCheckpoints) return {};

    std::vector<uint256> heads;
    // A restart before the first coins flush has no heads to verify. Adoption
    // and height changes still require positive evidence of a pre-fork tip.
    if (!CCoinsViewDB::ReadIndexHeads(heads) || (heads.empty() && writeSchema))
        return _("Cannot determine the chainstate tip for the destination indexes");

    const int64_t scanStart = GetTimeMicros();
    size_t records = 0;
    for (const auto& head : heads) {
        CDiskBlockIndex block;
        if (!db.ReadIndexBlock(head, block))
            return _("Cannot resolve a chainstate block for the destination indexes");
        if (writeSchema && (Consensus::IsHeightActive(block.nHeight, previous) ||
                            consensus.IsStrictAuthScriptActive(block.nHeight)))
            return _("The destination indexes have reached their previous or requested activation height");
#ifdef ENABLE_SELDON
        if (!verifyCheckpoints) continue;
        uint256 hash = head;
        while (block.nHeight >= consensus.nSeldonHeight) {
            if (ShutdownRequested()) return {};
            seldon::Record record;
            if (!seldon::Load(db, hash, record))
                return strprintf(_("Missing or invalid Seldon checkpoint at height %d for the destination indexes"), block.nHeight);
            ++records;
            if (block.nHeight == consensus.nSeldonHeight) break;
            const int parentHeight = block.nHeight - 1;
            hash = block.hashPrev;
            if (!db.ReadIndexBlock(hash, block) || block.nHeight != parentHeight)
                return _("Cannot verify the destination index history");
        }
#endif
    }
    if (verifyCheckpoints)
        LogPrintf("Destination indexes: checked %u Seldon checkpoints across %u heads in %.2f ms\n",
                  records, heads.size(), (GetTimeMicros() - scanStart) / 1000.0);
    return {};
}

bool AppInitMain(boost::thread_group& threadGroup, CScheduler& scheduler)
{
    const CChainParams& chainparams = GetParams();
    // ********************************************************* Step 4a: application initialization
#ifndef WIN32
    CreatePidFile(GetPidFile(), getpid());
#endif
    if (gArgs.GetBoolArg("-shrinkdebugfile", logCategories == BCLog::NONE)) {
        // Do this first since it both loads a bunch of debug.log into memory,
        // and because this needs to happen before any other debug.log printing
        ShrinkDebugFile();
    }

    if (fPrintToDebugLog)
        OpenDebugLog();

    if (!fLogTimestamps)
        LogPrintf("Startup time: %s\n", DateTimeStrFormat("%Y-%m-%d %H:%M:%S", GetTime()));
    LogPrintf("Default data directory %s\n", GetDefaultDataDir().string());
    LogPrintf("Using data directory %s\n", GetDataDir().string());
    LogPrintf("Using config file %s\n", GetConfigFile(gArgs.GetArg("-conf", NEURAI_CONF_FILENAME)).string());
    LogPrintf("Using at most %i automatic connections (%i file descriptors available)\n", nMaxConnections, nFD);

    InitSignatureCache();
    InitScriptExecutionCache();

    LogPrintf("Using %u threads for script verification\n", nScriptCheckThreads);
    if (nScriptCheckThreads) {
        for (int i=0; i<nScriptCheckThreads-1; i++)
            threadGroup.create_thread(&ThreadScriptCheck);
    }

    // Start the lightweight task scheduler thread
    CScheduler::Function serviceLoop = boost::bind(&CScheduler::serviceQueue, &scheduler);
    threadGroup.create_thread(boost::bind(&TraceThread<CScheduler::Function>, "scheduler", serviceLoop));

    GetMainSignals().RegisterBackgroundSignalScheduler(scheduler);
#ifdef ENABLE_SELDON
    if (seldon::Configured()) scheduler.scheduleEvery([] {
        if (!ShutdownRequested()) seldon::RetryPending();
    }, 1000);
#endif

    /* Start the RPC server already.  It will be started in "warmup" mode
     * and not really process calls already (but it will signify connections
     * that the server is there and will be ready later).  Warmup mode will
     * be disabled when initialisation is finished.
     */
    if (gArgs.GetBoolArg("-server", false))
    {
        uiInterface.InitMessage.connect(SetRPCWarmupStatus);
        if (!AppInitServers(threadGroup))
            return InitError(_("Unable to start HTTP server. See debug log for details."));
    }

    int64_t nStart;

    // ********************************************************* Step 5: verify wallet database integrity
#ifdef ENABLE_WALLET
    if (!VerifyWallets())
        return false;
#endif

    bool fGenerate = gArgs.GetBoolArg("-regtest", false) ? false : DEFAULT_GENERATE;
    // Generate coins in the background
    GenerateNeurais(fGenerate, gArgs.GetArg("-genproclimit", DEFAULT_GENERATE_THREADS), chainparams);

    // ********************************************************* Step 6: network initialization
    // Note that we absolutely cannot open any actual connections
    // until the very end ("start node") as the UTXO/block state
    // is not yet setup and may end up being set up twice if we
    // need to reindex later.

    assert(!g_connman);
    g_connman = std::unique_ptr<CConnman>(new CConnman(GetRand(std::numeric_limits<uint64_t>::max()), GetRand(std::numeric_limits<uint64_t>::max())));
    CConnman& connman = *g_connman;

    peerLogic.reset(new PeerLogicValidation(&connman, scheduler));
    RegisterValidationInterface(peerLogic.get());

    // sanitize comments per BIP-0014, format user agent and check total size
    std::vector<std::string> uacomments;
#ifdef CLIENT_BUILD_TAG
    // Build tag chosen when compiling (--with-build-tag), announced before any -uacomment
    uacomments.push_back(CLIENT_BUILD_TAG);
#endif
    for (const std::string& cmt : gArgs.GetArgs("-uacomment")) {
        if (cmt != SanitizeString(cmt, SAFE_CHARS_UA_COMMENT))
            return InitError(strprintf(_("User Agent comment (%s) contains unsafe characters."), cmt));
        uacomments.push_back(cmt);
    }
    strSubVersion = FormatSubVersion(CLIENT_NAME, CLIENT_VERSION, uacomments);
    if (strSubVersion.size() > MAX_SUBVERSION_LENGTH) {
        return InitError(strprintf(_("Total length of network version string (%i) exceeds maximum length (%i). Reduce the number or size of uacomments."),
            strSubVersion.size(), MAX_SUBVERSION_LENGTH));
    }

    if (gArgs.IsArgSet("-onlynet")) {
        std::set<enum Network> nets;
        for (const std::string& snet : gArgs.GetArgs("-onlynet")) {
            enum Network net = ParseNetwork(snet);
            if (net == NET_UNROUTABLE)
                return InitError(strprintf(_("Unknown network specified in -onlynet: '%s'"), snet));
            nets.insert(net);
        }
        for (int n = 0; n < NET_MAX; n++) {
            enum Network net = (enum Network)n;
            if (!nets.count(net))
                SetLimited(net);
        }
    }

    // Check for host lookup allowed before parsing any network related parameters
    fNameLookup = gArgs.GetBoolArg("-dns", DEFAULT_NAME_LOOKUP);

    bool proxyRandomize = gArgs.GetBoolArg("-proxyrandomize", DEFAULT_PROXYRANDOMIZE);
    // -proxy sets a proxy for all outgoing network traffic
    // -noproxy (or -proxy=0) as well as the empty string can be used to not set a proxy, this is the default
    std::string proxyArg = gArgs.GetArg("-proxy", "");
    SetLimited(NET_TOR);
    if (proxyArg != "" && proxyArg != "0") {
        CService proxyAddr;
        if (!Lookup(proxyArg.c_str(), proxyAddr, 9050, fNameLookup)) {
            return InitError(strprintf(_("Invalid -proxy address or hostname: '%s'"), proxyArg));
        }

        proxyType addrProxy = proxyType(proxyAddr, proxyRandomize);
        if (!addrProxy.IsValid())
            return InitError(strprintf(_("Invalid -proxy address or hostname: '%s'"), proxyArg));

        SetProxy(NET_IPV4, addrProxy);
        SetProxy(NET_IPV6, addrProxy);
        SetProxy(NET_TOR, addrProxy);
        SetNameProxy(addrProxy);
        SetLimited(NET_TOR, false); // by default, -proxy sets onion as reachable, unless -noonion later
    }

    // -onion can be used to set only a proxy for .onion, or override normal proxy for .onion addresses
    // -noonion (or -onion=0) disables connecting to .onion entirely
    // An empty string is used to not override the onion proxy (in which case it defaults to -proxy set above, or none)
    std::string onionArg = gArgs.GetArg("-onion", "");
    if (onionArg != "") {
        if (onionArg == "0") { // Handle -noonion/-onion=0
            SetLimited(NET_TOR); // set onions as unreachable
        } else {
            CService onionProxy;
            if (!Lookup(onionArg.c_str(), onionProxy, 9050, fNameLookup)) {
                return InitError(strprintf(_("Invalid -onion address or hostname: '%s'"), onionArg));
            }
            proxyType addrOnion = proxyType(onionProxy, proxyRandomize);
            if (!addrOnion.IsValid())
                return InitError(strprintf(_("Invalid -onion address or hostname: '%s'"), onionArg));
            SetProxy(NET_TOR, addrOnion);
            SetLimited(NET_TOR, false);
        }
    }

    // see Step 2: parameter interactions for more information about these
    fListen = gArgs.GetBoolArg("-listen", DEFAULT_LISTEN);
    fDiscover = gArgs.GetBoolArg("-discover", true);
    fRelayTxes = !gArgs.GetBoolArg("-blocksonly", DEFAULT_BLOCKSONLY);

    for (const std::string& strAddr : gArgs.GetArgs("-externalip")) {
        CService addrLocal;
        if (Lookup(strAddr.c_str(), addrLocal, GetListenPort(), fNameLookup) && addrLocal.IsValid())
            AddLocal(addrLocal, LOCAL_MANUAL);
        else
            return InitError(ResolveErrMsg("externalip", strAddr));
    }

#if ENABLE_ZMQ
    pzmqNotificationInterface = CZMQNotificationInterface::Create();

    if (pzmqNotificationInterface) {
        RegisterValidationInterface(pzmqNotificationInterface);
    }
#endif
    uint64_t nMaxOutboundLimit = 0; //unlimited unless -maxuploadtarget is set
    uint64_t nMaxOutboundTimeframe = MAX_UPLOAD_TIMEFRAME;

    if (gArgs.IsArgSet("-maxuploadtarget")) {
        nMaxOutboundLimit = gArgs.GetArg("-maxuploadtarget", DEFAULT_MAX_UPLOAD_TARGET)*1024*1024;
    }

    // ********************************************************* Step 7: load block chain

    fReindex = gArgs.GetBoolArg("-reindex", false);
    bool fReindexChainState = gArgs.GetBoolArg("-reindex-chainstate", false);
    fSilentPaymentIndex = gArgs.GetBoolArg("-silentpaymentindex", DEFAULT_SILENTPAYMENTINDEX);
    const int nCheckSilentPaymentIndex = gArgs.GetArg("-checksilentpaymentindex", DEFAULT_CHECKSILENTPAYMENTINDEX);
    if (nCheckSilentPaymentIndex < 0)
        return InitError(_("-checksilentpaymentindex must not be negative"));
    fChannelMessageIndex = gArgs.GetBoolArg("-channelmessageindex", DEFAULT_CHANNELMESSAGEINDEX);
    if (fChannelMessageIndex && gArgs.GetArg("-prune", 0))
        return InitError(_("Prune mode is incompatible with -channelmessageindex."));

    // block tree db settings
    size_t dbMaxFileSize = gArgs.GetArg("-dbmaxfilesize", DEFAULT_DB_MAX_FILE_SIZE) << 20;

    LogPrintf("Block index database configuration:\n");
    LogPrintf("* Using %d MB files\n", (dbMaxFileSize / 1024 / 1024));

    // cache size calculations
    int64_t nTotalCache = (gArgs.GetArg("-dbcache", nDefaultDbCache) << 20);
    nTotalCache = std::max(nTotalCache, nMinDbCache << 20); // total cache cannot be less than nMinDbCache
    nTotalCache = std::min(nTotalCache, nMaxDbCache << 20); // total cache cannot be greater than nMaxDbcache
    int64_t nBlockTreeDBCache = nTotalCache / 8;
    nBlockTreeDBCache = std::min(nBlockTreeDBCache, (gArgs.GetBoolArg("-txindex", DEFAULT_TXINDEX) ? nMaxBlockDBAndTxIndexCache : nMaxBlockDBCache) << 20);
    nTotalCache -= nBlockTreeDBCache;
    int64_t nCoinDBCache = std::min(nTotalCache / 2, (nTotalCache / 4) + (1 << 23)); // use 25%-50% of the remainder for disk cache
    nCoinDBCache = std::min(nCoinDBCache, nMaxCoinsDBCache << 20); // cap total coins db cache
    nTotalCache -= nCoinDBCache;
    nCoinCacheUsage = nTotalCache; // the rest goes to in-memory cache
    int64_t nMempoolSizeMax = gArgs.GetArg("-maxmempool", DEFAULT_MAX_MEMPOOL_SIZE) * 1000000;
    LogPrintf("Cache configuration:\n");
    LogPrintf("* Using %.1fMiB for block index database\n", nBlockTreeDBCache * (1.0 / 1024 / 1024));
    LogPrintf("* Using %.1fMiB for chain state database\n", nCoinDBCache * (1.0 / 1024 / 1024));
    LogPrintf("* Using %.1fMiB for in-memory UTXO set (plus up to %.1fMiB of unused mempool space)\n", nCoinCacheUsage * (1.0 / 1024 / 1024), nMempoolSizeMax * (1.0 / 1024 / 1024));

    bool fLoaded = false;
    while (!fLoaded && !fRequestShutdown) {
        bool fReset = fReindex;
        // Consensus-derived databases (basic assets and restricted assets) must be
        // wiped and rebuilt together with the chainstate on -reindex-chainstate and on
        // the automatic chainstate rebuild below. Otherwise replaying blocks can hit an
        // asset or restriction left over from an abandoned branch and abort on re-issue.
        // messages / myrestricted / rewards are intentionally left untouched here.
        const bool fWipeDerivedState = fReset || fReindexChainState;
        // Set when the load detects the chainstate tip is missing from the sanitized
        // block index and we deliberately break out to retry with a chainstate rebuild
        // (below). An explicit flag, not an empty error string, so an unrelated future
        // break is never silently treated as a retry.
        bool fRebuildChainState = false;
        bool fullReindexRequired = false;
        std::string pruneWarning = fPruneMode ?
            _("Rebuilding with -reindex may require downloading the entire blockchain.") : "";
        std::string strLoadError;

        uiInterface.InitMessage(_("Loading block index..."));

        nStart = GetTimeMillis();
        do {
            try {
#ifdef ENABLE_SELDON
                if (fWipeDerivedState) {
                    const auto profileError = seldon::CheckBeforeRebuild(nBlockTreeDBCache, dbMaxFileSize);
                    if (!profileError.empty()) return InitError(profileError);
                }
#endif
                UnloadBlockIndex();
                delete pcoinsTip;
                pcoinsTip = nullptr;
                delete pcoinsdbview;
                pcoinsdbview = nullptr;
                delete pcoinscatcher;
                pcoinscatcher = nullptr;
                delete pblocktree;
                pblocktree = nullptr;
                pblocktree = new CBlockTreeDB(nBlockTreeDBCache, false, fReset, dbMaxFileSize);

                // Disabling pruning does not restore deleted blocks. Check the
                // stored flag before a partial rebuild can wipe the asset DBs.
                if (fReindexChainState && !fReset) {
                    bool pruned = false;
                    if (pblocktree->ReadFlag("prunedblockfiles", pruned) && pruned)
                        return InitError(_("Block files have been pruned. A rebuild requires -reindex and a full blockchain download."));
                }

                bool writeDestinationSchema = false;
                if (!fReset) {
                    const auto problem = CheckDestinationIndexes(chainparams, *pblocktree, writeDestinationSchema);
                    if (ShutdownRequested()) break;
                    if (!problem.empty()) {
                        bool pruned = false;
                        if (pblocktree->ReadFlag("prunedblockfiles", pruned) && pruned)
                            pruneWarning = _("This requires a full blockchain download on a pruned node.");
                        fullReindexRequired = true;
                        strLoadError = problem + _(". Rebuild the indexes using -reindex");
                        break;
                    }
                }

                /** XNA START */
                {
                    // Basic assets
                    delete passets;
                    delete passetsdb;
                    delete passetsCache;

                    // Messaging assets
                    delete pmessagedb;
                    delete pmessagechanneldb;
                    delete pMessagesCache;
                    delete pMessagesSeenAddressCache;
                    delete pMessageSubscribedChannelsCache;

                    // My restricted assets
                    delete pmyrestricteddb;

                    // Restricted assets
                    delete prestricteddb;
                    delete passetsVerifierCache;
                    delete passetsQualifierCache;
                    delete passetsRestrictionCache;
                    delete passetsSelfRestrictionCache;
                    delete passetsGlobalRestrictionCache;
                    delete passetsDepinTransferStateCache;

                    //  Rewards
                    delete pSnapshotRequestDb;
                    delete pAssetSnapshotDb;
                    delete pDistributeSnapshotDb;

                    // Basic assets
                    passetsdb = new CAssetsDB(nBlockTreeDBCache, false, fWipeDerivedState);
                    passets = new CAssetsCache();
                    passetsCache = new CLRUCache<std::string, CDatabasedAssetData>(MAX_CACHE_ASSETS_SIZE);

                    // Messaging assets. Inactive: no stores and fMessaging off, which
                    // every messaging path already checks.
                    pmessagedb = nullptr;
                    pmessagechanneldb = nullptr;
                    pMessagesCache = nullptr;
                    pMessagesSeenAddressCache = nullptr;
                    pMessageSubscribedChannelsCache = nullptr;
                    fMessaging = !gArgs.GetBoolArg("-disablemessaging", false) &&
                                 LegacyAssetModuleActive("-assetmessages", false, "messages");
                    if (fMessaging) {
                        pMessagesCache = new CLRUCache<std::string, CMessage>(1000);
                        pMessageSubscribedChannelsCache = new CLRUCache<std::string, int>(1000);
                        pMessagesSeenAddressCache = new CLRUCache<std::string, int>(1000);
                        pmessagedb = new CMessageDB(nBlockTreeDBCache, false, false);
                        pmessagechanneldb = new CMessageChannelDB(nBlockTreeDBCache, false, false);
                    }
                    LogPrintf("Messaging is %s\n", fMessaging ? "enabled" : "disabled");

                    // My restricted assets
                    pmyrestricteddb = new CMyRestrictedDB(nBlockTreeDBCache, false, false);

                    // Restricted assets
                    prestricteddb = new CRestrictedDB(nBlockTreeDBCache, false, fWipeDerivedState);
                    SetAssetStateRecoveryPending();
                    passetsVerifierCache = new CLRUCache<std::string, CNullAssetTxVerifierString>(
                            MAX_CACHE_ASSETS_SIZE);
                    passetsQualifierCache = new CLRUCache<std::string, int8_t>(MAX_CACHE_ASSETS_SIZE);
                    passetsRestrictionCache = new CLRUCache<std::string, int8_t>(MAX_CACHE_ASSETS_SIZE);
                    passetsSelfRestrictionCache = new CLRUCache<std::string, int8_t>(MAX_CACHE_ASSETS_SIZE);
                    passetsGlobalRestrictionCache = new CLRUCache<std::string, int8_t>(MAX_CACHE_ASSETS_SIZE);
                    passetsDepinTransferStateCache = new CLRUCache<std::string, int8_t>(MAX_CACHE_ASSETS_SIZE);

                    // Rewards. Inactive: null stores, which the snapshot step in
                    // ConnectTip and every reward RPC already check.
                    pSnapshotRequestDb = nullptr;
                    pAssetSnapshotDb = nullptr;
                    pDistributeSnapshotDb = nullptr;
                    const bool fRewards = LegacyAssetModuleActive("-assetrewards",
                            gArgs.GetBoolArg("-assetindex", DEFAULT_ASSETINDEX), "rewards");
                    if (fRewards) {
                        pSnapshotRequestDb = new CSnapshotRequestDB(nBlockTreeDBCache, false, false);
                        pAssetSnapshotDb = new CAssetSnapshotDB(nBlockTreeDBCache, false, false);
                        pDistributeSnapshotDb = new CDistributeSnapshotRequestDB(nBlockTreeDBCache, false, false);
                    }
                    LogPrintf("Asset rewards are %s\n", fRewards ? "enabled" : "disabled");

                    // Read for fAssetIndex to make sure that we only load asset address balances if it if true
                    pblocktree->ReadFlag("assetindex", fAssetIndex);
                    // Need to load assets before we verify the database
                    if (!passetsdb->LoadAssets()) {
                        strLoadError = _("Failed to load Assets Database");
                        break;
                    }

                    if (!passetsdb->ResetReissuedMempoolState())
                        LogPrintf("Failed to erase the stored pending reissue state\n");

                    LogPrintf("Successfully loaded assets from database.\nCache of assets size: %d\n",
                              passetsCache->Size());
                }
                /** XNA END */

                if (fReset) {
                    pblocktree->WriteReindexing(true);
                    //If we're reindexing in prune mode, wipe away unusable block files and all undo data files
                    if (fPruneMode)
                        CleanupBlockRevFiles();
                }

                if (fRequestShutdown) break;

                // LoadBlockIndex will load fTxIndex from the db, or set it if
                // we're reindexing. It will also load fHavePruned if we've
                // ever removed a block file from disk.
                // Note that it also sets fReindex based on the disk flag!
                // From here on out fReindex and fReset mean something different!
                std::string powLoadError;
                if (!LoadBlockIndex(chainparams, &powLoadError)) {
                    if (!powLoadError.empty()) return InitError(powLoadError);
                    strLoadError = _("Error loading block database");
                    break;
                }
                // If the loaded chain has a wrong genesis, bail out immediately
                // (we're likely using a testnet datadir, or the other way around).
                if (!mapBlockIndex.empty() && mapBlockIndex.count(chainparams.GetConsensus().hashGenesisBlock) == 0)
                    return InitError(_("Incorrect or no genesis block found. Wrong datadir for network?"));
#ifdef ENABLE_SELDON
                // A profile mismatch must never trigger the generic rebuild prompt.
                const auto profileError = seldon::CheckImportProfile();
                if (!profileError.empty()) return InitError(profileError);
#endif

                // Check for changed -txindex state
                if (fTxIndex != gArgs.GetBoolArg("-txindex", DEFAULT_TXINDEX)) {
                    fullReindexRequired = true;
                    strLoadError = _("You need to rebuild the database using -reindex to change -txindex");
                    break;
                }

                if (fAssetIndex != gArgs.GetBoolArg("-assetindex", DEFAULT_ASSETINDEX)) {
                    InitWarning(_("The stored asset index setting differs from -assetindex. "
                                  "The existing setting remains active until you rebuild with -reindex."));
                }

                // Check for changed -addressindex state
                if (fAddressIndex != gArgs.GetBoolArg("-addressindex", DEFAULT_ADDRESSINDEX)) {
                    fullReindexRequired = true;
                    strLoadError = _("You need to rebuild the database using -reindex to change -addressindex");
                    break;
                }

                // Check for changed -spentindex state
                if (fSpentIndex != gArgs.GetBoolArg("-spentindex", DEFAULT_SPENTINDEX)) {
                    fullReindexRequired = true;
                    strLoadError = _("You need to rebuild the database using -reindex to change -spentindex");
                    break;
                }

                // Check for changed -timestampindex state
                if (fTimestampIndex != gArgs.GetBoolArg("-timestampindex", DEFAULT_TIMESTAMPINDEX)) {
                    fullReindexRequired = true;
                    strLoadError = _("You need to rebuild the database using -reindex to change -timestampindex");
                    break;
                }

                // Check for changed -pubkeyindex state
                if (fPubKeyIndex != gArgs.GetBoolArg("-pubkeyindex", DEFAULT_PUBKEYINDEX)) {
                    fullReindexRequired = true;
                    strLoadError = _("You need to rebuild the database using -reindex to change -pubkeyindex");
                    break;
                }

                // Blocks connected by older builds have no DEPIN restriction undo
                // record and could not be disconnected. Rebuilding the chainstate
                // reconnects every block. This describes what older builds wrote,
                // not an activation rule: they accepted DEPIN assets on testnet and
                // regtest only, so no mainnet block they connected carries a DEPIN
                // restriction operation, before or after the unified fork.
                {
                    int depinUndoSchemaVersion = 0;
                    if (!pblocktree->ReadIntFlag(DEPIN_RESTRICTION_UNDO_SCHEMA_FLAG, depinUndoSchemaVersion) ||
                        depinUndoSchemaVersion != DEPIN_RESTRICTION_UNDO_SCHEMA_VERSION) {
                        if (fReindexChainState || chainparams.NetworkIDString() == CBaseChainParams::MAIN) {
                            pblocktree->WriteIntFlag(DEPIN_RESTRICTION_UNDO_SCHEMA_FLAG, DEPIN_RESTRICTION_UNDO_SCHEMA_VERSION);
                        } else {
                            strLoadError = _("This build records the DEPIN restriction state that each block changes. Rebuild the database");
                            break;
                        }
                    }
                }

                // Check for changed -prune state.  What we are concerned about is a user who has pruned blocks
                // in the past, but is now trying to run unpruned.
                if (fHavePruned && !fPruneMode) {
                    fullReindexRequired = true;
                    strLoadError = _("You need to rebuild the database using -reindex to go back to unpruned mode.  This will redownload the entire blockchain");
                    break;
                }

                // Commit the version and height together after validating the settings,
                // before genesis, replay or any new destination index writes.
                if (writeDestinationSchema) {
                    const int height = chainparams.GetConsensus().nStrictAuthScriptHeight;
                    if (!pblocktree->WriteDestinationIndexSchema(height))
                        return InitError(_("Failed to save the destination index format and activation height"));
                    LogPrintf("Using existing destination indexes with schema %d and activation height %d\n",
                              DESTINATION_INDEX_SCHEMA_VERSION, height);
                }

                // At this point blocktree args are consistent with what's on disk.
                // If we're not mid-reindex (based on disk + args), add a genesis block on disk
                // (otherwise we use the one already on disk).
                // This is called again in ThreadImport after the reindex completes.
                if (!fReindex && !LoadGenesisBlock(chainparams)) {
                    strLoadError = _("Error initializing block database");
                    break;
                }

                // At this point we're either in reindex or we've loaded a useful
                // block tree into mapBlockIndex!

                pcoinsdbview = new CCoinsViewDB(nCoinDBCache, false, fReset || fReindexChainState);
                pcoinscatcher = new CCoinsViewErrorCatcher(pcoinsdbview);

                // If necessary, upgrade from older database format.
                // This is a no-op if we cleared the coinsviewdb with -reindex or -reindex-chainstate
                if (!pcoinsdbview->Upgrade()) {
                    strLoadError = _("Error upgrading chainstate database");
                    break;
                }

                // ReplayBlocks is a no-op if we cleared the coinsviewdb with -reindex or -reindex-chainstate
                if (!ReplayBlocks(chainparams, pcoinsdbview)) {
                    strLoadError = _("Unable to replay blocks");
                    break;
                }

                // The on-disk coinsdb is now in a good state, create the cache
                pcoinsTip = new CCoinsViewCache(pcoinscatcher);

                bool is_coinsview_empty = fReset || fReindexChainState || pcoinsTip->GetBestBlock().IsNull();
                // Older builds could leave an empty chainstate after a failed
                // partial rebuild. A pruned index cannot activate genesis again.
                if (is_coinsview_empty && fHavePruned) {
                    strLoadError = _("Chainstate is empty and block files have been pruned");
                    break;
                }
                if (!is_coinsview_empty) {
                    // If the chainstate tip is no longer present in the block index, the
                    // coins database is ahead of the block index. This happens when the
                    // recovery pass in LoadBlockIndexDB pruned a contaminated subtree that
                    // included the active tip. Rebuild the chainstate from the block files
                    // instead of failing: retry the load loop with a chainstate reindex
                    // (block files and block index are kept). This is safe and specific:
                    // it only triggers when the tip is missing from the freshly sanitized
                    // index.
                    const uint256 bestBlockHash = pcoinsTip->GetBestBlock();
                    bool fTipMissing = false;
                    {
                        LOCK(cs_main); // mapBlockIndex must be accessed under cs_main
                        fTipMissing = !bestBlockHash.IsNull() &&
                                      mapBlockIndex.find(bestBlockHash) == mapBlockIndex.end();
                    }
                    if (fTipMissing) {
                        if (fPruneMode) {
                            strLoadError = _("The chainstate tip is missing from the block index");
                            break;
                        }
                        LogPrintf("Coins database is ahead of the block index, rebuilding chainstate\n");
                        fReindexChainState = true;
                        fRebuildChainState = true;
                        break; // retry the load loop with a chainstate rebuild (no prompt)
                    }
                    // LoadChainTip sets chainActive based on pcoinsTip's best block
                    if (!LoadChainTip(chainparams)) {
                        strLoadError = _("Error initializing block database");
                        break;
                    }
                    assert(chainActive.Tip() != nullptr);
                }

                // An empty chain state next to asset databases that hold the
                // state of some block: the chain state was removed and the asset
                // state, which derives from it, was left behind. Rebuild both
                // together: retry the load loop with a chainstate rebuild.
                if (is_coinsview_empty && !fReset && !fReindexChainState && AssetStateDatabasesHoldState()) {
                    if (fPruneMode) {
                        strLoadError = _("The chainstate is empty but the asset databases still contain state");
                        break;
                    }
                    LogPrintf("The chain state is empty and the asset databases are not: rebuilding the asset state with the chain state\n");
                    fReindexChainState = true;
                    fRebuildChainState = true;
                    break;
                }

                // The asset state is written after the coins: bring it to the
                // chain state if the last shutdown left it behind
                if (!RecoverAssetStateDatabases(chainparams, strLoadError)) {
                    break;
                }

                CValidationState powRecovery;
                if (!RecoverBlockIndexPoW(chainparams, powRecovery))
                    return InitError(powRecovery.GetRejectReason());

                if (!fReset) {
                    // Note that RewindBlockIndex MUST run even if we're about to -reindex-chainstate.
                    // It both disconnects blocks based on chainActive, and drops block data in
                    // mapBlockIndex based on lack of available witness data.
                    uiInterface.InitMessage(_("Rewinding blocks..."));
                    if (!RewindBlockIndex(chainparams)) {
                        strLoadError = _("Unable to rewind the database to a pre-fork state. You will need to redownload the blockchain");
                        break;
                    }
                }

                // Before VerifyDB, which at -checklevel=4 would reconnect a
                // breaking block and only report a corrupted database.
                if (!CheckNoRbfChainstate(chainparams, strLoadError)) {
                    break;
                }

                if (!is_coinsview_empty) {
                    uiInterface.InitMessage(_("Verifying blocks..."));
                    if (fHavePruned && gArgs.GetArg("-checkblocks", DEFAULT_CHECKBLOCKS) > MIN_BLOCKS_TO_KEEP) {
                        LogPrintf("Prune: pruned datadir may not have more than %d blocks; only checking available blocks",
                            MIN_BLOCKS_TO_KEEP);
                    }

                    {
                        LOCK(cs_main);
                        CBlockIndex* tip = chainActive.Tip();
                        RPCNotifyBlockChange(true, tip);
                        if (tip && tip->nTime > GetAdjustedTime() + 2 * 60 * 60) {
                            strLoadError = _("The block database contains a block which appears to be from the future. "
                                    "This may be due to your computer's date and time being set incorrectly. "
                                    "Only rebuild the block database if you are sure that your computer's date and time are correct");
                            break;
                        }
                    }

                    if (!CVerifyDB().VerifyDB(chainparams, pcoinsdbview, gArgs.GetArg("-checklevel", DEFAULT_CHECKLEVEL),
                                  gArgs.GetArg("-checkblocks", DEFAULT_CHECKBLOCKS), /*startup=*/true)) {
                        strLoadError = _("Corrupted block database detected");
                        break;
                    }
                }

                // NIP-047 light client index: option transitions, verification
                // and repair, before the first prune of this session.
                if (!silentpayments::InitIndex(chainparams, nCheckSilentPaymentIndex, strLoadError)) {
                    break;
                }

                // NIP-048 C: channel message index, caught up to the loaded chain
                if (!channelmessages::InitIndex(chainparams, strLoadError)) {
                    break;
                }

                // DePIN reception keys (NKEM), with -pubkeyindex
                if (!depinkem::InitIndex(chainparams, strLoadError)) {
                    break;
                }
            } catch (const std::exception& e) {
                LogPrintf("%s\n", e.what());
                strLoadError = _("Error opening block database");
                break;
            }

            fLoaded = true;
        } while(false);

        if (!fLoaded && !fRequestShutdown) {
            // Automatic chainstate rebuild: retry the load loop silently (no reindex
            // prompt) when we deliberately broke out to rebuild the chainstate.
            if (fRebuildChainState) {
                continue;
            }
            // first suggest a reindex
            if (!fReset) {
                std::string recovery;
                if (fullReindexRequired) {
                    if (!pruneWarning.empty()) recovery = " " + pruneWarning;
                } else {
                    recovery = "\n" + (fPruneMode ?
                        _("Please restart with -reindex to recover. A full blockchain download may be required.") :
                        _("Please restart with -reindex or -reindex-chainstate to recover."));
                }
                bool fRet = uiInterface.ThreadSafeQuestion(
                    strLoadError + ".\n\n" + (pruneWarning.empty() ? "" : pruneWarning + "\n") +
                        _("Do you want to rebuild the block database now?"),
                    strLoadError + "." + recovery,
                    "", CClientUIInterface::MSG_ERROR | CClientUIInterface::BTN_ABORT);
                if (fRet) {
                    fReindex = true;
                    fRequestShutdown = false;
                } else {
                    LogPrintf("Aborted block database rebuild. Exiting.\n");
                    return false;
                }
            } else {
                return InitError(strLoadError);
            }
        }
    }

    // As LoadBlockIndex can take several minutes, it's possible the user
    // requested to kill the GUI during the last operation. If so, exit.
    // As the program has not fully started yet, Shutdown() is possibly overkill.
    if (fRequestShutdown)
    {
        LogPrintf("Shutdown requested. Exiting.\n");
        return false;
    }
    if (fLoaded) {
        LogPrintf(" block index %15dms\n", GetTimeMillis() - nStart);
    }

    fs::path est_path = GetDataDir() / FEE_ESTIMATES_FILENAME;
    CAutoFile est_filein(fsbridge::fopen(est_path, "rb"), SER_DISK, CLIENT_VERSION);
    // Allowed to fail as this file IS missing on first startup.
    if (!est_filein.IsNull())
        ::feeEstimator.Read(est_filein);
    fFeeEstimatesInitialized = true;

    // ********************************************************* Step 8: load wallet
#ifdef ENABLE_WALLET
    if (!OpenWallets())
        return false;
#else
    LogPrintf("No wallet support compiled in!\n");
#endif

    // ********************************************************* Step 9: data directory maintenance

    // if pruning, unset the service bit and perform the initial blockstore prune
    // after any wallet rescanning has taken place.
    if (fPruneMode) {
        LogPrintf("Unsetting NODE_NETWORK on prune mode\n");
        nLocalServices = ServiceFlags(nLocalServices & ~NODE_NETWORK);
        if (!fReindex) {
            uiInterface.InitMessage(_("Pruning blockstore..."));
            PruneAndFlush();
        }
    }

    if(chainparams.GetConsensus().nSegwitEnabled) {
    		nLocalServices = ServiceFlags(nLocalServices | NODE_WITNESS);
    }
    // ********************************************************* Step 10: import blocks

    if (!CheckDiskSpace())
        return false;

    // Either install a handler to notify us when genesis activates, or set fHaveGenesis directly.
    // No locking, as this happens before any background thread is started.
    if (chainActive.Tip() == nullptr) {
        uiInterface.NotifyBlockTip.connect(&BlockNotifyGenesisWait);
    } else {
        fHaveGenesis = true;
    }

    if (gArgs.IsArgSet("-blocknotify"))
        uiInterface.NotifyBlockTip.connect(BlockNotifyCallback);

    std::vector<fs::path> vImportFiles;
    for (const std::string& strFile : gArgs.GetArgs("-loadblock")) {
        vImportFiles.push_back(strFile);
    }

    threadGroup.create_thread(boost::bind(&ThreadImport, vImportFiles));

    // A failed import or a shutdown signal need not notify a block tip.
    {
        boost::unique_lock<boost::mutex> lock(cs_GenesisWait);
        while (!fHaveGenesis && !ShutdownRequested()) {
            condvar_GenesisWait.timed_wait(lock, boost::posix_time::milliseconds(500));
        }
        uiInterface.NotifyBlockTip.disconnect(&BlockNotifyGenesisWait);
        if (!fHaveGenesis) return false;
    }

    // ********************************************************* Step 11: start node

    int chain_active_height;

    //// debug print
    {
        LOCK(cs_main);
        LogPrintf("mapBlockIndex.size() = %u\n", mapBlockIndex.size());
        chain_active_height = chainActive.Height();
    }
    LogPrintf("nBestHeight = %d\n", chain_active_height);

    // ********************************************************* Initialize Chat Mempool
    if (gArgs.GetBoolArg("-depinmsg", false) && GetDepinServiceFailure().empty()) {
        // Each step answers with what failed, or with nothing
        const std::string strDepinFailure = [&]() -> std::string {
        std::string token = gArgs.GetArg("-depinmsgtoken", "");
        if (gArgs.GetArg("-depinmaxtipage", DEFAULT_DEPIN_MAX_TIP_AGE) <= 0 ||
            gArgs.GetArg("-depinmaxheaderlag", DEFAULT_DEPIN_MAX_HEADER_LAG) < 0) {
            return std::string(_("Invalid DePIN freshness limits: depinmaxtipage must be positive and depinmaxheaderlag nonnegative"));
        }
        auto depinLimit = [](const std::string& name, int64_t fallback, unsigned int maximum) {
            const int64_t value = gArgs.GetArg(name, fallback);
            return value > 0 ? static_cast<unsigned int>(std::min<int64_t>(value, maximum)) : 0U;
        };
        unsigned int maxRecipients = depinLimit("-depinmsgmaxusers", DEFAULT_MAX_DEPIN_RECIPIENTS, MAX_DEPIN_RECIPIENTS);
        unsigned int maxMessageSize = depinLimit("-depinmsgsize", DEFAULT_DEPIN_MESSAGE_SIZE, MAX_DEPIN_MESSAGE_SIZE);
        unsigned int messageExpiryHours = depinLimit("-depinmsgexpire", DEFAULT_DEPIN_MESSAGE_EXPIRY_HOURS, MAX_DEPIN_MESSAGE_EXPIRY_HOURS);
        unsigned int maxPoolSizeMB = depinLimit("-depinpoolsize", DEFAULT_DEPIN_POOL_SIZE_MB, MAX_DEPIN_POOL_SIZE_MB);

        // The pool key comes from the node's dedicated legacy wallet: without
        // it there is no service, so fail here rather than serve unsigned or
        // in the clear.
#ifndef ENABLE_WALLET
        return std::string(_("DePIN service requires a wallet-enabled build"));
#else
        if (!fPubKeyIndex) return DepinMissingPubKeyIndexMessage();
        {
            std::string poolKeyError;
            CWallet* serviceWallet = SelectDepinServiceWallet(gArgs.GetArg("-depinwallet", ""), poolKeyError);
            if (!serviceWallet) {
                return std::string(strprintf(_("DePIN service: %s"), poolKeyError));
            }
            if (IsDepinPQMode()) {
                if (!depinkem::IsReady()) {
                    return std::string(_("DePIN service: the KEM index is not ready"));
                }
                if (!LoadDepinPoolIdentityPQ(serviceWallet, uint32_t(gArgs.GetArg("-depinidentityslot", 0)), poolKeyError)) {
                    return std::string(strprintf(_("DePIN service: %s"), poolKeyError));
                }
                std::string poolAddress;
                GetDepinPoolAddress(poolAddress);
                LogPrintf("DePIN pool (PQ mode) identity %s (%s) loaded from wallet '%s'\n", poolAddress,
                          GetDepinPoolPath(), GetDepinPoolKeyWalletName());
            } else {
                if (!LoadDepinPoolKey(serviceWallet, poolKeyError)) {
                    return std::string(strprintf(_("DePIN service: %s"), poolKeyError));
                }
                LogPrintf("DePIN pool key loaded from wallet '%s'\n", GetDepinPoolKeyWalletName());
            }
        }
#endif

        // Per-address abuse control. Per-IP limits belong to the RPC proxy:
        // behind it every caller shares the proxy's address.
        g_depinRateLimiter.SetLimit(gArgs.GetArg("-depinratelimit", DEFAULT_DEPIN_RATE_LIMIT));

        pDepinMsgPool = std::make_unique<CDepinMsgPool>();
        if (!pDepinMsgPool->Initialize(token, maxRecipients, maxMessageSize, messageExpiryHours, maxPoolSizeMB)) {
            return std::string(_("Failed to initialize DePIN messaging. Check that the token exists and -assetindex is enabled."));
        }

        // Space of one sender, and whether a full pool rolls. Before the
        // stored messages are read back.
        pDepinMsgPool->SetSpacePolicy(depinLimit("-depinpoolsendersize", DEFAULT_DEPIN_POOL_SENDER_SIZE_MB, MAX_DEPIN_POOL_SIZE_MB),
                                      gArgs.GetBoolArg("-depinpoolrolling", DEFAULT_DEPIN_POOL_ROLLING));

        LogPrintf("DePIN messaging initialized for token: %s (served over the node RPC port)\n", token);

        // Sections change the send limit from silent truncation to a hard
        // error: warn NOW if the root alone already exceeds it, instead of
        // letting the operator discover it on the first failed send. Advisory
        // only -- any failure here (indexes still warming up, token not yet
        // issued) skips the warning, never startup. Outside the pool lock, as
        // GetDepinAncestorRecipients requires.
        {
            CDepinAncestorRecipients rootRecipients;
            std::string recipientsError;
            if (GetDepinAncestorRecipients(token, MAX_DEPIN_RECIPIENTS, rootRecipients,
                                           recipientsError, token) &&
                rootRecipients.truncated) {
                LogPrintf("WARNING: DePIN token %s already has more than %u eligible recipients; "
                          "depinsendmsg to it will fail until the holder set shrinks\n",
                          token, MAX_DEPIN_RECIPIENTS);
            }
        }

        // Moderation state is always durable, independently of message retention.
        std::string storageError;
        const int64_t markLimit = gArgs.GetArg("-depintombstonelimit", int64_t(DEFAULT_DEPIN_TOMBSTONE_LIMIT));
        if (markLimit <= 0 || uint64_t(markLimit) > MAX_DEPIN_TOMBSTONE_LIMIT)
            return std::string("Invalid -depintombstonelimit: must be 1..1000000");
        if (!pDepinMsgPool->InitializeStorage(gArgs.GetBoolArg("-depinpoolpersist", DEFAULT_DEPINPOOL_PERSIST),
                                              storageError, size_t(markLimit))) {
            return std::string("Cannot initialize DePIN state: " + storageError);
        }

        // Schedule automatic cleanup of expired messages
        // Default: check every 5 minutes (300 seconds)
        int64_t cleanupIntervalSeconds = gArgs.GetArg("-depinmsgcleanupinterval", 300);
        scheduler.scheduleEvery([&]() {
            if (pDepinMsgPool) {
                size_t sizeBefore = pDepinMsgPool->Size();
                pDepinMsgPool->RemoveExpiredMessages(GetTime());
                size_t sizeAfter = pDepinMsgPool->Size();
                if (sizeBefore != sizeAfter) {
                    LogPrintf("DePIN: Automatic cleanup removed %d expired messages (%d remaining)\n",
                             sizeBefore - sizeAfter, sizeAfter);
                }
            }
            // Abandoned challenges (issued, never answered) would otherwise
            // sit in the store until the next issuance by the same address.
            g_depinChallenges.CleanupExpired(GetTime());
            g_depinRateLimiter.Prune(GetTime());
            g_depinRequestGuard.Prune(DepinRequestClockMillis());
        }, cleanupIntervalSeconds * 1000);  // Convert seconds to milliseconds

        LogPrintf("DePIN automatic cleanup scheduled every %d seconds\n", cleanupIntervalSeconds);

        // ********************************************************* Initialize DePIN MCP Worker (AI Integration)
        if (gArgs.GetBoolArg("-depinmcp", false)) {
            const std::string strMcpFailure = [&]() -> std::string {
            std::string mcpUrl = gArgs.GetArg("-depinmcpurl", "http://localhost:1234");
            std::string mcpEndpoint = gArgs.GetArg("-depinmcpendpoint", "/v1/chat/completions");
            std::string mcpApiKey = gArgs.GetArg("-depinmcpapikey", "");
            std::string mcpKey = gArgs.GetArg("-depinmcpkey", "/ai");
            std::string mcpAddress = gArgs.GetArg("-depinmcpaddress", "");
            int mcpInterval = gArgs.GetArg("-depinmcpinterval", 10);
            std::string mcpPrefix = gArgs.GetArg("-depinmcpprefix", "[BOT]:");
            int mcpTimeout = gArgs.GetArg("-depinmcptimeout", DEFAULT_DEPIN_MCP_TIMEOUT);
            int mcpRateLimit = gArgs.GetArg("-depinmcpratelimit", 0);
            int mcpGlobalRateLimit = gArgs.GetArg("-depinmcpglobalratelimit", 0);
            int mcpConcurrency = gArgs.GetArg("-depinmcpconcurrency", DEFAULT_DEPIN_MCP_CONCURRENCY);
            int mcpContext = gArgs.GetArg("-depinmcpcontext", DEFAULT_DEPIN_MCP_CONTEXT);
            int mcpMaxTokens = gArgs.GetArg("-depinmcpmaxtokens", DEFAULT_DEPIN_MCP_MAX_TOKENS);
            double mcpTemperature = DEFAULT_DEPIN_MCP_TEMPERATURE;
            ParseDouble(gArgs.GetArg("-depinmcptemperature", "0.7"), &mcpTemperature);
            int mcpFragSize = gArgs.GetArg("-depinmcpfragsize", DEFAULT_DEPIN_MCP_FRAG_SIZE);
            int mcpMaxFragments = gArgs.GetArg("-depinmcpmaxfragments", DEFAULT_DEPIN_MCP_MAX_FRAGMENTS);

            if (mcpAddress.empty()) {
                return std::string(_("DePIN MCP enabled but no address specified. Use -depinmcpaddress=ADDRESS"));
            }

            // Create and initialize MCP worker
            g_depinMCPWorker = std::make_unique<CDepinMCPWorker>();
            if (!g_depinMCPWorker->Initialize(mcpUrl, mcpEndpoint, mcpApiKey, mcpKey,
                                             mcpAddress, token, mcpInterval, mcpPrefix,
                                             mcpTimeout, mcpRateLimit,
                                             mcpMaxTokens, mcpTemperature, mcpConcurrency,
                                             mcpContext, mcpGlobalRateLimit,
                                             mcpFragSize, mcpMaxFragments)) {
                return std::string(_("Failed to initialize DePIN MCP worker"));
            }

            // Start worker thread
            if (!g_depinMCPWorker->Start()) {
                return std::string(_("Failed to start DePIN MCP worker"));
            }

            LogPrintf("DePIN MCP worker started: URL=%s, endpoint=%s, key=%s, interval=%d seconds\n",
                     mcpUrl, mcpEndpoint, mcpKey, mcpInterval);
            return std::string();
            }();
            if (!strMcpFailure.empty()) {
                // The messaging itself is up: only the worker is left out
                g_depinMCPWorker.reset();
                const std::string strMessage = strprintf(_("The DePIN MCP worker is not running: %s. The messaging service runs without it."), strMcpFailure);
                SetMiscWarning(strMessage);
                InitWarning(strMessage);
            }
        }
        return std::string();
        }();
        if (!strDepinFailure.empty())
            DepinServiceFailed(strDepinFailure);
    }

    if (gArgs.GetBoolArg("-listenonion", DEFAULT_LISTEN_ONION))
        StartTorControl(threadGroup, scheduler);

    Discover(threadGroup);

    // Map ports with UPnP
    MapPort(gArgs.GetBoolArg("-upnp", DEFAULT_UPNP));

    CConnman::Options connOptions;
    connOptions.nLocalServices = nLocalServices;
    connOptions.nMaxConnections = nMaxConnections;
    connOptions.nMaxOutbound = std::min(MAX_OUTBOUND_CONNECTIONS, connOptions.nMaxConnections);
    connOptions.nMaxAddnode = MAX_ADDNODE_CONNECTIONS;
    connOptions.nMaxFeeler = 1;
    connOptions.nBestHeight = chain_active_height;
    connOptions.uiInterface = &uiInterface;
    connOptions.m_msgproc = peerLogic.get();
    connOptions.nSendBufferMaxSize = 1000*gArgs.GetArg("-maxsendbuffer", DEFAULT_MAXSENDBUFFER);
    connOptions.nReceiveFloodSize = 1000*gArgs.GetArg("-maxreceivebuffer", DEFAULT_MAXRECEIVEBUFFER);
    connOptions.m_added_nodes = gArgs.GetArgs("-addnode");

    connOptions.nMaxOutboundTimeframe = nMaxOutboundTimeframe;
    connOptions.nMaxOutboundLimit = nMaxOutboundLimit;

    for (const std::string& strBind : gArgs.GetArgs("-bind")) {
        CService addrBind;
        if (!Lookup(strBind.c_str(), addrBind, GetListenPort(), false)) {
            return InitError(ResolveErrMsg("bind", strBind));
        }
        connOptions.vBinds.push_back(addrBind);
    }
    for (const std::string& strBind : gArgs.GetArgs("-whitebind")) {
        CService addrBind;
        if (!Lookup(strBind.c_str(), addrBind, 0, false)) {
            return InitError(ResolveErrMsg("whitebind", strBind));
        }
        if (addrBind.GetPort() == 0) {
            return InitError(strprintf(_("Need to specify a port with -whitebind: '%s'"), strBind));
        }
        connOptions.vWhiteBinds.push_back(addrBind);
    }

    for (const auto& net : gArgs.GetArgs("-whitelist")) {
        CSubNet subnet;
        LookupSubNet(net.c_str(), subnet);
        if (!subnet.IsValid())
            return InitError(strprintf(_("Invalid netmask specified in -whitelist: '%s'"), net));
        connOptions.vWhitelistedRange.push_back(subnet);
    }

    connOptions.vSeedNodes = gArgs.GetArgs("-seednode");

    // Initiate outbound connections unless connect=0
    connOptions.m_use_addrman_outgoing = !gArgs.IsArgSet("-connect");
    if (!connOptions.m_use_addrman_outgoing) {
        const auto connect = gArgs.GetArgs("-connect");
        if (connect.size() != 1 || connect[0] != "0") {
            connOptions.m_specified_outgoing = connect;
        }
    }
    if (!connman.Start(scheduler, connOptions)) {
        return false;
    }






    SetRPCWarmupFinished();

#ifdef ENABLE_WALLET
    StartWallets(scheduler);


    // ********************************************************* Step 12: Init Msg Channel list
    if (!fReindex && fLoaded && fMessaging && pmessagechanneldb && !gArgs.GetBoolArg("-disablewallet", false)) {
        bool found;
        if (!pmessagechanneldb->ReadFlag("init", found)) {
            uiInterface.InitMessage(_("Init Message Channels - Scanning Asset Transactions"));
            std::string strLoadError;
            if (!ScanForMessageChannels(strLoadError)) {
                LogPrintf("%s : Failed to scan for message channels, %s\n", __func__, strLoadError);
            } else {
                pmessagechanneldb->WriteFlag("init", true);
            }
        }
    }
#endif

    // ********************************************************* Step 13: finished
    uiInterface.InitMessage(_("Done Loading"));

    return !fRequestShutdown;
}
