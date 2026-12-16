// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2017 The Bitcoin Core developers
// Copyright (c) 2017-2020 The Neurai developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "wallet/init.h"

#include "net.h"
#include "util.h"
#include "utilmoneystr.h"
#include "validation.h"
#include "wallet/wallet.h"
#include "wallet/rpcwallet.h"
#ifdef ENABLE_C8P1
#include <utilstrencodings.h>
#include <wallet_layout.h>
#ifdef ENABLE_C8P1_SQLITE
#include <fstream>
#endif
#endif

std::string GetWalletHelpString(bool showDebug)
{
    std::string strUsage = HelpMessageGroup(_("Wallet options:"));
    strUsage += HelpMessageOpt("-addresstype=<type>", strprintf(_("Address type of a wallet created on this run: legacy (Base58), pq (strict post-quantum, witness v2) "
                                                                  "or ecdsa (strict ECDSA, witness v3) (default: %s). The wallet then hands out only that type by default "
                                                                  "(receive, change, mining); an ecdsa wallet never hands out legacy addresses. The type is stored in the "
                                                                  "wallet file: opening an existing wallet with a different -addresstype is an error. pq and ecdsa require "
                                                                  "-bip44=1; their addresses are handed out at any time, but payments to them (including change and "
                                                                  "mining) are refused until the network activates them. In the GUI, the "
                                                                  "first-run wallet dialog offers the three types, preset to this value"),
                                                                  WalletAddressTypeName(DEFAULT_WALLET_ADDRESS_TYPE)));
    strUsage += HelpMessageOpt("-bip44=<n>", strprintf(_("Sets the wallet to use/not use bip44 12-words, non-bip44=0 or bip44=1 (default: 1). "
                                                                 "Note: By default 12-words will automatically be generated for you (random word selection). See -mnemonic and -mnemonicpassphrase "
                                                                 "below to create a wallet using a specific word list (use an existing bip-44 wallet word-list), or use the RPC/CLI getmywords or "
                                                                 "dumpwallet to retrieve the auto-generated word-list. This flag is ignored if there is already an existing non-bip44 wallet. "
                                                                 "-bip44=0 is incompatible with -addresstype=pq and -addresstype=ecdsa: their keys derive from the BIP44 mnemonic seed.")));
    strUsage += HelpMessageOpt("-discardfee=<amt>", strprintf(_("The fee rate (in %s/kB) that indicates your tolerance for discarding change by adding it to the fee (default: %s). "
                                                                            "Note: An output is discarded if it is dust at this rate, but we will always discard up to the dust relay fee and a discard "
                                                                            "fee above that is limited by the fee estimate for the longest target"),
                                                                            CURRENCY_UNIT, FormatMoney(DEFAULT_DISCARD_FEE)));
    strUsage += HelpMessageOpt("-disablewallet", _("Do not load the wallet and disable wallet RPC calls"));
    strUsage += HelpMessageOpt("-fallbackfee=<amt>", strprintf(_("A fee rate (in %s/kB) that will be used when fee estimation has insufficient data (default: %s)"), CURRENCY_UNIT, FormatMoney(DEFAULT_FALLBACK_FEE)));
    strUsage += HelpMessageOpt("-keypool=<n>", strprintf(_("Set key pool size to <n> (default: %u)"), DEFAULT_KEYPOOL_SIZE));
    strUsage += HelpMessageOpt("-mintxfee=<amt>", strprintf(_("Fees (in %s/kB) smaller than this are considered zero fee for transaction creation (default: %s)"), CURRENCY_UNIT, FormatMoney(DEFAULT_TRANSACTION_MINFEE)));
    strUsage += HelpMessageOpt("-mixsilentpayments", strprintf(_("Let automatic coin selection combine received silent payments with each other or with other coins when nothing covers an amount on its own; spending them together links them on the blockchain (default: %u)"), DEFAULT_MIX_SILENT_PAYMENTS));
    strUsage += HelpMessageOpt("-mnemonic=<word-list>", strprintf(_("A space separated list of 12-words used to import a bip44 wallet")));
    strUsage += HelpMessageOpt("-mnemonicpassphrase=<passphrase>", strprintf(_("Passphrase securing your 12-word mnemonic word-list")));
    strUsage += HelpMessageOpt("-paytxfee=<amt>", strprintf(_("Fee (in %s/kB) to add to transactions you send (default: %s)"), CURRENCY_UNIT, FormatMoney(payTxFee.GetFeePerK())));
    strUsage += HelpMessageOpt("-rescan", _("Rescan the block chain for missing wallet transactions on startup"));
    strUsage += HelpMessageOpt("-salvagewallet", _("Attempt to recover private keys from a corrupt wallet on startup"));
    strUsage += HelpMessageOpt("-spendzeroconfchange", strprintf(_("Spend unconfirmed change when sending transactions (default: %u)"), DEFAULT_SPEND_ZEROCONF_CHANGE));
    strUsage += HelpMessageOpt("-txconfirmtarget=<n>", strprintf(_("If paytxfee is not set, include enough fee so transactions begin confirmation on average within n blocks (default: %u)"), DEFAULT_TX_CONFIRM_TARGET));
    strUsage += HelpMessageOpt("-upgradewallet", _("Upgrade wallet to latest format on startup"));
    strUsage += HelpMessageOpt("-wallet=<file>", _("Specify wallet file (within data directory)") + " " + strprintf(_("(default: %s)"), DEFAULT_WALLET_DAT));
    strUsage += HelpMessageOpt("-walletbroadcast", _("Make the wallet broadcast transactions") + " " + strprintf(_("(default: %u)"), DEFAULT_WALLETBROADCAST));
    strUsage += HelpMessageOpt("-walletnotify=<cmd>", _("Execute command when a wallet transaction changes (%s in cmd is replaced by TxID)"));
    strUsage += HelpMessageOpt("-zapwallettxes=<mode>", _("Delete all wallet transactions and only recover those parts of the blockchain through -rescan on startup") +
                               " " + _("(1 = keep tx meta data e.g. account owner and payment request information, 2 = drop tx meta data)"));
    strUsage += HelpMessageOpt("-miningaddress=<address>", _("When getblocktemplate is called. It will create the coinbase transaction using this address(default: empty string)"));

    if (showDebug)
    {
        strUsage += HelpMessageGroup(_("Wallet debugging/testing options:"));

#ifdef ENABLE_C8P1
        strUsage += HelpMessageOpt("-c8cwallet=<n>", "Enable the isolated C8P1 wallet (default 0).");
#ifdef ENABLE_C8P1_SQLITE
        strUsage += HelpMessageOpt("-c8csqlitebatch=<n>", "Group eligible " C8_IPA_MARKER " deposit writes in one SQLite transaction per block (isolated network only, 0 or 1, default: 0)");
        strUsage += HelpMessageOpt("-c8csqlitewalpages=<n>", "C8P1 SQLite automatic checkpoint threshold in pages (1000, 4096 or 16384, default: 1000)");
        strUsage += HelpMessageOpt("-c8csqlitecachemib=<n>", "C8P1 SQLite page cache target across one writer and eight readers (4, 8 or 16 MiB, default: 16)");
        strUsage += HelpMessageOpt("-c8csqliteasynccheckpoint=<n>", "Use one background SQLite checkpoint worker on the isolated network (0 or 1, default: 0)");
        strUsage += HelpMessageOpt("-c8csqlitebackup=<n>", "Allow isolated network SQLite backup from a pinned snapshot (0 or 1, default: 0)");
        strUsage += HelpMessageOpt("-c8csqliteencrypt=<n>", "Allow experimental isolated network SQLite BIP44 key encryption (0 or 1, default: 0)");
        strUsage += HelpMessageOpt("-walletdb=<backend>", C8_IPA_MARKER " isolated network only. Select bdb (default) or sqlite for one explicit .sqlite test wallet.");
#endif
        strUsage += HelpMessageOpt("-c8pincremental=<n>", "Maintain encrypted C8P1 Merkle subtrees (isolated network only, default 1). Set to 0 for full replay.");
        strUsage += HelpMessageOpt("-c8pindexedpaths=<n>", "Use verified block checkpoints for uncached C8P1 spend paths (0 or 1, default 1). Set to 0 for sequential replay.");
        strUsage += HelpMessageOpt("-c8presume=<n>", "Cache encrypted C8P1 discovery progress in the wallet every 32 blocks for cold and archival scans (experimental, 0 or 1, default 0). Requires additional wallet and backup space.");
        strUsage += HelpMessageOpt("-c8presumemb=<n>", "Limit serialized C8P1 discovery keys and values per wallet in MiB (1 to 4096, default 256). Applies on the next enabled discovery scan.");
        strUsage += HelpMessageOpt("-c8psegments=<n>", "Use encrypted C8P1 witness segments (isolated network only, default 1). Set to 0 for single-record snapshots.");
        strUsage += HelpMessageOpt("-c8pcursor=<n>", "Advance an unchanged C8P1 journal with an authenticated cursor (segmented isolated network only, default 1).");
        strUsage += HelpMessageOpt("-c8pnotes=<n>", "Use paged C8P1 receipts on segmented isolated network wallets (default 1). Set to 0 when creating a single-journal wallet. Existing paged wallets keep their format.");
        strUsage += HelpMessageOpt("-c8paudit=<n>", "Check all saved C8P1 receipt pages on first reuse, then up to n per fast balance scan (0 disables, maximum 32, default 8).");
        strUsage += HelpMessageOpt("-c8parchive=<n>", "Rebuild C8P1 balances and exact withdrawals from all active blocks in bounded windows. Ignores saved history and orphan receipts for these two RPCs (0 or 1, default 0).");
        strUsage += HelpMessageOpt("-c8ppaymentqueue=<n>", "Serialize C8P1 payment RPCs before scanning (isolated network only, 0 or 1, default 0). At most 16 waiters, limited by RPC workers.");
        strUsage += HelpMessageOpt("-c8pqueuewaitms=<n>", "Maximum C8P1 payment queue wait in milliseconds (1 to 30000, default 5000).");
        strUsage += HelpMessageOpt("-c8pdepositrefresh=<n>", "Allow one fresh scan of a stale queued C8P1 deposit before signing (isolated network only, 0 or 1, default 0).");
        strUsage += HelpMessageOpt("-c8pdepositreads=<n>", "Use read-only database batches for C8P1 deposit scans that do not write (isolated network only, 0 or 1, default 0).");
        strUsage += HelpMessageOpt("-c8pdepositedge=<n>", "Reuse the verified edge of a segmented C8P1 tree for deposits (isolated network only, 0 or 1, default 0).");
        strUsage += HelpMessageOpt("-c8pedgepublish=<n>", "Replace deposit edge entries after successful snapshot publication (isolated network only, requires -c8pdepositedge=1, default 0).");
        strUsage += HelpMessageOpt("-c8pdepositstream=<n>", "Stream C8P1 deposit edge records for verification (isolated network only, requires -c8pdepositedge=1, default 0).");
        strUsage += HelpMessageOpt("-c8pdepositbatch=<n>", "Read C8P1 deposit segments outside the wallet lock in groups of 1, 8, 16, 32 or 64 (isolated network only, requires -c8pdepositstream=1 and -c8pdepositreads=1, default 0 disables).");
        strUsage += HelpMessageOpt("-c8cwalletpagekib=<n>", "Page size for new " C8_IPA_MARKER " isolated network wallets in KiB (4 or 8, default: database choice). Existing wallets retain their layout.");
        strUsage += HelpMessageOpt("-c8cwalletrecord=<mode>", "Select the deferred deposit reader (isolated network only, standard, buffer or view, default: standard)");
        strUsage += HelpMessageOpt("-c8cwalletreaders=<n>", "Allow at most n simultaneous deferred gettransaction reads (isolated network only, 0 = unlimited)");
#endif
        strUsage += HelpMessageOpt("-dblogsize=<n>", strprintf("Flush wallet database activity from memory to disk log every <n> megabytes (default: %u)", DEFAULT_WALLET_DBLOGSIZE));
        strUsage += HelpMessageOpt("-flushwallet", strprintf("Run a thread to flush wallet periodically (default: %u)", DEFAULT_FLUSHWALLET));
        strUsage += HelpMessageOpt("-privdb", strprintf("Sets the DB_PRIVATE flag in the wallet db environment (default: %u)", DEFAULT_WALLET_PRIVDB));
        strUsage += HelpMessageOpt("-walletrejectlongchains", strprintf(_("Wallet will not create transactions that violate mempool chain limits (default: %u)"), DEFAULT_WALLET_REJECT_LONG_CHAINS));
    }

    strUsage += HelpMessageOpt("-minrewardheight=<n>", _("The default height that is required before rewards are allowed to be sent out") + " " + strprintf(_("(default: %u)"), MINIMUM_REWARDS_PAYOUT_HEIGHT));


    return strUsage;
}

bool WalletParameterInteraction()
{
#ifdef ENABLE_C8P1
    if (gArgs.IsArgSet("-c8cwalletpagekib")) {
        const auto size = gArgs.GetArg("-c8cwalletpagekib", "");
        if (size != "4" && size != "8")
            return InitError("Invalid -c8cwalletpagekib value, expected 4 or 8");
        if (!c8c::IsolatedWallet() || gArgs.GetBoolArg("-disablewallet", false))
            return InitError("-c8cwalletpagekib requires the " C8_IPA_MARKER " isolated network wallet");
    }
    const auto record = gArgs.GetArg("-c8cwalletrecord", "standard");
    if (record != "standard" && record != "buffer" && record != "view")
        return InitError("Invalid -c8cwalletrecord value, expected standard, buffer or view");
    int32_t readers;
    if (!ParseInt32(gArgs.GetArg("-c8cwalletreaders", "0"), &readers) || readers < 0)
        return InitError("Invalid -c8cwalletreaders value, expected a nonnegative integer");
    const auto indexedPaths = gArgs.GetArg("-c8pindexedpaths", "1");
    if (indexedPaths != "0" && indexedPaths != "1")
        return InitError("Invalid -c8pindexedpaths value, expected 0 or 1");
    const auto resume = gArgs.GetArg("-c8presume", "0");
    if (resume != "0" && resume != "1")
        return InitError("Invalid -c8presume value, expected 0 or 1");
    int32_t resumeMiB = 0;
    if (!ParseInt32(gArgs.GetArg("-c8presumemb", "256"), &resumeMiB) || resumeMiB < 1 || resumeMiB > 4096)
        return InitError("Invalid -c8presumemb value, expected 1 to 4096 MiB");
    const auto archive = gArgs.GetArg("-c8parchive", "0");
    if (archive != "0" && archive != "1")
        return InitError("Invalid -c8parchive value, expected 0 or 1");
    const auto queue = gArgs.GetArg("-c8ppaymentqueue", "0");
    if (queue != "0" && queue != "1")
        return InitError("Invalid -c8ppaymentqueue value, expected 0 or 1");
    uint32_t wait;
    if (!ParseUInt32(gArgs.GetArg("-c8pqueuewaitms", "5000"), &wait) || !wait || wait > 30000)
        return InitError("Invalid -c8pqueuewaitms value, expected 1 to 30000");
    if (queue == "0" && gArgs.IsArgSet("-c8pqueuewaitms"))
        return InitError("-c8pqueuewaitms requires -c8ppaymentqueue=1");
    const auto refresh = gArgs.GetArg("-c8pdepositrefresh", "0");
    if (refresh != "0" && refresh != "1")
        return InitError("Invalid -c8pdepositrefresh value, expected 0 or 1");
    if (refresh == "1" && queue != "1")
        return InitError("-c8pdepositrefresh requires -c8ppaymentqueue=1");
    const auto reads = gArgs.GetArg("-c8pdepositreads", "0");
    if (reads != "0" && reads != "1")
        return InitError("Invalid -c8pdepositreads value, expected 0 or 1");
    const auto edge = gArgs.GetArg("-c8pdepositedge", "0");
    if (edge != "0" && edge != "1")
        return InitError("Invalid -c8pdepositedge value, expected 0 or 1");
    const auto publish = gArgs.GetArg("-c8pedgepublish", "0");
    if (publish != "0" && publish != "1")
        return InitError("Invalid -c8pedgepublish value, expected 0 or 1");
    if (publish == "1" && edge != "1")
        return InitError("-c8pedgepublish requires -c8pdepositedge=1");
    const auto stream = gArgs.GetArg("-c8pdepositstream", "0");
    if (stream != "0" && stream != "1")
        return InitError("Invalid -c8pdepositstream value, expected 0 or 1");
    if (stream == "1" && edge != "1")
        return InitError("-c8pdepositstream requires -c8pdepositedge=1");
    const auto batchSize = gArgs.GetArg("-c8pdepositbatch", "0");
    if (batchSize != "0" && batchSize != "1" && batchSize != "8" && batchSize != "16" &&
        batchSize != "32" && batchSize != "64")
        return InitError("Invalid -c8pdepositbatch value, expected 0, 1, 8, 16, 32 or 64");
    if (batchSize != "0" && (stream != "1" || reads != "1"))
        return InitError("-c8pdepositbatch requires -c8pdepositstream=1 and -c8pdepositreads=1");
#endif
    gArgs.SoftSetArg("-wallet", DEFAULT_WALLET_DAT);
    const bool is_multiwallet = gArgs.GetArgs("-wallet").size() > 1;
#ifdef ENABLE_C8P1_SQLITE
    const auto backend = gArgs.GetArg("-walletdb", "bdb");
    if (backend != "bdb" && backend != "sqlite") return InitError("Unknown -walletdb backend");
    const auto batch = gArgs.GetArg("-c8csqlitebatch", "0");
    if (gArgs.IsArgSet("-c8csqlitebatch") && (backend != "sqlite" || (batch != "0" && batch != "1")))
        return InitError("-c8csqlitebatch requires a SQLite wallet and a value of 0 or 1");
    for (const auto* option : {"-c8csqlitebackup", "-c8csqliteencrypt", "-c8csqliteasynccheckpoint"}) {
        const auto value = gArgs.GetArg(option, "0");
        if (gArgs.IsArgSet(option) && (backend != "sqlite" || (value != "0" && value != "1")))
            return InitError(strprintf("%s requires a SQLite wallet and a value of 0 or 1", option));
    }
    const auto pages = gArgs.GetArg("-c8csqlitewalpages", "1000");
    if (gArgs.IsArgSet("-c8csqlitewalpages") && (backend != "sqlite" || (pages != "1000" && pages != "4096" && pages != "16384")))
        return InitError("-c8csqlitewalpages requires SQLite and 1000, 4096 or 16384");
    const auto cache = gArgs.GetArg("-c8csqlitecachemib", "16");
    if (gArgs.IsArgSet("-c8csqlitecachemib") && (backend != "sqlite" || (cache != "4" && cache != "8" && cache != "16")))
        return InitError("-c8csqlitecachemib requires SQLite and 4, 8 or 16");
    const auto files = gArgs.GetArgs("-wallet");
    for (const auto& file : files) {
        if ((backend == "sqlite") != file.ends_with(".sqlite"))
            return InitError("Use -walletdb=sqlite only with an explicit .sqlite test wallet");
    }
    if (backend == "sqlite" && (!c8c::IsolatedWallet() || files.size() != 1 ||
        gArgs.GetBoolArg("-disablewallet", false) || gArgs.IsArgSet("-c8cwalletpagekib") ||
        gArgs.GetArg("-c8cwalletrecord", "standard") != "standard" ||
        gArgs.GetBoolArg("-salvagewallet", false) || gArgs.IsArgSet("-zapwallettxes")))
        return InitError("SQLite requires one " C8_IPA_MARKER " isolated network wallet without Berkeley DB options");
#else
    if (gArgs.IsArgSet("-c8csqlitebatch") || gArgs.IsArgSet("-c8csqlitebackup") || gArgs.IsArgSet("-c8csqliteencrypt") ||
        gArgs.IsArgSet("-c8csqliteasynccheckpoint") || gArgs.IsArgSet("-c8csqlitewalpages") || gArgs.IsArgSet("-c8csqlitecachemib") || gArgs.GetArg("-walletdb", "bdb") != "bdb")
        return InitError("This build does not support the requested -walletdb backend");
#endif

    if (gArgs.GetBoolArg("-disablewallet", DEFAULT_DISABLE_WALLET))
        return true;

    if (gArgs.IsArgSet("-pqwallet")) {
        return InitError(_("-pqwallet has been removed: use -addresstype=pq to create a post-quantum wallet"));
    }
    // Transaction replacement was removed: refuse a request to signal it.
    // "-walletrbf=0" is accepted and ignored so existing configurations load.
    if (gArgs.GetBoolArg("-walletrbf", false)) {
        return InitError(_("-walletrbf is no longer supported: the wallet never signals transaction replacement"));
    }
    if (gArgs.IsArgSet("-addresstype")) {
        WalletAddressType type;
        if (!ParseWalletAddressType(gArgs.GetArg("-addresstype", ""), type)) {
            return InitError(strprintf(_("Unknown -addresstype: '%s' (expected legacy, pq or ecdsa)"), gArgs.GetArg("-addresstype", "")));
        }
    }

    if (gArgs.GetBoolArg("-blocksonly", DEFAULT_BLOCKSONLY) && gArgs.SoftSetBoolArg("-walletbroadcast", false)) {
        LogPrintf("%s: parameter interaction: -blocksonly=1 -> setting -walletbroadcast=0\n", __func__);
    }

    if (gArgs.GetBoolArg("-salvagewallet", false)) {
        if (is_multiwallet) {
            return InitError(strprintf("%s is only allowed with a single wallet file", "-salvagewallet"));
        }
        // Rewrite just private keys: rescan to find transactions
        if (gArgs.SoftSetBoolArg("-rescan", true)) {
            LogPrintf("%s: parameter interaction: -salvagewallet=1 -> setting -rescan=1\n", __func__);
        }
    }

    int zapwallettxes = gArgs.GetArg("-zapwallettxes", 0);
    // -zapwallettxes implies dropping the mempool on startup
    if (zapwallettxes != 0 && gArgs.SoftSetBoolArg("-persistmempool", false)) {
        LogPrintf("%s: parameter interaction: -zapwallettxes=%s -> setting -persistmempool=0\n", __func__, zapwallettxes);
    }

    // -zapwallettxes implies a rescan
    if (zapwallettxes != 0) {
        if (is_multiwallet) {
            return InitError(strprintf("%s is only allowed with a single wallet file", "-zapwallettxes"));
        }
        if (gArgs.SoftSetBoolArg("-rescan", true)) {
            LogPrintf("%s: parameter interaction: -zapwallettxes=%s -> setting -rescan=1\n", __func__, zapwallettxes);
        }
    }

    if (is_multiwallet) {
        if (gArgs.GetBoolArg("-upgradewallet", false)) {
            return InitError(strprintf("%s is only allowed with a single wallet file", "-upgradewallet"));
        }
    }

    if (gArgs.GetBoolArg("-sysperms", false))
        return InitError("-sysperms is not allowed in combination with enabled wallet functionality");
    if (gArgs.GetArg("-prune", 0) && gArgs.GetBoolArg("-rescan", false))
        return InitError(_("Rescans are not possible in pruned mode. You will need to use -reindex which will download the whole blockchain again."));

    if (::minRelayTxFee.GetFeePerK() > HIGH_TX_FEE_PER_KB)
        InitWarning(AmountHighWarn("-minrelaytxfee") + " " +
                    _("The wallet will avoid paying less than the minimum relay fee."));

    if (gArgs.IsArgSet("-mintxfee"))
    {
        CAmount n = 0;
        if (!ParseMoney(gArgs.GetArg("-mintxfee", ""), n) || 0 == n)
            return InitError(AmountErrMsg("mintxfee", gArgs.GetArg("-mintxfee", "")));
        if (n > HIGH_TX_FEE_PER_KB)
            InitWarning(AmountHighWarn("-mintxfee") + " " +
                        _("This is the minimum transaction fee you pay on every transaction."));
        CWallet::minTxFee = CFeeRate(n);
    }
    if (gArgs.IsArgSet("-fallbackfee"))
    {
        CAmount nFeePerK = 0;
        if (!ParseMoney(gArgs.GetArg("-fallbackfee", ""), nFeePerK))
            return InitError(strprintf(_("Invalid amount for -fallbackfee=<amount>: '%s'"), gArgs.GetArg("-fallbackfee", "")));
        if (nFeePerK > HIGH_TX_FEE_PER_KB)
            InitWarning(AmountHighWarn("-fallbackfee") + " " +
                        _("This is the transaction fee you may pay when fee estimates are not available."));
        CWallet::fallbackFee = CFeeRate(nFeePerK);
    }
    if (gArgs.IsArgSet("-discardfee"))
    {
        CAmount nFeePerK = 0;
        if (!ParseMoney(gArgs.GetArg("-discardfee", ""), nFeePerK))
            return InitError(strprintf(_("Invalid amount for -discardfee=<amount>: '%s'"), gArgs.GetArg("-discardfee", "")));
        if (nFeePerK > HIGH_TX_FEE_PER_KB)
            InitWarning(AmountHighWarn("-discardfee") + " " +
                        _("This is the transaction fee you may discard if change is smaller than dust at this level"));
        CWallet::m_discard_rate = CFeeRate(nFeePerK);
    }
    if (gArgs.IsArgSet("-paytxfee"))
    {
        CAmount nFeePerK = 0;
        if (!ParseMoney(gArgs.GetArg("-paytxfee", ""), nFeePerK))
            return InitError(AmountErrMsg("paytxfee", gArgs.GetArg("-paytxfee", "")));
        if (nFeePerK > HIGH_TX_FEE_PER_KB)
            InitWarning(AmountHighWarn("-paytxfee") + " " +
                        _("This is the transaction fee you will pay if you send a transaction."));

        payTxFee = CFeeRate(nFeePerK, 1000);
        if (payTxFee < ::minRelayTxFee)
        {
            return InitError(strprintf(_("Invalid amount for -paytxfee=<amount>: '%s' (must be at least %s)"),
                                       gArgs.GetArg("-paytxfee", ""), ::minRelayTxFee.ToString()));
        }
    }
    if (gArgs.IsArgSet("-maxtxfee"))
    {
        CAmount nMaxFee = 0;
        if (!ParseMoney(gArgs.GetArg("-maxtxfee", ""), nMaxFee))
            return InitError(AmountErrMsg("maxtxfee", gArgs.GetArg("-maxtxfee", "")));
        if (nMaxFee > HIGH_MAX_TX_FEE)
            InitWarning(_("-maxtxfee is set very high! Fees this large could be paid on a single transaction."));
        maxTxFee = nMaxFee;
        if (CFeeRate(maxTxFee, 1000) < ::minRelayTxFee)
        {
            return InitError(strprintf(_("Invalid amount for -maxtxfee=<amount>: '%s' (must be at least the minrelay fee of %s to prevent stuck transactions)"),
                                       gArgs.GetArg("-maxtxfee", ""), ::minRelayTxFee.ToString()));
        }
    }
    nTxConfirmTarget = gArgs.GetArg("-txconfirmtarget", DEFAULT_TX_CONFIRM_TARGET);
    bSpendZeroConfChange = gArgs.GetBoolArg("-spendzeroconfchange", DEFAULT_SPEND_ZEROCONF_CHANGE);

    return true;
}

void RegisterWalletRPC(CRPCTable &t)
{
    if (gArgs.GetBoolArg("-disablewallet", false)) return;

    RegisterWalletRPCCommands(t);
    RegisterSilentPaymentsRPCCommands(t);
}

bool VerifyWallets()
{
    if (gArgs.GetBoolArg("-disablewallet", DEFAULT_DISABLE_WALLET))
        return true;

    uiInterface.InitMessage(_("Verifying wallet(s)..."));

    // Keep track of each wallet absolute path to detect duplicates.
    std::set<fs::path> wallet_paths;

    for (const std::string& walletFile : gArgs.GetArgs("-wallet")) {
        if (boost::filesystem::path(walletFile).filename() != walletFile) {
            return InitError(strprintf(_("Error loading wallet %s. -wallet parameter must only specify a filename (not a path)."), walletFile));
        }

        if (SanitizeString(walletFile, SAFE_CHARS_FILENAME) != walletFile) {
            return InitError(strprintf(_("Error loading wallet %s. Invalid characters in -wallet filename."), walletFile));
        }

        fs::path wallet_path = fs::absolute(walletFile, GetDataDir());

        if (fs::exists(wallet_path) && (!fs::is_regular_file(wallet_path) || fs::is_symlink(wallet_path))) {
            return InitError(strprintf(_("Error loading wallet %s. -wallet filename must be a regular file."), walletFile));
        }

        if (!wallet_paths.insert(wallet_path).second) {
            return InitError(strprintf(_("Error loading wallet %s. Duplicate -wallet filename specified."), walletFile));
        }

#ifdef ENABLE_C8P1_SQLITE
        // Only the SQLite opener may verify a SQLite file. Never run BDB salvage on it.
        if (gArgs.GetArg("-walletdb", "bdb") == "sqlite") continue;
        if (fs::exists(wallet_path)) {
            std::ifstream in(wallet_path.string(), std::ios::binary);
            char header[16];
            if (in.read(header, sizeof(header)) && std::string(header, sizeof(header)) == std::string("SQLite format 3", 16))
                return InitError("Refusing to open a SQLite file with Berkeley DB");
        }
#endif
        std::string strError;
        if (!CWalletDB::VerifyEnvironment(walletFile, GetDataDir().string(), strError)) {
            return InitError(strError);
        }

        if (gArgs.GetBoolArg("-salvagewallet", false)) {
            // Recover readable keypairs:
            CWallet dummyWallet;
            std::string backup_filename;
            if (!CWalletDB::Recover(walletFile, (void *)&dummyWallet, CWalletDB::RecoverKeysOnlyFilter, backup_filename)) {
                return false;
            }
        }

        std::string strWarning;
        bool dbV = CWalletDB::VerifyDatabaseFile(walletFile, GetDataDir().string(), strWarning, strError);
        if (!strWarning.empty()) {
            InitWarning(strWarning);
        }
        if (!dbV) {
            InitError(strError);
            return false;
        }
    }

    return true;
}

bool OpenWallets()
{
    if (gArgs.GetBoolArg("-disablewallet", DEFAULT_DISABLE_WALLET)) {
        LogPrintf("Wallet disabled!\n");
        return true;
    }

    for (const std::string& walletFile : gArgs.GetArgs("-wallet")) {
        CWallet * const pwallet = CWallet::CreateWalletFromFile(walletFile);
        if (!pwallet) {
            return false;
        }
        vpwallets.push_back(pwallet);
    }

    return true;
}

void StartWallets(CScheduler& scheduler) {
    for (CWalletRef pwallet : vpwallets) {
        pwallet->postInitProcess(scheduler);
    }
}

void FlushWallets() {
    for (CWalletRef pwallet : vpwallets) {
        pwallet->Flush(false);
    }
}

void StopWallets() {
    for (CWalletRef pwallet : vpwallets) {
        pwallet->Flush(true);
    }
}

void CloseWallets() {
    for (CWalletRef pwallet : vpwallets) {
        delete pwallet;
    }
    vpwallets.clear();
}
