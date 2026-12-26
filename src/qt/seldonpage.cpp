// Copyright (c) 2026 The Neurai developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifdef ENABLE_SELDON
#include <chainparams.h>
#include "seldonpage.h"

#include "clientmodel.h"
#include "guitheme.h"
#include "neuraiunits.h"
#include "walletmodel.h"

#include <base58.h>
#include <reserve.h>
#include <rpc/server.h>
#include <validation.h>
#include <wallet/rpcwallet.h>
#include <wallet/wallet.h>
#include <wallet_layout.h>

#include <memory>
#include <QApplication>
#include <QClipboard>
#include <QComboBox>
#include <QDialog>
#include <QFormLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QProgressBar>
#include <QPushButton>
#include <QRegularExpressionValidator>
#include <QScopedValueRollback>
#include <QTabWidget>
#include <QTableWidget>
#include <QThread>
#include <QTimer>
#include <QUrl>
#include <QVBoxLayout>

namespace {
QString xna(CAmount amount)
{
    return NeuraiUnits::formatWithUnit(NeuraiUnits::XNA, amount);
}

CAmount baseUnits(const UniValue& value)
{
    CAmount amount;
    if (!ParseInt64(value.get_str(), &amount) || !MoneyRange(amount))
        throw std::runtime_error("Invalid private amount");
    return amount;
}

QLabel* paragraph(const QString& text)
{
    auto* label = new QLabel(text);
    label->setTextFormat(Qt::PlainText);
    label->setWordWrap(true);
    return label;
}

// Closing this dialog cannot cancel an already signed payment.
class WalletProgress final : public QDialog
{
public:
    WalletProgress(QWidget* parent, const QString& text) : QDialog(parent)
    {
        setWindowTitle("Seldon");
        setWindowFlag(Qt::WindowCloseButtonHint, false);
        auto* layout = new QVBoxLayout(this);
        layout->addWidget(new QLabel(text));
        auto* progress = new QProgressBar;
        progress->setRange(0, 0);
        layout->addWidget(progress);
    }
    void reject() override {}
};
} // namespace

struct SeldonPage::Request {
    Action action;
    int account;
    UniValue params{UniValue::VARR};
};

struct SeldonPage::Snapshot {
    SeldonAddress receiver{};
    CAmount confirmed{0}, pending{0}, reserved{0};
    int height{-1};
    struct Coin {
        CAmount value;
        QString txid;
        int vout;
    };
    struct Receipt {
        CAmount amount;
        int account;
        QString status, txid, spender;
        int confirmations;
    };
    std::vector<Coin> coins;
    std::vector<Receipt> receipts;
    QString txid, error;

    // Run on a worker with a wallet-specific in-process RPC context. No command
    // strings, console history, HTTP connection or wallet secrets cross the UI.
    void load(CWallet& wallet, const Request& request)
    {
        const auto uri = "/wallet/" + QUrl::toPercentEncoding(QString::fromStdString(wallet.GetName())).toStdString();
        auto call = [&](const char* name, const UniValue& params = UniValue(UniValue::VARR)) {
            JSONRPCRequest rpc;
            rpc.strMethod = name;
            rpc.URI = uri;
            rpc.params = params;
            return tableRPC.execute(rpc);
        };
        try {
            if (!call("getseldonstate")["active"].get_bool() || IsInitialBlockDownload())
                throw std::runtime_error("Wait for Seldon activation and node synchronization");
            if (request.action == Action::Issue) {
                receiver = GetSeldonAddress(wallet, std::nullopt);
            } else {
                receiver = GetSeldonAddress(wallet, request.account);
            }
            if (!receiver.count) return;
            const char* method = request.action == Action::Deposit ? "privatedeposit" :
                                 request.action == Action::Send ? "privatesend" :
                                 request.action == Action::Withdraw ? "privatewithdraw" : nullptr;
            // Keep the result even if the subsequent read fails. Never retry a payment here.
            if (method) txid = QString::fromStdString(call(method, request.params).get_str());

            const auto tip = call("getseldonstate")["blockhash"].get_str();
            UniValue args(UniValue::VARR);
            args.push_back(1);
            args.push_back(static_cast<int>(receiver.index));
            const auto balance = call("getprivatebalance", args);
            confirmed = baseUnits(balance["confirmed"]);
            pending = baseUnits(balance["pending"]);
            reserved = baseUnits(balance["reserved"]);
            height = balance["height"].get_int();
            UniValue page(UniValue::VARR);
            page.push_back(100);
            const auto history = call("listprivatetransactions", page);
            for (const auto& row : history.getValues()) {
                receipts.push_back({baseUnits(row["amount"]), row["account"].get_int(),
                    QString::fromStdString(row["status"].get_str()), QString::fromStdString(row["txid"].get_str()),
                    QString::fromStdString(row["spent_by"].get_str()), row["confirmations"].get_int()});
            }
            if (call("getseldonstate")["blockhash"].get_str() != tip)
                throw std::runtime_error("Chain tip changed. Refresh balances before continuing.");

            // Copy only the outpoints while the wallet's COutput pointers are valid.
            LOCK2(cs_main, wallet.cs_wallet);
            std::vector<COutput> outputs;
            wallet.AvailableCoins(outputs, true, nullptr, COIN / 10 + 1, MAX_MONEY, MAX_MONEY, 0, 1);
            for (const auto& coin : outputs) {
                const auto& out = coin.tx->tx->vout[coin.i];
                if (coin.fSpendable && seldon::IsActivePoolScript(out.scriptPubKey, chainActive.Height() + 1))
                    coins.push_back({out.nValue, QString::fromStdString(coin.tx->GetHash().GetHex()), coin.i});
            }
        } catch (const UniValue& e) {
            const auto& message = find_value(e, "message");
            error = message.isStr() ? QString::fromStdString(message.get_str()) : tr("Wallet operation failed.");
        } catch (const std::exception& e) {
            error = QString::fromUtf8(e.what());
        }
    }
};

SeldonPage::SeldonPage(WalletModel& wallet, ClientModel& client) : wallet(wallet), client(client)
{
    setObjectName("seldonPage");
    auto* layout = new QVBoxLayout(this);
    layout->setSpacing(12);
    auto* header = new QHBoxLayout;
    auto* title = new QLabel(tr("Seldon privacy pool"));
    title->setStyleSheet("font-size: 20px; font-weight: 600;");
    header->addWidget(title);
    header->addStretch();
    hideDetails = new QPushButton(tr("Hide details"));
    refresh = new QPushButton(tr("Refresh"));
    refresh->setObjectName("seldonRefresh");
    header->addWidget(hideDetails);
    header->addWidget(refresh);
    layout->addLayout(header);
    network = paragraph({});
    network->setObjectName("seldonNetwork");
    layout->addWidget(network);

    auto* selection = new QHBoxLayout;
    selection->addWidget(new QLabel(tr("Private account")));
    accounts = new QComboBox;
    accounts->setObjectName("seldonAccounts");
    selection->addWidget(accounts, 1);
    issue = new QPushButton(tr("New private address"));
    issue->setObjectName("seldonIssue");
    selection->addWidget(issue);
    layout->addLayout(selection);

    auto* totals = new QHBoxLayout;
    auto balanceCard = [totals](const QString& name) {
        auto* card = new QFrame;
        GUITheme::makeCard(card);
        auto* column = new QVBoxLayout(card);
        column->setContentsMargins(15, 12, 15, 12);
        column->addWidget(new QLabel(name));
        auto* value = new QLabel;
        value->setStyleSheet("font-size: 16px; font-weight: 600;");
        value->setTextInteractionFlags(Qt::TextSelectableByMouse);
        column->addWidget(value);
        totals->addWidget(card, 1);
        return value;
    };
    confirmed = balanceCard(tr("Available"));
    confirmed->setObjectName("seldonConfirmed");
    pending = balanceCard(tr("Pending receipt"));
    reserved = balanceCard(tr("Reserved for spending"));
    layout->addLayout(totals);

    notice = paragraph({});
    notice->setObjectName("seldonNotice");
    notice->setTextInteractionFlags(Qt::TextSelectableByMouse);
    layout->addWidget(notice);

    tabs = new QTabWidget;
    tabs->setObjectName("seldonTabs");
    auto* receive = new QWidget;
    auto* box = new QVBoxLayout(receive);
    box->setContentsMargins(18, 15, 18, 15);
    box->addWidget(paragraph(tr("Share the complete address to receive private XNA on this network. "
                                "Only use it with a Seldon v1 wallet.")));
    address = new QPlainTextEdit;
    address->setObjectName("seldonAddress");
    address->setReadOnly(true);
    address->setMinimumHeight(100);
    box->addWidget(address);
    auto* copy = new QPushButton(tr("Copy full address"));
    copy->setProperty("primary", true);
    box->addWidget(copy, 0, Qt::AlignRight);
    connect(copy, &QPushButton::clicked, this, [this] {
        QApplication::clipboard()->setText(address->toPlainText());
    });
    tabs->addTab(receive, tr("Receive"));
    tabs->addTab(paymentPage(Action::Deposit), tr("Deposit"));
    tabs->addTab(paymentPage(Action::Send), tr("Private send"));
    tabs->addTab(paymentPage(Action::Withdraw), tr("Withdraw"));
    auto* activity = new QWidget;
    auto* history = new QVBoxLayout(activity);
    history->addWidget(paragraph(tr("Latest 100 private receipts across all accounts. The last column identifies the spending transaction.")));
    receipts = new QTableWidget(0, 6);
    receipts->setHorizontalHeaderLabels({tr("Account"), tr("Amount"), tr("Status"), tr("Confirmations"),
                                         tr("Transaction ID"), tr("Spent by")});
    receipts->setEditTriggers(QAbstractItemView::NoEditTriggers);
    receipts->verticalHeader()->hide();
    receipts->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);
    receipts->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    receipts->setMinimumHeight(155);
    history->addWidget(receipts);
    tabs->addTab(activity, tr("Receipts"));
    layout->addWidget(tabs, 1);
    layout->addWidget(paragraph(GetParams().NetworkIDString() == CBaseChainParams::MAIN
        ? tr("Experimental Seldon v1. Deposits, public payouts and fees are visible on chain.")
        : tr("Experimental Seldon v1  •  Use test funds only. Deposits, public payouts and fees are visible on chain.")));

    expiry = new QTimer(this);
    expiry->setSingleShot(true);
    expiry->setInterval(120000);
    connect(expiry, &QTimer::timeout, this, &SeldonPage::clearPrivateData);
    connect(hideDetails, &QPushButton::clicked, this, &SeldonPage::clearPrivateData);
    connect(refresh, &QPushButton::clicked, this, [this] { run({Action::Refresh, selected}); });
    connect(accounts, &QComboBox::activated, this, [this](int index) {
        accounts->setCurrentIndex(selected);
        if (index != selected) run({Action::Refresh, index});
    });
    connect(issue, &QPushButton::clicked, this, [this] {
        if (QMessageBox::question(this, tr("Create a private address"),
            tr("This reserves one of 64 accounts. Back up the wallet after issue. "
               "If you restored from seed, recover existing accounts first. Create an address?"),
            QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel) == QMessageBox::Yes)
            run({Action::Issue, selected});
    });
    connect(&client, &ClientModel::numBlocksChanged, this, [this](int, const QDateTime&, double, bool header) {
        if (isVisible() && !header && !busy) updateAvailability();
    });
    clearPrivateData();
}

QWidget* SeldonPage::paymentPage(Action action)
{
    const bool deposit = action == Action::Deposit;
    const bool withdraw = action == Action::Withdraw;
    auto* page = new QWidget;
    auto* form = new QFormLayout(page);
    form->setContentsMargins(18, 15, 18, 15);
    form->setVerticalSpacing(12);
    form->setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);
    form->addRow(paragraph(deposit ?
        tr("Deposit a confirmed P2SH, PQ v2 or ECDSA v3 output this wallet can sign. The fee is deducted from the credit. Use prepareprivatedeposit for external AuthScript v1 signing.") :
        withdraw ? tr("Withdraw to a P2SH, AuthScript v1, PQ v2 or ECDSA v3 address. The note must cover the exact payout plus fee.") :
        tr("Send private XNA from this account using one note, a split or a two-note join. The fee is paid from the pool.")));

    QComboBox* source = nullptr;
    if (deposit || withdraw) {
        source = new QComboBox;
        source->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
        source->setMinimumContentsLength(25);
        if (deposit) funding = source;
        else notes = source;
        form->addRow(deposit ? tr("Public output") : tr("Private note"), source);
    }
    QLineEdit* recipient = nullptr;
    if (!deposit) {
        recipient = new QLineEdit;
        recipient->setPlaceholderText(withdraw ? tr("P2SH, AuthScript v1, PQ v2 or ECDSA v3 address") : tr("Complete xsel address"));
        recipient->setClearButtonEnabled(true);
        inputs.append(recipient);
        form->addRow(tr("Recipient"), recipient);
    }
    auto* fee = new QComboBox;
    for (CAmount price = COIN / 10; price <= 16 * COIN / 10; price *= 2)
        fee->addItem(xna(price), qlonglong(price));
    form->addRow(tr("Fee"), fee);
    auto* amount = new QLineEdit;
    inputs.append(amount);
    amount->setValidator(new QRegularExpressionValidator(QRegularExpression("[0-9]{1,11}(\\.[0-9]{0,8})?"), amount));
    amount->setPlaceholderText(tr("0.00000000"));
    form->addRow(deposit ? tr("Credit (XNA)") : tr("Recipient gets (XNA)"), amount);
    auto* submit = new QPushButton(deposit ? tr("Review deposit") : withdraw ? tr("Review withdrawal") : tr("Review payment"));
    submit->setProperty("primary", true);
    form->addRow(QString(), submit);

    if (source) {
        auto recalculate = [=] {
            const bool exact = deposit || source->currentIndex() > 0;
            amount->setReadOnly(exact);
            const auto net = source->currentData().toLongLong() - fee->currentData().toLongLong();
            if (exact && net > 0)
                amount->setText(NeuraiUnits::format(NeuraiUnits::XNA, net, false, NeuraiUnits::separatorNever));
            else amount->clear();
            submit->setEnabled(!exact || net > 0);
        };
        connect(source, &QComboBox::currentIndexChanged, this, recalculate);
        connect(fee, &QComboBox::currentIndexChanged, this, recalculate);
        recalculate();
    }
    connect(submit, &QPushButton::clicked, this, [=, this] { review(action, source, amount, fee, recipient); });
    return page;
}

void SeldonPage::showEvent(QShowEvent* event)
{
    QWidget::showEvent(event);
    updateAvailability();
}

void SeldonPage::hideEvent(QHideEvent* event)
{
    clearPrivateData();
    QWidget::hideEvent(event);
}

void SeldonPage::clearPrivateData()
{
    expiry->stop();
    selected = 0;
    available = 0;
    confirmed->setText("—");
    pending->setText("—");
    reserved->setText("—");
    accounts->clear();
    accounts->setEnabled(false);
    issue->setEnabled(false);
    hideDetails->setEnabled(false);
    tabs->setEnabled(false);
    tabs->setCurrentIndex(0);
    address->clear();
    funding->clear();
    notes->clear();
    receipts->setRowCount(0);
    for (auto* field : inputs) field->clear();
    notice->setText(tr("Refresh to view private accounts and balances. Details are hidden when you leave this page."));
}

void SeldonPage::updateAvailability()
{
    const int height = seldon::ActivationHeight();
    QString reason;
    if (height < 1)
        reason = tr("Seldon has no scheduled activation on this network. Private wallet operations are unavailable.");
    else if (!seldon_wallet::WalletEnabled())
        reason = tr("Seldon is scheduled at block %1. Use a backed-up BIP39 wallet with full block history. "
                    "Restart with -seldonwallet=1 -prune=0 to enable private operations.").arg(height);
    else if (!wallet.getWallet()->IsBip44Enabled())
        reason = tr("This wallet needs a BIP39 seed to use Seldon.");
    else if (client.getNumBlocks() < height)
        reason = tr("Waiting for Seldon activation at block %1. The node is at block %2.").arg(height).arg(client.getNumBlocks());
    else if (client.inInitialBlockDownload())
        reason = tr("Waiting for the integrated node to finish syncing.");
    if (!reason.isEmpty()) {
        clearPrivateData();
        notice->clear();
    }
    network->setText(reason.isEmpty() ? tr("Seldon v1 active  •  Local node at block %1").arg(client.getNumBlocks()) : reason);
    refresh->setEnabled(reason.isEmpty());
    refresh->setText(reason.isEmpty() && wallet.getEncryptionStatus() == WalletModel::Locked ?
                         tr("Unlock and refresh") : tr("Refresh"));
}

void SeldonPage::run(const Request& request)
{
    if (busy) return;
    updateAvailability();
    if (!refresh->isEnabled()) return;
    QScopedValueRollback<bool> running(busy, true);
    Snapshot snapshot;
    {
        auto unlock = wallet.requestUnlock();
        if (!unlock.isValid()) return;
        expiry->stop();
        const bool payment = request.action != Action::Refresh && request.action != Action::Issue;
        WalletProgress progress(this, payment ? tr("Preparing proof and submitting payment…") : tr("Reading private wallet…"));
        CWallet* const activeWallet = wallet.getWallet();
        std::unique_ptr<QThread> worker(QThread::create([&] { snapshot.load(*activeWallet, request); }));
        connect(worker.get(), &QThread::finished, &progress, &QDialog::accept, Qt::QueuedConnection);
        worker->start();
        progress.exec();
        // Even when application shutdown exits the nested event loop, the
        // wallet and its scoped unlock must outlive the last worker access.
        worker->wait();
    }

    clearPrivateData();
    if (!snapshot.txid.isEmpty()) {
        QMessageBox result(QMessageBox::Information, tr("Payment submitted"),
            tr("Awaiting confirmation. Keep this transaction ID for your records.\n\n%1").arg(snapshot.txid),
            QMessageBox::Ok, this);
        result.setTextInteractionFlags(Qt::TextSelectableByMouse);
        result.exec();
    }
    if (!isVisible()) return;
    updateAvailability();
    if (!refresh->isEnabled()) return;
    if (!snapshot.error.isEmpty()) {
        QString message = snapshot.error;
        if (!snapshot.txid.isEmpty())
            message = tr("Payment submitted. Only the balance refresh failed.\n%1").arg(message);
        else if (request.action == Action::Issue && snapshot.receiver.count)
            message = tr("Address reserved. Back up the wallet and refresh to view it.\n%1").arg(message);
        else if (request.action == Action::Send || request.action == Action::Withdraw)
            message += tr("\nCheck the outgoing payment with getprivatepayment before trying again.");
        notice->setText(message);
        return;
    }
    display(snapshot);
    if (wallet.getEncryptionStatus() != WalletModel::Unencrypted) expiry->start();
}

void SeldonPage::display(const Snapshot& snapshot)
{
    issue->setEnabled(snapshot.receiver.count < 64);
    if (!snapshot.receiver.count) {
        notice->setText(tr("No private address is available. Create the first one or recover previous accounts before using the pool."));
        return;
    }
    hideDetails->setEnabled(true);
    selected = static_cast<int>(snapshot.receiver.index);
    for (uint32_t i = 0; i < snapshot.receiver.count; ++i)
        accounts->addItem(tr("Account %1").arg(i));
    accounts->setCurrentIndex(selected);
    accounts->setEnabled(true);
    available = snapshot.confirmed;
    confirmed->setText(xna(available));
    pending->setText(xna(snapshot.pending));
    reserved->setText(xna(snapshot.reserved));
    address->setPlainText(QString::fromStdString(snapshot.receiver.text));
    QString summary = tr("Account %1 at block %2  •  %3 of 64 addresses issued. Refresh after payments or new blocks.")
                          .arg(selected).arg(snapshot.height).arg(snapshot.receiver.count);
    if (wallet.getEncryptionStatus() != WalletModel::Unencrypted)
        summary += tr(" Details are hidden after two minutes.");
    notice->setText(summary);

    funding->addItem(snapshot.coins.empty() ? tr("No eligible confirmed outputs") : tr("Select an output"));
    for (const auto& coin : snapshot.coins) {
        funding->addItem(tr("%1  •  %2…%3  /  %4").arg(xna(coin.value), coin.txid.left(10), coin.txid.right(8))
                         .arg(coin.vout), qlonglong(coin.value));
        const int row = funding->count() - 1;
        funding->setItemData(row, coin.txid, Qt::UserRole + 1);
        funding->setItemData(row, coin.vout, Qt::UserRole + 2);
    }
    notes->addItem(tr("Enter the net amount manually"));
    for (const auto& receipt : snapshot.receipts) {
        if (receipt.account == selected && receipt.status == "confirmed") {
            notes->addItem(tr("%1  •  %2…%3").arg(xna(receipt.amount), receipt.txid.left(10), receipt.txid.right(8)),
                           qlonglong(receipt.amount));
        }
        const int row = receipts->rowCount();
        receipts->insertRow(row);
        int column = 0;
        for (const auto& text : {QString::number(receipt.account), xna(receipt.amount), receipt.status,
                                 QString::number(receipt.confirmations), receipt.txid, receipt.spender}) {
            auto* item = new QTableWidgetItem(text);
            item->setToolTip(text);
            receipts->setItem(row, column++, item);
        }
    }
    tabs->setEnabled(true);
}

void SeldonPage::review(Action action, QComboBox* source, QLineEdit* amount, QComboBox* fee, QLineEdit* recipient)
{
    const bool deposit = action == Action::Deposit;
    const bool withdraw = action == Action::Withdraw;
    const auto price = fee->currentData().toLongLong();
    CAmount net;
    if (!amount->hasAcceptableInput() || !NeuraiUnits::parse(NeuraiUnits::XNA, amount->text(), &net) ||
        net <= 0 || !seldon::FeeQuote(price) || net > MAX_MONEY - price) {
        QMessageBox::warning(this, tr("Invalid amount"), tr("Enter a positive XNA amount with up to eight decimal places."));
        return;
    }
    if (!deposit && net + price > available) {
        QMessageBox::warning(this, tr("Insufficient funds"), tr("The amount and fee exceed this account's available balance."));
        return;
    }

    Request request{action, selected};
    QString destination;
    if (deposit) {
        if (source->currentIndex() < 1 || source->currentData().toLongLong() != net + price) return;
        const QString hash = source->currentData(Qt::UserRole + 1).toString();
        const int vout = source->currentData(Qt::UserRole + 2).toInt();
        request.params.push_back(hash.toStdString());
        request.params.push_back(vout);
        destination = tr("Funding output %1:%2").arg(hash).arg(vout);
    }
    request.params.push_back(net);
    request.params.push_back(static_cast<int64_t>(price));
    if (!deposit) {
        destination = recipient->text().trimmed();
        if (withdraw) {
            const auto decoded = DecodeDestination(destination.toStdString());
            if (!seldon::IsPoolScript(GetScriptForDestination(decoded)) || EncodeDestination(decoded) != destination.toStdString()) {
                QMessageBox::warning(this, tr("Invalid destination"), tr("Enter a P2SH, AuthScript v1, PQ v2 or ECDSA v3 address for this network."));
                return;
            }
        } else if (destination.size() != seldon_ipa::ADDRESS_LEN ||
                   !destination.startsWith(SELDON_ADDRESS_PREFIX) ||
                   !IsHex(destination.mid(sizeof(SELDON_ADDRESS_PREFIX) - 1).toStdString()) ||
                   destination != destination.toLower()) {
            QMessageBox::warning(this, tr("Invalid recipient"), tr("Paste a complete lowercase Seldon v1 address."));
            return;
        }
        request.params.push_back(destination.toStdString());
    }
    request.params.push_back(selected);
    const auto title = deposit ? tr("Confirm deposit") : withdraw ? tr("Confirm public withdrawal") : tr("Confirm private send");
    const auto target = action == Action::Send ? destination.left(28) + "…" + destination.right(24) : destination;
    QMessageBox confirm(QMessageBox::Question, title, {}, QMessageBox::Yes | QMessageBox::Cancel, this);
    confirm.setDefaultButton(QMessageBox::Cancel);
    confirm.setTextFormat(Qt::PlainText);
    confirm.setText(tr("Account %1\n%2\n\n%3  %4\nFee  %5\nTotal debit  %6")
                    .arg(selected).arg(target, deposit ? tr("Private credit") : tr("Recipient gets"),
                                       xna(net), xna(price), xna(net + price)));
    if (action == Action::Send) confirm.setDetailedText(destination);
    if (confirm.exec() == QMessageBox::Yes && tabs->isEnabled() && selected == request.account)
        run(request);
}

#endif // ENABLE_SELDON
