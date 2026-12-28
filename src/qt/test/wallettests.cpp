#include "wallettests.h"
#include "qt/externalqueries.h"
#include "qt/coincontroldialog.h"
#include <QDesktopServices>
#include <QElapsedTimer>
#include <QTableView>
#include <QMessageBox>
#include <QRadioButton>
#include <QTreeWidget>
#include "wallet/bip39.h"

#include "chainparams.h"
#include "qt/mnemonicdialog.h"
#include "qt/neuraiamountfield.h"
#include "qt/callback.h"
#include "qt/optionsmodel.h"
#include "qt/platformstyle.h"
#include "qt/qvalidatedlineedit.h"
#include "qt/sendcoinsdialog.h"
#include "qt/sendcoinsentry.h"
#include "qt/transactiontablemodel.h"
#include "qt/transactionview.h"
#include "qt/walletmodel.h"
#include "test/test_neurai.h"
#include "validation.h"
#include "wallet/wallet.h"
#include "qt/overviewpage.h"
#include "qt/assettablemodel.h"
#include "qt/createassetdialog.h"
#include "qt/reissueassetdialog.h"
#include "qt/restrictedassignqualifier.h"
#include "assets/assets.h"
#include "assets/myassetsdb.h"
#include <QComboBox>
#include "qt/receivecoinsdialog.h"
#include "qt/recentrequeststablemodel.h"
#include "qt/receiverequestdialog.h"

#include <QAbstractButton>
#include <QAction>
#include <QApplication>
#include <QCheckBox>
#include <QFrame>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QTimer>
#include <QVBoxLayout>
#include <QTextEdit>
#include <QListView>
#include <QDialogButtonBox>

namespace
{
//! Press "Yes" or "Cancel" buttons in modal send confirmation dialog.
void ConfirmSend(QString* text = nullptr, bool cancel = false)
{
    QTimer::singleShot(0, makeCallback([text, cancel](Callback* callback) {
        for (QWidget* widget : QApplication::topLevelWidgets()) {
            if (widget->inherits("SendConfirmationDialog")) {
                SendConfirmationDialog* dialog = qobject_cast<SendConfirmationDialog*>(widget);
                if (text) *text = dialog->text();
                QAbstractButton* button = dialog->button(cancel ? QMessageBox::Cancel : QMessageBox::Yes);
                button->setEnabled(true);
                button->click();
            }
        }
        delete callback;
    }), SLOT(call()));
}

//! Send coins to address and return txid.
uint256 SendCoins(CWallet& wallet, SendCoinsDialog& sendCoinsDialog, const CTxDestination& address, CAmount amount)
{
    QVBoxLayout* entries = sendCoinsDialog.findChild<QVBoxLayout*>("entries");
    SendCoinsEntry* entry = qobject_cast<SendCoinsEntry*>(entries->itemAt(0)->widget());
    entry->findChild<QValidatedLineEdit*>("payTo")->setText(QString::fromStdString(EncodeDestination(address)));
    entry->findChild<NeuraiAmountField*>("payAmount")->setValue(amount);
    uint256 txid;
    boost::signals2::scoped_connection c(wallet.NotifyTransactionChanged.connect([&txid](CWallet*, const uint256& hash, ChangeType status) {
        if (status == CT_NEW) txid = hash;
    }));
    ConfirmSend();
    QMetaObject::invokeMethod(&sendCoinsDialog, "on_sendButton_clicked");
    return txid;
}

//! Find index of txid in transaction list.
QModelIndex FindTx(const QAbstractItemModel& model, const uint256& txid)
{
    QString hash = QString::fromStdString(txid.ToString());
    int rows = model.rowCount({});
    for (int row = 0; row < rows; ++row) {
        QModelIndex index = model.index(row, 0, {});
        if (model.data(index, TransactionTableModel::TxHashRole) == hash) {
            return index;
        }
    }
    return {};
}

//! Simple qt wallet tests.
//
// Test widgets can be debugged interactively calling show() on them and
// manually running the event loop, e.g.:
//
//     sendCoinsDialog.show();
//     QEventLoop().exec();
//
// This also requires overriding the default minimal Qt platform:
//
//     src/qt/test/test_neurai-qt -platform xcb      # Linux
//     src/qt/test/test_neurai-qt -platform windows  # Windows
//     src/qt/test/test_neurai-qt -platform cocoa    # macOS
void TestGUI(WalletTests& receiver)
{
    // Set up wallet and chain with 105 blocks (5 mature blocks for spending).
    TestChain100Setup test;
    for (int i = 0; i < 5; ++i) {
        test.CreateAndProcessBlock({}, GetScriptForRawPubKey(test.coinbaseKey.GetPubKey()));
    }
    bitdb.MakeMock();
    CMyRestrictedDB restricted(1 << 20, true, true);
    struct RestoreRestrictedDB {
        CMyRestrictedDB* previous{pmyrestricteddb};
        ~RestoreRestrictedDB() { pmyrestricteddb = previous; }
    } restoreRestrictedDB;
    pmyrestricteddb = &restricted;
    std::unique_ptr<CWalletDBWrapper> dbw(new CWalletDBWrapper(&bitdb, "wallet_test.dat"));
    CWallet wallet(std::move(dbw));
    bool firstRun;
    wallet.LoadWallet(firstRun);
    {
        LOCK(wallet.cs_wallet);
        wallet.SetAddressBook(test.coinbaseKey.GetPubKey().GetID(), "", "receive");
        wallet.AddKeyPubKey(test.coinbaseKey, test.coinbaseKey.GetPubKey());
    }
    wallet.ScanForWalletTransactions(chainActive.Genesis(), nullptr, true);
    wallet.SetBroadcastTransactions(true);

    // Create widgets for sending coins and listing transactions.
    std::unique_ptr<const PlatformStyle> platformStyle(PlatformStyle::instantiate("other"));
    SendCoinsDialog sendCoinsDialog(platformStyle.get());
    TransactionView transactionView(platformStyle.get());
    OptionsModel optionsModel;
    optionsModel.setData(optionsModel.index(OptionsModel::ThirdPartyTxUrls),
                         "testexplorer://example.invalid/tx/%s");
    WalletModel walletModel(platformStyle.get(), &wallet, &optionsModel);
    sendCoinsDialog.setModel(&walletModel);
    transactionView.setModel(&walletModel);

    // Both asset forms must accept a complete URI without truncating it to 64 characters.
    {
        CreateAssetDialog create(platformStyle.get());
        ReissueAssetDialog reissue(platformStyle.get());
        create.setModel(&walletModel);
        reissue.setModel(&walletModel);
        const QString uri = "ipfs://bafybeigyz3d6i6dpwfgdsvrwdoxxh7vuy7zl35c2ceoab2jipnmzzkvrhe";
        for (auto* form : QList<QDialog*>{&create, &reissue}) {
            auto* enabled = form->findChild<QCheckBox*>("ipfsBox");
            auto* input = form->findChild<QLineEdit*>("ipfsText");
            auto* browse = form->findChild<QPushButton*>("openIpfsButton");
            QVERIFY(enabled && input && browse);
            enabled->setChecked(true);
            input->setText(uri);
            QCOMPARE(input->text(), uri);
            QVERIFY(browse->isEnabled());
            input->setText(uri + "/file");
            QVERIFY(!browse->isEnabled());
            input->setText(QString(64, 'a'));
            QVERIFY(!browse->isEnabled());
            input->clear();
            QVERIFY(!browse->isEnabled());
        }
    }

    // A previous reissue dialog may have left its burn amount in the
    // shared state. Check while the payment dialog is actually open.
    CoinControlDialog::payAmounts = {200 * COIN};
    bool restored = false;
    QTimer::singleShot(0, &sendCoinsDialog, [&] {
        auto* modal = qobject_cast<CoinControlDialog*>(QApplication::activeModalWidget());
        restored = modal && !CoinControlDialog::payAmounts.contains(200 * COIN);
        if (modal) modal->reject();
    });
    QVERIFY(QMetaObject::invokeMethod(&sendCoinsDialog, "coinControlButtonClicked", Qt::DirectConnection));
    QVERIFY(restored);

    // Check an address and verify the actual transaction outputs follow it.
    CoinControlDialog control(platformStyle.get());
    control.setModel(&walletModel);
    auto* treeMode = control.findChild<QRadioButton*>("radioTreeMode");
    auto* tree = control.findChild<QTreeWidget*>("treeWidget");
    QVERIFY(treeMode && tree);
    treeMode->click();
    auto* address = tree->topLevelItem(0);
    QVERIFY(address && address->childCount() > 1);
    address->setCheckState(0, Qt::Checked);
    for (int i = 0; i < address->childCount(); ++i)
        QCOMPARE(address->child(i)->checkState(0), Qt::Checked);
    address->child(0)->setCheckState(0, Qt::Unchecked);
    QCOMPARE(address->checkState(0), Qt::PartiallyChecked);
    address->setCheckState(0, Qt::Unchecked);

    // Intercept the URL locally. Never start a browser or send a request.
    auto* tableView = transactionView.findChild<QTableView*>();
    QVERIFY(tableView && tableView->model() && tableView->model()->rowCount() > 0);
    QVERIFY(tableView->columnWidth(TransactionTableModel::Date) >= 190);
    QVERIFY(tableView->columnWidth(TransactionTableModel::Amount) >= 220);
    tableView->selectRow(0);
    const auto hash = tableView->model()->index(0, 0).data(TransactionTableModel::TxHashRole).toString();
    QVERIFY(!hash.isEmpty());
    QDesktopServices::setUrlHandler("testexplorer", &receiver, "captureUrl");
    for (auto* action : transactionView.findChildren<QAction*>())
        if (action->text() == "example.invalid") action->trigger();
    QDesktopServices::unsetUrlHandler("testexplorer");
    QCOMPARE(receiver.capturedUrl, QUrl("testexplorer://example.invalid/tx/" + hash));

    // Send two transactions, and verify they are added to transaction list.
    TransactionTableModel* transactionTableModel = walletModel.getTransactionTableModel();
    QCOMPARE(transactionTableModel->rowCount({}), 105);
    uint256 txid1 = SendCoins(wallet, sendCoinsDialog, CKeyID(), 5 * COIN);
    uint256 txid2 = SendCoins(wallet, sendCoinsDialog, CKeyID(), 10 * COIN);
    QCOMPARE(transactionTableModel->rowCount({}), 107);
    QVERIFY(FindTx(*transactionTableModel, txid1).isValid());
    QVERIFY(FindTx(*transactionTableModel, txid2).isValid());

    // Check current balance on OverviewPage
    OverviewPage overviewPage(platformStyle.get());
    overviewPage.setWalletModel(&walletModel);
    QLabel* balanceLabel = overviewPage.findChild<QLabel*>("labelBalance");
    QString balanceText = balanceLabel->text();
    int unit = walletModel.getOptionsModel()->getDisplayUnit();
    CAmount balance = walletModel.getBalance();
    QString balanceComparison = NeuraiUnits::formatWithUnit(unit, balance, false, NeuraiUnits::separatorAlways);
    QCOMPARE(balanceText, balanceComparison);

    // Check Request Payment button
    ReceiveCoinsDialog receiveCoinsDialog(platformStyle.get());
    receiveCoinsDialog.setModel(&walletModel);
    RecentRequestsTableModel* requestTableModel = walletModel.getRecentRequestsTableModel();

    // Label input
    QLineEdit* labelInput = receiveCoinsDialog.findChild<QLineEdit*>("reqLabel");
    labelInput->setText("TEST_LABEL_1");

    // Amount input
    NeuraiAmountField* amountInput = receiveCoinsDialog.findChild<NeuraiAmountField*>("reqAmount");
    amountInput->setValue(1);

    // Message input
    QLineEdit* messageInput = receiveCoinsDialog.findChild<QLineEdit*>("reqMessage");
    messageInput->setText("TEST_MESSAGE_1");
    int initialRowCount = requestTableModel->rowCount({});
    QPushButton* requestPaymentButton = receiveCoinsDialog.findChild<QPushButton*>("receiveButton");
    requestPaymentButton->click();
    for (QWidget* widget : QApplication::topLevelWidgets()) {
        if (widget->inherits("ReceiveRequestDialog")) {
            ReceiveRequestDialog* receiveRequestDialog = qobject_cast<ReceiveRequestDialog*>(widget);
            QTextEdit* rlist = receiveRequestDialog->QObject::findChild<QTextEdit*>("outUri");
            QString paymentText = rlist->toPlainText();
            QStringList paymentTextList = paymentText.split('\n');
            QCOMPARE(paymentTextList.at(0), QString("Payment information"));
            QVERIFY(paymentTextList.at(1).indexOf(QString("URI: neurai:")) != -1);
            QVERIFY(paymentTextList.at(2).indexOf(QString("Address:")) != -1);
            QCOMPARE(paymentTextList.at(3), QString("Amount: 0.00000001 ") + QString::fromStdString(CURRENCY_UNIT));
            QCOMPARE(paymentTextList.at(4), QString("Label: TEST_LABEL_1"));
            QCOMPARE(paymentTextList.at(5), QString("Message: TEST_MESSAGE_1"));
        }
    }

    // Clear button
    QPushButton* clearButton = receiveCoinsDialog.findChild<QPushButton*>("clearButton");
    clearButton->click();
    QCOMPARE(labelInput->text(), QString(""));
    QCOMPARE(amountInput->value(), CAmount(0));
    QCOMPARE(messageInput->text(), QString(""));

    // Check addition to history
    int currentRowCount = requestTableModel->rowCount({});
    QCOMPARE(currentRowCount, initialRowCount+1);

    // Check Remove button
    QTableView* table = receiveCoinsDialog.findChild<QTableView*>("recentRequestsView");
    table->selectRow(currentRowCount-1);
    QPushButton* removeRequestButton = receiveCoinsDialog.findChild<QPushButton*>("removeRequestButton");
    removeRequestButton->click();
    QCOMPARE(requestTableModel->rowCount({}), currentRowCount-1);

    bitdb.Flush(true);
    bitdb.Reset();
}

}

void WalletTests::walletTests()
{
    bool visible = false;
    const QString text = QString::fromUtf8("ábaco 日本語 <test>");
    QObject timerContext;
    QTimer::singleShot(200, &timerContext, [&] {
        auto* box = qobject_cast<QMessageBox*>(QApplication::activeModalWidget());
        visible = box && box->text() == text && box->textFormat() == Qt::PlainText;
        if (box) box->reject();
    });
    MnemonicDialog::showRecoveryInformation(nullptr, text, 2000);
    QVERIFY(visible);
    QElapsedTimer elapsed;
    elapsed.start();
    MnemonicDialog::showRecoveryInformation(nullptr, text, 50);
    QVERIFY(elapsed.elapsed() < 1000);
    TestGUI(*this);
}

void WalletTests::positronicWalletSetup()
{
    SelectParams(CBaseChainParams::MAIN, true);
    for (const auto& language : CMnemonic::GetLanguagesDetails()) {
        for (int i = 0; i < 2048; ++i) {
            const QString word = QString::fromUtf8(language.wordlist[i]);
            const auto composed = word.normalized(QString::NormalizationForm_C).toUtf8();
            QCOMPARE(MnemonicDialog::normalizedWords(QString::fromUtf8(composed)), word);
            const auto normalized = CMnemonic::NormalizeWords(SecureString(composed.begin(), composed.end()));
            QCOMPARE(QString::fromUtf8(normalized.data(), normalized.size()), word);
        }
    }
    {
        // The option for old wallets appears only with a passphrase that BIP39 normalizes.
        MnemonicDialog dialog;
        auto* legacy = dialog.findChild<QCheckBox*>("legacyPassphrase");
        QVERIFY(legacy);
        auto* passphrase = legacy->parentWidget()->parentWidget()->findChild<QLineEdit*>();
        QVERIFY(passphrase);
        const auto offered = [&] { return !legacy->parentWidget()->isHidden(); };
        QVERIFY(!offered());
        passphrase->setText("  Test 0 ");
        QVERIFY(!offered());
        passphrase->setText(QString::fromUtf8("contrase\u00f1a"));
        QVERIFY(offered());
        QVERIFY(!legacy->isChecked());
        legacy->setChecked(true);
        passphrase->setText("contrasena");
        QVERIFY(!offered());
        QVERIFY(!legacy->isChecked());
        passphrase->setText(QString::fromUtf8("contrasen\u0303a"));
        QVERIFY(!offered());

        // What the dialog hands to the wallet
        dialog.findChild<QPlainTextEdit*>()->setPlainText("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about");
        passphrase->setText(QString::fromUtf8("contrase\u00f1a"));
        legacy->setChecked(true);
        QVERIFY(QMetaObject::invokeMethod(&dialog, "restoreWallet"));
        QCOMPARE(dialog.result(), int(QDialog::Accepted));
        QCOMPARE(my_passphrase, std::string("contrase\u00f1a"));
        QVERIFY(my_passphrase_legacy);
        my_words.clear();
        my_passphrase.clear();
        my_passphrase_legacy = false;
        my_mnemonic_restore = false;
        my_address_type.reset();
    }
    auto check = [](int activation, int candidate, bool allowSetup, bool active) {
        UpdateUnifiedForkHeight(activation);
        SetSignatureOpcodeCandidateHeight(candidate);
        CStrictAuthScriptContext context(GetParams().GetConsensus().IsStrictAuthScriptActive(candidate));
        MnemonicDialog dialog;
        for (auto* button : dialog.findChildren<QPushButton*>()) {
            QVERIFY(button->minimumWidth() >= button->fontMetrics().horizontalAdvance(button->text()) + 32);
            QVERIFY(button->minimumHeight() >= button->fontMetrics().height() + 14);
        }
        int choices = 0;
        for (auto* card : dialog.findChildren<QFrame*>("choiceCard")) {
            if (!card->property("selected").isValid()) continue; // welcome page
            const auto title = card->findChild<QLabel*>("cardTitle")->text();
            QCOMPARE(card->isEnabled(), title == "Legacy" || allowSetup);
            QCOMPARE(card->property("selected").toBool(), title == (active ? "Standard" : "Legacy"));
            ++choices;
        }
        QCOMPARE(choices, 6); // create and restore
        std::string error;
        QCOMPARE(CWallet::IsAddressTypeActive("pq", error), active);
        QCOMPARE(CWallet::IsAddressTypeActive("ecdsa", error), active);
    };
    check(Consensus::NO_ACTIVATION_HEIGHT, 500, false, false);
    check(500, 499, true, false);
    check(500, 500, true, true);
    check(500, 499, true, false);
    SelectParams(CBaseChainParams::MAIN);
}

void WalletTests::externalReplies()
{
    QVERIFY(!ExternalQueries::permitted(false, true, "", false));
    QVERIFY(!ExternalQueries::permitted(true, false, "", false));
    QVERIFY(!ExternalQueries::permitted(true, true, "127.0.0.1:9050", false));
    QVERIFY(ExternalQueries::permitted(true, true, "127.0.0.1:9050", true));
    QVERIFY(ExternalQueries::permitted(true, true, "", false));
    const QByteArray ticker = R"({"neurai":{"usd":2.809e-05,"eur":0.00002222}})";
    QCOMPARE(ExternalQueries::price(ticker, "usd"), 0.00002809);
    QCOMPARE(ExternalQueries::price(ticker, "eur"), 0.00002222);
    QCOMPARE(ExternalQueries::price(ticker, "gbp"), 0.);
    QCOMPARE(ExternalQueries::price("bad", "usd"), 0.);
    QCOMPARE(ExternalQueries::latestStable(R"([{"tag_name":"v3.0.0","prerelease":true},
        {"tag_name":"v2.1.0_TEST"},{"tag_name":"v2.0.1"},{"tag_name":"2.0.2"}])"), QVersionNumber(2, 0, 2));
    QCOMPARE(ExternalQueries::latestStable(R"([{"tag_name":"v2.0.1"}])"), QVersionNumber(2, 0, 1));
    QVERIFY(ExternalQueries::latestStable("bad").isNull());
}

void WalletTests::qualifierPreflight()
{
    TestChain100Setup setup;
    const int next = chainActive.Height() + 1;
    UpdateQualifierRemoveExactHeight(next + 1);
    const auto target = GetParams().GlobalBurnAddress();
    const std::string child = "#KYC/#SUB";
    QVERIFY(passets->AddNewAsset(CNewAsset("#KYC", COIN), target, 1, uint256S("01")));
    QVERIFY(passets->AddNewAsset(CNewAsset(child, COIN), target, 2, uint256S("02")));
    QVERIFY(passets->AddQualifierAddress(child, target, QualifierType::ADD_QUALIFIER));
    AssignQualifier widget(nullptr);
    auto* tags = widget.findChild<QComboBox*>("assetComboBox");
    auto* action = widget.findChild<QComboBox*>("assignTypeComboBox");
    auto* recipient = widget.findChild<QLineEdit*>("lineEditAddress");
    auto* submit = widget.findChild<QPushButton*>("buttonSubmit");
    QVERIFY(tags && action && recipient && submit);
    for (const auto& name : {QString("#KYC"), QString::fromStdString(child)}) {
        tags->addItem(name);
        tags->setItemData(tags->count()-1, name, AssetTableModel::AssetNameRole);
    }
    action->addItems({"Assign", "Remove"});
    recipient->setText(QString::fromStdString(target));
    action->setCurrentIndex(1);
    QVERIFY(!widget.check()); // inherited only
    QVERIFY(passets->AddQualifierAddress("#KYC", target, QualifierType::ADD_QUALIFIER));
    QVERIFY(widget.check());
    tags->setCurrentIndex(1);
    QVERIFY(!submit->isEnabled());
    QVERIFY(widget.check());
    // Move the actual tip between the first check and the submit-time check.
    setup.CreateAndProcessBlock({}, CScript() << OP_TRUE);
    QCOMPARE(chainActive.Height(), next);
    QVERIFY(!widget.check());
    QVERIFY(!submit->isEnabled());
    action->setCurrentIndex(0);
    QVERIFY(!widget.check());
    tags->setCurrentIndex(0);
    action->setCurrentIndex(1);
    QVERIFY(widget.check()); // the direct root remains available
    // A stored child with no issuance metadata must leave the form usable.
    QVERIFY(passets->AddQualifierAddress("#KYC", target, QualifierType::REMOVE_QUALIFIER));
    QVERIFY(passets->AddQualifierAddress("#KYC/#MISSING", target, QualifierType::ADD_QUALIFIER));
    auto* warning = widget.findChild<QLabel*>("labelWarning");
    QVERIFY(warning);
    QVERIFY(!widget.check());
    QVERIFY(!submit->isEnabled());
    QCOMPARE(warning->text(), AssignQualifier::tr("Qualifier information is unavailable."));
    QVERIFY(passets->AddQualifierAddress("#KYC", target, QualifierType::ADD_QUALIFIER));
    QVERIFY(widget.check());
}
