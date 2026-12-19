// Copyright (c) 2026 The Neurai developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef NEURAI_QT_SELDONPAGE_H
#define NEURAI_QT_SELDONPAGE_H

#ifdef ENABLE_SELDON
#include <amount.h>
#include <QCoreApplication>
#include <QWidget>

class ClientModel;
class WalletModel;
class QComboBox;
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QPushButton;
class QTableWidget;
class QTabWidget;
class QTimer;

class SeldonPage final : public QWidget
{
    Q_DECLARE_TR_FUNCTIONS(SeldonPage)
public:
    SeldonPage(WalletModel& wallet, ClientModel& client);

protected:
    void showEvent(QShowEvent* event) override;
    void hideEvent(QHideEvent* event) override;

private:
    enum class Action { Refresh, Issue, Deposit, Send, Withdraw };
    struct Request;
    struct Snapshot;

    WalletModel& wallet;
    ClientModel& client;
    QLabel *network, *notice, *confirmed, *pending, *reserved;
    QComboBox *accounts, *funding{nullptr}, *notes{nullptr};
    QPushButton *refresh, *issue, *hideDetails;
    QTabWidget* tabs;
    QPlainTextEdit* address;
    QTableWidget* receipts;
    QTimer* expiry;
    QList<QLineEdit*> inputs;
    int selected{0};
    CAmount available{0};
    bool busy{false};

    QWidget* paymentPage(Action action);
    void updateAvailability();
    void clearPrivateData();
    void run(const Request& request);
    void display(const Snapshot& snapshot);
    void review(Action action, QComboBox* source, QLineEdit* amount, QComboBox* fee, QLineEdit* recipient);
};
#endif // ENABLE_SELDON
#endif // NEURAI_QT_SELDONPAGE_H
