#ifndef NEURAI_QT_TEST_WALLETTESTS_H
#define NEURAI_QT_TEST_WALLETTESTS_H

#include <QObject>
#include <QTest>
#include <QUrl>

class WalletTests : public QObject
{
    Q_OBJECT

public:
    QUrl capturedUrl;
    Q_INVOKABLE void captureUrl(const QUrl& url) { capturedUrl = url; }

private Q_SLOTS:
    void walletTests();
    void positronicWalletSetup();
    void qualifierPreflight();
    void externalReplies();
};

#endif // NEURAI_QT_TEST_WALLETTESTS_H
