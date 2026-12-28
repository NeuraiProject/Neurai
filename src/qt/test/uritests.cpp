// Copyright (c) 2009-2014 The Bitcoin Core developers
// Copyright (c) 2019-2022 The Ravencoin developers
// Copyright (c) 2023 The Neurai developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "uritests.h"
#include "chainparams.h"

#include "guiutil.h"
#include "guiconstants.h"
#include "walletmodel.h"

#include <QApplication>
#include <QDesktopServices>
#include <QInputDialog>
#include <QTimer>
#include <QUrl>

void URITests::ipfsViewers()
{
    const QString cid = "QmcvyefkqQX3PpjpY5L8B2yMd47XrVwAipr6cxUt2zvYU8";
    const QString cid1 = "bafybeigyz3d6i6dpwfgdsvrwdoxxh7vuy7zl35c2ceoab2jipnmzzkvrhe";
    const QStringList expected{"https://ipfs.filebase.io/ipfs/" + cid, "https://gateway.pinata.cloud/ipfs/" + cid};
    QCOMPARE(GUIUtil::ipfsUrls(DEFAULT_IPFS_VIEWER, cid), expected);
    QCOMPARE(GUIUtil::ipfsUrls(DEFAULT_IPFS_VIEWER, "ipfs://" + cid1), expected);
    QCOMPARE(GUIUtil::ipfsUrls("http://localhost:8080/ipfs/%s", cid1), QStringList{"http://localhost:8080/ipfs/" + cid});
    QCOMPARE(GUIUtil::ipfsUrls("https://example.org/?cid=%s", cid), QStringList{"https://example.org/?cid=" + cid});
    QVERIFY(GUIUtil::validIpfsViewers(""));
    QVERIFY(GUIUtil::ipfsUrls("", cid).isEmpty());
    QVERIFY(GUIUtil::ipfsUrls(DEFAULT_IPFS_VIEWER, QString(64, 'a')).isEmpty());
    QVERIFY(GUIUtil::ipfsUrls(DEFAULT_IPFS_VIEWER, "Qm0" + cid.mid(3)).isEmpty());
    QVERIFY(GUIUtil::ipfsUrls(DEFAULT_IPFS_VIEWER, cid + "/file").isEmpty());
    for (const QString& bad : QStringList{"file:///ipfs/%s", "httpx://host/%s", "https://%s.example.org/",
             "https://example.org/ipfs/", "https://host/%s/%s", "https://user:pass@host/%s",
             "https://host/%s|invalid", "https:///%s"}) {
        QVERIFY(!GUIUtil::validIpfsViewers(bad));
        QVERIFY(GUIUtil::ipfsUrls(bad, cid).isEmpty());
    }
}

void URITests::ipfsBrowser()
{
    // Intercept the desktop request so no browser or network connection is needed.
    IpfsBrowser browser;
    QDesktopServices::setUrlHandler("https", &browser, "capture");
    const QString cid = "QmcvyefkqQX3PpjpY5L8B2yMd47XrVwAipr6cxUt2zvYU8";
    QTimer::singleShot(0, &browser, []() {
        auto* dialog = qobject_cast<QInputDialog*>(QApplication::activeModalWidget());
        if (dialog) dialog->reject();
    });
    GUIUtil::openIpfs(nullptr, DEFAULT_IPFS_VIEWER, cid);
    const bool cancelled = browser.opened.isEmpty();
    QTimer::singleShot(0, &browser, []() {
        auto* dialog = qobject_cast<QInputDialog*>(QApplication::activeModalWidget());
        if (!dialog) return;
        dialog->setTextValue(dialog->comboBoxItems().value(1));
        dialog->accept();
    });
    GUIUtil::openIpfs(nullptr, DEFAULT_IPFS_VIEWER, cid);
    QDesktopServices::unsetUrlHandler("https");
    QVERIFY(cancelled);
    QCOMPARE(browser.opened, QList<QUrl>{QUrl("https://gateway.pinata.cloud/ipfs/" + cid)});
}

void URITests::uriTests()
{
    SelectParams(CBaseChainParams::MAIN, true);
    const auto activation = nKAWPOWActivationTime;
    const auto testnet = CreateTemporaryChainParams(CBaseChainParams::TESTNET);
    QCOMPARE(testnet->NetworkIDString(), CBaseChainParams::TESTNET);
    QVERIFY(!bNetwork.fOnTestnet && !bNetwork.fOnRegtest && !bNetwork.fSHA256Mining);
    QCOMPARE(nKAWPOWActivationTime, activation);
    QVERIFY_THROWS_EXCEPTION(std::runtime_error, CreateTemporaryChainParams("invalid"));
    QCOMPARE(nKAWPOWActivationTime, activation);
    SelectParams(CBaseChainParams::TESTNET, true);
    QVERIFY(bNetwork.fOnTestnet && bNetwork.fSHA256Mining);
    SelectParams(CBaseChainParams::MAIN, true);
    QVERIFY(!bNetwork.fOnTestnet && !bNetwork.fSHA256Mining);
    QCOMPARE(nKAWPOWActivationTime, activation);
    SendCoinsRecipient rv;
    QUrl uri;
    uri.setUrl(QString("neurai:175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W?req-dontexist="));
    QVERIFY(!GUIUtil::parseNeuraiURI(uri, &rv));

    uri.setUrl(QString("neurai:175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W?dontexist="));
    QVERIFY(GUIUtil::parseNeuraiURI(uri, &rv));
    QVERIFY(rv.address == QString("175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W"));
    QVERIFY(rv.label == QString());
    QVERIFY(rv.amount == 0);

    uri.setUrl(QString("neurai:175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W?label=Wikipedia Example Address"));
    QVERIFY(GUIUtil::parseNeuraiURI(uri, &rv));
    QVERIFY(rv.address == QString("175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W"));
    QVERIFY(rv.label == QString("Wikipedia Example Address"));
    QVERIFY(rv.amount == 0);

    uri.setUrl(QString("neurai:175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W?amount=0.001"));
    QVERIFY(GUIUtil::parseNeuraiURI(uri, &rv));
    QVERIFY(rv.address == QString("175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W"));
    QVERIFY(rv.label == QString());
    QVERIFY(rv.amount == 100000);

    uri.setUrl(QString("neurai:175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W?amount=1.001"));
    QVERIFY(GUIUtil::parseNeuraiURI(uri, &rv));
    QVERIFY(rv.address == QString("175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W"));
    QVERIFY(rv.label == QString());
    QVERIFY(rv.amount == 100100000);

    uri.setUrl(QString("neurai:175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W?amount=100&label=Wikipedia Example"));
    QVERIFY(GUIUtil::parseNeuraiURI(uri, &rv));
    QVERIFY(rv.address == QString("175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W"));
    QVERIFY(rv.amount == 10000000000LL);
    QVERIFY(rv.label == QString("Wikipedia Example"));

    uri.setUrl(QString("neurai:175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W?message=Wikipedia Example Address"));
    QVERIFY(GUIUtil::parseNeuraiURI(uri, &rv));
    QVERIFY(rv.address == QString("175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W"));
    QVERIFY(rv.label == QString());

    QVERIFY(GUIUtil::parseNeuraiURI("neurai://175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W?message=Wikipedia Example Address", &rv));
    QVERIFY(rv.address == QString("175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W"));
    QVERIFY(rv.label == QString());

    uri.setUrl(QString("neurai:175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W?req-message=Wikipedia Example Address"));
    QVERIFY(GUIUtil::parseNeuraiURI(uri, &rv));

    uri.setUrl(QString("neurai:175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W?amount=1,000&label=Wikipedia Example"));
    QVERIFY(!GUIUtil::parseNeuraiURI(uri, &rv));

    uri.setUrl(QString("neurai:175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W?amount=1,000.0&label=Wikipedia Example"));
    QVERIFY(!GUIUtil::parseNeuraiURI(uri, &rv));
}
