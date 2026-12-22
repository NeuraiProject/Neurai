// Copyright (c) 2009-2016 The Bitcoin Core developers
// Copyright (c) 2019-2022 The Ravencoin developers
// Copyright (c) 2023 The Neurai developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#if defined(HAVE_CONFIG_H)
#include "config/neurai-config.h"
#endif

#include "chainparams.h"
#include "rpcnestedtests.h"
#include "util.h"
#include "uritests.h"
#include "compattests.h"

#ifdef ENABLE_WALLET
#include "paymentservertests.h"
#include "wallettests.h"
#include "silentpaymenttests.h"
#endif

#include <QApplication>
#include <QObject>
#include <QTest>
#include <QSettings>

#include <openssl/ssl.h>

#if defined(QT_STATICPLUGIN)
#include <QtPlugin>
#if QT_VERSION < 0x050000
Q_IMPORT_PLUGIN(qcncodecs)
Q_IMPORT_PLUGIN(qjpcodecs)
Q_IMPORT_PLUGIN(qtwcodecs)
Q_IMPORT_PLUGIN(qkrcodecs)
#else
#if defined(QT_QPA_PLATFORM_MINIMAL)
Q_IMPORT_PLUGIN(QMinimalIntegrationPlugin);
#endif
Q_IMPORT_PLUGIN(QTlsBackendOpenSSL);
#if defined(QT_QPA_PLATFORM_XCB)
Q_IMPORT_PLUGIN(QXcbIntegrationPlugin);
#elif defined(QT_QPA_PLATFORM_WINDOWS)
Q_IMPORT_PLUGIN(QWindowsIntegrationPlugin);
#elif defined(QT_QPA_PLATFORM_COCOA)
Q_IMPORT_PLUGIN(QCocoaIntegrationPlugin);
#endif
#if defined(QT_QPA_PLATFORM_WAYLAND)
Q_IMPORT_PLUGIN(QWaylandIntegrationPlugin);
#endif
#endif
#endif

extern void noui_connect();

// This is all you need to run all the tests
int main(int argc, char *argv[])
{
    const QString selected = qEnvironmentVariable("NEURAI_QT_TEST");
    QStringList suites{"uri", "compat", "rpc"};
#ifdef ENABLE_WALLET
    suites << "payments" << "wallet" << "positronic" << "silentpayments";
#endif
    if (!selected.isEmpty() && !suites.contains(selected)) {
        qCritical("Unknown NEURAI_QT_TEST selector");
        return 1;
    }
    SetupEnvironment();
    SetupNetworking();
    SelectParams(CBaseChainParams::MAIN);
    noui_connect();
    ClearDatadirCache();
    fs::path pathTemp = fs::temp_directory_path() / strprintf("test_neurai-qt_%lu_%i", (unsigned long) GetTime(), (int) GetRand(100000));
    fs::create_directories(pathTemp);
    gArgs.ForceSetArg("-datadir", pathTemp.string());

    bool fInvalid = false;

    // Prefer the "minimal" platform for the test instead of the normal default
    // platform ("xcb", "windows", or "cocoa") so tests can't unintentionally
    // interfere with any background GUIs and don't require extra resources.
#if defined(WIN32)
    _putenv_s("QT_QPA_PLATFORM", "minimal");
#else
    setenv("QT_QPA_PLATFORM", "minimal", 0);
#endif

    // Don't remove this, it's needed to access
    // QApplication:: and QCoreApplication:: in the tests
    static int qt_argc = 1;
    static const char* qt_argv = "Neurai-Qt-test";

    QApplication app(qt_argc, const_cast<char **>(&qt_argv));
    app.setApplicationName("Neurai-Qt-test");
    QSettings::setDefaultFormat(QSettings::IniFormat);
    QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, QString::fromStdString(pathTemp.string()));

    SSL_library_init();

    const auto run = [&](const QString& name, QObject& suite, QStringList cases = {}) {
        if (!selected.isEmpty() && selected != name) return;
        cases.prepend("test_neurai-qt");
        if (QTest::qExec(&suite, cases) != 0) fInvalid = true;
    };
    URITests uri;
    run("uri", uri);
    CompatTests compat;
    run("compat", compat);
    RPCNestedTests rpc;
    run("rpc", rpc);
#ifdef ENABLE_WALLET
    Q_INIT_RESOURCE(neurai);
    PaymentServerTests payments;
    run("payments", payments);
    WalletTests wallet;
    run("wallet", wallet, {"walletTests"});
    run("positronic", wallet, {"positronicWalletSetup", "qualifierPreflight", "externalReplies"});
    SilentPaymentTests silent;
    run("silentpayments", silent);
#endif

    fs::remove_all(pathTemp);

    return fInvalid;
}
