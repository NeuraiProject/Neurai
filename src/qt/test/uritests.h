// Copyright (c) 2009-2015 The Bitcoin Core developers
// Copyright (c) 2019-2022 The Ravencoin developers
// Copyright (c) 2023 The Neurai developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef NEURAI_QT_TEST_URITESTS_H
#define NEURAI_QT_TEST_URITESTS_H

#include <QObject>
#include <QTest>
#include <QUrl>

class IpfsBrowser : public QObject
{
    Q_OBJECT
public:
    QList<QUrl> opened;
public Q_SLOTS:
    void capture(const QUrl& url) { opened.append(url); }
};

class URITests : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void uriTests();
    void ipfsViewers();
    void ipfsBrowser();
};

#endif // NEURAI_QT_TEST_URITESTS_H
