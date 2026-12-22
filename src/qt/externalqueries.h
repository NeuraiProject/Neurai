// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/licenses/MIT.
#ifndef NEURAI_QT_EXTERNALQUERIES_H
#define NEURAI_QT_EXTERNALQUERIES_H

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QRegularExpression>
#include <QVersionNumber>
#include <string>

namespace ExternalQueries {
inline bool permitted(bool enabled, bool ipAllowed, const std::string& proxyArg, bool usingProxy)
{
    return enabled && ipAllowed && (usingProxy || proxyArg.empty() || proxyArg == "0");
}

inline double price(const QByteArray& response, const QString& ticker)
{
    const auto value = QJsonDocument::fromJson(response).object().value("neurai").toObject().value(ticker);
    return value.toDouble();
}

inline QVersionNumber latestStable(const QByteArray& response)
{
    static const QRegularExpression tag(R"(^v?([0-9]+)\.([0-9]+)\.([0-9]+)\z)");
    QVersionNumber latest;
    for (const auto& entry : QJsonDocument::fromJson(response).array()) {
        const auto release = entry.toObject();
        if (release.value("prerelease").toBool() || release.value("draft").toBool()) continue;
        const auto match = tag.match(release.value("tag_name").toString());
        if (!match.hasMatch()) continue;
        bool majorOk, minorOk, patchOk;
        const QVersionNumber version(match.captured(1).toInt(&majorOk),
                                     match.captured(2).toInt(&minorOk),
                                     match.captured(3).toInt(&patchOk));
        if (majorOk && minorOk && patchOk && version > latest) latest = version;
    }
    return latest;
}
} // namespace ExternalQueries
#endif
