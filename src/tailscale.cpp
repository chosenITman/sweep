#include "tailscale.h"

#include "range.h"

#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLocalSocket>

#include <algorithm>

namespace sweep {

namespace {

QByteArray decodeHttpBody(const QByteArray &raw, int *statusCodeOut) {
    if (statusCodeOut) {
        *statusCodeOut = 0;
    }
    const qsizetype sep = raw.indexOf("\r\n\r\n");
    if (sep < 0) {
        return raw;
    }

    const QByteArray headerBlock = raw.left(sep);
    const QByteArray body = raw.mid(sep + 4);

    const qsizetype firstEol = headerBlock.indexOf("\r\n");
    const QByteArray statusLine = firstEol >= 0 ? headerBlock.left(firstEol) : headerBlock;
    const QList<QByteArray> parts = statusLine.split(' ');
    if (parts.size() >= 2 && statusCodeOut) {
        *statusCodeOut = parts.at(1).toInt();
    }

    if (!headerBlock.toLower().contains("transfer-encoding: chunked")) {
        return body;
    }

    QByteArray decoded;
    qsizetype pos = 0;
    while (pos < body.size()) {
        const qsizetype lineEnd = body.indexOf("\r\n", pos);
        if (lineEnd < 0) {
            break;
        }
        QByteArray sizeToken = body.mid(pos, lineEnd - pos).trimmed();
        const qsizetype semi = sizeToken.indexOf(';');
        if (semi >= 0) {
            sizeToken = sizeToken.left(semi).trimmed();
        }
        bool ok = false;
        const qsizetype chunkSize = sizeToken.toLongLong(&ok, 16);
        if (!ok || chunkSize <= 0) {
            break;
        }
        pos = lineEnd + 2;
        if (pos + chunkSize > body.size()) {
            decoded.append(body.mid(pos));
            break;
        }
        decoded.append(body.mid(pos, chunkSize));
        pos += chunkSize + 2;
    }
    return decoded;
}

QString cleanTailscaleHostname(const QJsonObject &node) {
    QString dns = node.value(QStringLiteral("DNSName")).toString().trimmed();
    while (dns.endsWith('.')) {
        dns.chop(1);
    }
    if (!dns.isEmpty()) {
        return dns;
    }
    return node.value(QStringLiteral("HostName")).toString().trimmed();
}

void appendNodeIfIpv4(const QJsonObject &node,
                      bool isSelf,
                      QVector<TailscalePeer> *outPeers) {
    const QJsonArray ips = node.value(QStringLiteral("TailscaleIPs")).toArray();
    for (const QJsonValue &val : ips) {
        const QString ipStr = val.toString().trimmed();
        quint32 ipVal = 0;
        if (!parseIpv4(ipStr, &ipVal)) {
            continue;
        }
        TailscalePeer peer;
        peer.ip = ipv4ToString(ipVal);
        peer.ipValue = ipVal;
        peer.hostname = cleanTailscaleHostname(node);
        peer.os = node.value(QStringLiteral("OS")).toString().trimmed();
        peer.online = isSelf || node.value(QStringLiteral("Online")).toBool(false);
        peer.isSelf = isSelf;
        outPeers->append(std::move(peer));
        break;
    }
}

} // namespace

bool isTailscaleTargetToken(const QString &token) {
    const QString norm = token.trimmed().toLower();
    return norm == QLatin1String("tailscale")
        || norm == QLatin1String("100.*")
        || norm == QLatin1String("100.64.0.0/10");
}

bool isTailscaleIpv4(quint32 ipHostOrder) {
    // 100.64.0.0/10 -> top 10 bits are 01100100 01 (0x64400000 / mask 0xFFC00000).
    return (ipHostOrder & 0xFFC00000U) == 0x64400000U;
}

QString defaultTailscaleSocketPath() {
    const QString runPath = QStringLiteral("/run/tailscale/tailscaled.sock");
    if (QFileInfo::exists(runPath)) {
        return runPath;
    }
    const QString varRunPath = QStringLiteral("/var/run/tailscale/tailscaled.sock");
    if (QFileInfo::exists(varRunPath)) {
        return varRunPath;
    }
    return runPath;
}

bool isTailscaleSocketAvailable(const QString &socketPath) {
    const QString path = socketPath.isEmpty() ? defaultTailscaleSocketPath() : socketPath;
    return !path.isEmpty() && QFileInfo::exists(path);
}

bool parseTailscaleStatusJson(const QByteArray &jsonBytes,
                              QVector<TailscalePeer> *outPeers,
                              QString *errorOut) {
    if (!outPeers) {
        return false;
    }
    outPeers->clear();

    QJsonParseError parseErr {};
    const QJsonDocument doc = QJsonDocument::fromJson(jsonBytes, &parseErr);
    if (parseErr.error != QJsonParseError::NoError || !doc.isObject()) {
        if (errorOut) {
            *errorOut = QStringLiteral("Invalid Tailscale status response");
        }
        return false;
    }

    const QJsonObject root = doc.object();
    const QString state = root.value(QStringLiteral("BackendState")).toString();
    if (!state.isEmpty() && state != QLatin1String("Running")) {
        if (errorOut) {
            *errorOut = QStringLiteral("Tailscale is not running (state: %1)").arg(state);
        }
        return false;
    }

    if (root.value(QStringLiteral("Self")).isObject()) {
        appendNodeIfIpv4(root.value(QStringLiteral("Self")).toObject(), true, outPeers);
    }

    const QJsonObject peersObj = root.value(QStringLiteral("Peer")).toObject();
    for (auto it = peersObj.constBegin(); it != peersObj.constEnd(); ++it) {
        if (it.value().isObject()) {
            appendNodeIfIpv4(it.value().toObject(), false, outPeers);
        }
    }

    std::sort(outPeers->begin(), outPeers->end(),
              [](const TailscalePeer &a, const TailscalePeer &b) {
                  return a.ipValue < b.ipValue;
              });
    outPeers->erase(
        std::unique(outPeers->begin(), outPeers->end(),
                    [](const TailscalePeer &a, const TailscalePeer &b) {
                        return a.ipValue == b.ipValue;
                    }),
        outPeers->end());

    if (outPeers->isEmpty()) {
        if (errorOut) {
            *errorOut = QStringLiteral("No Tailscale IPv4 peers found");
        }
        return false;
    }
    return true;
}

bool queryTailscalePeers(QVector<TailscalePeer> *outPeers,
                         QString *errorOut,
                         const QString &socketPath,
                         int timeoutMs) {
    if (!outPeers) {
        return false;
    }
    outPeers->clear();

    const QString path = socketPath.isEmpty() ? defaultTailscaleSocketPath() : socketPath;
    if (!QFileInfo::exists(path)) {
        if (errorOut) {
            *errorOut = QStringLiteral("Tailscale daemon socket not found (%1)").arg(path);
        }
        return false;
    }

    QLocalSocket sock;
    sock.connectToServer(path, QIODevice::ReadWrite);
    if (!sock.waitForConnected(timeoutMs)) {
        if (errorOut) {
            *errorOut = QStringLiteral("Could not connect to Tailscale daemon: %1").arg(sock.errorString());
        }
        return false;
    }

    static const QByteArray kRequest =
        "GET /localapi/v0/status HTTP/1.1\r\n"
        "Host: local-tailscaled.sock\r\n"
        "Connection: close\r\n\r\n";
    if (sock.write(kRequest) != kRequest.size() || !sock.waitForBytesWritten(timeoutMs)) {
        if (errorOut) {
            *errorOut = QStringLiteral("Failed to query Tailscale daemon");
        }
        return false;
    }

    QByteArray raw;
    while (sock.waitForReadyRead(timeoutMs)) {
        raw.append(sock.readAll());
        if (raw.size() > 4 * 1024 * 1024) {
            break;
        }
    }
    raw.append(sock.readAll());

    int httpStatus = 0;
    const QByteArray body = decodeHttpBody(raw, &httpStatus);
    if (httpStatus != 0 && httpStatus != 200) {
        if (errorOut) {
            *errorOut = QStringLiteral("Tailscale daemon returned HTTP %1").arg(httpStatus);
        }
        return false;
    }

    return parseTailscaleStatusJson(body, outPeers, errorOut);
}

} // namespace sweep
