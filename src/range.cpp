#include "range.h"

#include "tailscale.h"

#include <QHostAddress>
#include <QNetworkAddressEntry>
#include <QNetworkInterface>
#include <QRegularExpression>
#include <QStringList>

#include <algorithm>

namespace sweep {

namespace {

bool appendRange(quint32 start, quint32 end, int maxHosts, QVector<quint32> *hosts, QString *error) {
    if (start > end) {
        *error = QStringLiteral("Inverted IP range: %1-%2").arg(ipv4ToString(start), ipv4ToString(end));
        return false;
    }
    const quint64 count = static_cast<quint64>(end) - static_cast<quint64>(start) + 1ULL;
    if (count > static_cast<quint64>(maxHosts)
        || static_cast<quint64>(hosts->size()) + count > static_cast<quint64>(maxHosts)) {
        *error = QStringLiteral("Target range exceeds maximum of %1 hosts").arg(maxHosts);
        return false;
    }
    hosts->reserve(hosts->size() + static_cast<int>(count));
    for (quint64 ip = start; ip <= end; ++ip) {
        hosts->append(static_cast<quint32>(ip));
    }
    return true;
}

bool parseToken(const QString &rawToken,
                int maxHosts,
                const QString &tailscaleSocketPath,
                RangeParseResult *result) {
    const QString token = rawToken.trimmed();
    if (token.isEmpty()) {
        result->error = QStringLiteral("Empty target entry");
        return false;
    }

    // Opt-in Tailscale tailnet expansion ("tailscale", "100.*", or "100.64.0.0/10").
    if (isTailscaleTargetToken(token)) {
        QVector<TailscalePeer> peers;
        QString tsErr;
        if (!queryTailscalePeers(&peers, &tsErr, tailscaleSocketPath)) {
            result->error = tsErr.isEmpty() ? QStringLiteral("Could not query Tailscale peers") : tsErr;
            return false;
        }
        if (static_cast<quint64>(result->hosts.size()) + static_cast<quint64>(peers.size())
            > static_cast<quint64>(maxHosts)) {
            result->error = QStringLiteral("Target range exceeds maximum of %1 hosts").arg(maxHosts);
            return false;
        }
        result->usedTailscale = true;
        result->hosts.reserve(result->hosts.size() + peers.size());
        for (const TailscalePeer &peer : peers) {
            result->hosts.append(peer.ipValue);
            if (!peer.hostname.isEmpty()) {
                result->tailscaleHostnames.insert(peer.ip, peer.hostname);
            }
        }
        return true;
    }

    // Wildcard /24 shorthand: a.b.c.* -> a.b.c.1 - a.b.c.254
    if (token.endsWith(QLatin1String(".*"))) {
        const QString base = token.left(token.size() - 2) + QStringLiteral(".0");
        quint32 network = 0;
        if (parseIpv4(base, &network)) {
            return appendRange(network + 1U, network + 254U, maxHosts, &result->hosts, &result->error);
        }
    }

    // CIDR notation: a.b.c.d/prefix
    const qsizetype slash = token.indexOf('/');
    if (slash >= 0) {
        const QString ipPart = token.left(slash).trimmed();
        const QString prefixPart = token.mid(slash + 1).trimmed();
        quint32 ip = 0;
        if (!parseIpv4(ipPart, &ip)) {
            result->error = QStringLiteral("Invalid CIDR IP address: %1").arg(token);
            return false;
        }
        bool ok = false;
        const int prefix = prefixPart.toInt(&ok);
        if (!ok || prefix < 0 || prefix > 32) {
            result->error = QStringLiteral("Invalid CIDR prefix length: %1").arg(token);
            return false;
        }

        const quint32 mask = prefix == 0 ? 0U : (~0U << (32 - prefix));
        const quint32 network = ip & mask;
        const quint32 broadcast = network | ~mask;

        if (prefix == 32) {
            return appendRange(network, network, maxHosts, &result->hosts, &result->error);
        }
        if (prefix == 31) {
            // RFC 3021 point-to-point links use both addresses as hosts.
            return appendRange(network, broadcast, maxHosts, &result->hosts, &result->error);
        }
        return appendRange(network + 1U, broadcast - 1U, maxHosts, &result->hosts, &result->error);
    }

    // Dash range: a.b.c.d-e.f.g.h or shorthand a.b.c.d-e
    const qsizetype dash = token.indexOf('-');
    if (dash >= 0) {
        const QString left = token.left(dash).trimmed();
        const QString right = token.mid(dash + 1).trimmed();
        quint32 startIp = 0;
        if (!parseIpv4(left, &startIp)) {
            result->error = QStringLiteral("Invalid start IP in range: %1").arg(token);
            return false;
        }

        quint32 endIp = 0;
        if (right.contains('.')) {
            if (!parseIpv4(right, &endIp)) {
                result->error = QStringLiteral("Invalid end IP in range: %1").arg(token);
                return false;
            }
        } else {
            bool ok = false;
            const int lastOctet = right.toInt(&ok);
            if (!ok || lastOctet < 0 || lastOctet > 255) {
                result->error = QStringLiteral("Invalid end octet in range: %1").arg(token);
                return false;
            }
            endIp = (startIp & 0xFFFFFF00U) | static_cast<quint32>(lastOctet);
        }
        return appendRange(startIp, endIp, maxHosts, &result->hosts, &result->error);
    }

    // Single IPv4 address.
    quint32 single = 0;
    if (!parseIpv4(token, &single)) {
        result->error = QStringLiteral("Invalid IPv4 target: %1").arg(token);
        return false;
    }
    return appendRange(single, single, maxHosts, &result->hosts, &result->error);
}

} // namespace

QString ipv4ToString(quint32 ip) {
    return QStringLiteral("%1.%2.%3.%4")
        .arg((ip >> 24) & 0xFFU)
        .arg((ip >> 16) & 0xFFU)
        .arg((ip >> 8) & 0xFFU)
        .arg(ip & 0xFFU);
}

bool parseIpv4(const QString &text, quint32 *out) {
    const QString trimmed = text.trimmed();
    const QStringList parts = trimmed.split('.');
    if (parts.size() != 4) {
        return false;
    }

    quint32 value = 0;
    for (const QString &part : parts) {
        if (part.isEmpty() || part.size() > 3) {
            return false;
        }
        for (const QChar c : part) {
            if (!c.isDigit()) {
                return false;
            }
        }
        bool ok = false;
        const int octet = part.toInt(&ok);
        if (!ok || octet < 0 || octet > 255) {
            return false;
        }
        value = (value << 8) | static_cast<quint32>(octet);
    }

    if (out) {
        *out = value;
    }
    return true;
}

RangeParseResult parseTargetRange(const QString &spec,
                                  int maxHosts,
                                  const QString &tailscaleSocketPath) {
    RangeParseResult result;
    if (maxHosts <= 0) {
        result.error = QStringLiteral("Maximum host limit must be positive");
        return result;
    }

    const QString trimmed = spec.trimmed();
    if (trimmed.isEmpty()) {
        result.error = QStringLiteral("Target range is empty");
        return result;
    }

    static const QRegularExpression separator(QStringLiteral("[,;\\r\\n]+"));
    const QStringList tokens = trimmed.split(separator, Qt::SkipEmptyParts);
    if (tokens.isEmpty()) {
        result.error = QStringLiteral("Target range is empty");
        return result;
    }

    for (const QString &token : tokens) {
        if (!parseToken(token, maxHosts, tailscaleSocketPath, &result)) {
            result.hosts.clear();
            result.tailscaleHostnames.clear();
            result.usedTailscale = false;
            return result;
        }
    }

    std::sort(result.hosts.begin(), result.hosts.end());
    result.hosts.erase(std::unique(result.hosts.begin(), result.hosts.end()), result.hosts.end());
    if (!result.usedTailscale) {
        for (const quint32 ipVal : result.hosts) {
            if (isTailscaleIpv4(ipVal)) {
                result.usedTailscale = true;
                break;
            }
        }
    }
    result.ok = !result.hosts.isEmpty();
    return result;
}

QVector<LocalSubnet> detectLocalSubnets() {
    QVector<LocalSubnet> subnets;
    QVector<LocalSubnet> linkLocal;

    for (const QNetworkInterface &iface : QNetworkInterface::allInterfaces()) {
        const auto flags = iface.flags();
        if (!(flags & QNetworkInterface::IsUp) || !(flags & QNetworkInterface::IsRunning)
            || (flags & QNetworkInterface::IsLoopBack)) {
            continue;
        }
        // Never auto-select Tailscale overlay tunnels as a default LAN subnet;
        // Tailscale is strictly opt-in via the "Tailscale" target token or picker entry.
        if (iface.name().startsWith(QLatin1String("tailscale"), Qt::CaseInsensitive)) {
            continue;
        }

        for (const QNetworkAddressEntry &entry : iface.addressEntries()) {
            const QHostAddress ip = entry.ip();
            if (ip.protocol() != QAbstractSocket::IPv4Protocol) {
                continue;
            }
            const int prefix = entry.prefixLength();
            if (prefix <= 0 || prefix > 32) {
                continue;
            }
            const quint32 ipValue = ip.toIPv4Address();
            const quint32 mask = (~0U << (32 - prefix));
            const quint32 network = ipValue & mask;

            LocalSubnet subnet;
            subnet.interfaceName = iface.name();
            subnet.address = ipv4ToString(ipValue);
            subnet.prefixLength = prefix;
            subnet.cidr = QStringLiteral("%1/%2").arg(ipv4ToString(network)).arg(prefix);

            // Prefer routable / private LAN subnets over 169.254.0.0/16 link-local addresses.
            if ((ipValue & 0xFFFF0000U) == 0xA9FE0000U) {
                linkLocal.append(subnet);
            } else {
                subnets.append(subnet);
            }
        }
    }

    return subnets.isEmpty() ? linkLocal : subnets;
}

} // namespace sweep
