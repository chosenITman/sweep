#pragma once

#include <QString>
#include <QVector>
#include <QtGlobal>

namespace omalanscan {

// Default upper bound for a single scan range (/20 = 4096 addresses).
// Prevents accidentally scanning huge subnets like /8 or /16 in one shot.
constexpr int kDefaultMaxHosts = 4096;

// Active non-loopback IPv4 subnet discovered on a local network interface.
struct LocalSubnet {
    QString interfaceName;
    QString cidr;
    QString address;
    int prefixLength = 0;
};

// Result of parsing a user-supplied target range specification.
struct RangeParseResult {
    bool ok = false;
    QVector<quint32> hosts; // Host byte order, sorted ascending, deduplicated.
    QString error;
};

// Formats a host-byte-order IPv4 address as dotted-quad text (e.g. "192.168.1.10").
QString ipv4ToString(quint32 ip);

// Parses a strict dotted-quad IPv4 address into host byte order.
bool parseIpv4(const QString &text, quint32 *out);

// Parses comma-separated IPv4 targets:
//   - Single IP:          "192.168.1.10"
//   - CIDR block:         "192.168.1.0/24" (skips network/broadcast for <= /30)
//   - Full dash range:    "192.168.1.1-192.168.1.254"
//   - Short dash range:   "192.168.1.1-254"
// Rejects malformed input, inverted ranges, or totals exceeding maxHosts.
RangeParseResult parseTargetRange(const QString &spec, int maxHosts = kDefaultMaxHosts);

// Enumerates active, non-loopback IPv4 subnets from QNetworkInterface.
QVector<LocalSubnet> detectLocalSubnets();

} // namespace omalanscan
