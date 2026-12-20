#pragma once

#include <QHash>
#include <QString>
#include <QVector>
#include <QtGlobal>

namespace sweep {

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
    bool usedTailscale = false;
    QHash<QString, QString> tailscaleHostnames; // IPv4 -> Tailscale DNSName/HostName fallback
};

// Formats a host-byte-order IPv4 address as dotted-quad text (e.g. "192.168.1.10").
QString ipv4ToString(quint32 ip);

// Parses a strict dotted-quad IPv4 address into host byte order.
bool parseIpv4(const QString &text, quint32 *out);

// Parses comma-, semicolon-, or newline-separated IPv4 targets:
//   - Single IP:          "192.168.1.10"
//   - CIDR block:         "192.168.1.0/24" (skips network/broadcast for <= /30)
//   - Wildcard /24:       "192.168.20.*"   (expands to .1-.254)
//   - Full dash range:    "192.168.1.1-192.168.1.254"
//   - Short dash range:   "192.168.1.1-254"
//   - Opt-in Tailscale:   "tailscale", "100.*", or "100.64.0.0/10" (queries local tailscaled.sock)
// Rejects malformed input, inverted ranges, or totals exceeding maxHosts.
RangeParseResult parseTargetRange(const QString &spec,
                                  int maxHosts = kDefaultMaxHosts,
                                  const QString &tailscaleSocketPath = {});

// Enumerates active, non-loopback IPv4 LAN subnets from QNetworkInterface
// (excludes Tailscale tunnel interfaces so client LAN scans never auto-select 100.x).
QVector<LocalSubnet> detectLocalSubnets();

} // namespace sweep
