#pragma once

#include <QHash>
#include <QString>
#include <QtGlobal>

namespace omalanscan {

// Single resolved neighbor entry parsed from Linux's /proc/net/arp table.
struct ArpEntry {
    QString ip;
    quint32 ipValue = 0; // Host byte order.
    QString mac;         // Normalized uppercase "AA:BB:CC:DD:EE:FF".
    QString interfaceName;
    unsigned int flags = 0;
};

// Normalizes a MAC address from colon, hyphen, or Cisco dot notation into
// uppercase "AA:BB:CC:DD:EE:FF". Returns empty string for invalid or all-zero MACs.
QString normalizeMac(const QString &raw);

// Parses the text contents of /proc/net/arp, ignoring headers, incomplete entries
// (flags == 0 or 00:00:00:00:00:00), and malformed lines.
QHash<quint32, ArpEntry> parseArpTableText(const QString &content);

// Reads and parses the system ARP cache (overridable path for offline testing).
QHash<quint32, ArpEntry> readSystemArpTable(const QString &path = QStringLiteral("/proc/net/arp"));

} // namespace omalanscan
