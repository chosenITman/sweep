#include "arp.h"

#include "range.h"

#include <QFile>
#include <QRegularExpression>
#include <QStringList>

namespace omalanscan {

QString normalizeMac(const QString &raw) {
    QString hex;
    hex.reserve(12);
    for (const QChar c : raw.trimmed()) {
        if (c == ':' || c == '-' || c == '.') {
            continue;
        }
        const ushort code = c.unicode();
        const bool isHex = (code >= '0' && code <= '9') || (code >= 'a' && code <= 'f')
            || (code >= 'A' && code <= 'F');
        if (!isHex) {
            return {};
        }
        hex.append(c.toUpper());
    }

    if (hex.size() != 12 || hex == QStringLiteral("000000000000")) {
        return {};
    }

    return QStringLiteral("%1:%2:%3:%4:%5:%6")
        .arg(hex.mid(0, 2), hex.mid(2, 2), hex.mid(4, 2), hex.mid(6, 2), hex.mid(8, 2), hex.mid(10, 2));
}

QHash<quint32, ArpEntry> parseArpTableText(const QString &content) {
    static const QRegularExpression whitespace(QStringLiteral("\\s+"));
    QHash<quint32, ArpEntry> entries;

    const QStringList lines = content.split('\n');
    for (const QString &rawLine : lines) {
        const QString line = rawLine.trimmed();
        if (line.isEmpty() || line.startsWith(QStringLiteral("IP address"))) {
            continue;
        }

        // Standard /proc/net/arp columns:
        // 0: IP address, 1: HW type, 2: Flags, 3: HW address, 4: Mask, 5: Device
        const QStringList cols = line.split(whitespace, Qt::SkipEmptyParts);
        if (cols.size() < 6) {
            continue;
        }

        quint32 ipValue = 0;
        if (!parseIpv4(cols.at(0), &ipValue)) {
            continue;
        }

        bool flagsOk = false;
        const unsigned int flags = cols.at(2).toUInt(&flagsOk, 0);
        // Bit 0x2 (ATF_COM) indicates a completed ARP entry; 0x0 is incomplete.
        if (!flagsOk || (flags & 0x2U) == 0U) {
            continue;
        }

        const QString mac = normalizeMac(cols.at(3));
        if (mac.isEmpty()) {
            continue;
        }

        ArpEntry entry;
        entry.ip = ipv4ToString(ipValue);
        entry.ipValue = ipValue;
        entry.mac = mac;
        entry.flags = flags;
        entry.interfaceName = cols.at(5);
        entries.insert(ipValue, entry);
    }

    return entries;
}

QHash<quint32, ArpEntry> readSystemArpTable(const QString &path) {
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly | QIODevice::Text)) {
        return {};
    }
    return parseArpTableText(QString::fromUtf8(file.readAll()));
}

} // namespace omalanscan
