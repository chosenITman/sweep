#include "oui.h"

#include <QFile>
#include <QTextStream>

namespace omalanscan {

namespace {

struct BuiltinOui {
    const char *prefix;
    const char *vendor;
};

// Compact fallback table for stripped environments (such as CI containers)
// where /usr/share/hwdata/oui.txt is not installed.
constexpr BuiltinOui kBuiltinVendors[] = {
    {"000C29", "VMware, Inc."},
    {"005056", "VMware, Inc."},
    {"080027", "PCS Systemtechnik GmbH (VirtualBox)"},
    {"525400", "QEMU / KVM Virtual NIC"},
    {"BC2411", "Proxmox Server Solutions GmbH"},
    {"B827EB", "Raspberry Pi Foundation"},
    {"DCA632", "Raspberry Pi Trading Ltd"},
    {"E45F01", "Raspberry Pi Trading Ltd"},
    {"2CCF67", "Raspberry Pi Ltd"},
    {"001132", "Synology Incorporated"},
    {"9009D0", "Synology Incorporated"},
    {"7483C2", "Ubiquiti Inc"},
    {"F09FC2", "Ubiquiti Inc"},
    {"18E829", "Ubiquiti Inc"},
    {"00155D", "Microsoft Corporation (Hyper-V)"},
    {"001B21", "Intel Corporate"},
    {"3C970E", "Wistron InfoComm / Lenovo"},
    {"F4F26D", "TP-Link Technologies"},
    {"2C4D54", "ASUSTek COMPUTER INC."},
    {"D850E6", "ASUSTek COMPUTER INC."},
};

} // namespace

QString OuiDatabase::extractPrefix(const QString &raw) {
    QString hex;
    hex.reserve(6);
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
        if (hex.size() == 6) {
            break;
        }
    }
    return hex.size() == 6 ? hex : QString();
}

int OuiDatabase::loadFromText(const QString &content) {
    int loaded = 0;
    const QStringList lines = content.split('\n');
    for (const QString &line : lines) {
        // IEEE oui.txt contains both "(hex)" and "(base 16)" lines per vendor.
        // Prefer "(base 16)" lines; also accept "(hex)" so minimal fixtures work.
        qsizetype marker = line.indexOf(QStringLiteral("(base 16)"));
        qsizetype markerLen = 9;
        if (marker < 0) {
            marker = line.indexOf(QStringLiteral("(hex)"));
            markerLen = 5;
        }
        if (marker < 6) {
            continue;
        }

        const QString prefix = extractPrefix(line.left(marker));
        const QString vendor = line.mid(marker + markerLen).trimmed();
        if (prefix.isEmpty() || vendor.isEmpty()) {
            continue;
        }
        if (!m_vendors.contains(prefix)) {
            ++loaded;
        }
        m_vendors.insert(prefix, vendor);
    }
    return loaded;
}

bool OuiDatabase::loadFromFile(const QString &path) {
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly | QIODevice::Text)) {
        return false;
    }

    // Stream line-by-line to keep peak memory low when reading 6 MB hwdata/oui.txt.
    QTextStream stream(&file);
    int loaded = 0;
    QString line;
    while (stream.readLineInto(&line)) {
        qsizetype marker = line.indexOf(QStringLiteral("(base 16)"));
        qsizetype markerLen = 9;
        if (marker < 0) {
            continue;
        }
        const QString prefix = extractPrefix(line.left(marker));
        const QString vendor = line.mid(marker + markerLen).trimmed();
        if (prefix.isEmpty() || vendor.isEmpty()) {
            continue;
        }
        m_vendors.insert(prefix, vendor);
        ++loaded;
    }

    // Fall back to text parser if the file only had "(hex)" format entries.
    if (loaded == 0) {
        file.seek(0);
        loaded = loadFromText(QString::fromUtf8(file.readAll()));
    }
    return loaded > 0;
}

void OuiDatabase::loadBuiltinFallback() {
    for (const BuiltinOui &entry : kBuiltinVendors) {
        const QString key = QString::fromLatin1(entry.prefix);
        if (!m_vendors.contains(key)) {
            m_vendors.insert(key, QString::fromLatin1(entry.vendor));
        }
    }
}

bool OuiDatabase::loadSystemDefault() {
    static const QStringList kSystemPaths = {
        QStringLiteral("/usr/share/hwdata/oui.txt"),
        QStringLiteral("/usr/share/ieee-data/oui.txt"),
    };

    bool loadedFromDisk = false;
    for (const QString &path : kSystemPaths) {
        if (loadFromFile(path)) {
            loadedFromDisk = true;
            break;
        }
    }
    loadBuiltinFallback();
    return loadedFromDisk;
}

QString OuiDatabase::lookup(const QString &macOrPrefix) const {
    const QString prefix = extractPrefix(macOrPrefix);
    if (prefix.isEmpty()) {
        return {};
    }
    return m_vendors.value(prefix);
}

} // namespace omalanscan
