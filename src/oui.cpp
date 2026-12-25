#include "oui.h"

#include <QByteArray>
#include <QFile>
#include <QStringList>

namespace sweep {

namespace {

struct BuiltinOui {
    quint32 prefix;
    const char *vendor;
};

// Compact fallback table for stripped environments (such as CI containers)
// where /usr/share/hwdata/oui.txt is not installed.
constexpr BuiltinOui kBuiltinVendors[] = {
    {0x000C29U, "VMware, Inc."},
    {0x005056U, "VMware, Inc."},
    {0x080027U, "PCS Systemtechnik GmbH (VirtualBox)"},
    {0x525400U, "QEMU / KVM Virtual NIC"},
    {0xBC2411U, "Proxmox Server Solutions GmbH"},
    {0xB827EBU, "Raspberry Pi Foundation"},
    {0xDCA632U, "Raspberry Pi Trading Ltd"},
    {0xE45F01U, "Raspberry Pi Trading Ltd"},
    {0x2CCF67U, "Raspberry Pi Ltd"},
    {0x001132U, "Synology Incorporated"},
    {0x9009D0U, "Synology Incorporated"},
    {0x7483C2U, "Ubiquiti Inc"},
    {0xF09FC2U, "Ubiquiti Inc"},
    {0x18E829U, "Ubiquiti Inc"},
    {0x00155DU, "Microsoft Corporation (Hyper-V)"},
    {0x001B21U, "Intel Corporate"},
    {0x3C970EU, "Wistron InfoComm / Lenovo"},
    {0xF4F26DU, "TP-Link Technologies"},
    {0x2C4D54U, "ASUSTek COMPUTER INC."},
    {0xD850E6U, "ASUSTek COMPUTER INC."},
};

int hexNibble(unsigned char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return 10 + (c - 'a');
    }
    if (c >= 'A' && c <= 'F') {
        return 10 + (c - 'A');
    }
    return -1;
}

} // namespace

bool OuiDatabase::extractPrefixKey(QByteArrayView raw, quint32 *keyOut) {
    quint32 key = 0;
    int digits = 0;
    for (char ch : raw) {
        const auto c = static_cast<unsigned char>(ch);
        if (c == ':' || c == '-' || c == '.' || c == ' ' || c == '\t') {
            continue;
        }
        const int nib = hexNibble(c);
        if (nib < 0) {
            return false;
        }
        key = (key << 4) | static_cast<quint32>(nib);
        if (++digits == 6) {
            *keyOut = key;
            return true;
        }
    }
    return false;
}

int OuiDatabase::loadFromText(const QString &content) {
    int loaded = 0;
    const QByteArray bytes = content.toUtf8();
    qsizetype pos = 0;
    while (pos < bytes.size()) {
        qsizetype nl = bytes.indexOf('\n', pos);
        if (nl < 0) {
            nl = bytes.size();
        }
        const QByteArrayView line(bytes.constData() + pos, nl - pos);
        pos = nl + 1;

        qsizetype marker = line.indexOf("(base 16)");
        qsizetype markerLen = 9;
        if (marker < 0) {
            marker = line.indexOf("(hex)");
            markerLen = 5;
        }
        if (marker < 6) {
            continue;
        }

        quint32 key = 0;
        if (!extractPrefixKey(line.first(marker), &key)) {
            continue;
        }
        const QString vendor = QString::fromUtf8(line.sliced(marker + markerLen)).trimmed();
        if (vendor.isEmpty()) {
            continue;
        }
        if (!m_vendors.contains(key)) {
            ++loaded;
        }
        m_vendors.insert(key, vendor);
    }
    return loaded;
}

bool OuiDatabase::loadFromFile(const QString &path) {
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) {
        return false;
    }

    // Reserve once to avoid rehash churn on the ~38k-entry hwdata/oui.txt table
    // and filter raw byte lines before constructing any QString.
    m_vendors.reserve(40000);
    int loaded = 0;
    while (!file.atEnd()) {
        const QByteArray line = file.readLine();
        const qsizetype marker = line.indexOf("(base 16)");
        if (marker < 6) {
            continue;
        }
        quint32 key = 0;
        if (!extractPrefixKey(QByteArrayView(line.constData(), marker), &key)) {
            continue;
        }
        const QString vendor = QString::fromUtf8(line.constData() + marker + 9,
                                                 line.size() - (marker + 9)).trimmed();
        if (vendor.isEmpty()) {
            continue;
        }
        m_vendors.insert(key, vendor);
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
        if (!m_vendors.contains(entry.prefix)) {
            m_vendors.insert(entry.prefix, QString::fromLatin1(entry.vendor));
        }
    }
}

bool OuiDatabase::loadSystemDefault() {
    static const QStringList kSystemPaths = {
        QStringLiteral("/usr/share/hwdata/oui.txt"),
        QStringLiteral("/usr/share/ieee-data/oui.txt"),
        QStringLiteral("/var/lib/ieee-data/oui.txt"),
        QStringLiteral("/usr/share/misc/oui.txt"),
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
    const QByteArray utf8 = macOrPrefix.toUtf8();
    quint32 key = 0;
    if (!extractPrefixKey(utf8, &key)) {
        return {};
    }
    return m_vendors.value(key);
}

} // namespace sweep
