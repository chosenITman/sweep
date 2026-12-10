#pragma once

#include <QByteArrayView>
#include <QHash>
#include <QString>
#include <QtGlobal>

namespace omalanscan {

// Native IEEE OUI (first 3 octets of a MAC address) manufacturer lookup table.
// Stores 24-bit integer keys for low memory footprint and fast lookup; streams
// system IEEE oui.txt files directly from raw bytes with a built-in fallback table.
class OuiDatabase {
public:
    OuiDatabase() = default;

    // Loads entries from an IEEE oui.txt file ("(base 16)" or "(hex)" format).
    // Returns true if at least one entry was parsed.
    bool loadFromFile(const QString &path);

    // Parses IEEE oui.txt formatted text directly (useful for unit tests).
    int loadFromText(const QString &content);

    // Attempts to load standard Linux system OUI paths (/usr/share/hwdata/oui.txt,
    // /usr/share/ieee-data/oui.txt), then ensures built-in fallback entries exist.
    bool loadSystemDefault();

    // Seeds a compact built-in fallback table of common LAN manufacturers.
    void loadBuiltinFallback();

    // Resolves any MAC or 3-octet prefix ("aa:bb:cc:...", "AA-BB-CC", "AABBCC")
    // to its manufacturer name, or empty string if unknown.
    QString lookup(const QString &macOrPrefix) const;

    int size() const { return m_vendors.size(); }

private:
    static bool extractPrefixKey(QByteArrayView raw, quint32 *keyOut);

    QHash<quint32, QString> m_vendors; // 24-bit OUI integer -> organization name.
};

} // namespace omalanscan
