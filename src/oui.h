#pragma once

#include <QHash>
#include <QString>

namespace omalanscan {

// Native IEEE OUI (first 3 octets of a MAC address) manufacturer lookup table.
// Reads standard system IEEE oui.txt files when available and falls back to a
// compact built-in table of common LAN/homelab vendors so lookups always work.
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
    static QString extractPrefix(const QString &raw);

    QHash<QString, QString> m_vendors; // 6-char uppercase hex -> organization name.
};

} // namespace omalanscan
