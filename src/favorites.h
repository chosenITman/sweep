#pragma once

#include "hostmodel.h"

#include <QString>
#include <QVector>

namespace omalanscan {

// Persistent favorite (pinned) LAN device stored in favorites.json.
// Matched across scans by normalized MAC address first, then IPv4 address.
struct FavoriteHost {
    QString ip;
    quint32 ipValue = 0;
    QString hostname;
    QString mac;
    QString vendor;
    QString workgroup;

    // Canonical identity key: normalized MAC when present, else IPv4 string.
    QString key() const;
    bool matches(const QString &otherIp, const QString &otherMac) const;
};

// JSON persistence layer for saved Favorites using atomic QSaveFile writes.
// Defaults to ~/.local/share/omalanscan/favorites.json; path is injectable for tests.
class FavoritesStore {
public:
    explicit FavoritesStore(QString storagePath = {});

    QString storagePath() const { return m_path; }
    bool load();
    bool save(QString *errorOut = nullptr) const;

    const QVector<FavoriteHost> &entries() const { return m_entries; }
    int count() const { return m_entries.size(); }

    bool isFavorite(const QString &ip, const QString &mac) const;

    // Adds or removes record from favorites and persists atomically.
    // Returns true if the host is now a favorite, false if it was removed.
    bool toggle(const HostRecord &record, QString *errorOut = nullptr);

    // Refreshes stored IP/hostname/vendor/workgroup when a favorited host is
    // seen online during a scan. Returns true if an entry matched and changed.
    bool updateSeen(const HostRecord &record);

private:
    static QString defaultStoragePath();
    int findIndex(const QString &ip, const QString &mac) const;

    QString m_path;
    QVector<FavoriteHost> m_entries;
};

} // namespace omalanscan
