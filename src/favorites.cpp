#include "favorites.h"

#include "arp.h"
#include "range.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSaveFile>
#include <QStandardPaths>

namespace omalanscan {

QString FavoriteHost::key() const {
    return !mac.isEmpty() ? mac : ip;
}

bool FavoriteHost::matches(const QString &otherIp, const QString &otherMac) const {
    const QString normMac = normalizeMac(otherMac);
    if (!mac.isEmpty() && !normMac.isEmpty()) {
        return mac == normMac;
    }
    return !ip.isEmpty() && ip == otherIp;
}

QString FavoritesStore::defaultStoragePath() {
    const QString base = QStandardPaths::writableLocation(QStandardPaths::AppDataLocation);
    return base + QStringLiteral("/favorites.json");
}

FavoritesStore::FavoritesStore(QString storagePath)
    : m_path(storagePath.isEmpty() ? defaultStoragePath() : std::move(storagePath)) {}

int FavoritesStore::findIndex(const QString &ip, const QString &mac) const {
    for (int i = 0; i < m_entries.size(); ++i) {
        if (m_entries.at(i).matches(ip, mac)) {
            return i;
        }
    }
    return -1;
}

bool FavoritesStore::load() {
    m_entries.clear();
    QFile file(m_path);
    if (!file.exists()) {
        return true;
    }
    if (!file.open(QIODevice::ReadOnly)) {
        return false;
    }

    const QJsonDocument doc = QJsonDocument::fromJson(file.readAll());
    if (!doc.isArray()) {
        return false;
    }

    for (const QJsonValue &val : doc.array()) {
        if (!val.isObject()) {
            continue;
        }
        const QJsonObject obj = val.toObject();
        FavoriteHost fav;
        fav.ip = obj.value(QStringLiteral("ip")).toString().trimmed();
        fav.mac = normalizeMac(obj.value(QStringLiteral("mac")).toString());
        fav.hostname = obj.value(QStringLiteral("hostname")).toString().trimmed();
        fav.vendor = obj.value(QStringLiteral("vendor")).toString().trimmed();
        fav.workgroup = obj.value(QStringLiteral("workgroup")).toString().trimmed();

        if (!parseIpv4(fav.ip, &fav.ipValue)) {
            continue;
        }
        if (findIndex(fav.ip, fav.mac) < 0) {
            m_entries.append(fav);
        }
    }
    return true;
}

bool FavoritesStore::save(QString *errorOut) const {
    const QFileInfo info(m_path);
    if (!QDir().mkpath(info.absolutePath())) {
        if (errorOut) {
            *errorOut = QStringLiteral("Could not create directory: %1").arg(info.absolutePath());
        }
        return false;
    }

    QJsonArray array;
    for (const FavoriteHost &fav : m_entries) {
        QJsonObject obj;
        obj.insert(QStringLiteral("ip"), fav.ip);
        obj.insert(QStringLiteral("hostname"), fav.hostname);
        obj.insert(QStringLiteral("mac"), fav.mac);
        obj.insert(QStringLiteral("vendor"), fav.vendor);
        obj.insert(QStringLiteral("workgroup"), fav.workgroup);
        array.append(obj);
    }

    const QByteArray payload = QJsonDocument(array).toJson(QJsonDocument::Indented);
    QSaveFile file(m_path);
    file.setDirectWriteFallback(false);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Text)) {
        if (errorOut) {
            *errorOut = file.errorString();
        }
        return false;
    }
    if (file.write(payload) != payload.size() || !file.commit()) {
        if (errorOut) {
            *errorOut = file.errorString();
        }
        return false;
    }
    return true;
}

bool FavoritesStore::isFavorite(const QString &ip, const QString &mac) const {
    return findIndex(ip, mac) >= 0;
}

bool FavoritesStore::toggle(const HostRecord &record, QString *errorOut) {
    const int idx = findIndex(record.ip, record.mac);
    bool added = false;
    if (idx >= 0) {
        m_entries.removeAt(idx);
        added = false;
    } else {
        FavoriteHost fav;
        fav.ip = record.ip;
        fav.ipValue = record.ipValue;
        fav.hostname = record.hostname;
        fav.mac = normalizeMac(record.mac);
        fav.vendor = record.vendor;
        fav.workgroup = record.workgroup;
        m_entries.append(fav);
        added = true;
    }
    save(errorOut);
    return added;
}

bool FavoritesStore::updateSeen(const HostRecord &record) {
    const int idx = findIndex(record.ip, record.mac);
    if (idx < 0) {
        return false;
    }

    FavoriteHost &fav = m_entries[idx];
    bool changed = false;

    if (!record.ip.isEmpty() && fav.ip != record.ip) {
        fav.ip = record.ip;
        fav.ipValue = record.ipValue;
        changed = true;
    }
    const QString normMac = normalizeMac(record.mac);
    if (!normMac.isEmpty() && fav.mac != normMac) {
        fav.mac = normMac;
        changed = true;
    }
    if (!record.hostname.isEmpty() && fav.hostname != record.hostname) {
        fav.hostname = record.hostname;
        changed = true;
    }
    if (!record.vendor.isEmpty() && fav.vendor != record.vendor) {
        fav.vendor = record.vendor;
        changed = true;
    }
    if (!record.workgroup.isEmpty() && fav.workgroup != record.workgroup) {
        fav.workgroup = record.workgroup;
        changed = true;
    }

    if (changed) {
        save();
    }
    return changed;
}

} // namespace omalanscan
