#include "history.h"

#include "arp.h"

#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSaveFile>
#include <QStandardPaths>

namespace omalanscan {

QString HistoryStore::defaultStoragePath() {
    const QString base = QStandardPaths::writableLocation(QStandardPaths::AppDataLocation);
    return base + QStringLiteral("/known-hosts.json");
}

HistoryStore::HistoryStore(QString storagePath)
    : m_path(storagePath.isEmpty() ? defaultStoragePath() : std::move(storagePath)) {}

int HistoryStore::findIndex(const QString &ip, const QString &mac) const {
    const QString normMac = normalizeMac(mac);
    for (int i = 0; i < m_entries.size(); ++i) {
        const KnownHost &entry = m_entries.at(i);
        if (!ip.isEmpty() && entry.ip == ip) {
            return i;
        }
        if (!normMac.isEmpty() && !entry.mac.isEmpty() && entry.mac == normMac) {
            return i;
        }
    }
    return -1;
}

bool HistoryStore::load() {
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
        KnownHost item;
        item.ip = obj.value(QStringLiteral("ip")).toString().trimmed();
        item.mac = normalizeMac(obj.value(QStringLiteral("mac")).toString());
        item.hostname = obj.value(QStringLiteral("hostname")).toString().trimmed();
        item.vendor = obj.value(QStringLiteral("vendor")).toString().trimmed();
        item.firstSeenIso = obj.value(QStringLiteral("firstSeen")).toString().trimmed();
        item.lastSeenIso = obj.value(QStringLiteral("lastSeen")).toString().trimmed();
        if (!item.ip.isEmpty() || !item.mac.isEmpty()) {
            m_entries.append(item);
        }
    }
    return true;
}

bool HistoryStore::save(QString *errorOut) const {
    const QFileInfo info(m_path);
    if (!QDir().mkpath(info.absolutePath())) {
        if (errorOut) {
            *errorOut = QStringLiteral("Could not create directory: %1").arg(info.absolutePath());
        }
        return false;
    }

    QJsonArray array;
    for (const KnownHost &entry : m_entries) {
        QJsonObject obj;
        obj.insert(QStringLiteral("ip"), entry.ip);
        obj.insert(QStringLiteral("mac"), entry.mac);
        obj.insert(QStringLiteral("hostname"), entry.hostname);
        obj.insert(QStringLiteral("vendor"), entry.vendor);
        obj.insert(QStringLiteral("firstSeen"), entry.firstSeenIso);
        obj.insert(QStringLiteral("lastSeen"), entry.lastSeenIso);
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

void HistoryStore::beginScan() {
    m_baselineIps.clear();
    m_baselineMacs.clear();
    m_baselineActive = !m_entries.isEmpty();

    for (const KnownHost &entry : m_entries) {
        if (!entry.ip.isEmpty()) {
            m_baselineIps.insert(entry.ip);
        }
        if (!entry.mac.isEmpty()) {
            m_baselineMacs.insert(entry.mac);
        }
    }
}

bool HistoryStore::isNewHost(const QString &ip, const QString &mac) const {
    if (!m_baselineActive) {
        return false;
    }
    if (!ip.isEmpty() && m_baselineIps.contains(ip.trimmed())) {
        return false;
    }
    const QString normMac = normalizeMac(mac);
    if (!normMac.isEmpty() && m_baselineMacs.contains(normMac)) {
        return false;
    }
    return true;
}

bool HistoryStore::recordScanResults(const QVector<HostRecord> &records, QString *errorOut) {
    const QString now = QDateTime::currentDateTimeUtc().toString(Qt::ISODate);
    bool changed = false;

    for (const HostRecord &rec : records) {
        if (!rec.online || rec.ip.isEmpty()) {
            continue;
        }
        const QString normMac = normalizeMac(rec.mac);
        const int idx = findIndex(rec.ip, normMac);
        if (idx >= 0) {
            KnownHost &existing = m_entries[idx];
            existing.ip = rec.ip;
            if (!normMac.isEmpty()) {
                existing.mac = normMac;
            }
            if (!rec.hostname.isEmpty()) {
                existing.hostname = rec.hostname;
            }
            if (!rec.vendor.isEmpty()) {
                existing.vendor = rec.vendor;
            }
            existing.lastSeenIso = now;
            changed = true;
        } else {
            KnownHost added;
            added.ip = rec.ip;
            added.mac = normMac;
            added.hostname = rec.hostname;
            added.vendor = rec.vendor;
            added.firstSeenIso = now;
            added.lastSeenIso = now;
            m_entries.append(added);
            changed = true;
        }
    }

    if (!changed) {
        return true;
    }
    return save(errorOut);
}

} // namespace omalanscan
