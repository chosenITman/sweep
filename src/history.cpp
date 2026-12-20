#include "history.h"

#include "arp.h"
#include "inventory.h"
#include "jsonstore.h"
#include "tailscale.h"

#include <QDateTime>
#include <QFile>
#include <QJsonObject>
#include <QStandardPaths>

namespace sweep {

QString buildNetworkKey(const QString &targetSpec,
                        const QString &gatewayMac,
                        const QString &gatewayIp) {
    const QString normTarget = targetSpec.simplified();
    if (normTarget.isEmpty()) {
        return {};
    }
    const QString normMac = normalizeMac(gatewayMac);
    if (!normMac.isEmpty()) {
        return QStringLiteral("gw:%1|%2").arg(normMac, normTarget);
    }
    const QString normGwIp = gatewayIp.trimmed();
    if (!normGwIp.isEmpty()) {
        return QStringLiteral("gwip:%1|%2").arg(normGwIp, normTarget);
    }
    return QStringLiteral("range:%1").arg(normTarget);
}

QString resolveCurrentNetworkKey(const QString &targetSpec,
                                 const QString &arpTablePath,
                                 const QString &routePath) {
    // Pure Tailscale scans share one dedicated baseline regardless of which physical LAN/router
    // the scanning machine happens to be plugged into.
    if (isTailscaleTargetToken(targetSpec)) {
        return QStringLiteral("tailscale");
    }

    QString gatewayIp;
    QString defaultIface;
    QFile routeFile(routePath);
    if (routeFile.open(QIODevice::ReadOnly | QIODevice::Text)) {
        parseDefaultGatewayFromRouteTable(QString::fromUtf8(routeFile.readAll()),
                                          &gatewayIp,
                                          &defaultIface);
    }

    QString gatewayMac;
    if (!gatewayIp.isEmpty()) {
        const auto arpEntries = readAllSystemArpEntries(arpTablePath);
        for (const auto &entry : arpEntries) {
            if (entry.ip == gatewayIp && !entry.mac.isEmpty()) {
                gatewayMac = normalizeMac(entry.mac);
                break;
            }
        }
    }

    return buildNetworkKey(targetSpec, gatewayMac, gatewayIp);
}

QString HistoryStore::defaultStoragePath() {
    const QString base = QStandardPaths::writableLocation(QStandardPaths::AppDataLocation);
    return base + QStringLiteral("/known-hosts.json");
}

HistoryStore::HistoryStore(QString storagePath)
    : m_path(storagePath.isEmpty() ? defaultStoragePath() : std::move(storagePath)) {}

int HistoryStore::findIndex(const QString &ip, const QString &mac, const QString &networkKey) const {
    const QString normMac = normalizeMac(mac);
    for (int i = 0; i < m_entries.size(); ++i) {
        const KnownHost &entry = m_entries.at(i);
        if (entry.networkKey != networkKey) {
            continue;
        }
        if (!ip.isEmpty() && entry.ip == ip) {
            return i;
        }
        if (!normMac.isEmpty() && !entry.mac.isEmpty() && entry.mac == normMac) {
            return i;
        }
    }
    return -1;
}

QVector<KnownHost> HistoryStore::entriesForNetwork(const QString &networkKey) const {
    QVector<KnownHost> out;
    for (const KnownHost &entry : m_entries) {
        if (entry.networkKey == networkKey) {
            out.append(entry);
        }
    }
    return out;
}

int HistoryStore::countForNetwork(const QString &networkKey) const {
    int n = 0;
    for (const KnownHost &entry : m_entries) {
        if (entry.networkKey == networkKey) {
            ++n;
        }
    }
    return n;
}

bool HistoryStore::load() {
    m_entries.clear();
    QJsonArray array;
    if (!loadJsonArrayFile(m_path, &array)) {
        return false;
    }

    for (const QJsonValue &val : array) {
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
        item.networkKey = obj.value(QStringLiteral("network")).toString().trimmed();
        if (!item.ip.isEmpty() || !item.mac.isEmpty()) {
            m_entries.append(item);
        }
    }
    return true;
}

bool HistoryStore::save(QString *errorOut) const {
    QJsonArray array;
    for (const KnownHost &entry : m_entries) {
        QJsonObject obj;
        obj.insert(QStringLiteral("ip"), entry.ip);
        obj.insert(QStringLiteral("mac"), entry.mac);
        obj.insert(QStringLiteral("hostname"), entry.hostname);
        obj.insert(QStringLiteral("vendor"), entry.vendor);
        obj.insert(QStringLiteral("firstSeen"), entry.firstSeenIso);
        obj.insert(QStringLiteral("lastSeen"), entry.lastSeenIso);
        if (!entry.networkKey.isEmpty()) {
            obj.insert(QStringLiteral("network"), entry.networkKey);
        }
        array.append(obj);
    }
    return saveJsonArrayFile(m_path, array, errorOut);
}

void HistoryStore::beginScan(const QString &networkKey, bool fresh) {
    m_activeNetworkKey = networkKey;
    m_freshScan = fresh;
    m_baselineIps.clear();
    m_baselineMacs.clear();
    m_baselineEntries.clear();

    if (fresh) {
        m_baselineActive = false;
        return;
    }

    m_baselineEntries = entriesForNetwork(networkKey);
    m_baselineActive = !m_baselineEntries.isEmpty();

    for (const KnownHost &entry : m_baselineEntries) {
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

bool HistoryStore::recordScanResults(const QVector<HostRecord> &records,
                                     QString *errorOut,
                                     const QString &networkKeyOverride) {
    const QString effectiveKey = networkKeyOverride.isEmpty() ? m_activeNetworkKey : networkKeyOverride;
    const QString now = QDateTime::currentDateTimeUtc().toString(Qt::ISODate);
    bool changed = false;

    for (const HostRecord &rec : records) {
        if (!rec.online || rec.ip.isEmpty()) {
            continue;
        }
        const QString normMac = normalizeMac(rec.mac);
        const int idx = findIndex(rec.ip, normMac, effectiveKey);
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
            added.networkKey = effectiveKey;
            m_entries.append(added);
            changed = true;
        }
    }

    if (!changed) {
        return true;
    }
    return save(errorOut);
}

bool HistoryStore::clearNetwork(const QString &networkKey, QString *errorOut) {
    QVector<KnownHost> kept;
    kept.reserve(m_entries.size());
    bool removed = false;
    for (const KnownHost &entry : m_entries) {
        if (entry.networkKey == networkKey) {
            removed = true;
        } else {
            kept.append(entry);
        }
    }
    if (m_activeNetworkKey == networkKey) {
        m_baselineActive = false;
        m_baselineEntries.clear();
        m_baselineIps.clear();
        m_baselineMacs.clear();
    }
    if (!removed) {
        return true;
    }
    m_entries = std::move(kept);
    return save(errorOut);
}

bool HistoryStore::clearAll(QString *errorOut) {
    m_baselineActive = false;
    m_baselineEntries.clear();
    m_baselineIps.clear();
    m_baselineMacs.clear();
    if (m_entries.isEmpty()) {
        return true;
    }
    m_entries.clear();
    return save(errorOut);
}

} // namespace sweep
