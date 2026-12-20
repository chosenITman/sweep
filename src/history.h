#pragma once

#include "hostmodel.h"

#include <QSet>
#include <QString>
#include <QVector>

namespace sweep {

// Previously seen LAN device recorded in known-hosts.json for new-device detection
// and per-network baseline drift auditing.
struct KnownHost {
    QString ip;
    QString mac;
    QString hostname;
    QString vendor;
    QString firstSeenIso;
    QString lastSeenIso;
    QString networkKey;
};

// Builds a deterministic per-network baseline key from the scanned range and gateway identity.
// Using gateway MAC + subnet separates distinct physical sites even when both use 192.168.1.0/24.
QString buildNetworkKey(const QString &targetSpec,
                        const QString &gatewayMac = {},
                        const QString &gatewayIp = {});

// Resolves the current network key from the kernel routing table and ARP cache.
QString resolveCurrentNetworkKey(const QString &targetSpec,
                                 const QString &arpTablePath = QStringLiteral("/proc/net/arp"),
                                 const QString &routePath = QStringLiteral("/proc/net/route"));

// Persistent history of previously seen LAN hosts stored atomically via QSaveFile.
// Entries are scoped by networkKey so moving to a new network never flags hosts from
// previous locations as missing. Defaults to ~/.local/share/sweep/known-hosts.json.
class HistoryStore {
public:
    explicit HistoryStore(QString storagePath = {});

    QString storagePath() const { return m_path; }
    bool load();
    bool save(QString *errorOut = nullptr) const;

    const QVector<KnownHost> &entries() const { return m_entries; }
    QVector<KnownHost> entriesForNetwork(const QString &networkKey) const;
    int count() const { return m_entries.size(); }
    int countForNetwork(const QString &networkKey) const;

    // Captures the known IPs and MACs for networkKey as the baseline for an incoming scan.
    // On the first scan of a network (or when fresh is true), baselineActive() is false so
    // discovered hosts are not flagged as NEW and no baseline drift is reported.
    void beginScan(const QString &networkKey = {}, bool fresh = false);
    bool baselineActive() const { return m_baselineActive; }
    bool isFreshScan() const { return m_freshScan; }
    QString activeNetworkKey() const { return m_activeNetworkKey; }
    const QVector<KnownHost> &baselineEntries() const { return m_baselineEntries; }

    // Returns true if baselineActive() is true and neither ip nor normalized mac
    // was present in the baseline captured at beginScan().
    bool isNewHost(const QString &ip, const QString &mac) const;

    // Records all online hosts from a completed scan into history and persists atomically.
    // Uses networkKeyOverride if given, otherwise the networkKey captured at beginScan().
    bool recordScanResults(const QVector<HostRecord> &records,
                           QString *errorOut = nullptr,
                           const QString &networkKeyOverride = {});

    // Removes all saved baseline entries for networkKey and persists atomically.
    bool clearNetwork(const QString &networkKey, QString *errorOut = nullptr);

    // Removes all saved baseline entries across every network and persists atomically.
    bool clearAll(QString *errorOut = nullptr);

private:
    static QString defaultStoragePath();
    int findIndex(const QString &ip, const QString &mac, const QString &networkKey) const;

    QString m_path;
    QVector<KnownHost> m_entries;
    QString m_activeNetworkKey;
    bool m_freshScan = false;
    bool m_baselineActive = false;
    QVector<KnownHost> m_baselineEntries;
    QSet<QString> m_baselineIps;
    QSet<QString> m_baselineMacs;
};

} // namespace sweep
