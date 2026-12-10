#pragma once

#include "hostmodel.h"

#include <QSet>
#include <QString>
#include <QVector>

namespace omalanscan {

// Previously seen LAN device recorded in known-hosts.json for new-device detection.
struct KnownHost {
    QString ip;
    QString mac;
    QString hostname;
    QString vendor;
    QString firstSeenIso;
    QString lastSeenIso;
};

// Persistent history of previously seen LAN hosts stored atomically via QSaveFile.
// Defaults to ~/.local/share/omalanscan/known-hosts.json; path is injectable for tests.
class HistoryStore {
public:
    explicit HistoryStore(QString storagePath = {});

    QString storagePath() const { return m_path; }
    bool load();
    bool save(QString *errorOut = nullptr) const;

    const QVector<KnownHost> &entries() const { return m_entries; }
    int count() const { return m_entries.size(); }

    // Captures the current known IPs and MACs as the baseline for an incoming scan.
    // On the very first scan (empty history), baselineActive() is false so existing
    // LAN hosts are not all flagged as NEW.
    void beginScan();
    bool baselineActive() const { return m_baselineActive; }

    // Returns true if baselineActive() is true and neither ip nor normalized mac
    // was present in the baseline captured at beginScan().
    bool isNewHost(const QString &ip, const QString &mac) const;

    // Records all online hosts from a completed scan into history and persists atomically.
    bool recordScanResults(const QVector<HostRecord> &records, QString *errorOut = nullptr);

private:
    static QString defaultStoragePath();
    int findIndex(const QString &ip, const QString &mac) const;

    QString m_path;
    QVector<KnownHost> m_entries;
    bool m_baselineActive = false;
    QSet<QString> m_baselineIps;
    QSet<QString> m_baselineMacs;
};

} // namespace omalanscan
