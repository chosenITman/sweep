#pragma once

#include <QPair>
#include <QString>
#include <QVector>
#include <QtGlobal>

#include <optional>

namespace omalanscan {

// Saved scan preset combining a friendly name, optional target range, and custom TCP port list.
struct ScanProfile {
    QString name;
    QString targetRange;
    QString portsSpec;
};

// Result of parsing a user-supplied custom TCP port specification.
struct PortListParseResult {
    bool ok = false;
    QVector<QPair<QString, quint16>> ports;
    QString error;
};

// Default TCP ports spec string matching defaultServicePorts().
QString defaultPortsSpec();

// Parses a comma- or space-separated TCP port specification such as:
//   "80, 443, 22, 3389, 8006, Forgejo:3000"
// Empty input falls back to the standard v1 service ports.
// Deduplicates by port number and rejects ports outside 1..65535.
PortListParseResult parsePortList(const QString &spec);

// Persistent store for saved scan profiles stored atomically via QSaveFile.
// Defaults to ~/.local/share/omalanscan/profiles.json; path is injectable for tests.
class ProfileStore {
public:
    explicit ProfileStore(QString storagePath = {});

    QString storagePath() const { return m_path; }
    bool load();
    bool save(QString *errorOut = nullptr) const;

    const QVector<ScanProfile> &entries() const { return m_entries; }
    int count() const { return m_entries.size(); }

    std::optional<ScanProfile> findByName(const QString &name) const;
    bool saveProfile(const ScanProfile &profile, QString *errorOut = nullptr);
    bool removeProfile(const QString &name, QString *errorOut = nullptr);

private:
    static QString defaultStoragePath();
    int findIndex(const QString &name) const;

    QString m_path;
    QVector<ScanProfile> m_entries;
};

} // namespace omalanscan
