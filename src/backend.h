#pragma once

#include "favorites.h"
#include "filepicker.h"
#include "history.h"
#include "hostmodel.h"
#include "profiles.h"
#include "scanner.h"

#include <QObject>
#include <QString>
#include <QStringList>
#include <QVector>

// Main QObject exposed to QML as `backend`.
// Orchestrates off-thread LAN scans, manages persistent Favorites (including
// offline status & Wake-on-LAN), exposes live filtered host results, launches
// external host actions, and writes atomic CSV exports.
class Backend : public QObject {
    Q_OBJECT
    Q_PROPERTY(bool scanning READ scanning NOTIFY scanningChanged)
    Q_PROPERTY(double progress READ progress NOTIFY progressChanged)
    Q_PROPERTY(int scannedCount READ scannedCount NOTIFY progressChanged)
    Q_PROPERTY(int totalCount READ totalCount NOTIFY progressChanged)
    Q_PROPERTY(int aliveCount READ aliveCount NOTIFY aliveCountChanged)
    Q_PROPERTY(int newCount READ newCount NOTIFY aliveCountChanged)
    Q_PROPERTY(int favoriteCount READ favoriteCount NOTIFY favoriteCountChanged)
    Q_PROPERTY(bool favoritesOnly READ favoritesOnly WRITE setFavoritesOnly NOTIFY favoritesOnlyChanged)
    Q_PROPERTY(QString targetRange READ targetRange WRITE setTargetRange NOTIFY targetRangeChanged)
    Q_PROPERTY(QString customPorts READ customPorts WRITE setCustomPorts NOTIFY customPortsChanged)
    Q_PROPERTY(QString activeProfile READ activeProfile NOTIFY activeProfileChanged)
    Q_PROPERTY(QStringList profileNames READ profileNames NOTIFY profilesChanged)
    Q_PROPERTY(QStringList detectedSubnets READ detectedSubnets NOTIFY detectedSubnetsChanged)
    Q_PROPERTY(QString filterText READ filterText WRITE setFilterText NOTIFY filterTextChanged)
    Q_PROPERTY(QString lastError READ lastError NOTIFY lastErrorChanged)
    Q_PROPERTY(QString noticeKind READ noticeKind NOTIFY noticeChanged)
    Q_PROPERTY(QString noticeArg READ noticeArg NOTIFY noticeChanged)
    Q_PROPERTY(QString sipReflectorHost READ sipReflectorHost WRITE setSipReflectorHost NOTIFY sipReflectorHostChanged)
    Q_PROPERTY(QString sipAlgState READ sipAlgState NOTIFY sipAlgStateChanged)
    Q_PROPERTY(bool sipAlgChecking READ sipAlgChecking NOTIFY sipAlgStateChanged)
    Q_PROPERTY(QObject *hosts READ hosts CONSTANT)

public:
    explicit Backend(omalanscan::FilePicker *filePicker = nullptr,
                     const QString &favoritesPath = {},
                     const QString &historyPath = {},
                     const QString &profilesPath = {},
                     QObject *parent = nullptr);
    ~Backend() override;

    bool scanning() const { return m_scanning; }
    double progress() const;
    int scannedCount() const { return m_scannedCount; }
    int totalCount() const { return m_totalCount; }
    int aliveCount() const;
    int newCount() const;
    int favoriteCount() const { return m_favorites.count(); }

    bool favoritesOnly() const { return m_filterModel.favoritesOnly(); }
    void setFavoritesOnly(bool enabled);

    QString targetRange() const { return m_targetRange; }
    void setTargetRange(const QString &range);

    QString customPorts() const { return m_customPorts; }
    void setCustomPorts(const QString &ports);

    QString activeProfile() const { return m_activeProfile; }
    QStringList profileNames() const;

    QStringList detectedSubnets() const { return m_detectedSubnets; }

    QString filterText() const { return m_filterModel.filterText(); }
    void setFilterText(const QString &text);

    QString lastError() const { return m_lastError; }
    // Structured status keys translated live in QML:
    // "", "complete", "stopped", "wol", "copied", "exported", "favorited", "unfavorited".
    QString noticeKind() const { return m_noticeKind; }
    QString noticeArg() const { return m_noticeArg; }
    QString sipReflectorHost() const { return m_sipReflectorHost; }
    void setSipReflectorHost(const QString &host);
    QString sipAlgState() const { return m_sipAlgState; }
    bool sipAlgChecking() const { return m_sipAlgState == QLatin1String("checking"); }
    QObject *hosts() { return &m_filterModel; }

    Q_INVOKABLE void startScan();
    Q_INVOKABLE void stopScan();
    Q_INVOKABLE void toggleScan();
    Q_INVOKABLE void refreshLocalSubnets();

    Q_INVOKABLE bool toggleFavorite(const QString &ip);
    Q_INVOKABLE void toggleFavoritesOnly();
    Q_INVOKABLE bool saveProfile(const QString &name, const QString &range, const QString &ports);
    Q_INVOKABLE bool selectProfile(const QString &name);
    Q_INVOKABLE bool deleteProfile(const QString &name);
    Q_INVOKABLE void resetDefaultPorts();
    Q_INVOKABLE bool sendWakeOnLan(const QString &mac);
    Q_INVOKABLE void copyText(const QString &text);
    Q_INVOKABLE bool openService(const QString &serviceName, const QString &ip, int port = 0);
    Q_INVOKABLE void exportCsv();
    Q_INVOKABLE bool exportCsvToFile(const QString &filePath);
    Q_INVOKABLE void checkSipAlg(const QString &reflectorHost = {});

    // Populates the model directly for offline tests and --demo visual captures.
    void loadFixtureHosts(const QVector<omalanscan::HostRecord> &records);
    void loadDemoFixtures();
    void setScanConfig(const omalanscan::ScanConfig &config) { m_scanConfig = config; }

signals:
    void scanningChanged();
    void progressChanged();
    void aliveCountChanged();
    void favoriteCountChanged();
    void favoritesOnlyChanged();
    void targetRangeChanged();
    void customPortsChanged();
    void activeProfileChanged();
    void profilesChanged();
    void detectedSubnetsChanged();
    void filterTextChanged();
    void lastErrorChanged();
    void noticeChanged();
    void sipReflectorHostChanged();
    void sipAlgStateChanged();

private:
    void seedOfflineFavorites();
    void ingestDiscoveredHost(omalanscan::HostRecord record);
    void setLastError(const QString &error);
    void setNotice(const QString &kind, const QString &arg = {});
    static QString escapeCsvField(const QString &value);

    bool m_scanning = false;
    int m_scannedCount = 0;
    int m_totalCount = 0;
    QString m_targetRange;
    QString m_customPorts;
    QString m_activeProfile;
    QStringList m_detectedSubnets;
    QString m_lastError;
    QString m_noticeKind;
    QString m_noticeArg;
    QString m_sipReflectorHost = QStringLiteral("203.0.113.10");
    QString m_sipAlgState;

    omalanscan::FilePicker *m_filePicker = nullptr;
    omalanscan::FavoritesStore m_favorites;
    omalanscan::HistoryStore m_history;
    omalanscan::ProfileStore m_profiles;
    omalanscan::ScanConfig m_scanConfig;
    omalanscan::HostModel m_hostModel;
    omalanscan::HostFilterModel m_filterModel;
    omalanscan::Scanner m_scanner;
};
