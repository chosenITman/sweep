#pragma once

#include "audit.h"
#include "favorites.h"
#include "filepicker.h"
#include "history.h"
#include "hostmodel.h"
#include "profiles.h"
#include "report.h"
#include "scanner.h"

#include <QObject>
#include <QString>
#include <QStringList>
#include <QTimer>
#include <QVariantList>
#include <QVector>

#include <atomic>
#include <thread>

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
    Q_PROPERTY(int duplicateCount READ duplicateCount NOTIFY aliveCountChanged)
    Q_PROPERTY(int loopbackHostCount READ loopbackHostCount NOTIFY aliveCountChanged)
    Q_PROPERTY(int auditFindingCount READ auditFindingCount NOTIFY aliveCountChanged)
    Q_PROPERTY(QVariantList auditFindings READ auditFindings NOTIFY aliveCountChanged)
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
    Q_PROPERTY(bool detectDuplicateIps READ detectDuplicateIps WRITE setDetectDuplicateIps NOTIFY moduleConfigChanged)
    Q_PROPERTY(bool activeArpProbe READ activeArpProbe WRITE setActiveArpProbe NOTIFY moduleConfigChanged)
    Q_PROPERTY(bool icmpBroadcastProbe READ icmpBroadcastProbe WRITE setIcmpBroadcastProbe NOTIFY moduleConfigChanged)
    Q_PROPERTY(bool detectLoopbacks READ detectLoopbacks WRITE setDetectLoopbacks NOTIFY moduleConfigChanged)
    Q_PROPERTY(bool loopbackSshFallback READ loopbackSshFallback WRITE setLoopbackSshFallback NOTIFY moduleConfigChanged)
    Q_PROPERTY(bool collectSnmpInventory READ collectSnmpInventory WRITE setCollectSnmpInventory NOTIFY moduleConfigChanged)
    Q_PROPERTY(bool auditWave1 READ auditWave1 WRITE setAuditWave1 NOTIFY moduleConfigChanged)
    Q_PROPERTY(bool auditWave2 READ auditWave2 WRITE setAuditWave2 NOTIFY moduleConfigChanged)
    Q_PROPERTY(bool freshScan READ freshScan WRITE setFreshScan NOTIFY moduleConfigChanged)
    Q_PROPERTY(int currentBaselineCount READ currentBaselineCount NOTIFY baselineChanged)
    Q_PROPERTY(QStringList availablePrinters READ availablePrinters NOTIFY printersChanged)
    Q_PROPERTY(QString defaultPrinter READ defaultPrinter NOTIFY printersChanged)
    Q_PROPERTY(QString brandCompany READ brandCompany WRITE setBrandCompany NOTIFY brandingChanged)
    Q_PROPERTY(QString brandPreparedBy READ brandPreparedBy WRITE setBrandPreparedBy NOTIFY brandingChanged)
    Q_PROPERTY(QString brandContact READ brandContact WRITE setBrandContact NOTIFY brandingChanged)
    Q_PROPERTY(QString brandClient READ brandClient WRITE setBrandClient NOTIFY brandingChanged)
    Q_PROPERTY(QString brandFooter READ brandFooter WRITE setBrandFooter NOTIFY brandingChanged)
    Q_PROPERTY(QString sshUsername READ sshUsername WRITE setSshUsername NOTIFY moduleConfigChanged)
    Q_PROPERTY(QString snmpVersion READ snmpVersion WRITE setSnmpVersion NOTIFY moduleConfigChanged)
    Q_PROPERTY(QString snmpCommunity READ snmpCommunity WRITE setSnmpCommunity NOTIFY moduleConfigChanged)
    Q_PROPERTY(QString snmpUsername READ snmpUsername WRITE setSnmpUsername NOTIFY moduleConfigChanged)
    Q_PROPERTY(QString snmpAuthProtocol READ snmpAuthProtocol WRITE setSnmpAuthProtocol NOTIFY moduleConfigChanged)
    Q_PROPERTY(QString snmpAuthPassphrase READ snmpAuthPassphrase WRITE setSnmpAuthPassphrase NOTIFY moduleConfigChanged)
    Q_PROPERTY(QObject *hosts READ hosts CONSTANT)

public:
    explicit Backend(sweep::FilePicker *filePicker = nullptr,
                     const QString &favoritesPath = {},
                     const QString &historyPath = {},
                     const QString &profilesPath = {},
                     const QString &settingsPath = {},
                     QObject *parent = nullptr);
    ~Backend() override;

    bool scanning() const { return m_scanning; }
    double progress() const;
    int scannedCount() const { return m_scannedCount; }
    int totalCount() const { return m_totalCount; }
    int aliveCount() const;
    int newCount() const;
    int duplicateCount() const;
    int loopbackHostCount() const;
    int auditFindingCount() const;
    QVariantList auditFindings() const;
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

    bool detectDuplicateIps() const { return m_scanConfig.detectDuplicateIps; }
    void setDetectDuplicateIps(bool enabled);
    bool activeArpProbe() const { return m_scanConfig.activeArpProbe; }
    void setActiveArpProbe(bool enabled);
    bool icmpBroadcastProbe() const { return m_scanConfig.icmpBroadcastProbe; }
    void setIcmpBroadcastProbe(bool enabled);
    bool detectLoopbacks() const { return m_scanConfig.detectLoopbacks; }
    void setDetectLoopbacks(bool enabled);
    bool loopbackSshFallback() const { return m_scanConfig.loopbackSshFallback; }
    void setLoopbackSshFallback(bool enabled);
    bool collectSnmpInventory() const { return m_scanConfig.collectSnmpInventory; }
    void setCollectSnmpInventory(bool enabled);
    bool auditWave1() const { return m_scanConfig.auditWave1; }
    void setAuditWave1(bool enabled);
    bool auditWave2() const { return m_scanConfig.auditWave2; }
    void setAuditWave2(bool enabled);
    bool freshScan() const { return m_freshScan; }
    void setFreshScan(bool enabled);
    int currentBaselineCount() const;
    QStringList availablePrinters() const { return m_availablePrinters; }
    QString defaultPrinter() const { return m_defaultPrinter; }
    QString brandCompany() const { return m_branding.companyName; }
    void setBrandCompany(const QString &value);
    QString brandPreparedBy() const { return m_branding.preparedBy; }
    void setBrandPreparedBy(const QString &value);
    QString brandContact() const { return m_branding.contactInfo; }
    void setBrandContact(const QString &value);
    QString brandClient() const { return m_branding.clientName; }
    void setBrandClient(const QString &value);
    QString brandFooter() const { return m_branding.footerNote; }
    void setBrandFooter(const QString &value);
    Q_INVOKABLE void clearBranding();
    QString sshUsername() const { return m_scanConfig.sshUsername; }
    void setSshUsername(const QString &user);

    QString snmpVersion() const;
    void setSnmpVersion(const QString &version);
    QString snmpCommunity() const { return m_scanConfig.snmp.community; }
    void setSnmpCommunity(const QString &community);
    QString snmpUsername() const { return m_scanConfig.snmp.username; }
    void setSnmpUsername(const QString &username);
    QString snmpAuthProtocol() const { return m_scanConfig.snmp.authProtocol; }
    void setSnmpAuthProtocol(const QString &protocol);
    QString snmpAuthPassphrase() const { return m_scanConfig.snmp.authPassphrase; }
    void setSnmpAuthPassphrase(const QString &passphrase);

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
    Q_INVOKABLE void exportCsv(const QString &level = QStringLiteral("full"));
    Q_INVOKABLE bool exportCsvToFile(const QString &filePath, const QString &level = QStringLiteral("full"));
    Q_INVOKABLE void exportJson(const QString &level = QStringLiteral("full"));
    Q_INVOKABLE bool exportJsonToFile(const QString &filePath, const QString &level = QStringLiteral("full"));
    Q_INVOKABLE void exportPdf();
    Q_INVOKABLE bool exportPdfToFile(const QString &filePath);
    Q_INVOKABLE void refreshPrinters();
    Q_INVOKABLE bool printAuditReport(const QString &printerName = {});
    Q_INVOKABLE void checkSipAlg(const QString &reflectorHost = {});
    Q_INVOKABLE void resetCurrentBaseline();

    // Populates the model directly for offline tests and --demo visual captures.
    void loadFixtureHosts(const QVector<sweep::HostRecord> &records);
    void loadDemoFixtures();
    void setScanConfig(const sweep::ScanConfig &config) { m_scanConfig = config; }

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
    void moduleConfigChanged();
    void baselineChanged();
    void printersChanged();
    void brandingChanged();

private:
    QString resolveNetworkKeyForTarget() const;
    void loadLocalSettings();
    void saveLocalSettings() const;
    void scheduleFindingsRefresh();
    void refreshCachedFindings();
    sweep::ReportContext buildReportContext() const;
    void seedOfflineFavorites();
    void ingestDiscoveredHost(sweep::HostRecord record);
    void setLastError(const QString &error);
    void setNotice(const QString &kind, const QString &arg = {});
    bool writeAtomicTextFile(const QString &filePath, const QByteArray &bytes);

    bool m_scanning = false;
    bool m_pendingStart = false;
    quint64 m_scanGeneration = 0;
    quint64 m_pendingGeneration = 0;
    QVector<quint32> m_pendingTargets;
    sweep::ScanConfig m_pendingConfig;
    int m_scannedCount = 0;
    int m_totalCount = 0;
    QString m_targetRange;
    QString m_customPorts;
    QString m_activeProfile;
    QStringList m_detectedSubnets;
    QString m_lastError;
    QString m_noticeKind;
    QString m_noticeArg;
    QString m_sipReflectorHost;
    QString m_sipAlgState;
    QString m_settingsPath;
    sweep::ReportBranding m_branding;
    QStringList m_availablePrinters;
    QString m_defaultPrinter;
    sweep::AuditDriftSummary m_lastDrift;
    sweep::Wave2InfrastructureAudit m_demoWave2;
    QVector<sweep::Ipv6Neighbor> m_demoIpv6;
    QVector<sweep::AuditFinding> m_cachedFindings;
    QVariantList m_cachedFindingsVariant;
    QTimer m_findingsDebounce;
    std::thread m_sipThread;
    std::atomic<bool> m_sipCancel {false};
    bool m_demoMode = false;
    bool m_freshScan = false;
    bool m_lastScanUsedTailscale = false;
    QString m_activeNetworkKey;
    QSet<QString> m_lastTargetIps;
    QHash<QString, QString> m_tailscaleHostnames;

    sweep::FilePicker *m_filePicker = nullptr;
    sweep::FavoritesStore m_favorites;
    sweep::HistoryStore m_history;
    sweep::ProfileStore m_profiles;
    sweep::ScanConfig m_scanConfig;
    sweep::HostModel m_hostModel;
    sweep::HostFilterModel m_filterModel;
    sweep::Scanner m_scanner;
};
