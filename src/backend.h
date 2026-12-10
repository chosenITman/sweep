#pragma once

#include "hostmodel.h"
#include "scanner.h"

#include <QObject>
#include <QString>
#include <QStringList>
#include <QVector>

// Main QObject exposed to QML as `backend`.
// Orchestrates off-thread LAN scans, exposes live filtered host results,
// launches external host actions (HTTP/HTTPS, SSH, RDP, SMB, VNC, FTP),
// sends native Wake-on-LAN packets, and writes atomic CSV exports.
class Backend : public QObject {
    Q_OBJECT
    Q_PROPERTY(int count READ count NOTIFY countChanged)
    Q_PROPERTY(bool scanning READ scanning NOTIFY scanningChanged)
    Q_PROPERTY(double progress READ progress NOTIFY progressChanged)
    Q_PROPERTY(int scannedCount READ scannedCount NOTIFY progressChanged)
    Q_PROPERTY(int totalCount READ totalCount NOTIFY progressChanged)
    Q_PROPERTY(int aliveCount READ aliveCount NOTIFY aliveCountChanged)
    Q_PROPERTY(QString targetRange READ targetRange WRITE setTargetRange NOTIFY targetRangeChanged)
    Q_PROPERTY(QStringList detectedSubnets READ detectedSubnets NOTIFY detectedSubnetsChanged)
    Q_PROPERTY(QString filterText READ filterText WRITE setFilterText NOTIFY filterTextChanged)
    Q_PROPERTY(QString lastError READ lastError NOTIFY lastErrorChanged)
    Q_PROPERTY(QString statusMessage READ statusMessage NOTIFY statusMessageChanged)
    Q_PROPERTY(QObject *hosts READ hosts CONSTANT)

public:
    explicit Backend(QObject *parent = nullptr);
    ~Backend() override;

    // Scaffold compatibility until Step 3 replaces Main.qml.
    int count() const { return m_count; }
    Q_INVOKABLE void primaryAction();

    bool scanning() const { return m_scanning; }
    double progress() const;
    int scannedCount() const { return m_scannedCount; }
    int totalCount() const { return m_totalCount; }
    int aliveCount() const { return m_hostModel.rowCount(); }

    QString targetRange() const { return m_targetRange; }
    void setTargetRange(const QString &range);

    QStringList detectedSubnets() const { return m_detectedSubnets; }

    QString filterText() const { return m_filterModel.filterText(); }
    void setFilterText(const QString &text);

    QString lastError() const { return m_lastError; }
    QString statusMessage() const { return m_statusMessage; }
    QObject *hosts() { return &m_filterModel; }

    Q_INVOKABLE void startScan();
    Q_INVOKABLE void stopScan();
    Q_INVOKABLE void toggleScan();
    Q_INVOKABLE void refreshLocalSubnets();

    Q_INVOKABLE bool sendWakeOnLan(const QString &mac);
    Q_INVOKABLE void copyText(const QString &text);
    Q_INVOKABLE bool openService(const QString &serviceName, const QString &ip, int port = 0);
    Q_INVOKABLE bool exportCsvToFile(const QString &filePath);

    // Populates the model directly for offline tests and offscreen UI captures.
    void loadFixtureHosts(const QVector<omalanscan::HostRecord> &records);
    void setScanConfig(const omalanscan::ScanConfig &config) { m_scanConfig = config; }

signals:
    void countChanged();
    void scanningChanged();
    void progressChanged();
    void aliveCountChanged();
    void targetRangeChanged();
    void detectedSubnetsChanged();
    void filterTextChanged();
    void lastErrorChanged();
    void statusMessageChanged();

private:
    void setLastError(const QString &error);
    void setStatusMessage(const QString &message);
    static QString escapeCsvField(const QString &value);

    int m_count = 0;
    bool m_scanning = false;
    int m_scannedCount = 0;
    int m_totalCount = 0;
    QString m_targetRange;
    QStringList m_detectedSubnets;
    QString m_lastError;
    QString m_statusMessage;

    omalanscan::ScanConfig m_scanConfig;
    omalanscan::HostModel m_hostModel;
    omalanscan::HostFilterModel m_filterModel;
    omalanscan::Scanner m_scanner;
};
