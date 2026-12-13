#pragma once

#include "audit.h"
#include "dupdetect.h"
#include "hostmodel.h"
#include "loopback.h"
#include "oui.h"
#include "snmp.h"

#include <QByteArray>
#include <QObject>
#include <QPair>
#include <QString>
#include <QVector>

#include <atomic>
#include <mutex>
#include <thread>

namespace omalanscan {

// Tunable timeouts and concurrency limits for the native multi-threaded scanner.
struct ScanConfig {
    int maxConcurrency = 64;
    int icmpTimeoutMs = 350;
    int connectTimeoutMs = 350;
    int serviceTimeoutMs = 450;
    int netbiosTimeoutMs = 300;
    int mdnsTimeoutMs = 350;
    bool probeServices = true;
    bool resolveNames = true;
    bool enableMdns = true;
    bool grabHttpTitles = true;
    bool detectDuplicateIps = true;
    bool activeArpProbe = true;
    bool icmpBroadcastProbe = false;
    bool detectLoopbacks = false;
    bool loopbackSshFallback = false;
    bool collectSnmpInventory = true;
    bool auditWave1 = false;
    bool auditWave2 = false;
    QString sshUsername;
    SnmpCredentials snmp;
    QVector<QPair<QString, quint16>> customServicePorts;
    QString arpTablePath = QStringLiteral("/proc/net/arp");
};

// Default well-known service ports probed on responsive LAN hosts.
QVector<QPair<QString, quint16>> defaultServicePorts();

// Probes a list of TCP ports concurrently using non-blocking sockets and poll().
// Returns all ports where the TCP handshake succeeded within timeoutMs.
QVector<ServiceInfo> probeTcpServices(quint32 ipv4HostOrder,
                                      const QVector<QPair<QString, quint16>> &ports,
                                      int timeoutMs,
                                      const std::atomic<bool> *cancel = nullptr);

// Extracts a short page <title> or Server header from a raw HTTP response prefix.
QString extractHttpSummary(const QByteArray &rawHttp);

// Multi-threaded native C++ LAN scanner running completely off the Qt GUI thread.
// Emits incremental hostFound/hostUpdated/progressChanged signals and stops cleanly
// when stop() is called or the object is destroyed.
class Scanner : public QObject {
    Q_OBJECT

public:
    explicit Scanner(QObject *parent = nullptr);
    ~Scanner() override;

    bool isRunning() const { return m_running.load(); }
    bool lastActiveArpAvailable() const { return m_lastActiveArpAvailable.load(); }
    Wave2InfrastructureAudit lastWave2Audit() const;
    QVector<Ipv6Neighbor> lastIpv6Neighbors() const;
    QString lastScanStartedAt() const;
    QString lastScanCompletedAt() const;
    qint64 lastScanDurationMs() const { return m_lastScanDurationMs.load(); }

    void start(const QVector<quint32> &targets, const ScanConfig &config = ScanConfig());
    void stop();

signals:
    void hostFound(const omalanscan::HostRecord &record);
    void hostUpdated(const omalanscan::HostRecord &record);
    void duplicateIpFound(const omalanscan::DuplicateIpConflict &conflict);
    void loopbacksFound(const omalanscan::HostLoopbackReport &report);
    void progressChanged(int scanned, int total);
    void finished(bool cancelled);

private:
    void runScan(QVector<quint32> targets, ScanConfig config);

    OuiDatabase m_oui;
    bool m_ouiLoaded = false;
    std::atomic<bool> m_running {false};
    std::atomic<bool> m_cancel {false};
    std::atomic<bool> m_lastActiveArpAvailable {false};
    std::atomic<qint64> m_lastScanDurationMs {0};
    mutable std::mutex m_resultMutex;
    Wave2InfrastructureAudit m_lastWave2Audit;
    QVector<Ipv6Neighbor> m_lastIpv6Neighbors;
    QString m_lastScanStartedAt;
    QString m_lastScanCompletedAt;
    std::thread m_coordinator;
};

} // namespace omalanscan
