#pragma once

#include "arp.h"
#include "inventory.h"
#include "snmp.h"

#include <QByteArray>
#include <QMetaType>
#include <QSet>
#include <QString>
#include <QStringList>
#include <QVector>
#include <QtGlobal>

#include <atomic>

namespace sweep {

struct HostRecord;
struct KnownHost;

// ============================================================================
// Wave 1 Audit — Security Posture, Service Fingerprinting, IPv6, Drift & Risks
// ============================================================================

struct TlsCertInfo {
    quint16 port = 443;
    QString subjectCn;
    QStringList sans;
    QString issuer;
    QString notBefore; // ISO-8601 UTC
    QString notAfter;  // ISO-8601 UTC
    int daysUntilExpiry = 0;
    bool expired = false;
    bool expiringSoon = false; // <= 30 days
    bool selfSigned = false;
    QString tlsProtocol; // e.g. "TLSv1.3", "TLSv1.2", "TLSv1.1", "TLSv1.0"
    bool legacyTls = false;
};

struct SmbAuditInfo {
    QString dialect; // e.g. "SMB 3.1.1", "SMB 3.0.2", "SMB 3.0", "SMB 2.1", "SMB 2.0.2"
    bool signingEnabled = false;
    bool signingRequired = false;
};

struct Ipv6Neighbor {
    QString ipv6;
    QString mac; // Normalized uppercase "AA:BB:CC:DD:EE:FF"
    QString interfaceName;
};

struct DriftChange {
    QString ip;
    QString hostname;
    QString changeType; // "added", "missing", "mac-changed", "hostname-changed"
    QString previousValue;
    QString currentValue;
};

struct AuditDriftSummary {
    QVector<DriftChange> addedHosts;
    QVector<DriftChange> missingHosts;
    QVector<DriftChange> changedHosts;

    bool isEmpty() const {
        return addedHosts.isEmpty() && missingHosts.isEmpty() && changedHosts.isEmpty();
    }
};

struct AuditFinding {
    QString severity; // "critical", "warning", "info"
    QString category; // e.g. "duplicate-ip", "tls", "cleartext", "smb", "rogue-dhcp", "sip-alg", "drift", "health"
    QString hostIp;   // Empty for LAN-wide findings
    QString title;
    QString detail;
};

// ============================================================================
// Wave 2 Audit — Infrastructure Deep Dive (DHCP, DNS/GW Health, CAM/VLAN/Route/CDP)
// ============================================================================

struct DhcpServerOffer {
    QString serverIp;
    QString serverMac;
    QString offeredIp;
    QString subnetMask;
    QString router;
    QStringList dnsServers;
    quint32 leaseTimeSec = 0;
};

struct DnsResolverHealth {
    QString serverIp;
    bool reachable = false;
    int latencyMs = -1;
};

struct InfrastructureHealth {
    QString gatewayIp;
    bool gatewayReachable = false;
    int gatewayLatencyMs = -1;
    QVector<DnsResolverHealth> dnsResolvers;
    bool dhcpProbeAvailable = false;
    QVector<DhcpServerOffer> dhcpServers;
};

struct SwitchCamEntry {
    QString switchIp;
    QString switchName;
    QString mac;
    QString portName;
    int vlanId = 0;
};

struct SwitchVlanInfo {
    QString switchIp;
    QString switchName;
    int vlanId = 0;
    QString name;
};

struct SnmpRouteEntry {
    QString routerIp;
    QString routerName;
    QString destination;
    QString netmask;
    QString nextHop;
    int metric = -1;
};

struct CdpNeighbor {
    QString hostIp;
    QString hostname;
    QString localPort;
    QString remoteDeviceId;
    QString remotePortId;
    QString remotePlatform;
};

struct Wave2InfrastructureAudit {
    InfrastructureHealth health;
    QVector<SwitchCamEntry> switchCam;
    QVector<SwitchVlanInfo> vlans;
    QVector<SnmpRouteEntry> routes;
    QVector<CdpNeighbor> cdpNeighbors;

    bool isEmpty() const {
        return health.gatewayIp.isEmpty() && health.dnsResolvers.isEmpty()
            && health.dhcpServers.isEmpty() && switchCam.isEmpty()
            && vlans.isEmpty() && routes.isEmpty() && cdpNeighbors.isEmpty();
    }
};

// Audit provenance metadata attached to Level 4 JSON and PDF/Print reports.
struct AuditProvenance {
    QString scanStartedAt;
    QString scanCompletedAt;
    qint64 scanDurationMs = 0;
    bool wave1Enabled = false;
    bool wave2Enabled = false;
    bool duplicateIpEnabled = true;
    bool loopbackEnabled = false;
    bool snmpEnabled = false;
    QString snmpVersionLabel; // "none", "v2c", "v3" (never stores secrets)
    QString portsSpec;
};

// ============================================================================
// Pure Wire Codecs, Parsers & Evaluators (Unit-Testable Offline)
// ============================================================================

// Wave 1: Native TLS certificate probe using Qt Network OpenSSL backend.
bool probeTlsCertificate(const QString &hostIp,
                         quint16 port,
                         TlsCertInfo *out,
                         int timeoutMs = 1500);

// Wave 1: Banner grabs (SSH / FTP / SMTP / Telnet) over non-blocking TCP.
QString probeTextBanner(quint32 ipv4HostOrder,
                        quint16 port,
                        int timeoutMs = 600,
                        const std::atomic<bool> *cancel = nullptr);

// Wave 1: Pure SMB2 Negotiate request builder and response parser.
QByteArray buildSmb2NegotiateRequest();
bool parseSmb2NegotiateResponse(const QByteArray &response, SmbAuditInfo *out);
bool probeSmbAudit(quint32 ipv4HostOrder,
                   SmbAuditInfo *out,
                   int timeoutMs = 600,
                   const std::atomic<bool> *cancel = nullptr);

// Wave 1: Native UDP DNS (53) and SNTP/NTP (123) probes + parsers.
QByteArray buildNtpClientRequest();
bool parseNtpResponse(const QByteArray &response, int *stratumOut = nullptr);
bool probeUdpDnsService(quint32 ipv4HostOrder, int *latencyMsOut = nullptr, int timeoutMs = 500);
bool probeUdpNtpService(quint32 ipv4HostOrder, int *stratumOut = nullptr, int timeoutMs = 500);

// Wave 1: Native Linux Netlink RTM_GETNEIGH IPv6 neighbor reader + parser.
QVector<Ipv6Neighbor> parseIpv6NeighborLines(const QString &text);
QVector<Ipv6Neighbor> readSystemIpv6Neighbors();

// Wave 1: Compute baseline drift against HistoryStore known hosts.
// When scannedTargetIps is non-empty, only baseline hosts within that set can be flagged missing.
AuditDriftSummary computeAuditDrift(const QVector<KnownHost> &baseline,
                                    const QVector<HostRecord> &currentHosts,
                                    const QSet<QString> &scannedTargetIps = {});

// Wave 2: Pure RFC 2131 DHCPDISCOVER builder & DHCPOFFER parser + broadcast probe.
QByteArray buildDhcpDiscoverPacket(quint32 xid, const QByteArray &clientMac6);
bool parseDhcpOfferPacket(const QByteArray &packet, quint32 expectedXid, DhcpServerOffer *out);
QVector<DhcpServerOffer> probeDhcpServers(int listenTimeoutMs = 1200,
                                          bool *probeAvailableOut = nullptr,
                                          const std::atomic<bool> *cancel = nullptr);

// Wave 2: Gateway & DNS resolver health check.
InfrastructureHealth probeInfrastructureHealth(const LanContextInfo &lanContext,
                                               bool runDhcpProbe = true,
                                               const std::atomic<bool> *cancel = nullptr);

// Wave 2: SNMP Switch CAM (BRIDGE-MIB / Q-BRIDGE-MIB), VLANs, Routes, CDP parsers & walkers.
QVector<SwitchCamEntry> parseSnmpBridgeCamMibs(const QString &switchIp,
                                               const QString &switchName,
                                               const QVector<SnmpVarBind> &fdbAddrBinds,
                                               const QVector<SnmpVarBind> &fdbPortBinds,
                                               const QVector<SnmpVarBind> &basePortIfIdxBinds,
                                               const QVector<SnmpVarBind> &ifDescrBinds,
                                               const QVector<SnmpVarBind> &qBridgeFdbBinds = {});

QVector<SwitchVlanInfo> parseSnmpVlanMibs(const QString &switchIp,
                                          const QString &switchName,
                                          const QVector<SnmpVarBind> &vlanNameBinds);

QVector<SnmpRouteEntry> parseSnmpRouteMibs(const QString &routerIp,
                                           const QString &routerName,
                                           const QVector<SnmpVarBind> &destBinds,
                                           const QVector<SnmpVarBind> &maskBinds,
                                           const QVector<SnmpVarBind> &nextHopBinds,
                                           const QVector<SnmpVarBind> &metricBinds);

QVector<CdpNeighbor> parseSnmpCdpMibs(const QString &hostIp,
                                      const QString &hostname,
                                      const QVector<SnmpVarBind> &deviceIdBinds,
                                      const QVector<SnmpVarBind> &portIdBinds,
                                      const QVector<SnmpVarBind> &platformBinds,
                                      const QVector<SnmpVarBind> &ifDescrBinds);

void queryHostWave2Snmp(quint32 targetIpv4,
                        const QString &hostname,
                        const SnmpCredentials &creds,
                        Wave2InfrastructureAudit *out,
                        const std::atomic<bool> *cancel = nullptr);

// Executive Risk Findings Engine (Wave 1 + Wave 2 + Duplicate IP + SIP ALG).
QVector<AuditFinding> evaluateAuditFindings(const QVector<HostRecord> &hosts,
                                            const AuditDriftSummary &drift,
                                            const Wave2InfrastructureAudit &wave2,
                                            const QString &sipAlgStatus);

} // namespace sweep

Q_DECLARE_METATYPE(sweep::TlsCertInfo)
Q_DECLARE_METATYPE(sweep::SmbAuditInfo)
Q_DECLARE_METATYPE(sweep::Ipv6Neighbor)
Q_DECLARE_METATYPE(sweep::AuditFinding)
Q_DECLARE_METATYPE(sweep::DhcpServerOffer)
Q_DECLARE_METATYPE(sweep::SwitchCamEntry)
Q_DECLARE_METATYPE(sweep::SwitchVlanInfo)
Q_DECLARE_METATYPE(sweep::SnmpRouteEntry)
Q_DECLARE_METATYPE(sweep::CdpNeighbor)
