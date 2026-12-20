#pragma once

#include "snmp.h"

#include <QMetaType>
#include <QString>
#include <QStringList>
#include <QVector>
#include <QtGlobal>

#include <atomic>

namespace sweep {

// Hardware, OS, uptime, and administrative identity from SNMPv2-MIB::system
// and optional ENTITY-MIB chassis fields.
struct SnmpSystemInfo {
    QString sysDescr;        // 1.3.6.1.2.1.1.1.0 (OS/kernel/firmware/hardware)
    QString sysObjectId;     // 1.3.6.1.2.1.1.2.0
    qint64 uptimeTicks = -1; // 1.3.6.1.2.1.1.3.0 (centiseconds, -1 if unavailable)
    QString uptimeFormatted; // Human-readable e.g. "14d 06h 22m"
    QString sysContact;      // 1.3.6.1.2.1.1.4.0
    QString sysName;         // 1.3.6.1.2.1.1.5.0
    QString sysLocation;     // 1.3.6.1.2.1.1.6.0
    QString model;           // ENTITY-MIB entPhysicalModelName (if present)
    QString serialNumber;    // ENTITY-MIB entPhysicalSerialNum (if present)

    bool isEmpty() const {
        return sysDescr.isEmpty() && sysObjectId.isEmpty() && uptimeTicks < 0
            && sysContact.isEmpty() && sysName.isEmpty() && sysLocation.isEmpty()
            && model.isEmpty() && serialNumber.isEmpty();
    }
};

// A single network interface discovered on a remote host/switch via IF-MIB.
struct NetworkInterfaceSummary {
    int ifIndex = 0;
    QString name;        // ifDescr
    int ifType = 0;      // IANA ifType (6=ethernetCsmacd, 24=softwareLoopback, etc.)
    QString operStatus;  // "up", "down", etc.
    qint64 speedMbps = 0; // Derived from ifHighSpeed (Mbps) or ifSpeed (bps)
    QString mac;         // Normalized uppercase MAC if present
};

// An IEEE 802.1AB LLDP neighbor link reported by a managed switch or router.
struct LldpNeighbor {
    QString localPort;       // lldpLocPortDesc or local port number
    QString remoteSysName;   // lldpRemSysName
    QString remotePortId;    // lldpRemPortId
    QString remotePortDesc;  // lldpRemPortDesc
    QString remoteChassisId; // lldpRemChassisId (normalized MAC when 6 bytes)
    QString remoteSysDesc;   // lldpRemSysDesc
};

// Complete per-host SNMP hardware, interface, and LLDP topology snapshot.
struct HostInventoryResult {
    SnmpSystemInfo systemInfo;
    QVector<NetworkInterfaceSummary> interfaces;
    QVector<LldpNeighbor> lldpNeighbors;

    bool isEmpty() const {
        return systemInfo.isEmpty() && interfaces.isEmpty() && lldpNeighbors.isEmpty();
    }
};

// Local interface details captured on the scanning host for LAN context reports.
struct LocalInterfaceDetail {
    QString name;
    QString mac;
    QString ipv4;
    QString netmask;
    QString cidr;
    QStringList ipv6Addresses;
    int mtu = 0;
    bool isUp = false;
    bool isLoopback = false;
};

// Scanner-side LAN context metadata included in unified JSON reports.
struct LanContextInfo {
    QString scannerHostname;
    QString scannerOs;
    QString defaultGateway;
    QString defaultInterface;
    QStringList dnsServers;
    QVector<LocalInterfaceDetail> localInterfaces;
    int arpCacheCount = 0;
};

// Formats SNMP TimeTicks (1/100th seconds) into readable uptime ("14d 06h 22m").
QString formatTimeticks(qint64 ticks);

// Pure SNMP MIB parsers (unit-testable offline without network access).
SnmpSystemInfo parseSnmpSystemMib(const QVector<SnmpVarBind> &systemBinds,
                                  const QVector<SnmpVarBind> &modelBinds = {},
                                  const QVector<SnmpVarBind> &serialBinds = {});

QVector<NetworkInterfaceSummary> parseSnmpInterfacesMib(const QVector<SnmpVarBind> &ifDescrBinds,
                                                        const QVector<SnmpVarBind> &ifTypeBinds,
                                                        const QVector<SnmpVarBind> &ifSpeedBinds,
                                                        const QVector<SnmpVarBind> &ifHighSpeedBinds,
                                                        const QVector<SnmpVarBind> &ifPhysAddrBinds,
                                                        const QVector<SnmpVarBind> &ifOperStatusBinds);

QVector<LldpNeighbor> parseLldpMibs(const QVector<SnmpVarBind> &locPortDescBinds,
                                    const QVector<SnmpVarBind> &remChassisBinds,
                                    const QVector<SnmpVarBind> &remPortIdBinds,
                                    const QVector<SnmpVarBind> &remPortDescBinds,
                                    const QVector<SnmpVarBind> &remSysNameBinds,
                                    const QVector<SnmpVarBind> &remSysDescBinds);

// Queries a host via SNMP (v2c/v3) for system/hardware info, IF-MIB interfaces,
// and IEEE 802.1AB LLDP neighbor topology.
HostInventoryResult queryHostSnmpInventory(quint32 targetIpv4,
                                           const SnmpCredentials &creds,
                                           const std::atomic<bool> *cancel = nullptr);

// Pure Linux /proc/net/route and /etc/resolv.conf parsers.
bool parseDefaultGatewayFromRouteTable(const QString &routeContent,
                                       QString *gatewayIpOut,
                                       QString *interfaceNameOut);
QStringList parseResolvConfNameservers(const QString &resolvContent);

// Captures scanner-side LAN environment (gateway, DNS, interfaces, OS, ARP count).
// Excludes Tailscale tunnel interfaces by default so client audit reports never leak personal 100.x IPs.
LanContextInfo collectLanContext(const QString &arpTablePath = QStringLiteral("/proc/net/arp"),
                                 const QString &routePath = QStringLiteral("/proc/net/route"),
                                 const QString &resolvPath = QStringLiteral("/etc/resolv.conf"),
                                 bool includeTailscaleInterface = false);

} // namespace sweep

Q_DECLARE_METATYPE(sweep::SnmpSystemInfo)
Q_DECLARE_METATYPE(sweep::NetworkInterfaceSummary)
Q_DECLARE_METATYPE(sweep::LldpNeighbor)
Q_DECLARE_METATYPE(sweep::HostInventoryResult)
