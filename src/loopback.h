#pragma once

#include "snmp.h"

#include <QMetaType>
#include <QString>
#include <QVector>
#include <QtGlobal>

#include <atomic>

namespace omalanscan {

// A single IP address + netmask/prefix bound to a loopback interface.
struct LoopbackAddress {
    QString address; // e.g. "127.0.0.1", "10.255.0.1", "::1"
    QString netmask; // e.g. "255.0.0.0", "255.255.255.255", "/128"
};

// A discovered loopback interface (ifType == 24 softwareLoopback, lo, lo0, Loopback0).
struct LoopbackInterface {
    int ifIndex = 0;
    QString name;   // ifDescr / interface name (e.g. "lo", "lo0", "Loopback0")
    QString status; // "up", "down", "testing", "unknown", "dormant", "notPresent", "lowerLayerDown"
    QVector<LoopbackAddress> addresses;
    QString source; // "snmp", "ssh", "wmi", "local"
};

// Aggregated loopback detection report for a single host.
struct HostLoopbackReport {
    quint32 ipValue = 0;
    QString hostIp;
    QString hostname;
    QVector<LoopbackInterface> interfaces;
};

// Maps RFC 2863 ifOperStatus integer codes (1..7) to readable labels.
QString ifOperStatusToString(int operStatus);

// Converts an IPv4 CIDR prefix length (0..32) to dotted netmask ("255.255.255.255").
QString prefixLengthToIpv4Mask(int prefixLen);

// Joins IF-MIB (1.3.6.1.2.1.2.2) and IP-ADDR-MIB (1.3.6.1.2.1.4.20) walk results,
// filtering to ifType == 24 (softwareLoopback) and binding IPv4 addresses/masks.
QVector<LoopbackInterface> parseSnmpLoopbackMibs(const QVector<SnmpVarBind> &ifDescrBinds,
                                                 const QVector<SnmpVarBind> &ifTypeBinds,
                                                 const QVector<SnmpVarBind> &ifOperStatusBinds,
                                                 const QVector<SnmpVarBind> &ipAddrBinds,
                                                 const QVector<SnmpVarBind> &ipIfIndexBinds,
                                                 const QVector<SnmpVarBind> &ipNetMaskBinds);

// Queries a host directly via SNMP (v2c or v3) for IF-MIB + IP-ADDR-MIB loopbacks.
QVector<LoopbackInterface> queryLoopbacksViaSnmp(quint32 targetIpv4,
                                                 const SnmpCredentials &creds,
                                                 const std::atomic<bool> *cancel = nullptr);

// Inspects the local machine's own loopback interfaces natively via QNetworkInterface
// when targetIpv4 matches a local interface address.
QVector<LoopbackInterface> queryLocalLoopbacks(quint32 targetIpv4);

// Parses `ip addr show` / `ifconfig` output (Linux lo, BSD lo0, Cisco Loopback0)
// and extracts loopback interfaces, status, and bound IPs/masks.
QVector<LoopbackInterface> parseLoopbackCommandOutput(const QString &output);

// Parses WMI Win32_NetworkAdapterConfiguration output (Description/IPAddress/IPSubnet)
// for Windows loopback adapters.
QVector<LoopbackInterface> parseWmiLoopbackOutput(const QString &output);

// Optional non-interactive SSH fallback (`ssh -o BatchMode=yes`) to query loopback
// interfaces on Linux/network hosts when SNMP is unavailable.
QVector<LoopbackInterface> queryLoopbacksViaSsh(const QString &hostIp,
                                                const QString &username,
                                                int timeoutMs = 2500,
                                                const std::atomic<bool> *cancel = nullptr);

// Top-level per-host loopback detector: tries SNMP (if configured), then local
// native inspection (if target is local host), then optional SSH fallback.
HostLoopbackReport detectHostLoopbacks(quint32 targetIpv4,
                                       const QString &hostname,
                                       const SnmpCredentials &snmpCreds,
                                       bool enableSshFallback = false,
                                       const QString &sshUsername = {},
                                       bool hasSshPort = false,
                                       const std::atomic<bool> *cancel = nullptr);

} // namespace omalanscan

Q_DECLARE_METATYPE(omalanscan::LoopbackAddress)
Q_DECLARE_METATYPE(omalanscan::LoopbackInterface)
Q_DECLARE_METATYPE(omalanscan::HostLoopbackReport)
