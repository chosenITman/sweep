#pragma once

#include "arp.h"
#include "oui.h"
#include "snmp.h"

#include <QByteArray>
#include <QHash>
#include <QMetaType>
#include <QString>
#include <QVector>
#include <QtGlobal>

#include <atomic>

namespace omalanscan {

// A single MAC address + resolved OUI vendor observed claiming an IPv4 address.
struct MacVendorEntry {
    QString mac;     // Normalized uppercase "AA:BB:CC:DD:EE:FF"
    QString vendor;  // OUI manufacturer name (may be empty if unknown)
    QString source;  // e.g. "passive-arp", "active-arp", "icmp-broadcast", "snmp-arp"
};

// A detected duplicate IPv4 conflict where two or more distinct MAC addresses
// claimed the same IPv4 address on the local subnet or switch ARP table.
struct DuplicateIpConflict {
    quint32 ipValue = 0; // Host byte order
    QString ip;
    QVector<MacVendorEntry> macs;
    QString timestamp;       // ISO-8601 UTC detection timestamp
    QString detectionMethod; // e.g. "passive-arp", "mac-flap", "active-arp", "snmp-arp"
};

// Parses all completed entries from /proc/net/arp without collapsing duplicate IPs,
// so multiple rows claiming the same IPv4 address are preserved for conflict checks.
QVector<ArpEntry> parseAllArpEntries(const QString &content);
QVector<ArpEntry> readAllSystemArpEntries(const QString &path = QStringLiteral("/proc/net/arp"));

// Pure 42-byte Ethernet II + ARP who-has (opcode 1) request builder and is-at
// (opcode 2) reply parser for offline unit tests and active AF_PACKET probing.
QByteArray buildArpRequestFrame(const QString &sourceMac,
                                quint32 sourceIpv4HostOrder,
                                quint32 targetIpv4HostOrder);
bool parseArpReplyFrame(const QByteArray &frame,
                        quint32 *senderIpv4HostOrderOut,
                        QString *senderMacOut);

// Extracts (IPv4, MAC) pairs from SNMP ipNetToMediaPhysAddress (1.3.6.1.2.1.4.22.1.2)
// or ipNetToPhysicalPhysAddress (1.3.6.1.2.1.4.35.1.4) walk varbinds.
QVector<ArpEntry> parseSnmpArpTable(const QVector<SnmpVarBind> &varBinds);

// Walks switch/router ARP tables via SNMP (v2c/v3) on targetIpv4.
QVector<ArpEntry> querySnmpArpTable(quint32 targetIpv4,
                                    const SnmpCredentials &creds,
                                    const std::atomic<bool> *cancel = nullptr);

// Accumulates IP -> MAC observations across passive ARP snapshots, MAC flapping
// checks, active ARP replies, ICMP broadcast triggers, and SNMP ARP tables.
class DuplicateIpDetector {
public:
    // Records a single IPv4 -> MAC observation from the given source.
    // Returns true if this IP now has >= 2 distinct MAC addresses (conflict).
    bool recordObservation(quint32 ipValue, const QString &rawMac, const QString &source);

    // Records a batch of ARP entries (e.g. from /proc/net/arp or SNMP walk).
    // Calling this multiple times across a scan automatically detects MAC flapping.
    void recordArpEntries(const QVector<ArpEntry> &entries, const QString &source);

    // Builds the sorted list of conflicts with resolved OUI vendors and UTC timestamps.
    QVector<DuplicateIpConflict> conflicts(const OuiDatabase &oui,
                                           const QString &timestampIso = {}) const;

    bool hasConflicts() const;
    void clear();

private:
    struct ObservedIp {
        QVector<QString> macOrder;
        QHash<QString, QString> macSources; // mac -> primary source
        int snapshotChanges = 0;
        QString lastMac;
    };

    QHash<quint32, ObservedIp> m_observed;
};

// Sends native Linux AF_PACKET ARP who-has probes for targets belonging to local
// IPv4 subnets and records every is-at reply into detector. Sets *rawSocketAvailable
// to false if the process lacks CAP_NET_RAW (degrades gracefully without error).
void probeActiveArp(const QVector<quint32> &targets,
                    int listenTimeoutMs,
                    DuplicateIpDetector *detector,
                    bool *rawSocketAvailable = nullptr,
                    const std::atomic<bool> *cancel = nullptr);

// Sends an optional subnet broadcast ICMP echo (SO_BROADCAST) to elicit responses
// and populate local ARP entries on the target subnet.
bool sendSubnetBroadcastPing(quint32 broadcastIpv4HostOrder,
                             int timeoutMs,
                             const std::atomic<bool> *cancel = nullptr);

} // namespace omalanscan

Q_DECLARE_METATYPE(omalanscan::MacVendorEntry)
Q_DECLARE_METATYPE(omalanscan::DuplicateIpConflict)
