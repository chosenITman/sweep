#pragma once

#include "hostmodel.h"

#include <QByteArray>
#include <QHash>
#include <QString>
#include <QVector>
#include <QtGlobal>

#include <atomic>

namespace omalanscan {

// Hostname and service metadata resolved natively via RFC 6762 mDNS / DNS-SD (UDP 5353).
struct MdnsHostInfo {
    QString hostname;
    QVector<ServiceInfo> services;
};

// Accumulator across one or more mDNS response packets so PTR, SRV, and A
// records arriving in separate datagrams still correlate cleanly.
struct MdnsParseState {
    struct SrvRecord {
        QString serviceType;  // e.g. "_http._tcp.local"
        QString instanceName; // e.g. "TrueNAS"
        QString targetHost;   // e.g. "truenas.local"
        quint16 port = 0;
    };

    QHash<QString, quint32> hostToIp;       // lowercase hostname -> host-order IPv4
    QHash<quint32, QString> reverseNames;   // host-order IPv4 -> hostname
    QHash<QString, SrvRecord> srvByFullName; // lowercase instance FQDN -> SRV info

    QHash<quint32, MdnsHostInfo> finalize() const;
};

// Formats a host-order IPv4 address as its RFC 1035 reverse lookup name
// (e.g. 192.0.2.10 -> "10.2.0.192.in-addr.arpa").
QString reverseArpaName(quint32 ipv4HostOrder);

// Builds an RFC 6762 mDNS query packet for qname/qtype (default PTR=12).
// Sets the QU (unicast-response, 0x8001) class bit when unicastResponse is true.
QByteArray buildMdnsQuery(const QString &qname, quint16 qtype = 12, bool unicastResponse = true);

// Decodes an RFC 1035 DNS name with compression pointer support and loop guard.
bool decodeDnsName(const QByteArray &packet, qsizetype *offset, QString *outName);

// Parses A, PTR, and SRV records from a single mDNS response packet into state.
bool parseMdnsPacket(const QByteArray &packet, MdnsParseState *state);

// Convenience helper extracting the first PTR hostname from a reverse mDNS reply.
QString parseMdnsReverseResponse(const QByteArray &packet);

// Sends a direct unicast reverse PTR query to <ipv4HostOrder>:5353 with a
// bounded poll() timeout. Safe to call from worker threads.
QString queryMdnsReverseName(quint32 ipv4HostOrder, int timeoutMs = 250);

// Sends a single multicast DNS-SD sweep to 224.0.0.251:5353 (QU bit set) for
// common LAN services (_http, _https, _ssh, _smb, _rfb, _ftp, _ipp) and collects
// replies for timeoutMs. Safe to call off the GUI thread.
QHash<quint32, MdnsHostInfo> discoverMdnsHosts(int timeoutMs = 400,
                                               const std::atomic<bool> *cancel = nullptr);

} // namespace omalanscan
