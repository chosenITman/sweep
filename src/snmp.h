#pragma once

#include <QByteArray>
#include <QString>
#include <QVector>
#include <QtGlobal>

#include <atomic>
#include <cstdint>

namespace omalanscan {

enum class SnmpVersion {
    None = 0,
    V2c = 2,
    V3 = 3,
};

// Optional SNMP credentials shared by Duplicate IP (switch ARP/CAM) and Loopback
// (IF-MIB + IP-ADDR-MIB) detection modules.
struct SnmpCredentials {
    SnmpVersion version = SnmpVersion::None;
    QString community;       // SNMPv2c community string (e.g. "public")
    QString username;        // SNMPv3 USM securityName
    QString authProtocol;    // "SHA", "SHA256", "MD5", or empty (noAuthNoPriv)
    QString authPassphrase;  // SNMPv3 USM auth passphrase
    quint16 port = 161;
    int timeoutMs = 800;
    int maxWalkRows = 512;

    bool isConfigured() const {
        if (version == SnmpVersion::V2c) {
            return !community.trimmed().isEmpty();
        }
        if (version == SnmpVersion::V3) {
            return !username.trimmed().isEmpty();
        }
        return false;
    }
};

// Decoded ASN.1 BER value carried inside an SNMP VarBind.
struct SnmpValue {
    quint8 tag = 0x05; // 0x02=Int, 0x04=OctetString, 0x05=Null, 0x06=OID, 0x40=IpAddress, 0x41/42/43=Counter/Gauge/Ticks, 0x80..0x82=Exception
    qint64 intValue = 0;
    QByteArray bytesValue;
    QString oidValue;

    bool isEndOfMib() const { return tag == 0x82 || tag == 0x80 || tag == 0x81; }
    QString asString() const;
    QString asIpAddress() const;
    QString asMacAddress() const;
};

struct SnmpVarBind {
    QString oid;
    SnmpValue value;
};

// Decoded SNMPv2c or SNMPv3 response envelope.
struct SnmpResponse {
    bool ok = false;
    int version = 0; // 1 = v2c, 3 = v3
    qint32 requestId = 0;
    int errorStatus = 0;
    int errorIndex = 0;
    quint8 pduTag = 0;
    // Populated for SNMPv3 Report / Response USM discovery.
    QByteArray engineId;
    qint32 engineBoots = 0;
    qint32 engineTime = 0;
    QVector<SnmpVarBind> varBinds;
};

// ASN.1 BER / OID encoding and decoding helpers (unit-testable offline).
QByteArray encodeBerLength(qsizetype length);
bool decodeBerLength(const QByteArray &data, qsizetype &pos, qsizetype &lengthOut);

QByteArray encodeSnmpOid(const QString &dottedOid);
bool decodeSnmpOid(const QByteArray &valueBytes, QString *dottedOut);
bool oidHasPrefix(const QString &oid, const QString &prefix);
int compareOids(const QString &lhs, const QString &rhs);

// RFC 3414 §2.6 password-to-key localization for SNMPv3 USM auth.
QByteArray localizeSnmpV3Key(const QString &passphrase,
                             const QByteArray &engineId,
                             const QString &authProtocol);

// Builds an SNMPv2c GetRequest (0xA0) or GetNextRequest (0xA1) packet.
QByteArray buildSnmpV2cRequest(quint8 pduTag,
                               qint32 requestId,
                               const QString &community,
                               const QVector<QString> &oids);

// Builds an SNMPv3 USM GetRequest (0xA0) or GetNextRequest (0xA1) packet.
// Pass empty engineId/username to construct an RFC 3414 discovery probe.
QByteArray buildSnmpV3Request(quint8 pduTag,
                              qint32 msgId,
                              qint32 requestId,
                              const QByteArray &engineId,
                              qint32 engineBoots,
                              qint32 engineTime,
                              const SnmpCredentials &creds,
                              const QVector<QString> &oids);

// Decodes an SNMPv2c or SNMPv3 response/report packet into SnmpResponse.
SnmpResponse parseSnmpResponse(const QByteArray &packet);

// Performs a single synchronous UDP SNMP GetRequest for one or more scalar OIDs
// (supports both SNMPv2c and SNMPv3 USM discovery/auth).
QVector<SnmpVarBind> snmpGet(quint32 targetIpv4,
                             const QVector<QString> &oids,
                             const SnmpCredentials &creds,
                             QString *errorOut = nullptr,
                             const std::atomic<bool> *cancel = nullptr);

// Performs a synchronous UDP SNMP walk under rootOid on targetIpv4 (host byte order).
// Supports both SNMPv2c and SNMPv3 (automatic USM engine discovery + optional auth).
QVector<SnmpVarBind> snmpWalk(quint32 targetIpv4,
                              const QString &rootOid,
                              const SnmpCredentials &creds,
                              QString *errorOut = nullptr,
                              const std::atomic<bool> *cancel = nullptr);

} // namespace omalanscan
