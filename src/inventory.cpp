#include "inventory.h"

#include "arp.h"
#include "dupdetect.h"
#include "loopback.h"
#include "range.h"

#include <QFile>
#include <QHash>
#include <QHostInfo>
#include <QNetworkAddressEntry>
#include <QNetworkInterface>
#include <QRegularExpression>
#include <QSysInfo>

#include <algorithm>

namespace sweep {

namespace {

bool extractIntSuffix(const QString &oid, const QString &prefix, int *idxOut) {
    if (!oidHasPrefix(oid, prefix) || oid.size() <= prefix.size() + 1) {
        return false;
    }
    bool ok = false;
    const int idx = oid.mid(prefix.size() + 1).toInt(&ok);
    if (!ok) {
        return false;
    }
    if (idxOut) {
        *idxOut = idx;
    }
    return true;
}

// LLDP remote table index format: <timeMark>.<localPortNum>.<remIndex>
struct LldpRowKey {
    QString fullKey;
    int localPortNum = 0;
};

bool extractLldpRemoteKey(const QString &oid, const QString &prefix, LldpRowKey *keyOut) {
    if (!oidHasPrefix(oid, prefix) || oid.size() <= prefix.size() + 1) {
        return false;
    }
    const QString suffix = oid.mid(prefix.size() + 1);
    const QStringList parts = suffix.split('.', Qt::SkipEmptyParts);
    if (parts.size() < 3) {
        return false;
    }
    bool ok = false;
    const int localPort = parts.at(1).toInt(&ok);
    if (!ok) {
        return false;
    }
    if (keyOut) {
        keyOut->fullKey = suffix;
        keyOut->localPortNum = localPort;
    }
    return true;
}

QString formatSnmpIdBytes(const SnmpValue &val) {
    if (val.bytesValue.size() == 6) {
        bool allPrintable = true;
        for (const char ch : val.bytesValue) {
            const unsigned char u = static_cast<unsigned char>(ch);
            if (u < 0x20 || u > 0x7E) {
                allPrintable = false;
                break;
            }
        }
        if (!allPrintable) {
            const QString mac = val.asMacAddress();
            if (!mac.isEmpty()) {
                return mac;
            }
        }
    }
    return val.asString();
}

} // namespace

QString formatTimeticks(qint64 ticks) {
    if (ticks < 0) {
        return {};
    }
    const qint64 totalSeconds = ticks / 100;
    const qint64 days = totalSeconds / 86400;
    const qint64 hours = (totalSeconds % 86400) / 3600;
    const qint64 minutes = (totalSeconds % 3600) / 60;
    const qint64 seconds = totalSeconds % 60;

    if (days > 0) {
        return QStringLiteral("%1d %2h %3m").arg(days).arg(hours).arg(minutes);
    }
    if (hours > 0) {
        return QStringLiteral("%1h %2m").arg(hours).arg(minutes);
    }
    if (minutes > 0) {
        return QStringLiteral("%1m %2s").arg(minutes).arg(seconds);
    }
    return QStringLiteral("%1s").arg(seconds);
}

SnmpSystemInfo parseSnmpSystemMib(const QVector<SnmpVarBind> &systemBinds,
                                  const QVector<SnmpVarBind> &modelBinds,
                                  const QVector<SnmpVarBind> &serialBinds) {
    SnmpSystemInfo info;
    for (const SnmpVarBind &vb : systemBinds) {
        if (vb.oid == QLatin1String("1.3.6.1.2.1.1.1.0")) {
            info.sysDescr = vb.value.asString().simplified();
        } else if (vb.oid == QLatin1String("1.3.6.1.2.1.1.2.0")) {
            info.sysObjectId = vb.value.asString();
        } else if (vb.oid == QLatin1String("1.3.6.1.2.1.1.3.0")) {
            info.uptimeTicks = vb.value.intValue;
            info.uptimeFormatted = formatTimeticks(vb.value.intValue);
        } else if (vb.oid == QLatin1String("1.3.6.1.2.1.1.4.0")) {
            info.sysContact = vb.value.asString().simplified();
        } else if (vb.oid == QLatin1String("1.3.6.1.2.1.1.5.0")) {
            info.sysName = vb.value.asString().simplified();
        } else if (vb.oid == QLatin1String("1.3.6.1.2.1.1.6.0")) {
            info.sysLocation = vb.value.asString().simplified();
        }
    }

    for (const SnmpVarBind &vb : modelBinds) {
        const QString s = vb.value.asString().simplified();
        if (!s.isEmpty()) {
            info.model = s;
            break;
        }
    }
    for (const SnmpVarBind &vb : serialBinds) {
        const QString s = vb.value.asString().simplified();
        if (!s.isEmpty()) {
            info.serialNumber = s;
            break;
        }
    }
    return info;
}

QVector<NetworkInterfaceSummary> parseSnmpInterfacesMib(const QVector<SnmpVarBind> &ifDescrBinds,
                                                        const QVector<SnmpVarBind> &ifTypeBinds,
                                                        const QVector<SnmpVarBind> &ifSpeedBinds,
                                                        const QVector<SnmpVarBind> &ifHighSpeedBinds,
                                                        const QVector<SnmpVarBind> &ifPhysAddrBinds,
                                                        const QVector<SnmpVarBind> &ifOperStatusBinds) {
    static const QString kDescr = QStringLiteral("1.3.6.1.2.1.2.2.1.2");
    static const QString kType = QStringLiteral("1.3.6.1.2.1.2.2.1.3");
    static const QString kSpeed = QStringLiteral("1.3.6.1.2.1.2.2.1.5");
    static const QString kPhys = QStringLiteral("1.3.6.1.2.1.2.2.1.6");
    static const QString kOper = QStringLiteral("1.3.6.1.2.1.2.2.1.8");
    static const QString kHighSpeed = QStringLiteral("1.3.6.1.2.1.31.1.1.1.15");

    QHash<int, NetworkInterfaceSummary> byIdx;
    auto ensure = [&](int idx) -> NetworkInterfaceSummary & {
        if (!byIdx.contains(idx)) {
            NetworkInterfaceSummary s;
            s.ifIndex = idx;
            s.operStatus = QStringLiteral("unknown");
            byIdx.insert(idx, s);
        }
        return byIdx[idx];
    };

    for (const SnmpVarBind &vb : ifDescrBinds) {
        int idx = 0;
        if (extractIntSuffix(vb.oid, kDescr, &idx)) {
            ensure(idx).name = vb.value.asString().simplified();
        }
    }
    for (const SnmpVarBind &vb : ifTypeBinds) {
        int idx = 0;
        if (extractIntSuffix(vb.oid, kType, &idx)) {
            ensure(idx).ifType = static_cast<int>(vb.value.intValue);
        }
    }
    for (const SnmpVarBind &vb : ifSpeedBinds) {
        int idx = 0;
        if (extractIntSuffix(vb.oid, kSpeed, &idx) && vb.value.intValue > 0) {
            ensure(idx).speedMbps = vb.value.intValue / 1000000;
        }
    }
    for (const SnmpVarBind &vb : ifHighSpeedBinds) {
        int idx = 0;
        if (extractIntSuffix(vb.oid, kHighSpeed, &idx) && vb.value.intValue > 0) {
            ensure(idx).speedMbps = vb.value.intValue;
        }
    }
    for (const SnmpVarBind &vb : ifPhysAddrBinds) {
        int idx = 0;
        if (extractIntSuffix(vb.oid, kPhys, &idx)) {
            const QString mac = vb.value.asMacAddress();
            if (!mac.isEmpty()) {
                ensure(idx).mac = mac;
            }
        }
    }
    for (const SnmpVarBind &vb : ifOperStatusBinds) {
        int idx = 0;
        if (extractIntSuffix(vb.oid, kOper, &idx)) {
            ensure(idx).operStatus = ifOperStatusToString(static_cast<int>(vb.value.intValue));
        }
    }

    QVector<NetworkInterfaceSummary> out;
    out.reserve(byIdx.size());
    for (auto it = byIdx.constBegin(); it != byIdx.constEnd(); ++it) {
        out.append(it.value());
    }
    std::sort(out.begin(), out.end(), [](const NetworkInterfaceSummary &a, const NetworkInterfaceSummary &b) {
        return a.ifIndex < b.ifIndex;
    });
    return out;
}

QVector<LldpNeighbor> parseLldpMibs(const QVector<SnmpVarBind> &locPortDescBinds,
                                    const QVector<SnmpVarBind> &remChassisBinds,
                                    const QVector<SnmpVarBind> &remPortIdBinds,
                                    const QVector<SnmpVarBind> &remPortDescBinds,
                                    const QVector<SnmpVarBind> &remSysNameBinds,
                                    const QVector<SnmpVarBind> &remSysDescBinds) {
    static const QString kLocPortDesc = QStringLiteral("1.0.8802.1.1.2.1.3.7.1.4");
    static const QString kRemChassis = QStringLiteral("1.0.8802.1.1.2.1.4.1.1.5");
    static const QString kRemPortId = QStringLiteral("1.0.8802.1.1.2.1.4.1.1.7");
    static const QString kRemPortDesc = QStringLiteral("1.0.8802.1.1.2.1.4.1.1.8");
    static const QString kRemSysName = QStringLiteral("1.0.8802.1.1.2.1.4.1.1.9");
    static const QString kRemSysDesc = QStringLiteral("1.0.8802.1.1.2.1.4.1.1.10");

    QHash<int, QString> locPortNames;
    for (const SnmpVarBind &vb : locPortDescBinds) {
        int portNum = 0;
        if (extractIntSuffix(vb.oid, kLocPortDesc, &portNum)) {
            locPortNames.insert(portNum, vb.value.asString().simplified());
        }
    }

    QHash<QString, LldpNeighbor> rows;
    QStringList keyOrder;
    auto ensure = [&](const LldpRowKey &k) -> LldpNeighbor & {
        if (!rows.contains(k.fullKey)) {
            LldpNeighbor n;
            n.localPort = locPortNames.value(k.localPortNum, QStringLiteral("port%1").arg(k.localPortNum));
            rows.insert(k.fullKey, n);
            keyOrder.append(k.fullKey);
        }
        return rows[k.fullKey];
    };

    for (const SnmpVarBind &vb : remChassisBinds) {
        LldpRowKey k;
        if (extractLldpRemoteKey(vb.oid, kRemChassis, &k)) {
            ensure(k).remoteChassisId = formatSnmpIdBytes(vb.value);
        }
    }
    for (const SnmpVarBind &vb : remPortIdBinds) {
        LldpRowKey k;
        if (extractLldpRemoteKey(vb.oid, kRemPortId, &k)) {
            ensure(k).remotePortId = formatSnmpIdBytes(vb.value);
        }
    }
    for (const SnmpVarBind &vb : remPortDescBinds) {
        LldpRowKey k;
        if (extractLldpRemoteKey(vb.oid, kRemPortDesc, &k)) {
            ensure(k).remotePortDesc = vb.value.asString().simplified();
        }
    }
    for (const SnmpVarBind &vb : remSysNameBinds) {
        LldpRowKey k;
        if (extractLldpRemoteKey(vb.oid, kRemSysName, &k)) {
            ensure(k).remoteSysName = vb.value.asString().simplified();
        }
    }
    for (const SnmpVarBind &vb : remSysDescBinds) {
        LldpRowKey k;
        if (extractLldpRemoteKey(vb.oid, kRemSysDesc, &k)) {
            ensure(k).remoteSysDesc = vb.value.asString().simplified();
        }
    }

    QVector<LldpNeighbor> out;
    out.reserve(keyOrder.size());
    for (const QString &key : keyOrder) {
        out.append(rows.value(key));
    }
    return out;
}

HostInventoryResult queryHostSnmpInventory(quint32 targetIpv4,
                                           const SnmpCredentials &creds,
                                           const std::atomic<bool> *cancel) {
    HostInventoryResult res;
    if (!creds.isConfigured() || (cancel && cancel->load())) {
        return res;
    }

    // 1. Single multi-OID GetRequest for SNMPv2-MIB::system scalars (~2 ms).
    // If the host does not answer SNMP, bail immediately without walking MIBs.
    const QVector<QString> systemOids = {
        QStringLiteral("1.3.6.1.2.1.1.1.0"),
        QStringLiteral("1.3.6.1.2.1.1.2.0"),
        QStringLiteral("1.3.6.1.2.1.1.3.0"),
        QStringLiteral("1.3.6.1.2.1.1.4.0"),
        QStringLiteral("1.3.6.1.2.1.1.5.0"),
        QStringLiteral("1.3.6.1.2.1.1.6.0"),
    };
    const QVector<SnmpVarBind> sysBinds = snmpGet(targetIpv4, systemOids, creds, nullptr, cancel);
    if (sysBinds.isEmpty() || (cancel && cancel->load())) {
        return res;
    }

    // Optional ENTITY-MIB model & serial number (cap to a few rows for speed).
    SnmpCredentials shortWalk = creds;
    shortWalk.maxWalkRows = 16;
    const QVector<SnmpVarBind> modelBinds =
        snmpWalk(targetIpv4, QStringLiteral("1.3.6.1.2.1.47.1.1.1.1.13"), shortWalk, nullptr, cancel);
    const QVector<SnmpVarBind> serialBinds =
        snmpWalk(targetIpv4, QStringLiteral("1.3.6.1.2.1.47.1.1.1.1.11"), shortWalk, nullptr, cancel);
    res.systemInfo = parseSnmpSystemMib(sysBinds, modelBinds, serialBinds);

    if (cancel && cancel->load()) {
        return res;
    }

    // 2. IF-MIB interface inventory (name, type, speed, MAC, operStatus).
    const QVector<SnmpVarBind> ifDescr =
        snmpWalk(targetIpv4, QStringLiteral("1.3.6.1.2.1.2.2.1.2"), creds, nullptr, cancel);
    if (!ifDescr.isEmpty() && (!cancel || !cancel->load())) {
        const QVector<SnmpVarBind> ifType =
            snmpWalk(targetIpv4, QStringLiteral("1.3.6.1.2.1.2.2.1.3"), creds, nullptr, cancel);
        const QVector<SnmpVarBind> ifSpeed =
            snmpWalk(targetIpv4, QStringLiteral("1.3.6.1.2.1.2.2.1.5"), creds, nullptr, cancel);
        const QVector<SnmpVarBind> ifPhys =
            snmpWalk(targetIpv4, QStringLiteral("1.3.6.1.2.1.2.2.1.6"), creds, nullptr, cancel);
        const QVector<SnmpVarBind> ifOper =
            snmpWalk(targetIpv4, QStringLiteral("1.3.6.1.2.1.2.2.1.8"), creds, nullptr, cancel);
        const QVector<SnmpVarBind> ifHigh =
            snmpWalk(targetIpv4, QStringLiteral("1.3.6.1.2.1.31.1.1.1.15"), creds, nullptr, cancel);
        res.interfaces = parseSnmpInterfacesMib(ifDescr, ifType, ifSpeed, ifHigh, ifPhys, ifOper);
    }

    if (cancel && cancel->load()) {
        return res;
    }

    // 3. LLDP-MIB neighbor topology (switch/router port links).
    const QVector<SnmpVarBind> remSysName =
        snmpWalk(targetIpv4, QStringLiteral("1.0.8802.1.1.2.1.4.1.1.9"), creds, nullptr, cancel);
    if (!remSysName.isEmpty() && (!cancel || !cancel->load())) {
        const QVector<SnmpVarBind> locPortDesc =
            snmpWalk(targetIpv4, QStringLiteral("1.0.8802.1.1.2.1.3.7.1.4"), creds, nullptr, cancel);
        const QVector<SnmpVarBind> remChassis =
            snmpWalk(targetIpv4, QStringLiteral("1.0.8802.1.1.2.1.4.1.1.5"), creds, nullptr, cancel);
        const QVector<SnmpVarBind> remPortId =
            snmpWalk(targetIpv4, QStringLiteral("1.0.8802.1.1.2.1.4.1.1.7"), creds, nullptr, cancel);
        const QVector<SnmpVarBind> remPortDesc =
            snmpWalk(targetIpv4, QStringLiteral("1.0.8802.1.1.2.1.4.1.1.8"), creds, nullptr, cancel);
        const QVector<SnmpVarBind> remSysDesc =
            snmpWalk(targetIpv4, QStringLiteral("1.0.8802.1.1.2.1.4.1.1.10"), creds, nullptr, cancel);
        res.lldpNeighbors = parseLldpMibs(locPortDesc, remChassis, remPortId,
                                          remPortDesc, remSysName, remSysDesc);
    }

    return res;
}

bool parseDefaultGatewayFromRouteTable(const QString &routeContent,
                                       QString *gatewayIpOut,
                                       QString *interfaceNameOut) {
    static const QRegularExpression ws(QStringLiteral("\\s+"));
    const QStringList lines = routeContent.split('\n');
    for (const QString &rawLine : lines) {
        const QString line = rawLine.trimmed();
        if (line.isEmpty() || line.startsWith(QLatin1String("Iface"))) {
            continue;
        }
        const QStringList cols = line.split(ws, Qt::SkipEmptyParts);
        if (cols.size() < 4) {
            continue;
        }
        // Destination == 00000000 and RTF_GATEWAY (0x2) set.
        if (cols.at(1) != QLatin1String("00000000")) {
            continue;
        }
        bool flagsOk = false;
        const unsigned int flags = cols.at(3).toUInt(&flagsOk, 16);
        if (!flagsOk || (flags & 0x2U) == 0U) {
            continue;
        }
        bool gwOk = false;
        const quint32 gwLittleEndian = cols.at(2).toUInt(&gwOk, 16);
        if (!gwOk || gwLittleEndian == 0) {
            continue;
        }
        // /proc/net/route prints 32-bit IPv4 in host memory order (little-endian on x86_64).
        const quint32 b0 = gwLittleEndian & 0xFFU;
        const quint32 b1 = (gwLittleEndian >> 8) & 0xFFU;
        const quint32 b2 = (gwLittleEndian >> 16) & 0xFFU;
        const quint32 b3 = (gwLittleEndian >> 24) & 0xFFU;
        if (gatewayIpOut) {
            *gatewayIpOut = QStringLiteral("%1.%2.%3.%4").arg(b0).arg(b1).arg(b2).arg(b3);
        }
        if (interfaceNameOut) {
            *interfaceNameOut = cols.at(0);
        }
        return true;
    }
    return false;
}

QStringList parseResolvConfNameservers(const QString &resolvContent) {
    static const QRegularExpression ws(QStringLiteral("\\s+"));
    QStringList servers;
    const QStringList lines = resolvContent.split('\n');
    for (const QString &rawLine : lines) {
        const QString line = rawLine.trimmed();
        if (line.isEmpty() || line.startsWith('#') || line.startsWith(';')) {
            continue;
        }
        const QStringList cols = line.split(ws, Qt::SkipEmptyParts);
        if (cols.size() >= 2 && cols.at(0) == QLatin1String("nameserver")) {
            const QString ns = cols.at(1).trimmed();
            if (!ns.isEmpty() && !servers.contains(ns)) {
                servers.append(ns);
            }
        }
    }
    return servers;
}

LanContextInfo collectLanContext(const QString &arpTablePath,
                                 const QString &routePath,
                                 const QString &resolvPath,
                                 bool includeTailscaleInterface) {
    LanContextInfo ctx;
    ctx.scannerHostname = QHostInfo::localHostName();
    ctx.scannerOs = QStringLiteral("%1 (%2 %3)")
                        .arg(QSysInfo::prettyProductName(),
                             QSysInfo::kernelType(),
                             QSysInfo::kernelVersion());

    QFile routeFile(routePath);
    if (routeFile.open(QIODevice::ReadOnly | QIODevice::Text)) {
        parseDefaultGatewayFromRouteTable(QString::fromUtf8(routeFile.readAll()),
                                          &ctx.defaultGateway,
                                          &ctx.defaultInterface);
    }

    QFile resolvFile(resolvPath);
    if (resolvFile.open(QIODevice::ReadOnly | QIODevice::Text)) {
        ctx.dnsServers = parseResolvConfNameservers(QString::fromUtf8(resolvFile.readAll()));
    }

    ctx.arpCacheCount = readAllSystemArpEntries(arpTablePath).size();

    const auto ifaces = QNetworkInterface::allInterfaces();
    for (const QNetworkInterface &iface : ifaces) {
        const auto flags = iface.flags();
        if (!flags.testFlag(QNetworkInterface::IsUp)) {
            continue;
        }
        if (!includeTailscaleInterface
            && iface.name().startsWith(QLatin1String("tailscale"), Qt::CaseInsensitive)) {
            continue;
        }
        LocalInterfaceDetail detail;
        detail.name = iface.name();
        detail.mac = normalizeMac(iface.hardwareAddress());
        detail.mtu = iface.maximumTransmissionUnit();
        detail.isUp = flags.testFlag(QNetworkInterface::IsUp);
        detail.isLoopback = flags.testFlag(QNetworkInterface::IsLoopBack);

        for (const QNetworkAddressEntry &entry : iface.addressEntries()) {
            if (entry.ip().protocol() == QAbstractSocket::IPv4Protocol && detail.ipv4.isEmpty()) {
                detail.ipv4 = entry.ip().toString();
                detail.netmask = entry.netmask().toString();
                if (entry.prefixLength() >= 0) {
                    const quint32 ipVal = entry.ip().toIPv4Address();
                    const quint32 mask = entry.prefixLength() == 0
                        ? 0U
                        : (~0U << (32 - entry.prefixLength()));
                    detail.cidr = QStringLiteral("%1/%2")
                                      .arg(ipv4ToString(ipVal & mask))
                                      .arg(entry.prefixLength());
                }
            } else if (entry.ip().protocol() == QAbstractSocket::IPv6Protocol) {
                const QString addr = entry.ip().toString();
                if (!addr.isEmpty() && !detail.ipv6Addresses.contains(addr)) {
                    detail.ipv6Addresses.append(addr);
                }
            }
        }
        if (!detail.ipv4.isEmpty() || !detail.ipv6Addresses.isEmpty()) {
            ctx.localInterfaces.append(std::move(detail));
        }
    }

    return ctx;
}

} // namespace sweep
