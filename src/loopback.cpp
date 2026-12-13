#include "loopback.h"

#include "range.h"

#include <QHash>
#include <QNetworkAddressEntry>
#include <QNetworkInterface>
#include <QProcess>
#include <QRegularExpression>
#include <QSet>
#include <QStandardPaths>
#include <QStringList>

#include <algorithm>

namespace omalanscan {

namespace {

constexpr int kIfTypeSoftwareLoopback = 24;

bool extractTrailingIntIndex(const QString &oid, const QString &prefix, int *indexOut) {
    if (!oidHasPrefix(oid, prefix) || oid.size() <= prefix.size() + 1) {
        return false;
    }
    const QString suffix = oid.mid(prefix.size() + 1);
    bool ok = false;
    const int idx = suffix.toInt(&ok);
    if (!ok) {
        return false;
    }
    if (indexOut) {
        *indexOut = idx;
    }
    return true;
}

bool extractTrailingIpv4Key(const QString &oid, const QString &prefix, QString *ipKeyOut) {
    if (!oidHasPrefix(oid, prefix) || oid.size() <= prefix.size() + 1) {
        return false;
    }
    const QString suffix = oid.mid(prefix.size() + 1);
    quint32 ipVal = 0;
    if (!parseIpv4(suffix, &ipVal)) {
        return false;
    }
    if (ipKeyOut) {
        *ipKeyOut = ipv4ToString(ipVal);
    }
    return true;
}

bool isLoopbackInterfaceName(const QString &name) {
    const QString lower = name.trimmed().toLower();
    if (lower == QLatin1String("lo") || lower == QLatin1String("lo0")) {
        return true;
    }
    static const QRegularExpression loRe(QStringLiteral("^(lo\\d+|loopback\\d*)$"));
    return loRe.match(lower).hasMatch();
}

} // namespace

QString ifOperStatusToString(int operStatus) {
    switch (operStatus) {
    case 1:
        return QStringLiteral("up");
    case 2:
        return QStringLiteral("down");
    case 3:
        return QStringLiteral("testing");
    case 4:
        return QStringLiteral("unknown");
    case 5:
        return QStringLiteral("dormant");
    case 6:
        return QStringLiteral("notPresent");
    case 7:
        return QStringLiteral("lowerLayerDown");
    default:
        return QStringLiteral("unknown");
    }
}

QString prefixLengthToIpv4Mask(int prefixLen) {
    if (prefixLen < 0 || prefixLen > 32) {
        return {};
    }
    const quint32 mask = (prefixLen == 0) ? 0U : (~0U << (32 - prefixLen));
    return ipv4ToString(mask);
}

QVector<LoopbackInterface> parseSnmpLoopbackMibs(const QVector<SnmpVarBind> &ifDescrBinds,
                                                 const QVector<SnmpVarBind> &ifTypeBinds,
                                                 const QVector<SnmpVarBind> &ifOperStatusBinds,
                                                 const QVector<SnmpVarBind> &ipAddrBinds,
                                                 const QVector<SnmpVarBind> &ipIfIndexBinds,
                                                 const QVector<SnmpVarBind> &ipNetMaskBinds) {
    static const QString kIfDescrPrefix = QStringLiteral("1.3.6.1.2.1.2.2.1.2");
    static const QString kIfTypePrefix = QStringLiteral("1.3.6.1.2.1.2.2.1.3");
    static const QString kIfOperPrefix = QStringLiteral("1.3.6.1.2.1.2.2.1.8");
    static const QString kIpAddrPrefix = QStringLiteral("1.3.6.1.2.1.4.20.1.1");
    static const QString kIpIfIndexPrefix = QStringLiteral("1.3.6.1.2.1.4.20.1.2");
    static const QString kIpNetMaskPrefix = QStringLiteral("1.3.6.1.2.1.4.20.1.3");

    QSet<int> loopbackIndices;
    for (const SnmpVarBind &vb : ifTypeBinds) {
        int idx = 0;
        if (extractTrailingIntIndex(vb.oid, kIfTypePrefix, &idx)
            && vb.value.intValue == kIfTypeSoftwareLoopback) {
            loopbackIndices.insert(idx);
        }
    }
    if (loopbackIndices.isEmpty()) {
        return {};
    }

    QHash<int, LoopbackInterface> byIndex;
    for (const int idx : loopbackIndices) {
        LoopbackInterface iface;
        iface.ifIndex = idx;
        iface.name = QStringLiteral("lo%1").arg(idx);
        iface.status = QStringLiteral("unknown");
        iface.source = QStringLiteral("snmp");
        byIndex.insert(idx, iface);
    }

    for (const SnmpVarBind &vb : ifDescrBinds) {
        int idx = 0;
        if (extractTrailingIntIndex(vb.oid, kIfDescrPrefix, &idx) && byIndex.contains(idx)) {
            const QString descr = vb.value.asString();
            if (!descr.isEmpty()) {
                byIndex[idx].name = descr;
            }
        }
    }

    for (const SnmpVarBind &vb : ifOperStatusBinds) {
        int idx = 0;
        if (extractTrailingIntIndex(vb.oid, kIfOperPrefix, &idx) && byIndex.contains(idx)) {
            byIndex[idx].status = ifOperStatusToString(static_cast<int>(vb.value.intValue));
        }
    }

    // Build IP-ADDR-MIB lookup keyed by IPv4 address suffix.
    QHash<QString, int> ipToIfIndex;
    for (const SnmpVarBind &vb : ipIfIndexBinds) {
        QString ipKey;
        if (extractTrailingIpv4Key(vb.oid, kIpIfIndexPrefix, &ipKey)) {
            ipToIfIndex.insert(ipKey, static_cast<int>(vb.value.intValue));
        }
    }

    QHash<QString, QString> ipToMask;
    for (const SnmpVarBind &vb : ipNetMaskBinds) {
        QString ipKey;
        if (extractTrailingIpv4Key(vb.oid, kIpNetMaskPrefix, &ipKey)) {
            const QString mask = vb.value.asIpAddress();
            if (!mask.isEmpty()) {
                ipToMask.insert(ipKey, mask);
            }
        }
    }

    QSet<QString> allIpKeys;
    for (const SnmpVarBind &vb : ipAddrBinds) {
        QString ipKey;
        if (extractTrailingIpv4Key(vb.oid, kIpAddrPrefix, &ipKey)) {
            allIpKeys.insert(ipKey);
        } else {
            const QString valIp = vb.value.asIpAddress();
            if (!valIp.isEmpty()) {
                allIpKeys.insert(valIp);
            }
        }
    }
    for (auto it = ipToIfIndex.constBegin(); it != ipToIfIndex.constEnd(); ++it) {
        allIpKeys.insert(it.key());
    }

    QStringList sortedIps = allIpKeys.values();
    std::sort(sortedIps.begin(), sortedIps.end(), [](const QString &a, const QString &b) {
        quint32 va = 0, vbVal = 0;
        parseIpv4(a, &va);
        parseIpv4(b, &vbVal);
        return va < vbVal;
    });

    for (const QString &ipKey : sortedIps) {
        const auto idxIt = ipToIfIndex.constFind(ipKey);
        if (idxIt == ipToIfIndex.constEnd()) {
            continue;
        }
        const int ifIdx = idxIt.value();
        if (!byIndex.contains(ifIdx)) {
            continue;
        }
        LoopbackAddress addr;
        addr.address = ipKey;
        addr.netmask = ipToMask.value(ipKey);
        byIndex[ifIdx].addresses.append(std::move(addr));
    }

    QVector<LoopbackInterface> result;
    result.reserve(byIndex.size());
    for (auto it = byIndex.constBegin(); it != byIndex.constEnd(); ++it) {
        result.append(it.value());
    }
    std::sort(result.begin(), result.end(), [](const LoopbackInterface &a, const LoopbackInterface &b) {
        return a.ifIndex < b.ifIndex;
    });
    return result;
}

QVector<LoopbackInterface> queryLoopbacksViaSnmp(quint32 targetIpv4,
                                                 const SnmpCredentials &creds,
                                                 const std::atomic<bool> *cancel) {
    if (!creds.isConfigured() || (cancel && cancel->load())) {
        return {};
    }

    // Walk ifType first so hosts that don't speak SNMP bail out after a single timeout.
    const QVector<SnmpVarBind> ifTypeBinds =
        snmpWalk(targetIpv4, QStringLiteral("1.3.6.1.2.1.2.2.1.3"), creds, nullptr, cancel);
    if (ifTypeBinds.isEmpty() || (cancel && cancel->load())) {
        return {};
    }

    bool hasSoftwareLoopback = false;
    for (const SnmpVarBind &vb : ifTypeBinds) {
        if (vb.value.intValue == kIfTypeSoftwareLoopback) {
            hasSoftwareLoopback = true;
            break;
        }
    }
    if (!hasSoftwareLoopback) {
        return {};
    }

    const QVector<SnmpVarBind> ifDescrBinds =
        snmpWalk(targetIpv4, QStringLiteral("1.3.6.1.2.1.2.2.1.2"), creds, nullptr, cancel);
    const QVector<SnmpVarBind> ifOperBinds =
        snmpWalk(targetIpv4, QStringLiteral("1.3.6.1.2.1.2.2.1.8"), creds, nullptr, cancel);
    const QVector<SnmpVarBind> ipAddrBinds =
        snmpWalk(targetIpv4, QStringLiteral("1.3.6.1.2.1.4.20.1.1"), creds, nullptr, cancel);
    const QVector<SnmpVarBind> ipIfIdxBinds =
        snmpWalk(targetIpv4, QStringLiteral("1.3.6.1.2.1.4.20.1.2"), creds, nullptr, cancel);
    const QVector<SnmpVarBind> ipMaskBinds =
        snmpWalk(targetIpv4, QStringLiteral("1.3.6.1.2.1.4.20.1.3"), creds, nullptr, cancel);

    return parseSnmpLoopbackMibs(ifDescrBinds, ifTypeBinds, ifOperBinds,
                                 ipAddrBinds, ipIfIdxBinds, ipMaskBinds);
}

QVector<LoopbackInterface> queryLocalLoopbacks(quint32 targetIpv4) {
    bool isLocal = (targetIpv4 == 0x7F000001U); // 127.0.0.1
    const auto allIfaces = QNetworkInterface::allInterfaces();
    if (!isLocal) {
        for (const QNetworkInterface &iface : allIfaces) {
            for (const QNetworkAddressEntry &entry : iface.addressEntries()) {
                if (entry.ip().protocol() == QAbstractSocket::IPv4Protocol
                    && entry.ip().toIPv4Address() == targetIpv4) {
                    isLocal = true;
                    break;
                }
            }
            if (isLocal) {
                break;
            }
        }
    }
    if (!isLocal) {
        return {};
    }

    QVector<LoopbackInterface> result;
    for (const QNetworkInterface &iface : allIfaces) {
        if (!iface.flags().testFlag(QNetworkInterface::IsLoopBack)) {
            continue;
        }
        LoopbackInterface lo;
        lo.ifIndex = iface.index();
        lo.name = iface.name();
        lo.status = iface.flags().testFlag(QNetworkInterface::IsUp)
            ? QStringLiteral("up")
            : QStringLiteral("down");
        lo.source = QStringLiteral("local");

        for (const QNetworkAddressEntry &entry : iface.addressEntries()) {
            LoopbackAddress addr;
            addr.address = entry.ip().toString();
            if (entry.ip().protocol() == QAbstractSocket::IPv4Protocol) {
                addr.netmask = entry.netmask().toString();
            } else if (entry.prefixLength() >= 0) {
                addr.netmask = QStringLiteral("/%1").arg(entry.prefixLength());
            }
            lo.addresses.append(std::move(addr));
        }
        result.append(std::move(lo));
    }
    return result;
}

QVector<LoopbackInterface> parseLoopbackCommandOutput(const QString &output) {
    QVector<LoopbackInterface> result;
    if (output.trimmed().isEmpty()) {
        return result;
    }

    // Matches `ip addr show` header lines: "1: lo: <LOOPBACK,UP,LOWER_UP> ... state UNKNOWN"
    static const QRegularExpression ipHeaderRe(
        QStringLiteral("^(\\d+):\\s+([^:@\\s]+)(?:@[^:\\s]+)?:\\s+<([^>]*)>(.*)$"));
    // Matches `ifconfig` header lines: "lo0: flags=8049<UP,LOOPBACK,RUNNING> ..."
    static const QRegularExpression ifconfigHeaderRe(
        QStringLiteral("^([A-Za-z0-9_.-]+):\\s+flags=[^<]*<([^>]*)>"));
    // Matches `inet 127.0.0.1/8` or `inet 127.0.0.1 netmask 255.0.0.0` or `inet addr:127.0.0.1 Mask:255.0.0.0`
    static const QRegularExpression inetCidrRe(
        QStringLiteral("\\binet\\s+(\\d+\\.\\d+\\.\\d+\\.\\d+)/(\\d{1,2})\\b"));
    static const QRegularExpression inetMaskRe(
        QStringLiteral("\\binet\\s+(?:addr:)?(\\d+\\.\\d+\\.\\d+\\.\\d+)\\s+(?:netmask|Mask:)\\s*(\\d+\\.\\d+\\.\\d+\\.\\d+|0x[0-9a-fA-F]{8})"));
    static const QRegularExpression inet6CidrRe(
        QStringLiteral("\\binet6\\s+([0-9a-fA-F:]+)(?:/(\\d{1,3}))?"));
    static const QRegularExpression stateRe(
        QStringLiteral("\\bstate\\s+([A-Z]+)\\b"));

    int currentIdx = -1;
    bool currentIsLoopback = false;

    auto findOrCreate = [&](const QString &name, int ifIndex, const QString &status) -> int {
        for (int i = 0; i < result.size(); ++i) {
            if (result.at(i).name == name) {
                if (result.at(i).status == QLatin1String("unknown") && !status.isEmpty()) {
                    result[i].status = status;
                }
                return i;
            }
        }
        LoopbackInterface iface;
        iface.ifIndex = ifIndex;
        iface.name = name;
        iface.status = status.isEmpty() ? QStringLiteral("unknown") : status;
        iface.source = QStringLiteral("ssh");
        result.append(std::move(iface));
        return result.size() - 1;
    };

    const QStringList lines = output.split('\n');
    for (const QString &rawLine : lines) {
        const QString trimmed = rawLine.trimmed();
        if (trimmed.isEmpty()) {
            continue;
        }

        // Check `ip addr show` interface header.
        const auto ipMatch = ipHeaderRe.match(trimmed);
        if (ipMatch.hasMatch()) {
            const int ifIndex = ipMatch.captured(1).toInt();
            const QString name = ipMatch.captured(2);
            const QString flags = ipMatch.captured(3).toUpper();
            const QString rest = ipMatch.captured(4);
            currentIsLoopback = flags.contains(QLatin1String("LOOPBACK")) || isLoopbackInterfaceName(name);
            if (currentIsLoopback) {
                QString status = flags.contains(QLatin1String("UP"))
                    ? QStringLiteral("up")
                    : QStringLiteral("down");
                const auto st = stateRe.match(rest);
                if (st.hasMatch()) {
                    const QString stWord = st.captured(1).toLower();
                    if (stWord == QLatin1String("up") || stWord == QLatin1String("down")) {
                        status = stWord;
                    }
                }
                currentIdx = findOrCreate(name, ifIndex, status);
            } else {
                currentIdx = -1;
            }
            continue;
        }

        // Check `ifconfig` interface header.
        const auto ifcMatch = ifconfigHeaderRe.match(trimmed);
        if (ifcMatch.hasMatch()) {
            const QString name = ifcMatch.captured(1);
            const QString flags = ifcMatch.captured(2).toUpper();
            currentIsLoopback = flags.contains(QLatin1String("LOOPBACK")) || isLoopbackInterfaceName(name);
            if (currentIsLoopback) {
                const QString status = flags.contains(QLatin1String("UP"))
                    ? QStringLiteral("up")
                    : QStringLiteral("down");
                currentIdx = findOrCreate(name, 0, status);
            } else {
                currentIdx = -1;
            }
            continue;
        }

        if (!currentIsLoopback || currentIdx < 0) {
            continue;
        }

        const auto cidrMatch = inetCidrRe.match(trimmed);
        if (cidrMatch.hasMatch()) {
            LoopbackAddress addr;
            addr.address = cidrMatch.captured(1);
            addr.netmask = prefixLengthToIpv4Mask(cidrMatch.captured(2).toInt());
            result[currentIdx].addresses.append(std::move(addr));
            continue;
        }

        const auto maskMatch = inetMaskRe.match(trimmed);
        if (maskMatch.hasMatch()) {
            LoopbackAddress addr;
            addr.address = maskMatch.captured(1);
            const QString rawMask = maskMatch.captured(2);
            if (rawMask.startsWith(QLatin1String("0x"), Qt::CaseInsensitive)) {
                bool ok = false;
                const quint32 maskVal = rawMask.toUInt(&ok, 16);
                addr.netmask = ok ? ipv4ToString(maskVal) : rawMask;
            } else {
                addr.netmask = rawMask;
            }
            result[currentIdx].addresses.append(std::move(addr));
            continue;
        }

        const auto v6Match = inet6CidrRe.match(trimmed);
        if (v6Match.hasMatch()) {
            LoopbackAddress addr;
            addr.address = v6Match.captured(1);
            const QString pfx = v6Match.captured(2);
            addr.netmask = pfx.isEmpty() ? QString() : QStringLiteral("/%1").arg(pfx);
            result[currentIdx].addresses.append(std::move(addr));
        }
    }

    return result;
}

QVector<LoopbackInterface> parseWmiLoopbackOutput(const QString &output) {
    QVector<LoopbackInterface> result;
    if (output.trimmed().isEmpty()) {
        return result;
    }

    // Parse key=value stanza blocks (typical of `wmic nicconfig get ... /format:list`
    // or PowerShell `Get-CimInstance Win32_NetworkAdapterConfiguration`).
    QString description;
    QStringList ips;
    QStringList masks;
    bool ipEnabled = true;

    auto flushBlock = [&]() {
        const QString descLower = description.toLower();
        if (description.isEmpty() || !descLower.contains(QLatin1String("loopback"))) {
            description.clear();
            ips.clear();
            masks.clear();
            ipEnabled = true;
            return;
        }
        LoopbackInterface iface;
        iface.name = description.trimmed();
        iface.status = ipEnabled ? QStringLiteral("up") : QStringLiteral("down");
        iface.source = QStringLiteral("wmi");
        for (int i = 0; i < ips.size(); ++i) {
            LoopbackAddress addr;
            addr.address = ips.at(i).trimmed();
            addr.netmask = (i < masks.size()) ? masks.at(i).trimmed() : QString();
            if (!addr.address.isEmpty()) {
                iface.addresses.append(std::move(addr));
            }
        }
        result.append(std::move(iface));
        description.clear();
        ips.clear();
        masks.clear();
        ipEnabled = true;
    };

    auto parseBraceList = [](const QString &raw) {
        QString cleaned = raw.trimmed();
        cleaned.remove('{').remove('}').remove('"');
        return cleaned.split(',', Qt::SkipEmptyParts);
    };

    const QStringList lines = output.split('\n');
    for (const QString &rawLine : lines) {
        const QString line = rawLine.trimmed();
        if (line.isEmpty()) {
            flushBlock();
            continue;
        }
        int sep = line.indexOf('=');
        if (sep < 0) {
            sep = line.indexOf(':');
        }
        if (sep <= 0) {
            continue;
        }
        const QString key = line.left(sep).trimmed().toLower();
        const QString val = line.mid(sep + 1).trimmed();
        if (key == QLatin1String("description")) {
            if (!description.isEmpty()) {
                flushBlock();
            }
            description = val;
        } else if (key == QLatin1String("ipaddress")) {
            ips = parseBraceList(val);
        } else if (key == QLatin1String("ipsubnet")) {
            masks = parseBraceList(val);
        } else if (key == QLatin1String("ipenabled")) {
            ipEnabled = (val.compare(QLatin1String("true"), Qt::CaseInsensitive) == 0);
        }
    }
    flushBlock();
    return result;
}

QVector<LoopbackInterface> queryLoopbacksViaSsh(const QString &hostIp,
                                                const QString &username,
                                                int timeoutMs,
                                                const std::atomic<bool> *cancel) {
    if (hostIp.trimmed().isEmpty() || (cancel && cancel->load())) {
        return {};
    }
    const QString sshBin = QStandardPaths::findExecutable(QStringLiteral("ssh"));
    if (sshBin.isEmpty()) {
        return {};
    }

    const QString target = username.trimmed().isEmpty()
        ? hostIp.trimmed()
        : QStringLiteral("%1@%2").arg(username.trimmed(), hostIp.trimmed());
    const int connectSecs = std::max(1, (timeoutMs + 999) / 1000);

    QProcess proc;
    proc.start(sshBin, {
        QStringLiteral("-o"), QStringLiteral("BatchMode=yes"),
        QStringLiteral("-o"), QStringLiteral("StrictHostKeyChecking=no"),
        QStringLiteral("-o"), QStringLiteral("UserKnownHostsFile=/dev/null"),
        QStringLiteral("-o"), QStringLiteral("ConnectTimeout=%1").arg(connectSecs),
        target,
        QStringLiteral("ip addr show 2>/dev/null || ifconfig -a 2>/dev/null || ifconfig 2>/dev/null")
    });

    if (!proc.waitForStarted(1000)) {
        return {};
    }

    int remaining = std::max(500, timeoutMs);
    while (proc.state() != QProcess::NotRunning && remaining > 0) {
        if (cancel && cancel->load()) {
            proc.kill();
            proc.waitForFinished(200);
            return {};
        }
        if (proc.waitForFinished(100)) {
            break;
        }
        remaining -= 100;
    }

    if (proc.state() != QProcess::NotRunning) {
        proc.kill();
        proc.waitForFinished(200);
        return {};
    }
    if (proc.exitStatus() != QProcess::NormalExit || proc.exitCode() != 0) {
        return {};
    }

    return parseLoopbackCommandOutput(QString::fromUtf8(proc.readAllStandardOutput()));
}

HostLoopbackReport detectHostLoopbacks(quint32 targetIpv4,
                                       const QString &hostname,
                                       const SnmpCredentials &snmpCreds,
                                       bool enableSshFallback,
                                       const QString &sshUsername,
                                       bool hasSshPort,
                                       const std::atomic<bool> *cancel) {
    HostLoopbackReport report;
    report.ipValue = targetIpv4;
    report.hostIp = ipv4ToString(targetIpv4);
    report.hostname = hostname;

    if (cancel && cancel->load()) {
        return report;
    }

    // 1. Primary: SNMP v2c/v3 IF-MIB + IP-ADDR-MIB walk.
    if (snmpCreds.isConfigured()) {
        report.interfaces = queryLoopbacksViaSnmp(targetIpv4, snmpCreds, cancel);
        if (!report.interfaces.isEmpty()) {
            return report;
        }
    }

    // 2. Native local loopback inspection when scanning the host machine itself.
    if (!cancel || !cancel->load()) {
        report.interfaces = queryLocalLoopbacks(targetIpv4);
        if (!report.interfaces.isEmpty()) {
            return report;
        }
    }

    // 3. Optional SSH fallback (opt-in, non-interactive BatchMode=yes).
    if (enableSshFallback && hasSshPort && (!cancel || !cancel->load())) {
        report.interfaces = queryLoopbacksViaSsh(report.hostIp, sshUsername, 2500, cancel);
    }

    return report;
}

} // namespace omalanscan
