#include "report.h"

#include <QDateTime>
#include <QJsonArray>
#include <QStringList>

namespace omalanscan {

namespace {

QJsonObject hostToReportJson(const HostRecord &host, ExportLevel level) {
    QJsonObject obj;
    obj.insert(QStringLiteral("ip"), host.ip);
    obj.insert(QStringLiteral("status"), host.online ? QStringLiteral("online") : QStringLiteral("offline"));
    obj.insert(QStringLiteral("online"), host.online);
    obj.insert(QStringLiteral("hostname"), host.hostname);
    obj.insert(QStringLiteral("mac"), host.mac);
    obj.insert(QStringLiteral("vendor"), host.vendor);
    obj.insert(QStringLiteral("latencyMs"), host.latencyMs);

    if (level == ExportLevel::Summary) {
        return obj;
    }

    obj.insert(QStringLiteral("workgroup"), host.workgroup);
    obj.insert(QStringLiteral("favorite"), host.favorite);
    obj.insert(QStringLiteral("newlyDiscovered"), host.newlyDiscovered);

    QJsonArray services;
    for (const ServiceInfo &svc : host.services) {
        QJsonObject s;
        s.insert(QStringLiteral("name"), svc.name);
        s.insert(QStringLiteral("port"), svc.port);
        s.insert(QStringLiteral("detail"), svc.detail);
        services.append(s);
    }
    obj.insert(QStringLiteral("services"), services);

    if (level == ExportLevel::Standard) {
        return obj;
    }

    obj.insert(QStringLiteral("duplicateIp"), host.hasDuplicateIp);
    QJsonArray dupMacs;
    for (const MacVendorEntry &m : host.duplicateMacs) {
        QJsonObject mo;
        mo.insert(QStringLiteral("mac"), m.mac);
        mo.insert(QStringLiteral("vendor"), m.vendor);
        mo.insert(QStringLiteral("source"), m.source);
        dupMacs.append(mo);
    }
    obj.insert(QStringLiteral("duplicateMacs"), dupMacs);
    if (host.hasDuplicateIp) {
        obj.insert(QStringLiteral("duplicateTimestamp"), host.duplicateTimestamp);
        obj.insert(QStringLiteral("duplicateMethod"), host.duplicateMethod);
    }

    QJsonArray loArr;
    for (const LoopbackInterface &lo : host.loopbacks) {
        QJsonObject loObj;
        loObj.insert(QStringLiteral("ifIndex"), lo.ifIndex);
        loObj.insert(QStringLiteral("name"), lo.name);
        loObj.insert(QStringLiteral("status"), lo.status);
        loObj.insert(QStringLiteral("source"), lo.source);
        QJsonArray addrArr;
        for (const LoopbackAddress &a : lo.addresses) {
            QJsonObject ao;
            ao.insert(QStringLiteral("address"), a.address);
            ao.insert(QStringLiteral("netmask"), a.netmask);
            addrArr.append(ao);
        }
        loObj.insert(QStringLiteral("addresses"), addrArr);
        loArr.append(loObj);
    }
    obj.insert(QStringLiteral("loopbacks"), loArr);

    if (level == ExportLevel::Diagnostics) {
        return obj;
    }

    if (!host.systemInfo.isEmpty()) {
        QJsonObject hw;
        hw.insert(QStringLiteral("sysDescr"), host.systemInfo.sysDescr);
        hw.insert(QStringLiteral("sysObjectId"), host.systemInfo.sysObjectId);
        hw.insert(QStringLiteral("sysName"), host.systemInfo.sysName);
        hw.insert(QStringLiteral("sysLocation"), host.systemInfo.sysLocation);
        hw.insert(QStringLiteral("sysContact"), host.systemInfo.sysContact);
        hw.insert(QStringLiteral("uptimeTicks"), host.systemInfo.uptimeTicks);
        hw.insert(QStringLiteral("uptimeFormatted"), host.systemInfo.uptimeFormatted);
        hw.insert(QStringLiteral("model"), host.systemInfo.model);
        hw.insert(QStringLiteral("serialNumber"), host.systemInfo.serialNumber);
        obj.insert(QStringLiteral("hardware"), hw);
    }

    if (!host.interfaces.isEmpty()) {
        QJsonArray ifArr;
        for (const NetworkInterfaceSummary &iface : host.interfaces) {
            QJsonObject io;
            io.insert(QStringLiteral("ifIndex"), iface.ifIndex);
            io.insert(QStringLiteral("name"), iface.name);
            io.insert(QStringLiteral("ifType"), iface.ifType);
            io.insert(QStringLiteral("status"), iface.operStatus);
            io.insert(QStringLiteral("speedMbps"), iface.speedMbps);
            io.insert(QStringLiteral("mac"), iface.mac);
            ifArr.append(io);
        }
        obj.insert(QStringLiteral("interfaces"), ifArr);
    }

    if (!host.lldpNeighbors.isEmpty()) {
        QJsonArray lldpArr;
        for (const LldpNeighbor &n : host.lldpNeighbors) {
            QJsonObject no;
            no.insert(QStringLiteral("localPort"), n.localPort);
            no.insert(QStringLiteral("remoteSysName"), n.remoteSysName);
            no.insert(QStringLiteral("remotePortId"), n.remotePortId);
            no.insert(QStringLiteral("remotePortDesc"), n.remotePortDesc);
            no.insert(QStringLiteral("remoteChassisId"), n.remoteChassisId);
            no.insert(QStringLiteral("remoteSysDesc"), n.remoteSysDesc);
            lldpArr.append(no);
        }
        obj.insert(QStringLiteral("lldpNeighbors"), lldpArr);
    }

    return obj;
}

QJsonObject lanContextToJson(const LanContextInfo &ctx) {
    QJsonObject obj;
    obj.insert(QStringLiteral("scannerHostname"), ctx.scannerHostname);
    obj.insert(QStringLiteral("scannerOs"), ctx.scannerOs);
    obj.insert(QStringLiteral("defaultGateway"), ctx.defaultGateway);
    obj.insert(QStringLiteral("defaultInterface"), ctx.defaultInterface);
    obj.insert(QStringLiteral("arpCacheCount"), ctx.arpCacheCount);

    QJsonArray dnsArr;
    for (const QString &ns : ctx.dnsServers) {
        dnsArr.append(ns);
    }
    obj.insert(QStringLiteral("dnsServers"), dnsArr);

    QJsonArray ifaceArr;
    for (const LocalInterfaceDetail &iface : ctx.localInterfaces) {
        QJsonObject io;
        io.insert(QStringLiteral("name"), iface.name);
        io.insert(QStringLiteral("mac"), iface.mac);
        io.insert(QStringLiteral("ipv4"), iface.ipv4);
        io.insert(QStringLiteral("netmask"), iface.netmask);
        io.insert(QStringLiteral("cidr"), iface.cidr);
        io.insert(QStringLiteral("mtu"), iface.mtu);
        io.insert(QStringLiteral("isUp"), iface.isUp);
        io.insert(QStringLiteral("isLoopback"), iface.isLoopback);
        QJsonArray v6Arr;
        for (const QString &v6 : iface.ipv6Addresses) {
            v6Arr.append(v6);
        }
        io.insert(QStringLiteral("ipv6Addresses"), v6Arr);
        ifaceArr.append(io);
    }
    obj.insert(QStringLiteral("localInterfaces"), ifaceArr);
    return obj;
}

} // namespace

ExportLevel parseExportLevel(const QString &name, bool *ok) {
    const QString key = name.trimmed().toLower();
    if (ok) {
        *ok = true;
    }
    if (key == QLatin1String("summary") || key == QLatin1String("1")) {
        return ExportLevel::Summary;
    }
    if (key == QLatin1String("standard") || key == QLatin1String("2")) {
        return ExportLevel::Standard;
    }
    if (key == QLatin1String("diagnostics") || key == QLatin1String("3")) {
        return ExportLevel::Diagnostics;
    }
    if (key.isEmpty() || key == QLatin1String("full") || key == QLatin1String("audit") || key == QLatin1String("4")) {
        return ExportLevel::Full;
    }
    if (ok) {
        *ok = false;
    }
    return ExportLevel::Full;
}

QString escapeCsvField(const QString &value) {
    if (!value.contains(',') && !value.contains('"') && !value.contains('\n') && !value.contains('\r')) {
        return value;
    }
    QString escaped = value;
    escaped.replace(QStringLiteral("\""), QStringLiteral("\"\""));
    return QStringLiteral("\"%1\"").arg(escaped);
}

QByteArray buildComprehensiveCsv(const QVector<HostRecord> &hosts, ExportLevel level) {
    QByteArray out;
    switch (level) {
    case ExportLevel::Summary:
        out = "IP,Status,Hostname,MAC,Vendor,LatencyMs\n";
        break;
    case ExportLevel::Standard:
        out = "IP,Status,Hostname,MAC,Vendor,Workgroup,LatencyMs,New,Favorite,Services,ServiceDetails\n";
        break;
    case ExportLevel::Diagnostics:
        out = "IP,Status,Hostname,MAC,Vendor,Workgroup,LatencyMs,New,Favorite,"
              "Services,ServiceDetails,DuplicateIP,DuplicateMethod,DuplicateTimestamp,Loopbacks\n";
        break;
    case ExportLevel::Full:
        out = "IP,Status,Hostname,MAC,Vendor,Workgroup,LatencyMs,New,Favorite,"
              "Services,ServiceDetails,DuplicateIP,DuplicateMethod,DuplicateTimestamp,"
              "Loopbacks,HardwareOS,ModelSerial,Uptime,Interfaces,LldpNeighbors,Location\n";
        break;
    }

    for (const HostRecord &host : hosts) {
        const QString latency = host.latencyMs >= 0 ? QString::number(host.latencyMs) : QString();
        const QString status = host.online ? QStringLiteral("Online") : QStringLiteral("Offline");

        QStringList cols;
        if (level == ExportLevel::Summary) {
            cols = {
                escapeCsvField(host.ip),
                escapeCsvField(status),
                escapeCsvField(host.hostname),
                escapeCsvField(host.mac),
                escapeCsvField(host.vendor),
                escapeCsvField(latency),
            };
        } else {
            cols = {
                escapeCsvField(host.ip),
                escapeCsvField(status),
                escapeCsvField(host.hostname),
                escapeCsvField(host.mac),
                escapeCsvField(host.vendor),
                escapeCsvField(host.workgroup),
                escapeCsvField(latency),
                escapeCsvField(host.newlyDiscovered ? QStringLiteral("Yes") : QStringLiteral("No")),
                escapeCsvField(host.favorite ? QStringLiteral("Yes") : QStringLiteral("No")),
                escapeCsvField(host.serviceSummary()),
                escapeCsvField(host.serviceDetailsSummary()),
            };
            if (level == ExportLevel::Diagnostics || level == ExportLevel::Full) {
                cols.append({
                    escapeCsvField(host.duplicateSummary()),
                    escapeCsvField(host.duplicateMethod),
                    escapeCsvField(host.duplicateTimestamp),
                    escapeCsvField(host.loopbackSummary()),
                });
            }
            if (level == ExportLevel::Full) {
                cols.append({
                    escapeCsvField(host.systemInfo.sysDescr),
                    escapeCsvField(host.modelSerialSummary()),
                    escapeCsvField(host.systemInfo.uptimeFormatted),
                    escapeCsvField(host.interfacesSummary()),
                    escapeCsvField(host.lldpSummary()),
                    escapeCsvField(host.systemInfo.sysLocation),
                });
            }
        }
        out.append(cols.join(',').toUtf8());
        out.append('\n');
    }
    return out;
}

QJsonObject buildUnifiedReportJson(const ReportContext &context,
                                   const QVector<HostRecord> &hosts,
                                   ExportLevel level) {
    QJsonArray hostsArr;
    QJsonArray duplicatesArr;
    QJsonArray loopbacksArr;
    QJsonArray lldpTopologyArr;

    int aliveCount = 0;
    int offlineCount = 0;
    int newCount = 0;
    int favoriteCount = 0;
    int inventoryHostCount = 0;

    for (const HostRecord &h : hosts) {
        hostsArr.append(hostToReportJson(h, level));
        if (h.online) {
            ++aliveCount;
            if (h.newlyDiscovered) {
                ++newCount;
            }
        } else {
            ++offlineCount;
        }
        if (h.favorite) {
            ++favoriteCount;
        }
        if (!h.systemInfo.isEmpty() || !h.interfaces.isEmpty() || !h.lldpNeighbors.isEmpty()) {
            ++inventoryHostCount;
        }

        if ((level == ExportLevel::Diagnostics || level == ExportLevel::Full) && h.hasDuplicateIp) {
            QJsonObject d;
            d.insert(QStringLiteral("ip"), h.ip);
            d.insert(QStringLiteral("timestamp"), h.duplicateTimestamp);
            d.insert(QStringLiteral("detectionMethod"), h.duplicateMethod);
            QJsonArray macsArr;
            for (const MacVendorEntry &m : h.duplicateMacs) {
                QJsonObject mo;
                mo.insert(QStringLiteral("mac"), m.mac);
                mo.insert(QStringLiteral("vendor"), m.vendor);
                mo.insert(QStringLiteral("source"), m.source);
                macsArr.append(mo);
            }
            d.insert(QStringLiteral("macs"), macsArr);
            duplicatesArr.append(d);
        }

        if ((level == ExportLevel::Diagnostics || level == ExportLevel::Full) && !h.loopbacks.isEmpty()) {
            QJsonObject l;
            l.insert(QStringLiteral("hostIp"), h.ip);
            l.insert(QStringLiteral("hostname"), h.hostname);
            QJsonArray ifArr;
            for (const LoopbackInterface &iface : h.loopbacks) {
                QJsonObject io;
                io.insert(QStringLiteral("ifIndex"), iface.ifIndex);
                io.insert(QStringLiteral("name"), iface.name);
                io.insert(QStringLiteral("status"), iface.status);
                io.insert(QStringLiteral("source"), iface.source);
                QJsonArray addrArr;
                for (const LoopbackAddress &a : iface.addresses) {
                    QJsonObject ao;
                    ao.insert(QStringLiteral("address"), a.address);
                    ao.insert(QStringLiteral("netmask"), a.netmask);
                    addrArr.append(ao);
                }
                io.insert(QStringLiteral("addresses"), addrArr);
                ifArr.append(io);
            }
            l.insert(QStringLiteral("interfaces"), ifArr);
            loopbacksArr.append(l);
        }

        if (level == ExportLevel::Full) {
            for (const LldpNeighbor &n : h.lldpNeighbors) {
                QJsonObject link;
                link.insert(QStringLiteral("hostIp"), h.ip);
                link.insert(QStringLiteral("hostname"), h.hostname);
                link.insert(QStringLiteral("localPort"), n.localPort);
                link.insert(QStringLiteral("remoteSysName"), n.remoteSysName);
                link.insert(QStringLiteral("remotePortId"), n.remotePortId);
                link.insert(QStringLiteral("remotePortDesc"), n.remotePortDesc);
                link.insert(QStringLiteral("remoteChassisId"), n.remoteChassisId);
                link.insert(QStringLiteral("remoteSysDesc"), n.remoteSysDesc);
                lldpTopologyArr.append(link);
            }
        }
    }

    QString levelName = QStringLiteral("full");
    if (level == ExportLevel::Summary) {
        levelName = QStringLiteral("summary");
    } else if (level == ExportLevel::Standard) {
        levelName = QStringLiteral("standard");
    } else if (level == ExportLevel::Diagnostics) {
        levelName = QStringLiteral("diagnostics");
    }

    QJsonObject root;
    root.insert(QStringLiteral("schemaVersion"), 2);
    root.insert(QStringLiteral("exportLevel"), levelName);
    root.insert(QStringLiteral("appVersion"), context.appVersion);
    root.insert(QStringLiteral("generatedAt"),
                context.generatedAt.isEmpty()
                    ? QDateTime::currentDateTimeUtc().toString(Qt::ISODate)
                    : context.generatedAt);
    root.insert(QStringLiteral("range"), context.range);
    root.insert(QStringLiteral("totalTargets"), context.totalTargets);
    root.insert(QStringLiteral("aliveCount"), aliveCount);
    root.insert(QStringLiteral("offlineCount"), offlineCount);
    if (level != ExportLevel::Summary) {
        root.insert(QStringLiteral("newCount"), newCount);
        root.insert(QStringLiteral("favoriteCount"), favoriteCount);
    }
    if (level == ExportLevel::Diagnostics || level == ExportLevel::Full) {
        root.insert(QStringLiteral("duplicateIpCount"), duplicatesArr.size());
        root.insert(QStringLiteral("loopbackHostCount"), loopbacksArr.size());
        root.insert(QStringLiteral("activeArpAvailable"), context.activeArpAvailable);
    }
    if (level == ExportLevel::Full) {
        root.insert(QStringLiteral("snmpInventoryHostCount"), inventoryHostCount);
        QJsonObject sipObj;
        sipObj.insert(QStringLiteral("reflectorHost"), context.sipReflectorHost);
        sipObj.insert(QStringLiteral("status"), context.sipAlgStatus);
        root.insert(QStringLiteral("sipAlg"), sipObj);
        root.insert(QStringLiteral("lanContext"), lanContextToJson(context.lanContext));
    }

    root.insert(QStringLiteral("hosts"), hostsArr);
    if (level == ExportLevel::Diagnostics || level == ExportLevel::Full) {
        root.insert(QStringLiteral("duplicateIps"), duplicatesArr);
        root.insert(QStringLiteral("loopbacks"), loopbacksArr);
    }
    if (level == ExportLevel::Full) {
        root.insert(QStringLiteral("lldpTopology"), lldpTopologyArr);
    }
    return root;
}

} // namespace omalanscan
