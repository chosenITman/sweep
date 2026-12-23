#include "report.h"

#include <QCryptographicHash>
#include <QDateTime>
#include <QJsonArray>
#include <QJsonDocument>
#include <QStringList>

namespace sweep {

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

    if (!host.tlsCerts.isEmpty()) {
        QJsonArray tlsArr;
        for (const TlsCertInfo &c : host.tlsCerts) {
            QJsonObject co;
            co.insert(QStringLiteral("port"), c.port);
            co.insert(QStringLiteral("subjectCn"), c.subjectCn);
            QJsonArray sans;
            for (const QString &s : c.sans) sans.append(s);
            co.insert(QStringLiteral("sans"), sans);
            co.insert(QStringLiteral("issuer"), c.issuer);
            co.insert(QStringLiteral("notBefore"), c.notBefore);
            co.insert(QStringLiteral("notAfter"), c.notAfter);
            co.insert(QStringLiteral("daysUntilExpiry"), c.daysUntilExpiry);
            co.insert(QStringLiteral("expired"), c.expired);
            co.insert(QStringLiteral("expiringSoon"), c.expiringSoon);
            co.insert(QStringLiteral("selfSigned"), c.selfSigned);
            co.insert(QStringLiteral("tlsProtocol"), c.tlsProtocol);
            co.insert(QStringLiteral("legacyTls"), c.legacyTls);
            tlsArr.append(co);
        }
        obj.insert(QStringLiteral("tlsCertificates"), tlsArr);
    }

    if (!host.smbInfo.dialect.isEmpty()) {
        QJsonObject smb;
        smb.insert(QStringLiteral("dialect"), host.smbInfo.dialect);
        smb.insert(QStringLiteral("signingEnabled"), host.smbInfo.signingEnabled);
        smb.insert(QStringLiteral("signingRequired"), host.smbInfo.signingRequired);
        obj.insert(QStringLiteral("smb"), smb);
    }

    if (!host.ipv6Addresses.isEmpty()) {
        QJsonArray v6Arr;
        for (const QString &a : host.ipv6Addresses) v6Arr.append(a);
        obj.insert(QStringLiteral("ipv6Addresses"), v6Arr);
    }

    if (!host.switchPortSummary.isEmpty()) {
        obj.insert(QStringLiteral("switchPort"), host.switchPortSummary);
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

QJsonArray driftListToJson(const QVector<DriftChange> &list) {
    QJsonArray arr;
    for (const DriftChange &d : list) {
        QJsonObject o;
        o.insert(QStringLiteral("ip"), d.ip);
        o.insert(QStringLiteral("hostname"), d.hostname);
        o.insert(QStringLiteral("changeType"), d.changeType);
        o.insert(QStringLiteral("previousValue"), d.previousValue);
        o.insert(QStringLiteral("currentValue"), d.currentValue);
        arr.append(o);
    }
    return arr;
}

QString htmlEsc(const QString &text) {
    return text.toHtmlEscaped();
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

QString formatSnmpVersionLabel(SnmpVersion version) {
    if (version == SnmpVersion::V2c) {
        return QStringLiteral("v2c");
    }
    if (version == SnmpVersion::V3) {
        return QStringLiteral("v3");
    }
    return QStringLiteral("none");
}

QString escapeCsvField(const QString &value) {
    QString safe = value;
    if (!safe.isEmpty()) {
        const QChar first = safe.at(0);
        const bool formulaTrigger = (first == '=' || first == '+' || first == '-'
                                     || first == '@' || first == '\t' || first == '\r');
        if (formulaTrigger) {
            bool isPlainNumber = false;
            safe.toDouble(&isPlainNumber);
            if (!isPlainNumber) {
                safe.prepend('\'');
            }
        }
    }
    if (!safe.contains(',') && !safe.contains('"') && !safe.contains('\n') && !safe.contains('\r')) {
        return safe;
    }
    safe.replace(QStringLiteral("\""), QStringLiteral("\"\""));
    return QStringLiteral("\"%1\"").arg(safe);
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
              "Loopbacks,HardwareOS,ModelSerial,Uptime,Interfaces,LldpNeighbors,Location,"
              "TlsCertificates,SmbAudit,Ipv6Addresses,SwitchPort\n";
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
                    escapeCsvField(host.tlsSummary()),
                    escapeCsvField(host.smbSummary()),
                    escapeCsvField(host.ipv6Summary()),
                    escapeCsvField(host.switchPortSummary),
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

    const QVector<AuditFinding> findings = context.findings.isEmpty()
        ? evaluateAuditFindings(hosts, context.drift, context.wave2, context.sipAlgStatus)
        : context.findings;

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
        root.insert(QStringLiteral("findingCount"), findings.size());

        QJsonObject prov;
        prov.insert(QStringLiteral("scanStartedAt"), context.provenance.scanStartedAt);
        prov.insert(QStringLiteral("scanCompletedAt"), context.provenance.scanCompletedAt);
        prov.insert(QStringLiteral("scanDurationMs"), context.provenance.scanDurationMs);
        prov.insert(QStringLiteral("wave1Audit"), context.provenance.wave1Enabled);
        prov.insert(QStringLiteral("wave2Audit"), context.provenance.wave2Enabled);
        prov.insert(QStringLiteral("duplicateIpEnabled"), context.provenance.duplicateIpEnabled);
        prov.insert(QStringLiteral("loopbackEnabled"), context.provenance.loopbackEnabled);
        prov.insert(QStringLiteral("snmpEnabled"), context.provenance.snmpEnabled);
        prov.insert(QStringLiteral("snmpVersion"), context.provenance.snmpVersionLabel);
        prov.insert(QStringLiteral("portsSpec"), context.provenance.portsSpec);
        root.insert(QStringLiteral("provenance"), prov);

        QJsonObject sipObj;
        sipObj.insert(QStringLiteral("reflectorHost"), context.sipReflectorHost);
        sipObj.insert(QStringLiteral("status"), context.sipAlgStatus);
        root.insert(QStringLiteral("sipAlg"), sipObj);
        root.insert(QStringLiteral("lanContext"), lanContextToJson(context.lanContext));

        QJsonArray findingsArr;
        for (const AuditFinding &f : findings) {
            QJsonObject fo;
            fo.insert(QStringLiteral("severity"), f.severity);
            fo.insert(QStringLiteral("category"), f.category);
            fo.insert(QStringLiteral("hostIp"), f.hostIp);
            fo.insert(QStringLiteral("title"), f.title);
            fo.insert(QStringLiteral("detail"), f.detail);
            findingsArr.append(fo);
        }
        root.insert(QStringLiteral("findings"), findingsArr);

        QJsonObject driftObj;
        driftObj.insert(QStringLiteral("addedHosts"), driftListToJson(context.drift.addedHosts));
        driftObj.insert(QStringLiteral("missingHosts"), driftListToJson(context.drift.missingHosts));
        driftObj.insert(QStringLiteral("changedHosts"), driftListToJson(context.drift.changedHosts));
        root.insert(QStringLiteral("drift"), driftObj);

        QJsonArray v6Arr;
        for (const Ipv6Neighbor &n : context.ipv6Neighbors) {
            QJsonObject o;
            o.insert(QStringLiteral("ipv6"), n.ipv6);
            o.insert(QStringLiteral("mac"), n.mac);
            o.insert(QStringLiteral("interface"), n.interfaceName);
            v6Arr.append(o);
        }
        root.insert(QStringLiteral("ipv6Neighbors"), v6Arr);

        // Wave 2 infrastructure health & SNMP switch/router tables
        QJsonObject healthObj;
        healthObj.insert(QStringLiteral("gatewayIp"), context.wave2.health.gatewayIp);
        healthObj.insert(QStringLiteral("gatewayReachable"), context.wave2.health.gatewayReachable);
        healthObj.insert(QStringLiteral("gatewayLatencyMs"), context.wave2.health.gatewayLatencyMs);
        healthObj.insert(QStringLiteral("dhcpProbeAvailable"), context.wave2.health.dhcpProbeAvailable);
        QJsonArray dnsHealthArr;
        for (const auto &d : context.wave2.health.dnsResolvers) {
            QJsonObject o;
            o.insert(QStringLiteral("serverIp"), d.serverIp);
            o.insert(QStringLiteral("reachable"), d.reachable);
            o.insert(QStringLiteral("latencyMs"), d.latencyMs);
            dnsHealthArr.append(o);
        }
        healthObj.insert(QStringLiteral("dnsResolvers"), dnsHealthArr);
        QJsonArray dhcpArr;
        for (const auto &d : context.wave2.health.dhcpServers) {
            QJsonObject o;
            o.insert(QStringLiteral("serverIp"), d.serverIp);
            o.insert(QStringLiteral("offeredIp"), d.offeredIp);
            o.insert(QStringLiteral("subnetMask"), d.subnetMask);
            o.insert(QStringLiteral("router"), d.router);
            QJsonArray nsArr;
            for (const QString &ns : d.dnsServers) nsArr.append(ns);
            o.insert(QStringLiteral("dnsServers"), nsArr);
            o.insert(QStringLiteral("leaseTimeSec"), static_cast<qint64>(d.leaseTimeSec));
            dhcpArr.append(o);
        }
        healthObj.insert(QStringLiteral("dhcpServers"), dhcpArr);
        root.insert(QStringLiteral("infrastructureHealth"), healthObj);

        QJsonArray camArr;
        for (const auto &c : context.wave2.switchCam) {
            QJsonObject o;
            o.insert(QStringLiteral("switchIp"), c.switchIp);
            o.insert(QStringLiteral("switchName"), c.switchName);
            o.insert(QStringLiteral("mac"), c.mac);
            o.insert(QStringLiteral("portName"), c.portName);
            o.insert(QStringLiteral("vlanId"), c.vlanId);
            camArr.append(o);
        }
        root.insert(QStringLiteral("switchCam"), camArr);

        QJsonArray vlanArr;
        for (const auto &v : context.wave2.vlans) {
            QJsonObject o;
            o.insert(QStringLiteral("switchIp"), v.switchIp);
            o.insert(QStringLiteral("switchName"), v.switchName);
            o.insert(QStringLiteral("vlanId"), v.vlanId);
            o.insert(QStringLiteral("name"), v.name);
            vlanArr.append(o);
        }
        root.insert(QStringLiteral("vlans"), vlanArr);

        QJsonArray routeArr;
        for (const auto &r : context.wave2.routes) {
            QJsonObject o;
            o.insert(QStringLiteral("routerIp"), r.routerIp);
            o.insert(QStringLiteral("routerName"), r.routerName);
            o.insert(QStringLiteral("destination"), r.destination);
            o.insert(QStringLiteral("netmask"), r.netmask);
            o.insert(QStringLiteral("nextHop"), r.nextHop);
            o.insert(QStringLiteral("metric"), r.metric);
            routeArr.append(o);
        }
        root.insert(QStringLiteral("routes"), routeArr);

        QJsonArray cdpArr;
        for (const auto &n : context.wave2.cdpNeighbors) {
            QJsonObject o;
            o.insert(QStringLiteral("hostIp"), n.hostIp);
            o.insert(QStringLiteral("hostname"), n.hostname);
            o.insert(QStringLiteral("localPort"), n.localPort);
            o.insert(QStringLiteral("remoteDeviceId"), n.remoteDeviceId);
            o.insert(QStringLiteral("remotePortId"), n.remotePortId);
            o.insert(QStringLiteral("remotePlatform"), n.remotePlatform);
            cdpArr.append(o);
        }
        root.insert(QStringLiteral("cdpNeighbors"), cdpArr);
    }

    root.insert(QStringLiteral("hosts"), hostsArr);
    if (level == ExportLevel::Diagnostics || level == ExportLevel::Full) {
        root.insert(QStringLiteral("duplicateIps"), duplicatesArr);
        root.insert(QStringLiteral("loopbacks"), loopbacksArr);
    }
    if (level == ExportLevel::Full) {
        root.insert(QStringLiteral("lldpTopology"), lldpTopologyArr);
        const QByteArray canonical = QJsonDocument(root).toJson(QJsonDocument::Compact);
        root.insert(QStringLiteral("reportSha256"),
                    QString::fromLatin1(QCryptographicHash::hash(canonical, QCryptographicHash::Sha256).toHex()));
    }
    return root;
}

QString buildAuditReportHtml(const ReportContext &context, const QVector<HostRecord> &hosts) {
    const QString generated = context.generatedAt.isEmpty()
        ? QDateTime::currentDateTimeUtc().toString(Qt::ISODate)
        : context.generatedAt;

    const QVector<AuditFinding> findings = context.findings.isEmpty()
        ? evaluateAuditFindings(hosts, context.drift, context.wave2, context.sipAlgStatus)
        : context.findings;

    int aliveCount = 0;
    int dupCount = 0;
    int loCount = 0;
    int critCount = 0;
    int warnCount = 0;
    int infoCount = 0;
    for (const HostRecord &h : hosts) {
        if (h.online) ++aliveCount;
        if (h.hasDuplicateIp) ++dupCount;
        if (!h.loopbacks.isEmpty()) ++loCount;
    }
    for (const AuditFinding &f : findings) {
        if (f.severity == QLatin1String("critical")) ++critCount;
        else if (f.severity == QLatin1String("warning")) ++warnCount;
        else ++infoCount;
    }

    ReportContext effectiveCtx = context;
    effectiveCtx.generatedAt = generated;
    const QJsonObject fullJson = buildUnifiedReportJson(effectiveCtx, hosts, ExportLevel::Full);
    const QString sha256 = fullJson.value(QStringLiteral("reportSha256")).toString();

    QString html;
    html.reserve(18432);
    html += QStringLiteral(
        "<!DOCTYPE html><html><head><meta charset='utf-8'>"
        "<style>"
        "body { font-family: sans-serif; color: #1e293b; font-size: 9pt; margin: 0; line-height: 1.35; }"
        ".masthead { width: 100%; border-collapse: collapse; border-top: 3px solid #0f172a; border-bottom: 1.5px solid #cbd5e1; margin-bottom: 10px; }"
        ".masthead td { border: none; padding: 8px 4px 10px 4px; vertical-align: top; }"
        ".brand-kicker { font-size: 9pt; font-weight: bold; color: #1d4ed8; letter-spacing: 0.4px; margin-bottom: 2px; }"
        "h1 { font-size: 16pt; margin: 0 0 2px 0; color: #0f172a; }"
        ".subtitle { font-size: 9.5pt; color: #334155; margin-top: 2px; }"
        ".doc-meta { text-align: right; font-size: 8.2pt; color: #475569; }"
        ".meta-bar { background: #f8fafc; border: 1px solid #e2e8f0; padding: 5px 8px; color: #475569; font-size: 8.2pt; margin-bottom: 10px; }"
        ".summary-box { background: #f8fafc; border-left: 3px solid #1d4ed8; padding: 7px 10px; margin-bottom: 10px; font-size: 8.6pt; color: #1e293b; }"
        "h2 { font-size: 10.5pt; margin: 14px 0 6px 0; color: #0f172a; border-bottom: 1.5px solid #cbd5e1; padding-bottom: 2px; }"
        "table { width: 100%; border-collapse: collapse; margin-bottom: 10px; }"
        "th { background: #f1f5f9; color: #0f172a; text-align: left; font-weight: bold; border: 1px solid #cbd5e1; padding: 5px 6px; font-size: 8pt; }"
        "td { border: 1px solid #e2e8f0; padding: 4px 6px; vertical-align: top; font-size: 8pt; }"
        "tr.alt td { background: #f8fafc; }"
        ".kpi td { background: #f8fafc; text-align: center; padding: 7px 6px; }"
        ".kpi-num { font-size: 13pt; font-weight: bold; color: #0f172a; }"
        ".kpi-lbl { font-size: 7.5pt; color: #64748b; }"
        ".sev-critical { color: #b91c1c; font-weight: bold; }"
        ".sev-warning { color: #b45309; font-weight: bold; }"
        ".sev-info { color: #1d4ed8; font-weight: bold; }"
        ".mono { font-family: monospace; font-size: 7.8pt; }"
        ".footer { margin-top: 14px; font-size: 7.5pt; color: #64748b; border-top: 1px solid #cbd5e1; padding-top: 6px; }"
        ".footer-note { color: #475569; font-weight: bold; margin-bottom: 3px; }"
        "</style></head><body>");

    const QString brandCompany = context.branding.companyName.trimmed();
    const QString brandClient = context.branding.clientName.trimmed();
    const QString brandPreparedBy = context.branding.preparedBy.trimmed();
    const QString brandContact = context.branding.contactInfo.trimmed();
    const QString brandFooter = context.branding.footerNote.trimmed();

    QString leftHeader;
    if (!brandCompany.isEmpty()) {
        leftHeader += QStringLiteral("<div class='brand-kicker'>%1</div>").arg(htmlEsc(brandCompany));
        leftHeader += QStringLiteral("<h1>Network Audit Report</h1>");
    } else {
        leftHeader += QStringLiteral("<h1>Sweep Network Audit Report</h1>");
    }
    if (!brandClient.isEmpty()) {
        leftHeader += QStringLiteral("<div class='subtitle'>Prepared for: <b>%1</b></div>").arg(htmlEsc(brandClient));
    }

    QStringList rightMeta;
    rightMeta.append(QStringLiteral("<b>Date (UTC):</b> %1").arg(htmlEsc(generated)));
    rightMeta.append(QStringLiteral("<b>Scope:</b> <span class='mono'>%1</span>")
                         .arg(htmlEsc(context.range.isEmpty() ? QStringLiteral("N/A") : context.range)));
    if (!brandPreparedBy.isEmpty()) {
        rightMeta.append(QStringLiteral("<b>Prepared by:</b> %1").arg(htmlEsc(brandPreparedBy)));
    }
    if (!brandContact.isEmpty()) {
        rightMeta.append(htmlEsc(brandContact));
    }

    html += QStringLiteral("<table class='masthead'><tr><td>%1</td><td class='doc-meta'>%2</td></tr></table>")
                .arg(leftHeader, rightMeta.join(QStringLiteral("<br>")));

    html += QStringLiteral("<div class='meta-bar'><b>Target Range:</b> <span class='mono'>%1</span> &nbsp;|&nbsp; "
                           "<b>Audit Scope:</b> Wave 1 %2, Wave 2 %3 &nbsp;|&nbsp; "
                           "<b>Scanner:</b> %4 (%5)</div>")
                .arg(htmlEsc(context.range.isEmpty() ? QStringLiteral("N/A") : context.range),
                     context.provenance.wave1Enabled ? QStringLiteral("ON") : QStringLiteral("OFF"),
                     context.provenance.wave2Enabled ? QStringLiteral("ON") : QStringLiteral("OFF"),
                     htmlEsc(context.lanContext.scannerHostname),
                     htmlEsc(context.lanContext.scannerOs));

    // 1. Executive Summary & KPI strip
    html += QStringLiteral("<h2>1. Executive Summary</h2>");
    const QString summaryText = findings.isEmpty()
        ? QStringLiteral("Discovered %1 online host(s) out of %2 scanned record(s). No critical, warning, or informational audit findings were identified.")
              .arg(QString::number(aliveCount), QString::number(hosts.size()))
        : QStringLiteral("Discovered %1 online host(s) out of %2 scanned record(s), with %3 total finding(s): %4 critical, %5 warning, and %6 informational.")
              .arg(QString::number(aliveCount), QString::number(hosts.size()), QString::number(findings.size()),
                   QString::number(critCount), QString::number(warnCount), QString::number(infoCount));
    html += QStringLiteral("<div class='summary-box'>%1</div>").arg(htmlEsc(summaryText));

    html += QStringLiteral(
        "<table class='kpi'><tr>"
        "<td><div class='kpi-num'>%1 / %2</div><div class='kpi-lbl'>Hosts Online</div></td>"
        "<td><div class='kpi-num' style='color:#b91c1c;'>%3</div><div class='kpi-lbl'>Critical Findings</div></td>"
        "<td><div class='kpi-num' style='color:#b45309;'>%4</div><div class='kpi-lbl'>Warnings</div></td>"
        "<td><div class='kpi-num'>%5</div><div class='kpi-lbl'>Info Findings</div></td>"
        "<td><div class='kpi-num'>%6</div><div class='kpi-lbl'>Duplicate IPs</div></td>"
        "<td><div class='kpi-num'>%7</div><div class='kpi-lbl'>Loopback Hosts</div></td>"
        "</tr></table>")
                .arg(QString::number(aliveCount), QString::number(hosts.size()),
                     QString::number(critCount), QString::number(warnCount), QString::number(infoCount),
                     QString::number(dupCount), QString::number(loCount));

    // 2. LAN Context & Infrastructure Health
    html += QStringLiteral("<h2>2. LAN Context &amp; Infrastructure Health</h2><table>");
    html += QStringLiteral("<tr><th>Default Gateway</th><th>DNS Resolvers</th><th>SIP ALG</th><th>DHCP Servers</th><th>ARP / IPv6 Cache</th></tr>");
    QString gwCell = context.lanContext.defaultGateway.isEmpty() ? QStringLiteral("—") : htmlEsc(context.lanContext.defaultGateway);
    if (!context.wave2.health.gatewayIp.isEmpty()) {
        gwCell += context.wave2.health.gatewayReachable
            ? QStringLiteral(" (OK, %1 ms)").arg(context.wave2.health.gatewayLatencyMs)
            : QStringLiteral(" (UNREACHABLE)");
    }
    QStringList dnsParts;
    if (!context.wave2.health.dnsResolvers.isEmpty()) {
        for (const auto &d : context.wave2.health.dnsResolvers) {
            dnsParts.append(d.reachable
                                ? QStringLiteral("%1 (%2 ms)").arg(htmlEsc(d.serverIp), QString::number(d.latencyMs))
                                : QStringLiteral("%1 (UNREACHABLE)").arg(htmlEsc(d.serverIp)));
        }
    } else {
        for (const QString &ns : context.lanContext.dnsServers) dnsParts.append(htmlEsc(ns));
    }
    QStringList dhcpParts;
    for (const auto &d : context.wave2.health.dhcpServers) {
        dhcpParts.append(QStringLiteral("%1 (GW %2)").arg(htmlEsc(d.serverIp), htmlEsc(d.router)));
    }
    html += QStringLiteral("<tr><td class='mono'>%1</td><td class='mono'>%2</td><td>%3</td><td class='mono'>%4</td><td>%5 ARP / %6 IPv6</td></tr></table>")
                .arg(gwCell,
                     dnsParts.isEmpty() ? QStringLiteral("—") : dnsParts.join(QStringLiteral(", ")),
                     context.sipAlgStatus.isEmpty() ? QStringLiteral("Not tested") : htmlEsc(context.sipAlgStatus.toUpper()),
                     dhcpParts.isEmpty() ? (context.wave2.health.dhcpProbeAvailable ? QStringLiteral("None replied") : QStringLiteral("Not probed"))
                                         : dhcpParts.join(QStringLiteral("; ")),
                     QString::number(context.lanContext.arpCacheCount),
                     QString::number(context.ipv6Neighbors.size()));

    // 3. Executive Audit Findings
    html += QStringLiteral("<h2>3. Audit Findings &amp; Risks (%1)</h2>").arg(findings.size());
    if (findings.isEmpty()) {
        html += QStringLiteral("<p>No security, conflict, or drift findings detected.</p>");
    } else {
        html += QStringLiteral("<table><tr><th>Severity</th><th>Category</th><th>Host</th><th>Finding</th><th>Details</th></tr>");
        for (int i = 0; i < findings.size(); ++i) {
            const AuditFinding &f = findings.at(i);
            const QString cls = f.severity == QLatin1String("critical")
                ? QStringLiteral("sev-critical")
                : (f.severity == QLatin1String("warning") ? QStringLiteral("sev-warning") : QStringLiteral("sev-info"));
            html += QStringLiteral("<tr%1><td class='%2'>%3</td><td>%4</td><td class='mono'>%5</td><td><b>%6</b></td><td>%7</td></tr>")
                        .arg(i % 2 == 1 ? QStringLiteral(" class='alt'") : QString(),
                             cls,
                             htmlEsc(f.severity.toUpper()),
                             htmlEsc(f.category),
                             f.hostIp.isEmpty() ? QStringLiteral("LAN") : htmlEsc(f.hostIp),
                             htmlEsc(f.title),
                             htmlEsc(f.detail));
        }
        html += QStringLiteral("</table>");
    }

    // 4. Discovered Hosts & Security Inventory
    html += QStringLiteral("<h2>4. Host Inventory &amp; Security Posture (%1)</h2>").arg(hosts.size());
    html += QStringLiteral("<table><tr><th>IP / Status</th><th>Hostname</th><th>MAC / Vendor</th><th>Services &amp; Banners</th>"
                           "<th>TLS / SMB / Diagnostics</th><th>Hardware / Switch / Topology</th></tr>");
    for (int i = 0; i < hosts.size(); ++i) {
        const HostRecord &h = hosts.at(i);
        QStringList diag;
        if (h.hasDuplicateIp) diag.append(QStringLiteral("DUP IP (%1): %2").arg(h.duplicateMethod, h.duplicateSummary()));
        if (!h.loopbacks.isEmpty()) diag.append(QStringLiteral("Loopbacks: %1").arg(h.loopbackSummary()));
        if (!h.tlsCerts.isEmpty()) diag.append(QStringLiteral("TLS: %1").arg(h.tlsSummary()));
        if (!h.smbInfo.dialect.isEmpty()) diag.append(QStringLiteral("SMB: %1").arg(h.smbSummary()));
        if (!h.ipv6Addresses.isEmpty()) diag.append(QStringLiteral("IPv6: %1").arg(h.ipv6Summary()));

        QStringList hw;
        if (!h.systemInfo.sysDescr.isEmpty()) hw.append(h.systemInfo.sysDescr);
        if (!h.modelSerialSummary().isEmpty()) hw.append(h.modelSerialSummary());
        if (!h.systemInfo.uptimeFormatted.isEmpty()) hw.append(QStringLiteral("Up %1").arg(h.systemInfo.uptimeFormatted));
        if (!h.switchPortSummary.isEmpty()) hw.append(QStringLiteral("Switch: %1").arg(h.switchPortSummary));
        if (!h.lldpNeighbors.isEmpty()) hw.append(QStringLiteral("LLDP: %1").arg(h.lldpSummary()));

        html += QStringLiteral(
            "<tr%1>"
            "<td class='mono'><b>%2</b><br>%3%4</td>"
            "<td>%5</td>"
            "<td class='mono'>%6<br><span style='color:#475569;'>%7</span></td>"
            "<td>%8</td>"
            "<td>%9</td>"
            "<td>%10</td>"
            "</tr>")
                    .arg(i % 2 == 1 ? QStringLiteral(" class='alt'") : QString(),
                         htmlEsc(h.ip),
                         h.online ? QStringLiteral("Online") : QStringLiteral("Offline"),
                         h.latencyMs >= 0 ? QStringLiteral(" (%1 ms)").arg(h.latencyMs) : QString(),
                         htmlEsc(h.hostname.isEmpty() ? QStringLiteral("—") : h.hostname),
                         htmlEsc(h.mac.isEmpty() ? QStringLiteral("—") : h.mac),
                         htmlEsc(h.vendor),
                         htmlEsc(h.serviceDetailsSummary().isEmpty() ? h.serviceSummary() : h.serviceDetailsSummary()),
                         htmlEsc(diag.join(QStringLiteral(" | "))),
                         htmlEsc(hw.join(QStringLiteral(" | "))));
    }
    html += QStringLiteral("</table>");

    // 5. Wave 2 Topology Appendix (VLANs, Routes, CDP)
    if (!context.wave2.vlans.isEmpty() || !context.wave2.routes.isEmpty() || !context.wave2.cdpNeighbors.isEmpty()) {
        html += QStringLiteral("<h2>5. Layer 2/3 Switch &amp; Router Appendix (Wave 2)</h2>");
        if (!context.wave2.vlans.isEmpty()) {
            html += QStringLiteral("<table><tr><th>Switch</th><th>VLAN ID</th><th>VLAN Name</th></tr>");
            for (int i = 0; i < context.wave2.vlans.size(); ++i) {
                const auto &v = context.wave2.vlans.at(i);
                html += QStringLiteral("<tr%1><td>%2</td><td class='mono'>%3</td><td>%4</td></tr>")
                            .arg(i % 2 == 1 ? QStringLiteral(" class='alt'") : QString(),
                                 htmlEsc(v.switchName),
                                 QString::number(v.vlanId),
                                 htmlEsc(v.name));
            }
            html += QStringLiteral("</table>");
        }
        if (!context.wave2.routes.isEmpty()) {
            html += QStringLiteral("<table><tr><th>Router</th><th>Destination</th><th>Netmask</th><th>Next Hop</th><th>Metric</th></tr>");
            for (int i = 0; i < context.wave2.routes.size(); ++i) {
                const auto &r = context.wave2.routes.at(i);
                html += QStringLiteral("<tr%1><td>%2</td><td class='mono'>%3</td><td class='mono'>%4</td><td class='mono'>%5</td><td>%6</td></tr>")
                            .arg(i % 2 == 1 ? QStringLiteral(" class='alt'") : QString(),
                                 htmlEsc(r.routerName),
                                 htmlEsc(r.destination),
                                 htmlEsc(r.netmask),
                                 htmlEsc(r.nextHop),
                                 QString::number(r.metric));
            }
            html += QStringLiteral("</table>");
        }
        if (!context.wave2.cdpNeighbors.isEmpty()) {
            html += QStringLiteral("<table><tr><th>Host</th><th>Local Port</th><th>Remote Device</th><th>Remote Port</th><th>Platform</th></tr>");
            for (int i = 0; i < context.wave2.cdpNeighbors.size(); ++i) {
                const auto &c = context.wave2.cdpNeighbors.at(i);
                html += QStringLiteral("<tr%1><td>%2</td><td class='mono'>%3</td><td>%4</td><td class='mono'>%5</td><td>%6</td></tr>")
                            .arg(i % 2 == 1 ? QStringLiteral(" class='alt'") : QString(),
                                 htmlEsc(c.hostname), htmlEsc(c.localPort), htmlEsc(c.remoteDeviceId),
                                 htmlEsc(c.remotePortId), htmlEsc(c.remotePlatform));
            }
            html += QStringLiteral("</table>");
        }
    }

    QStringList footerParts;
    if (!brandCompany.isEmpty()) {
        footerParts.append(htmlEsc(brandCompany));
    }
    footerParts.append(QStringLiteral("Generated with Sweep %1").arg(htmlEsc(context.appVersion)));
    footerParts.append(QStringLiteral("Report SHA-256: <span class='mono'>%1</span>").arg(htmlEsc(sha256)));

    html += QStringLiteral("<div class='footer'>");
    if (!brandFooter.isEmpty()) {
        html += QStringLiteral("<div class='footer-note'>%1</div>").arg(htmlEsc(brandFooter));
    }
    html += footerParts.join(QStringLiteral(" &nbsp;|&nbsp; "));
    html += QStringLiteral("</div></body></html>");

    return html;
}

} // namespace sweep
