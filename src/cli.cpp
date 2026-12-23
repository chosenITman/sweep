#include "cli.h"

#include "arp.h"
#include "audit.h"
#include "history.h"
#include "hostmodel.h"
#include "inventory.h"
#include "jsonstore.h"
#include "printer.h"
#include "profiles.h"
#include "range.h"
#include "report.h"
#include "scanner.h"
#include "wol.h"

#include <QEventLoop>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QTextStream>

#include <cstdio>

namespace sweep {

namespace {

void printUsage() {
    QTextStream out(stdout);
    out << "Sweep — fast, native Linux LAN scanner\n\n"
        << "Usage:\n"
        << "  sweep                              Launch desktop UI\n"
        << "  sweep --demo                       Launch desktop UI with synthetic RFC 5737 hosts\n"
        << "  sweep scan [range] [options]       Scan a subnet or IP range headlessly\n"
        << "  sweep subnets [--json]             List active local IPv4 subnets\n"
        << "  sweep wol <mac> [options]          Send a Wake-on-LAN magic packet\n"
        << "  sweep --help | --version           Show help or version\n\n"
        << "Scan options:\n"
        << "  --json                  Output unified JSON report\n"
        << "  --csv                   Output CSV report\n"
        << "  --pdf <file>            Render full network audit report to a PDF file\n"
        << "  --print                 Print full network audit report to default printer\n"
        << "  --printer <name>        Print full network audit report to named CUPS printer\n"
        << "  --brand-company <name>  Override company name in PDF/Print audit header\n"
        << "  --brand-client <name>   Set client/site name in PDF/Print audit header\n"
        << "  --brand-prepared-by <n> Override preparer name in PDF/Print audit header\n"
        << "  --brand-contact <text>  Override contact info in PDF/Print audit header\n"
        << "  --brand-footer <text>   Override footer/confidentiality note in PDF/Print audit\n"
        << "  --no-branding           Omit locally saved branding from PDF/Print audit\n"
        << "  --level <lvl>           Export detail level: summary, standard, diagnostics, full (default: full)\n"
        << "  --audit                 Enable both Wave 1 & Wave 2 full network audit modules\n"
        << "  --audit-wave1           Enable Wave 1 Audit (TLS certs, SSH/SMB banners, UDP DNS/NTP, IPv6, drift)\n"
        << "  --no-audit-wave1        Disable Wave 1 Audit\n"
        << "  --audit-wave2           Enable Wave 2 Audit (DHCP rogue check, GW/DNS health, SNMP CAM/VLAN/routes/CDP)\n"
        << "  --no-audit-wave2        Disable Wave 2 Audit\n"
        << "  --fresh                 Ignore saved per-network baseline (no drift alerts; does not update baseline)\n"
        << "  --reset-baseline        Clear saved baseline for the current network before scanning\n"
        << "  --ports <spec>          Custom TCP ports (e.g. \"22, 80, Proxmox:8006\")\n"
        << "  --profile <name>        Load target range and ports from a saved profile\n"
        << "  --no-mdns               Skip mDNS / Bonjour discovery\n"
        << "  --no-services           Skip TCP service port probing\n"
        << "  --no-names              Skip reverse DNS and NetBIOS resolution\n"
        << "  --duplicate-ip          Enable Duplicate IP detection (default: on)\n"
        << "  --no-duplicate-ip       Disable Duplicate IP detection\n"
        << "  --active-arp            Enable active ARP who-has probes (default: on)\n"
        << "  --no-active-arp         Disable active ARP who-has probes\n"
        << "  --icmp-broadcast        Enable optional subnet ICMP broadcast probe\n"
        << "  --loopback              Enable Loopback interface detection\n"
        << "  --no-loopback           Disable Loopback interface detection\n"
        << "  --loopback-ssh          Enable optional SSH fallback for Loopback detection\n"
        << "  --ssh-user <user>       SSH username for optional Loopback SSH fallback\n"
        << "  --inventory             Collect SNMP hardware, OS, interfaces & LLDP (default: on)\n"
        << "  --no-inventory          Skip SNMP hardware/interface/LLDP inventory\n"
        << "  --snmp-community <str>  SNMPv2c community string (enables SNMP walks)\n"
        << "  --snmp-version <2c|3>   SNMP protocol version (2c or 3)\n"
        << "  --snmp-user <user>      SNMPv3 USM username\n"
        << "  --snmp-auth-proto <p>   SNMPv3 auth protocol (SHA, SHA256, MD5)\n"
        << "  --snmp-auth-pass <pw>   SNMPv3 auth passphrase\n"
        << "  --snmp-port <port>      SNMP UDP port (default 161)\n"
        << "  --arp-table <path>      Override ARP table path (default /proc/net/arp)\n\n"
        << "Wake-on-LAN options:\n"
        << "  --broadcast <ip>      Destination IPv4 broadcast address (default 255.255.255.255)\n"
        << "  --port <port>         Destination UDP port (default 9)\n"
        << "  --json                Output machine-readable JSON\n\n"
        << "Examples:\n"
        << "  sweep scan > lan-scan.txt\n"
        << "  sweep scan --json > lan-scan.json\n"
        << "  sweep scan 192.168.20.0/24,10.10.0.10 --ports \"22, 80, Proxmox:8006\"\n"
        << "  sweep scan 192.168.20.* --fresh\n"
        << "  sweep scan tailscale --json\n";
}

int runSubnets(const QStringList &args) {
    bool asJson = false;
    for (int i = 2; i < args.size(); ++i) {
        if (args.at(i) == QStringLiteral("--json")) {
            asJson = true;
        } else {
            QTextStream(stderr) << "Unknown option for subnets: " << args.at(i) << "\n";
            return 1;
        }
    }

    const auto subnets = detectLocalSubnets();
    if (asJson) {
        QJsonArray arr;
        for (const auto &s : subnets) {
            QJsonObject obj;
            obj.insert(QStringLiteral("interface"), s.interfaceName);
            obj.insert(QStringLiteral("cidr"), s.cidr);
            obj.insert(QStringLiteral("address"), s.address);
            obj.insert(QStringLiteral("prefixLength"), s.prefixLength);
            arr.append(obj);
        }
        QTextStream(stdout) << QString::fromUtf8(QJsonDocument(arr).toJson(QJsonDocument::Indented));
        return 0;
    }

    QTextStream out(stdout);
    if (subnets.isEmpty()) {
        out << "No active non-loopback IPv4 subnets detected.\n";
        return 0;
    }
    for (const auto &s : subnets) {
        out << s.interfaceName << "\t" << s.cidr << "\t(" << s.address << ")\n";
    }
    return 0;
}

int runWol(const QStringList &args) {
    QString mac;
    QString broadcast = QStringLiteral("255.255.255.255");
    quint16 port = 9;
    bool asJson = false;

    for (int i = 2; i < args.size(); ++i) {
        const QString &arg = args.at(i);
        if (arg == QStringLiteral("--json")) {
            asJson = true;
        } else if (arg == QStringLiteral("--broadcast")) {
            if (i + 1 >= args.size()) {
                QTextStream(stderr) << "Missing value for --broadcast\n";
                return 1;
            }
            broadcast = args.at(++i);
        } else if (arg == QStringLiteral("--port")) {
            if (i + 1 >= args.size()) {
                QTextStream(stderr) << "Missing value for --port\n";
                return 1;
            }
            bool ok = false;
            const int p = args.at(++i).toInt(&ok);
            if (!ok || p < 1 || p > 65535) {
                QTextStream(stderr) << "Invalid UDP port\n";
                return 1;
            }
            port = static_cast<quint16>(p);
        } else if (arg.startsWith('-')) {
            QTextStream(stderr) << "Unknown option for wol: " << arg << "\n";
            return 1;
        } else if (mac.isEmpty()) {
            mac = arg;
        } else {
            QTextStream(stderr) << "Unexpected argument: " << arg << "\n";
            return 1;
        }
    }

    if (mac.isEmpty()) {
        QTextStream(stderr) << "Usage: sweep wol <mac> [--broadcast <ip>] [--port <n>] [--json]\n";
        return 1;
    }

    QString error;
    if (!sendWakeOnLan(mac, broadcast, port, &error)) {
        QTextStream(stderr) << "Error: " << error << "\n";
        return 1;
    }

    const QString normalized = normalizeMac(mac);
    if (asJson) {
        QJsonObject obj;
        obj.insert(QStringLiteral("ok"), true);
        obj.insert(QStringLiteral("mac"), normalized);
        obj.insert(QStringLiteral("broadcast"), broadcast);
        obj.insert(QStringLiteral("port"), port);
        QTextStream(stdout) << QString::fromUtf8(QJsonDocument(obj).toJson(QJsonDocument::Indented));
    } else {
        QTextStream(stdout) << "Wake-on-LAN sent to " << normalized << " (" << broadcast << ":" << port << ")\n";
    }
    return 0;
}

int runScan(const QStringList &args, const QString &version) {
    QString targetSpec;
    QString portsSpec;
    QString profileName;
    QString pdfPath;
    QString printerName;
    bool asJson = false;
    bool asCsv = false;
    bool doPrint = false;
    bool freshScan = false;
    bool resetBaseline = false;
    bool noBranding = false;
    ReportBranding brandOverrides;
    ExportLevel exportLevel = ExportLevel::Full;
    ScanConfig config;

    for (int i = 2; i < args.size(); ++i) {
        const QString &arg = args.at(i);
        if (arg == QStringLiteral("--json")) {
            asJson = true;
        } else if (arg == QStringLiteral("--csv")) {
            asCsv = true;
        } else if (arg == QStringLiteral("--pdf")) {
            if (i + 1 >= args.size()) {
                QTextStream(stderr) << "Missing value for --pdf\n";
                return 1;
            }
            pdfPath = args.at(++i);
        } else if (arg == QStringLiteral("--print")) {
            doPrint = true;
        } else if (arg == QStringLiteral("--printer")) {
            if (i + 1 >= args.size()) {
                QTextStream(stderr) << "Missing value for --printer\n";
                return 1;
            }
            doPrint = true;
            printerName = args.at(++i);
        } else if (arg == QStringLiteral("--brand-company")) {
            if (i + 1 >= args.size()) {
                QTextStream(stderr) << "Missing value for --brand-company\n";
                return 1;
            }
            brandOverrides.companyName = args.at(++i);
        } else if (arg == QStringLiteral("--brand-client")) {
            if (i + 1 >= args.size()) {
                QTextStream(stderr) << "Missing value for --brand-client\n";
                return 1;
            }
            brandOverrides.clientName = args.at(++i);
        } else if (arg == QStringLiteral("--brand-prepared-by")) {
            if (i + 1 >= args.size()) {
                QTextStream(stderr) << "Missing value for --brand-prepared-by\n";
                return 1;
            }
            brandOverrides.preparedBy = args.at(++i);
        } else if (arg == QStringLiteral("--brand-contact")) {
            if (i + 1 >= args.size()) {
                QTextStream(stderr) << "Missing value for --brand-contact\n";
                return 1;
            }
            brandOverrides.contactInfo = args.at(++i);
        } else if (arg == QStringLiteral("--brand-footer")) {
            if (i + 1 >= args.size()) {
                QTextStream(stderr) << "Missing value for --brand-footer\n";
                return 1;
            }
            brandOverrides.footerNote = args.at(++i);
        } else if (arg == QStringLiteral("--no-branding")) {
            noBranding = true;
        } else if (arg == QStringLiteral("--audit")) {
            config.auditWave1 = true;
            config.auditWave2 = true;
        } else if (arg == QStringLiteral("--audit-wave1")) {
            config.auditWave1 = true;
        } else if (arg == QStringLiteral("--no-audit-wave1")) {
            config.auditWave1 = false;
        } else if (arg == QStringLiteral("--audit-wave2")) {
            config.auditWave2 = true;
        } else if (arg == QStringLiteral("--no-audit-wave2")) {
            config.auditWave2 = false;
        } else if (arg == QStringLiteral("--fresh")) {
            freshScan = true;
        } else if (arg == QStringLiteral("--reset-baseline")) {
            resetBaseline = true;
        } else if (arg == QStringLiteral("--level")) {
            if (i + 1 >= args.size()) {
                QTextStream(stderr) << "Missing value for --level\n";
                return 1;
            }
            bool ok = false;
            exportLevel = parseExportLevel(args.at(++i), &ok);
            if (!ok) {
                QTextStream(stderr) << "Invalid --level (expected summary, standard, diagnostics, or full)\n";
                return 1;
            }
        } else if (arg == QStringLiteral("--no-mdns")) {
            config.enableMdns = false;
        } else if (arg == QStringLiteral("--no-services")) {
            config.probeServices = false;
        } else if (arg == QStringLiteral("--no-names")) {
            config.resolveNames = false;
        } else if (arg == QStringLiteral("--duplicate-ip")) {
            config.detectDuplicateIps = true;
        } else if (arg == QStringLiteral("--no-duplicate-ip")) {
            config.detectDuplicateIps = false;
        } else if (arg == QStringLiteral("--active-arp")) {
            config.activeArpProbe = true;
        } else if (arg == QStringLiteral("--no-active-arp")) {
            config.activeArpProbe = false;
        } else if (arg == QStringLiteral("--icmp-broadcast")) {
            config.icmpBroadcastProbe = true;
        } else if (arg == QStringLiteral("--loopback")) {
            config.detectLoopbacks = true;
        } else if (arg == QStringLiteral("--no-loopback")) {
            config.detectLoopbacks = false;
        } else if (arg == QStringLiteral("--loopback-ssh")) {
            config.detectLoopbacks = true;
            config.loopbackSshFallback = true;
        } else if (arg == QStringLiteral("--inventory")) {
            config.collectSnmpInventory = true;
        } else if (arg == QStringLiteral("--no-inventory")) {
            config.collectSnmpInventory = false;
        } else if (arg == QStringLiteral("--ssh-user")) {
            if (i + 1 >= args.size()) {
                QTextStream(stderr) << "Missing value for --ssh-user\n";
                return 1;
            }
            config.sshUsername = args.at(++i);
        } else if (arg == QStringLiteral("--snmp-community")) {
            if (i + 1 >= args.size()) {
                QTextStream(stderr) << "Missing value for --snmp-community\n";
                return 1;
            }
            config.snmp.community = args.at(++i);
            if (config.snmp.version == SnmpVersion::None) {
                config.snmp.version = SnmpVersion::V2c;
            }
        } else if (arg == QStringLiteral("--snmp-version")) {
            if (i + 1 >= args.size()) {
                QTextStream(stderr) << "Missing value for --snmp-version\n";
                return 1;
            }
            const QString ver = args.at(++i).trimmed().toLower();
            if (ver == QLatin1String("2c") || ver == QLatin1String("2")) {
                config.snmp.version = SnmpVersion::V2c;
            } else if (ver == QLatin1String("3")) {
                config.snmp.version = SnmpVersion::V3;
            } else {
                QTextStream(stderr) << "Invalid --snmp-version (expected 2c or 3)\n";
                return 1;
            }
        } else if (arg == QStringLiteral("--snmp-user")) {
            if (i + 1 >= args.size()) {
                QTextStream(stderr) << "Missing value for --snmp-user\n";
                return 1;
            }
            config.snmp.username = args.at(++i);
            config.snmp.version = SnmpVersion::V3;
        } else if (arg == QStringLiteral("--snmp-auth-proto")) {
            if (i + 1 >= args.size()) {
                QTextStream(stderr) << "Missing value for --snmp-auth-proto\n";
                return 1;
            }
            config.snmp.authProtocol = args.at(++i);
        } else if (arg == QStringLiteral("--snmp-auth-pass")) {
            if (i + 1 >= args.size()) {
                QTextStream(stderr) << "Missing value for --snmp-auth-pass\n";
                return 1;
            }
            config.snmp.authPassphrase = args.at(++i);
        } else if (arg == QStringLiteral("--snmp-port")) {
            if (i + 1 >= args.size()) {
                QTextStream(stderr) << "Missing value for --snmp-port\n";
                return 1;
            }
            bool ok = false;
            const int p = args.at(++i).toInt(&ok);
            if (!ok || p < 1 || p > 65535) {
                QTextStream(stderr) << "Invalid SNMP port\n";
                return 1;
            }
            config.snmp.port = static_cast<quint16>(p);
        } else if (arg == QStringLiteral("--arp-table")) {
            if (i + 1 >= args.size()) {
                QTextStream(stderr) << "Missing value for --arp-table\n";
                return 1;
            }
            config.arpTablePath = args.at(++i);
        } else if (arg == QStringLiteral("--ports")) {
            if (i + 1 >= args.size()) {
                QTextStream(stderr) << "Missing value for --ports\n";
                return 1;
            }
            portsSpec = args.at(++i);
        } else if (arg == QStringLiteral("--profile")) {
            if (i + 1 >= args.size()) {
                QTextStream(stderr) << "Missing value for --profile\n";
                return 1;
            }
            profileName = args.at(++i);
        } else if (arg.startsWith('-')) {
            QTextStream(stderr) << "Unknown option for scan: " << arg << "\n";
            return 1;
        } else if (targetSpec.isEmpty()) {
            targetSpec = arg;
        } else {
            QTextStream(stderr) << "Unexpected argument: " << arg << "\n";
            return 1;
        }
    }

    if (!profileName.isEmpty()) {
        ProfileStore store;
        store.load();
        const auto profile = store.findByName(profileName);
        if (!profile.has_value()) {
            QTextStream(stderr) << "Error: Profile not found: " << profileName << "\n";
            return 1;
        }
        if (targetSpec.isEmpty()) {
            targetSpec = profile->targetRange;
        }
        if (portsSpec.isEmpty()) {
            portsSpec = profile->portsSpec;
        }
    }

    if (targetSpec.isEmpty()) {
        const auto subnets = detectLocalSubnets();
        if (subnets.isEmpty()) {
            QTextStream(stderr) << "Error: No target range provided and no local IPv4 subnet detected.\n";
            return 1;
        }
        targetSpec = subnets.first().cidr;
    }

    const auto parsedRange = parseTargetRange(targetSpec);
    if (!parsedRange.ok) {
        QTextStream(stderr) << "Error: " << parsedRange.error << "\n";
        return 1;
    }

    const auto parsedPorts = parsePortList(portsSpec);
    if (!parsedPorts.ok) {
        QTextStream(stderr) << "Error: " << parsedPorts.error << "\n";
        return 1;
    }
    config.customServicePorts = parsedPorts.ports;

    HistoryStore history;
    history.load();
    const QString networkKey = resolveCurrentNetworkKey(targetSpec, config.arpTablePath);
    if (resetBaseline) {
        history.clearNetwork(networkKey);
    }
    const QVector<KnownHost> baseline = freshScan
        ? QVector<KnownHost>{}
        : history.entriesForNetwork(networkKey);
    history.beginScan(networkKey, freshScan);

    HostModel model;
    Scanner scanner;
    QEventLoop loop;

    auto upsertWithTailscaleFallback = [&model, &parsedRange, &history](HostRecord rec, quint64) {
        rec.online = true;
        if (rec.hostname.isEmpty() && parsedRange.tailscaleHostnames.contains(rec.ip)) {
            rec.hostname = parsedRange.tailscaleHostnames.value(rec.ip);
        }
        rec.newlyDiscovered = history.isNewHost(rec.ip, rec.mac);
        model.upsertHost(rec);
    };

    QObject::connect(&scanner, &Scanner::hostFound, &model,
                     upsertWithTailscaleFallback,
                     Qt::QueuedConnection);
    QObject::connect(&scanner, &Scanner::hostUpdated, &model,
                     upsertWithTailscaleFallback,
                     Qt::QueuedConnection);
    QObject::connect(&scanner, &Scanner::finished, &loop,
                     [&loop](bool, quint64) { loop.quit(); },
                     Qt::QueuedConnection);

    QSet<QString> targetIps;
    targetIps.reserve(parsedRange.hosts.size());
    for (const quint32 ipVal : parsedRange.hosts) {
        targetIps.insert(ipv4ToString(ipVal));
    }

    scanner.start(parsedRange.hosts, config);
    loop.exec();

    if (!freshScan) {
        history.recordScanResults(model.records(), nullptr, networkKey);
    }

    ReportBranding effectiveBranding;
    if (!noBranding) {
        const QString settingsPath =
            QStandardPaths::writableLocation(QStandardPaths::AppDataLocation) + QStringLiteral("/settings.json");
        QJsonObject settingsObj;
        if (loadJsonObjectFile(settingsPath, &settingsObj)) {
            effectiveBranding.companyName = settingsObj.value(QStringLiteral("brandCompany")).toString().trimmed();
            effectiveBranding.preparedBy = settingsObj.value(QStringLiteral("brandPreparedBy")).toString().trimmed();
            effectiveBranding.contactInfo = settingsObj.value(QStringLiteral("brandContact")).toString().trimmed();
            effectiveBranding.footerNote = settingsObj.value(QStringLiteral("brandFooter")).toString().trimmed();
        }
    }
    if (!brandOverrides.companyName.isEmpty()) effectiveBranding.companyName = brandOverrides.companyName.trimmed();
    if (!brandOverrides.clientName.isEmpty()) effectiveBranding.clientName = brandOverrides.clientName.trimmed();
    if (!brandOverrides.preparedBy.isEmpty()) effectiveBranding.preparedBy = brandOverrides.preparedBy.trimmed();
    if (!brandOverrides.contactInfo.isEmpty()) effectiveBranding.contactInfo = brandOverrides.contactInfo.trimmed();
    if (!brandOverrides.footerNote.isEmpty()) effectiveBranding.footerNote = brandOverrides.footerNote.trimmed();

    auto makeCtx = [&]() {
        ReportContext ctx;
        ctx.appVersion = version;
        ctx.range = targetSpec;
        ctx.totalTargets = parsedRange.hosts.size();
        ctx.activeArpAvailable = scanner.lastActiveArpAvailable();
        ctx.lanContext = collectLanContext(
            config.arpTablePath,
            QStringLiteral("/proc/net/route"),
            QStringLiteral("/etc/resolv.conf"),
            parsedRange.usedTailscale);
        ctx.branding = effectiveBranding;
        ctx.drift = freshScan ? AuditDriftSummary{} : computeAuditDrift(baseline, model.records(), targetIps);
        ctx.ipv6Neighbors = scanner.lastIpv6Neighbors();
        ctx.wave2 = scanner.lastWave2Audit();
        ctx.provenance.scanStartedAt = scanner.lastScanStartedAt();
        ctx.provenance.scanCompletedAt = scanner.lastScanCompletedAt();
        ctx.provenance.scanDurationMs = scanner.lastScanDurationMs();
        ctx.provenance.wave1Enabled = config.auditWave1;
        ctx.provenance.wave2Enabled = config.auditWave2;
        ctx.provenance.duplicateIpEnabled = config.detectDuplicateIps;
        ctx.provenance.loopbackEnabled = config.detectLoopbacks;
        ctx.provenance.snmpEnabled = config.snmp.isConfigured();
        ctx.provenance.snmpVersionLabel = formatSnmpVersionLabel(config.snmp.version);
        ctx.provenance.portsSpec = portsSpec.isEmpty() ? defaultPortsSpec() : portsSpec;
        return ctx;
    };

    if (!pdfPath.isEmpty()) {
        const ReportContext ctx = makeCtx();
        QString err;
        if (!exportAuditPdfToFile(buildAuditReportHtml(ctx, model.records()), pdfPath, &err)) {
            QTextStream(stderr) << "Error writing PDF: " << err << "\n";
            return 1;
        }
        if (!asJson && !asCsv && !doPrint) {
            QTextStream(stdout) << "Audit PDF written to " << pdfPath << "\n";
            return 0;
        }
    }

    if (doPrint) {
        const ReportContext ctx = makeCtx();
        QString err;
        if (!printAuditToPrinter(buildAuditReportHtml(ctx, model.records()), printerName, &err)) {
            QTextStream(stderr) << "Error printing audit report: " << err << "\n";
            return 1;
        }
        if (!asJson && !asCsv) {
            QTextStream(stdout) << "Audit report sent to printer"
                                << (printerName.isEmpty() ? QString() : QStringLiteral(" (%1)").arg(printerName))
                                << "\n";
            return 0;
        }
    }

    if (asCsv) {
        QTextStream(stdout) << QString::fromUtf8(buildComprehensiveCsv(model.records(), exportLevel));
        return 0;
    }

    if (asJson) {
        const ReportContext ctx = makeCtx();
        const QJsonObject root = buildUnifiedReportJson(ctx, model.records(), exportLevel);
        QTextStream(stdout) << QString::fromUtf8(QJsonDocument(root).toJson(QJsonDocument::Indented));
        return 0;
    }

    std::printf("%-16s %-24s %-18s %-24s %-20s %s\n",
                "IP", "HOSTNAME", "MAC", "VENDOR", "SERVICES", "PING");
    QVector<HostRecord> duplicateHosts;
    QVector<HostRecord> loopbackHosts;
    QVector<HostRecord> lldpHosts;
    for (const HostRecord &h : model.records()) {
        const QString ping = h.latencyMs >= 0 ? QStringLiteral("%1 ms").arg(h.latencyMs) : QStringLiteral("-");
        std::printf("%-16s %-24s %-18s %-24s %-20s %s\n",
                    qPrintable(h.ip),
                    qPrintable(h.hostname.isEmpty() ? QStringLiteral("-") : h.hostname),
                    qPrintable(h.mac.isEmpty() ? QStringLiteral("-") : h.mac),
                    qPrintable(h.vendor.isEmpty() ? QStringLiteral("-") : h.vendor),
                    qPrintable(h.serviceSummary().isEmpty() ? QStringLiteral("-") : h.serviceSummary()),
                    qPrintable(ping));
        if (h.hasDuplicateIp) {
            duplicateHosts.append(h);
        }
        if (!h.loopbacks.isEmpty()) {
            loopbackHosts.append(h);
        }
        if (!h.lldpNeighbors.isEmpty()) {
            lldpHosts.append(h);
        }
    }

    if (!duplicateHosts.isEmpty()) {
        std::printf("\nDuplicate IP Conflicts (%lld):\n", static_cast<long long>(duplicateHosts.size()));
        for (const HostRecord &h : duplicateHosts) {
            std::printf("  %-16s [%s] %s (%s)\n",
                        qPrintable(h.ip),
                        qPrintable(h.duplicateTimestamp),
                        qPrintable(h.duplicateSummary()),
                        qPrintable(h.duplicateMethod));
        }
    }

    if (!loopbackHosts.isEmpty()) {
        const long long loCount = static_cast<long long>(loopbackHosts.size());
        std::printf("\nLoopback Interfaces (%lld %s):\n", loCount, loCount == 1 ? "host" : "hosts");
        for (const HostRecord &h : loopbackHosts) {
            const QString label = h.hostname.isEmpty() ? h.ip : QStringLiteral("%1 (%2)").arg(h.ip, h.hostname);
            std::printf("  %s -> %s\n",
                        qPrintable(label),
                        qPrintable(h.loopbackSummary()));
        }
    }

    if (!lldpHosts.isEmpty()) {
        const long long lldpCount = static_cast<long long>(lldpHosts.size());
        std::printf("\nLLDP Neighbors (%lld %s):\n", lldpCount, lldpCount == 1 ? "host" : "hosts");
        for (const HostRecord &h : lldpHosts) {
            const QString label = h.hostname.isEmpty() ? h.ip : QStringLiteral("%1 (%2)").arg(h.ip, h.hostname);
            std::printf("  %s -> %s\n",
                        qPrintable(label),
                        qPrintable(h.lldpSummary()));
        }
    }
    return 0;
}

} // namespace

bool isCliInvocation(int argc, char *argv[]) {
    if (argc < 2) {
        return false;
    }
    const QString first = QString::fromLocal8Bit(argv[1]);
    // GUI-only flags stay on the GUI path.
    if (first == QStringLiteral("--demo") || first == QStringLiteral("open")) {
        return false;
    }
    return true;
}

int runCli(const QStringList &args, const QString &version) {
    if (args.size() < 2) {
        printUsage();
        return 0;
    }

    const QString cmd = args.at(1);
    if (cmd == QStringLiteral("-h") || cmd == QStringLiteral("--help") || cmd == QStringLiteral("help")) {
        printUsage();
        return 0;
    }
    if (cmd == QStringLiteral("-v") || cmd == QStringLiteral("--version")) {
        QTextStream(stdout) << "sweep " << version << "\n";
        return 0;
    }
    if (cmd == QStringLiteral("subnets")) {
        return runSubnets(args);
    }
    if (cmd == QStringLiteral("wol")) {
        return runWol(args);
    }
    if (cmd == QStringLiteral("scan")) {
        return runScan(args, version);
    }

    QTextStream(stderr) << "Unknown command: " << cmd << "\nRun 'sweep --help' for usage.\n";
    return 1;
}

} // namespace sweep
