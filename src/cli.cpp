#include "cli.h"

#include "arp.h"
#include "hostmodel.h"
#include "profiles.h"
#include "range.h"
#include "scanner.h"
#include "wol.h"

#include <QEventLoop>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QTextStream>

#include <cstdio>

namespace omalanscan {

namespace {

void printUsage() {
    QTextStream out(stdout);
    out << "Omalanscan — fast, native Linux LAN scanner\n\n"
        << "Usage:\n"
        << "  omalanscan                              Launch desktop UI\n"
        << "  omalanscan --demo                       Launch desktop UI with synthetic RFC 5737 hosts\n"
        << "  omalanscan scan [range] [options]       Scan a subnet or IP range headlessly\n"
        << "  omalanscan subnets [--json]             List active local IPv4 subnets\n"
        << "  omalanscan wol <mac> [options]          Send a Wake-on-LAN magic packet\n"
        << "  omalanscan --help | --version           Show help or version\n\n"
        << "Scan options:\n"
        << "  --json                Output machine-readable JSON\n"
        << "  --ports <spec>        Custom TCP ports (e.g. \"22, 80, Proxmox:8006\")\n"
        << "  --profile <name>      Load target range and ports from a saved profile\n"
        << "  --no-mdns             Skip mDNS / Bonjour discovery\n"
        << "  --no-services         Skip TCP service port probing\n"
        << "  --no-names            Skip reverse DNS and NetBIOS resolution\n\n"
        << "Wake-on-LAN options:\n"
        << "  --broadcast <ip>      Destination IPv4 broadcast address (default 255.255.255.255)\n"
        << "  --port <port>         Destination UDP port (default 9)\n"
        << "  --json                Output machine-readable JSON\n\n"
        << "Examples:\n"
        << "  omalanscan scan > lan-scan.txt\n"
        << "  omalanscan scan --json > lan-scan.json\n"
        << "  omalanscan scan | tee lan-scan.log\n"
        << "  omalanscan scan 192.168.1.0/24 --ports \"22, 80, Proxmox:8006\"\n";
}

QJsonObject hostToJson(const HostRecord &host) {
    QJsonObject obj;
    obj.insert(QStringLiteral("ip"), host.ip);
    obj.insert(QStringLiteral("hostname"), host.hostname);
    obj.insert(QStringLiteral("mac"), host.mac);
    obj.insert(QStringLiteral("vendor"), host.vendor);
    obj.insert(QStringLiteral("workgroup"), host.workgroup);
    obj.insert(QStringLiteral("latencyMs"), host.latencyMs);

    QJsonArray services;
    for (const ServiceInfo &svc : host.services) {
        QJsonObject s;
        s.insert(QStringLiteral("name"), svc.name);
        s.insert(QStringLiteral("port"), svc.port);
        s.insert(QStringLiteral("detail"), svc.detail);
        services.append(s);
    }
    obj.insert(QStringLiteral("services"), services);
    return obj;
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
        QTextStream(stderr) << "Usage: omalanscan wol <mac> [--broadcast <ip>] [--port <n>] [--json]\n";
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

int runScan(const QStringList &args) {
    QString targetSpec;
    QString portsSpec;
    QString profileName;
    bool asJson = false;
    ScanConfig config;

    for (int i = 2; i < args.size(); ++i) {
        const QString &arg = args.at(i);
        if (arg == QStringLiteral("--json")) {
            asJson = true;
        } else if (arg == QStringLiteral("--no-mdns")) {
            config.enableMdns = false;
        } else if (arg == QStringLiteral("--no-services")) {
            config.probeServices = false;
        } else if (arg == QStringLiteral("--no-names")) {
            config.resolveNames = false;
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

    HostModel model;
    Scanner scanner;
    QEventLoop loop;

    QObject::connect(&scanner, &Scanner::hostFound, &model,
                     [&model](const HostRecord &rec) { model.upsertHost(rec); },
                     Qt::QueuedConnection);
    QObject::connect(&scanner, &Scanner::hostUpdated, &model,
                     [&model](const HostRecord &rec) { model.upsertHost(rec); },
                     Qt::QueuedConnection);
    QObject::connect(&scanner, &Scanner::finished, &loop,
                     [&loop](bool) { loop.quit(); },
                     Qt::QueuedConnection);

    scanner.start(parsedRange.hosts, config);
    loop.exec();

    if (asJson) {
        QJsonArray hostsArr;
        for (const HostRecord &h : model.records()) {
            hostsArr.append(hostToJson(h));
        }
        QJsonObject root;
        root.insert(QStringLiteral("range"), targetSpec);
        root.insert(QStringLiteral("totalTargets"), parsedRange.hosts.size());
        root.insert(QStringLiteral("aliveCount"), model.rowCount());
        root.insert(QStringLiteral("hosts"), hostsArr);
        QTextStream(stdout) << QString::fromUtf8(QJsonDocument(root).toJson(QJsonDocument::Indented));
        return 0;
    }

    std::printf("%-16s %-24s %-18s %-24s %-20s %s\n",
                "IP", "HOSTNAME", "MAC", "VENDOR", "SERVICES", "PING");
    for (const HostRecord &h : model.records()) {
        const QString ping = h.latencyMs >= 0 ? QStringLiteral("%1 ms").arg(h.latencyMs) : QStringLiteral("-");
        std::printf("%-16s %-24s %-18s %-24s %-20s %s\n",
                    qPrintable(h.ip),
                    qPrintable(h.hostname.isEmpty() ? QStringLiteral("-") : h.hostname),
                    qPrintable(h.mac.isEmpty() ? QStringLiteral("-") : h.mac),
                    qPrintable(h.vendor.isEmpty() ? QStringLiteral("-") : h.vendor),
                    qPrintable(h.serviceSummary().isEmpty() ? QStringLiteral("-") : h.serviceSummary()),
                    qPrintable(ping));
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
        QTextStream(stdout) << "omalanscan " << version << "\n";
        return 0;
    }
    if (cmd == QStringLiteral("subnets")) {
        return runSubnets(args);
    }
    if (cmd == QStringLiteral("wol")) {
        return runWol(args);
    }
    if (cmd == QStringLiteral("scan")) {
        return runScan(args);
    }

    QTextStream(stderr) << "Unknown command: " << cmd << "\nRun 'omalanscan --help' for usage.\n";
    return 1;
}

} // namespace omalanscan
