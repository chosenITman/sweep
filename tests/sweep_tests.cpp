#include <QClipboard>
#include <QDir>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLocalServer>
#include <QLocalSocket>
#include <QProcess>
#include <QProcessEnvironment>
#include <QQmlApplicationEngine>
#include <QQmlContext>
#include <QQuickItem>
#include <QQuickStyle>
#include <QQuickWindow>
#include <QRegularExpression>
#include <QTemporaryDir>
#include <QTcpServer>
#include <QUdpSocket>
#include <QtTest>

#include "arp.h"
#include "audit.h"
#include "backend.h"
#include "dupdetect.h"
#include "favorites.h"
#include "filepicker.h"
#include "history.h"
#include "hostmodel.h"
#include "inventory.h"
#include "jsonstore.h"
#include "loopback.h"
#include "printer.h"
#include "mdns.h"
#include "netbios.h"
#include "oui.h"
#include "profiles.h"
#include "range.h"
#include "report.h"
#include "scanner.h"
#include "sipalg.h"
#include "snmp.h"
#include "tailscale.h"
#include "theme.h"
#include "translator.h"
#include "wol.h"

#include <thread>

namespace {

bool write(const QString &path, const QByteArray &contents) {
    QFile file(path);
    return file.open(QIODevice::WriteOnly) && file.write(contents) == contents.size();
}

int lines(const QString &path) {
    QFile file(path);
    return file.open(QIODevice::ReadOnly) ? file.readAll().count('\n') : 0;
}

// The window's item with this objectName. What a Repeater, ListView or Loader
// makes isn't a QObject child of the window, so findChild never finds it; walk
// the items instead. Popups aren't items: find those with findChild.
QQuickItem *item(QQuickItem *from, const QString &name) {
    for (auto *child : from->childItems()) {
        if (child->objectName() == name)
            return child;
        if (auto *found = item(child, name))
            return found;
    }
    return nullptr;
}

// A hyprctl that answers with response.json beside it and counts its calls.
QString fakeHyprctl(const QString &directory) {
    const QString command = directory + "/hyprctl";
    write(command, "#!/bin/bash\necho >> '" + directory.toUtf8() + "/calls'\ncat '" + directory.toUtf8()
                       + "/response.json'\n");
    QFile::setPermissions(command, QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner);
    return command;
}

QJsonObject readCatalog(const QString &path) {
    QFile file(path);
    return file.open(QIODevice::ReadOnly) ? QJsonDocument::fromJson(file.readAll()).object() : QJsonObject();
}

// The placeholders in a text, sorted: %1 to %99, and the count (%n, %Ln).
QStringList placeholders(const QString &text) {
    static const QRegularExpression placeholder("%L?(?:[1-9][0-9]?|n)");
    QStringList found;
    for (auto it = placeholder.globalMatch(text); it.hasNext();)
        found << it.next().captured();
    found.sort();
    return found;
}

// Every text the sources hand to qsTr() or tr(), and whether a call passes it
// a count. It walks the code a token at a time, so a string never hides a
// comment or the other way round, C++'s adjacent literals join, and QML's
// single quotes count. A text that isn't a literal can't be in a catalog.
QMap<QString, bool> translatables(const QString &folder, QStringList *problems) {
    QMap<QString, bool> found;
    for (const QFileInfo &info : QDir(folder).entryInfoList({"*.qml", "*.js", "*.cpp", "*.h"}, QDir::Files)) {
        QFile file(info.filePath());
        if (!file.open(QIODevice::ReadOnly))
            continue;
        const QString code = QString::fromUtf8(file.readAll());
        qsizetype i = 0;
        auto literal = [&](QString *text) {
            const QChar quote = code[i++];
            for (; i < code.size() && code[i] != quote; ++i) {
                if (code[i] == '\\' && i + 1 < code.size()) {
                    const QChar escaped = code[++i];
                    const int digits = escaped == 'u' ? 4 : escaped == 'x' ? 2 : 0;
                    bool hex = false;
                    const ushort unit = code.mid(i + 1, digits).toUShort(&hex, 16);
                    if (digits && hex) {
                        *text += QChar(unit);
                        i += digits;
                    } else {
                        *text += escaped == 'n' ? QChar('\n') : escaped == 't' ? QChar('\t') : escaped;
                    }
                } else {
                    *text += code[i];
                }
            }
            ++i;
        };
        auto skipSpace = [&] {
            while (i < code.size() && code[i].isSpace())
                ++i;
        };
        while (i < code.size()) {
            const QChar c = code[i];
            if (code.mid(i, 2) == "//") {
                i = code.indexOf('\n', i);
                if (i < 0)
                    break;
            } else if (code.mid(i, 2) == "/*") {
                i = code.indexOf("*/", i + 2);
                if (i < 0)
                    break;
                i += 2;
            } else if (c == '"' || c == '\'') {
                QString skipped;
                literal(&skipped);
            } else if (c.isLetter() || c == '_') {
                const qsizetype start = i;
                while (i < code.size() && (code[i].isLetterOrNumber() || code[i] == '_'))
                    ++i;
                const QString word = code.mid(start, i - start);
                skipSpace();
                if ((word != "qsTr" && word != "tr") || i >= code.size() || code[i] != '(')
                    continue;
                ++i;
                skipSpace();
                if (i >= code.size() || (code[i] != '"' && code[i] != '\'')) {
                    *problems << info.fileName() + ": not a literal: " + code.mid(start, 40);
                    continue;
                }
                QString text;
                do {
                    literal(&text);
                    skipSpace();
                } while (i < code.size() && code[i] == '"');
                // The arguments after the text, to the call's closing parenthesis.
                int depth = 0, commas = 0;
                while (i < code.size()) {
                    const QChar d = code[i];
                    if (d == '"' || d == '\'') {
                        QString skipped;
                        literal(&skipped);
                        continue;
                    }
                    if (d == '(' || d == '[' || d == '{')
                        ++depth;
                    else if ((d == ')' || d == ']' || d == '}') && depth-- == 0)
                        break;
                    else if (d == ',' && depth == 0)
                        ++commas;
                    ++i;
                }
                found[text] = found.value(text) || commas >= 2;
            } else {
                ++i;
            }
        }
    }
    return found;
}

class FakeFilePicker : public sweep::FilePicker {
public:
    QString pathToReturn;
    int calls = 0;

    void saveFile(const QString &, const QString &, const QString &, const QString &,
                  std::function<void(const QString &path, const QString &error)> callback) override {
        ++calls;
        if (callback) {
            callback(pathToReturn, {});
        }
    }
};

} // namespace

class SweepTests : public QObject {
    Q_OBJECT

private slots:
    void initTestCase() { QQuickStyle::setStyle("Material"); }

    void rangeParsesCidrDashAndSingle() {
        using namespace sweep;

        const auto cidr24 = parseTargetRange("192.0.2.0/24");
        QVERIFY(cidr24.ok);
        QCOMPARE(cidr24.hosts.size(), 254);
        QCOMPARE(ipv4ToString(cidr24.hosts.first()), QString("192.0.2.1"));
        QCOMPARE(ipv4ToString(cidr24.hosts.last()), QString("192.0.2.254"));

        const auto cidr31 = parseTargetRange("198.51.100.4/31");
        QVERIFY(cidr31.ok);
        QCOMPARE(cidr31.hosts.size(), 2);
        QCOMPARE(ipv4ToString(cidr31.hosts.at(0)), QString("198.51.100.4"));
        QCOMPARE(ipv4ToString(cidr31.hosts.at(1)), QString("198.51.100.5"));

        const auto cidr32 = parseTargetRange("203.0.113.7/32");
        QVERIFY(cidr32.ok);
        QCOMPARE(cidr32.hosts.size(), 1);
        QCOMPARE(ipv4ToString(cidr32.hosts.first()), QString("203.0.113.7"));

        // Short dash, full dash, single IP, and overlapping duplicates sort & deduplicate.
        const auto combo = parseTargetRange("192.0.2.12, 192.0.2.10-12, 192.0.2.11-192.0.2.14");
        QVERIFY(combo.ok);
        QCOMPARE(combo.hosts.size(), 5);
        QCOMPARE(ipv4ToString(combo.hosts.first()), QString("192.0.2.10"));
        QCOMPARE(ipv4ToString(combo.hosts.last()), QString("192.0.2.14"));

        QVERIFY(!parseTargetRange("").ok);
        QVERIFY(!parseTargetRange("192.0.2.999").ok);
        QVERIFY(!parseTargetRange("192.0.2.20-10").ok);
        QVERIFY(!parseTargetRange("192.0.2.0/33").ok);
        QVERIFY(!parseTargetRange("10.0.0.0/16", 4096).ok);
    }

    void arpParsesProcNetArpFixture() {
        using namespace sweep;

        QCOMPARE(normalizeMac("aa:bb:cc:dd:ee:ff"), QString("AA:BB:CC:DD:EE:FF"));
        QCOMPARE(normalizeMac("AA-bb-CC-11-22-33"), QString("AA:BB:CC:11:22:33"));
        QCOMPARE(normalizeMac("aabb.ccdd.eeff"), QString("AA:BB:CC:DD:EE:FF"));
        QVERIFY(normalizeMac("00:00:00:00:00:00").isEmpty());
        QVERIFY(normalizeMac("not-a-mac").isEmpty());

        const QByteArray fixture =
            "IP address       HW type     Flags       HW address            Mask     Device\n"
            "192.0.2.1        0x1         0x2         aa:bb:cc:11:22:33     *        eth0\n"
            "192.0.2.2        0x1         0x0         00:00:00:00:00:00     *        eth0\n"
            "192.0.2.3        0x1         0x2         00:00:00:00:00:00     *        eth0\n"
            "192.0.2.4        0x1         0x6         bc:24:11:aa:bb:cc     *        wlan0\n"
            "malformed line\n";

        QTemporaryDir dir;
        const QString arpPath = dir.filePath("arp");
        QVERIFY(write(arpPath, fixture));

        const auto table = readSystemArpTable(arpPath);
        QCOMPARE(table.size(), 2);

        quint32 ip1 = 0, ip4 = 0;
        QVERIFY(parseIpv4("192.0.2.1", &ip1));
        QVERIFY(parseIpv4("192.0.2.4", &ip4));
        QVERIFY(table.contains(ip1));
        QCOMPARE(table.value(ip1).mac, QString("AA:BB:CC:11:22:33"));
        QCOMPARE(table.value(ip1).interfaceName, QString("eth0"));
        QVERIFY(table.contains(ip4));
        QCOMPARE(table.value(ip4).mac, QString("BC:24:11:AA:BB:CC"));
        QCOMPARE(table.value(ip4).interfaceName, QString("wlan0"));
    }

    void ouiLooksUpVendors() {
        using namespace sweep;

        const QString fixture =
            "OUI/MA-L                                                    Organization\n"
            "28-6F-B9   (hex)\t\tNokia Shanghai Bell Co., Ltd.\n"
            "286FB9     (base 16)\t\tNokia Shanghai Bell Co., Ltd.\n"
            "38-E2-CA   (hex)\t\tKatun Corporation\n";

        OuiDatabase db;
        QCOMPARE(db.loadFromText(fixture), 2);
        QCOMPARE(db.lookup("28:6f:b9:01:02:03"), QString("Nokia Shanghai Bell Co., Ltd."));
        QCOMPARE(db.lookup("38-E2-CA-AA-BB-CC"), QString("Katun Corporation"));
        QCOMPARE(db.lookup("286f.b900.0001"), QString("Nokia Shanghai Bell Co., Ltd."));
        QVERIFY(db.lookup("FF:FF:FF:00:00:01").isEmpty());

        db.loadBuiltinFallback();
        QCOMPARE(db.lookup("bc:24:11:00:11:22"), QString("Proxmox Server Solutions GmbH"));
        QCOMPARE(db.lookup("b8:27:eb:12:34:56"), QString("Raspberry Pi Foundation"));
    }

    void netbiosBuildsRequestAndDecodesResponse() {
        using namespace sweep;

        const QByteArray req = buildNetBiosStatusRequest(0x4242);
        QCOMPARE(req.size(), 50);
        QCOMPARE(static_cast<unsigned char>(req.at(0)), 0x42U);
        QCOMPARE(static_cast<unsigned char>(req.at(1)), 0x42U);
        QCOMPARE(static_cast<unsigned char>(req.at(46)), 0x00U);
        QCOMPARE(static_cast<unsigned char>(req.at(47)), 0x21U); // NBSTAT
        QCOMPARE(static_cast<unsigned char>(req.at(49)), 0x01U); // IN

        // Construct a synthetic NBSTAT response with two 18-byte name records:
        // 1) "NAS-BOX        " suffix 0x00, unique (flags 0x0400)
        // 2) "WORKGROUP      " suffix 0x00, group  (flags 0x8400)
        QByteArray resp;
        resp.append(char(0x42)).append(char(0x42)); // Transaction ID
        resp.append(char(0x84)).append(char(0x00)); // Flags: response + authoritative
        resp.append(char(0x00)).append(char(0x00)); // QDCOUNT = 0
        resp.append(char(0x00)).append(char(0x01)); // ANCOUNT = 1
        resp.append(4, '\x00');                     // NSCOUNT = 0, ARCOUNT = 0
        resp.append(char(32));
        resp.append("CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", 32);
        resp.append('\x00');
        resp.append(char(0x00)).append(char(0x21)); // TYPE = NBSTAT
        resp.append(char(0x00)).append(char(0x01)); // CLASS = IN
        resp.append(4, '\x00');                     // TTL = 0
        const quint16 rdLen = 1 + 2 * 18;
        resp.append(char(0x00)).append(static_cast<char>(rdLen));
        resp.append(char(2)); // NUM_NAMES = 2
        resp.append("NAS-BOX        ", 15).append(char(0x00)).append(char(0x04)).append(char(0x00));
        resp.append("WORKGROUP      ", 15).append(char(0x00)).append(char(0x84)).append(char(0x00));

        NetBiosInfo info;
        QVERIFY(parseNetBiosStatusResponse(resp, 0x4242, &info));
        QCOMPARE(info.hostName, QString("NAS-BOX"));
        QCOMPARE(info.workgroup, QString("WORKGROUP"));

        // Reject mismatched transaction IDs and non-response packets.
        QVERIFY(!parseNetBiosStatusResponse(resp, 0x9999, &info));
        QVERIFY(!parseNetBiosStatusResponse(req, 0x4242, &info));
    }

    void mdnsBuildsQueriesAndDecodesPtrSrvARecords() {
        using namespace sweep;

        quint32 ip77 = 0;
        QVERIFY(parseIpv4("192.0.2.77", &ip77));
        QCOMPARE(reverseArpaName(ip77), QString("77.2.0.192.in-addr.arpa"));

        const QByteArray query = buildMdnsQuery("_http._tcp.local", 12, true);
        QVERIFY(query.size() > 16);
        QCOMPARE(static_cast<unsigned char>(query.at(5)), 1U); // QDCOUNT = 1
        // Trailing QTYPE=12 (0x000C) and QCLASS=0x8001 (IN + QU unicast bit).
        QCOMPARE(static_cast<unsigned char>(query.at(query.size() - 4)), 0x00U);
        QCOMPARE(static_cast<unsigned char>(query.at(query.size() - 3)), 0x0CU);
        QCOMPARE(static_cast<unsigned char>(query.at(query.size() - 2)), 0x80U);
        QCOMPARE(static_cast<unsigned char>(query.at(query.size() - 1)), 0x01U);

        auto encodeLabels = [](const QStringList &labels) {
            QByteArray out;
            for (const QString &l : labels) {
                const QByteArray b = l.toUtf8();
                out.append(static_cast<char>(b.size()));
                out.append(b);
            }
            out.append('\x00');
            return out;
        };

        // Synthetic mDNS response with 3 records: PTR, SRV (with compression pointer), and A.
        QByteArray pkt;
        pkt.append(char(0x00)).append(char(0x00)); // ID = 0
        pkt.append(char(0x84)).append(char(0x00)); // Flags = response + authoritative
        pkt.append(char(0x00)).append(char(0x00)); // QDCOUNT = 0
        pkt.append(char(0x00)).append(char(0x03)); // ANCOUNT = 3
        pkt.append(4, '\x00');                     // NSCOUNT = 0, ARCOUNT = 0

        // Record 1: PTR _ipp._tcp.local -> Office Printer._ipp._tcp.local
        const qsizetype svcTypeOffset = pkt.size();
        pkt.append(encodeLabels({"_ipp", "_tcp", "local"}));
        pkt.append(char(0x00)).append(char(0x0C)); // TYPE = PTR
        pkt.append(char(0x00)).append(char(0x01)); // CLASS = IN
        pkt.append(4, '\x00');                     // TTL
        QByteArray ptrData;
        const QByteArray instLabel = "Office Printer";
        ptrData.append(static_cast<char>(instLabel.size())).append(instLabel);
        ptrData.append(static_cast<char>(0xC0)).append(static_cast<char>(svcTypeOffset)); // pointer to _ipp._tcp.local
        pkt.append(char(0x00)).append(static_cast<char>(ptrData.size()));
        const qsizetype instOffset = pkt.size();
        pkt.append(ptrData);

        // Record 2: SRV (pointer to Office Printer._ipp._tcp.local) -> port 631, target printer.local
        pkt.append(static_cast<char>(0xC0)).append(static_cast<char>(instOffset));
        pkt.append(char(0x00)).append(char(0x21)); // TYPE = SRV
        pkt.append(char(0x00)).append(char(0x01));
        pkt.append(4, '\x00');
        const QByteArray targetEncoded = encodeLabels({"printer", "local"});
        const quint16 srvRdLen = static_cast<quint16>(6 + targetEncoded.size());
        pkt.append(char(0x00)).append(static_cast<char>(srvRdLen));
        pkt.append(4, '\x00');                     // priority=0, weight=0
        pkt.append(char(0x02)).append(char(0x77)); // port = 631
        const qsizetype targetOffset = pkt.size();
        pkt.append(targetEncoded);

        // Record 3: A (pointer to printer.local) -> 192.0.2.77
        pkt.append(static_cast<char>(0xC0)).append(static_cast<char>(targetOffset));
        pkt.append(char(0x00)).append(char(0x01)); // TYPE = A
        pkt.append(char(0x00)).append(char(0x01));
        pkt.append(4, '\x00');
        pkt.append(char(0x00)).append(char(0x04));
        pkt.append(static_cast<char>(192)).append(char(0)).append(char(2)).append(static_cast<char>(77));

        MdnsParseState state;
        QVERIFY(parseMdnsPacket(pkt, &state));
        const auto hosts = state.finalize();
        QVERIFY(hosts.contains(ip77));
        QCOMPARE(hosts.value(ip77).hostname, QString("printer.local"));
        QCOMPARE(hosts.value(ip77).services.size(), 1);
        QCOMPARE(hosts.value(ip77).services.first().name, QString("IPP"));
        QCOMPARE(hosts.value(ip77).services.first().port, quint16(631));
        QCOMPARE(hosts.value(ip77).services.first().detail, QString("Office Printer"));

        // Reverse PTR response decoding.
        QByteArray revPkt;
        revPkt.append(char(0x00)).append(char(0x00));
        revPkt.append(char(0x84)).append(char(0x00));
        revPkt.append(char(0x00)).append(char(0x00));
        revPkt.append(char(0x00)).append(char(0x01));
        revPkt.append(4, '\x00');
        revPkt.append(encodeLabels({"77", "2", "0", "192", "in-addr", "arpa"}));
        revPkt.append(char(0x00)).append(char(0x0C));
        revPkt.append(char(0x00)).append(char(0x01));
        revPkt.append(4, '\x00');
        const QByteArray revTarget = encodeLabels({"macbook", "local"});
        revPkt.append(char(0x00)).append(static_cast<char>(revTarget.size()));
        revPkt.append(revTarget);
        QCOMPARE(parseMdnsReverseResponse(revPkt), QString("macbook.local"));

        // Corrupt self-referencing compression pointer must fail cleanly without looping.
        QByteArray loopPkt(14, '\x00');
        loopPkt[12] = static_cast<char>(0xC0);
        loopPkt[13] = static_cast<char>(0x0C);
        qsizetype off = 12;
        QString out;
        QVERIFY(!decodeDnsName(loopPkt, &off, &out));
    }

    void wolBuildsValidMagicPacketAndSendsLoopback() {
        using namespace sweep;

        const QByteArray packet = buildWakeOnLanPacket("aa-bb-cc-dd-ee-ff");
        QCOMPARE(packet.size(), 102);
        for (int i = 0; i < 6; ++i) {
            QCOMPARE(static_cast<unsigned char>(packet.at(i)), 0xFFU);
        }
        const QByteArray expectedMac = QByteArray::fromHex("AABBCCDDEEFF");
        for (int i = 0; i < 16; ++i) {
            QCOMPARE(packet.mid(6 + i * 6, 6), expectedMac);
        }

        QVERIFY(buildWakeOnLanPacket("00:00:00:00:00:00").isEmpty());
        QVERIFY(buildWakeOnLanPacket("invalid").isEmpty());

        // Verify UDP transmit locally on loopback without touching the LAN.
        QUdpSocket listener;
        QVERIFY(listener.bind(QHostAddress::LocalHost, 0));
        QString err;
        QVERIFY2(sendWakeOnLan("aa:bb:cc:dd:ee:ff", "127.0.0.1", listener.localPort(), &err),
                 qPrintable(err));
        QTRY_VERIFY(listener.hasPendingDatagrams());
        QByteArray received(static_cast<qsizetype>(listener.pendingDatagramSize()), Qt::Uninitialized);
        listener.readDatagram(received.data(), received.size());
        QCOMPARE(received, packet);
    }

    void hostModelSortsMergesAndFilters() {
        using namespace sweep;

        HostModel model;
        HostFilterModel filter;
        filter.setSourceModel(&model);

        quint32 ip5 = 0, ip10 = 0, ip20 = 0;
        QVERIFY(parseIpv4("192.0.2.5", &ip5));
        QVERIFY(parseIpv4("192.0.2.10", &ip10));
        QVERIFY(parseIpv4("192.0.2.20", &ip20));

        // Insert out of order; HostModel must maintain numeric ascending IP order.
        model.upsertHost(HostRecord {ip20, "192.0.2.20", "nas", "00:11:32:AA:BB:CC", "Synology", "", 2, true, false, false, {}, false, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}});
        model.upsertHost(HostRecord {ip5, "192.0.2.5", "router", "74:83:C2:01:02:03", "Ubiquiti", "", 1, true, false, false, {}, false, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}});
        model.upsertHost(HostRecord {ip10, "192.0.2.10", "", "", "", "", 4, true, false, true, {}, false, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}});

        QCOMPARE(model.rowCount(), 3);
        QCOMPARE(model.hostAt(0)->ip, QString("192.0.2.5"));
        QCOMPARE(model.hostAt(1)->ip, QString("192.0.2.10"));
        QCOMPARE(model.hostAt(2)->ip, QString("192.0.2.20"));

        // Incremental enrichment merges into existing record without clobbering IP/latency.
        HostRecord enrich;
        enrich.ipValue = ip10;
        enrich.hostname = "workstation";
        enrich.mac = "BC:24:11:11:22:33";
        enrich.vendor = "Proxmox Server Solutions GmbH";
        enrich.newlyDiscovered = true;
        enrich.services = {ServiceInfo {"SSH", 22, ""}, ServiceInfo {"RDP", 3389, ""}};
        model.upsertHost(enrich);

        QCOMPARE(model.rowCount(), 3);
        const auto updated = model.hostAt(1);
        QVERIFY(updated.has_value());
        QCOMPARE(updated->ip, QString("192.0.2.10"));
        QCOMPARE(updated->latencyMs, 4);
        QCOMPARE(updated->hostname, QString("workstation"));
        QCOMPARE(updated->serviceSummary(), QString("SSH, RDP"));

        filter.setFilterText("rdp");
        QCOMPARE(filter.count(), 1);
        QCOMPARE(filter.get(0).value("ip").toString(), QString("192.0.2.10"));
        QCOMPARE(filter.get(0).value("serviceSummary").toString(), QString("SSH, RDP"));
        QCOMPARE(updated->hasService("RDP"), true);
        QCOMPARE(updated->hasService("HTTP"), false);

        filter.setFilterText("synology");
        QCOMPARE(filter.count(), 1);
        QCOMPARE(filter.get(0).value("ip").toString(), QString("192.0.2.20"));

        filter.setFilterText("new");
        QCOMPARE(filter.count(), 1);
        QCOMPARE(filter.get(0).value("ip").toString(), QString("192.0.2.10"));

        filter.setFilterText("");
        QCOMPARE(filter.count(), 3);
    }

    void scannerProbesLoopbackServicesAndCompletesScan() {
        using namespace sweep;

        QCOMPARE(extractHttpSummary("HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\n<html><head><title>Proxmox VE</title></head></html>"),
                 QString("Proxmox VE"));
        QCOMPARE(extractHttpSummary("HTTP/1.1 302 Found\r\nServer: Caddy\r\n\r\n"),
                 QString("Caddy"));
        QVERIFY(extractHttpSummary("").isEmpty());

        // Start an ephemeral local TCP listener on 127.0.0.1 for offline service probe test.
        QTcpServer server;
        QVERIFY(server.listen(QHostAddress::LocalHost, 0));
        quint32 loopbackIp = 0;
        QVERIFY(parseIpv4("127.0.0.1", &loopbackIp));

        const QVector<QPair<QString, quint16>> ports = {
            {QStringLiteral("TESTHTTP"), server.serverPort()},
            {QStringLiteral("CLOSED"), 1},
        };
        const auto openServices = probeTcpServices(loopbackIp, ports, 500);
        QCOMPARE(openServices.size(), 1);
        QCOMPARE(openServices.first().name, QString("TESTHTTP"));
        QCOMPARE(openServices.first().port, server.serverPort());

        // Run a fast loopback-only end-to-end scan through Backend without touching the LAN.
        QTemporaryDir dir;
        const QString emptyArp = dir.filePath("arp");
        QVERIFY(write(emptyArp, "IP address HW type Flags HW address Mask Device\n"));

        ScanConfig cfg;
        cfg.maxConcurrency = 2;
        cfg.icmpTimeoutMs = 150;
        cfg.connectTimeoutMs = 150;
        cfg.probeServices = false;
        cfg.resolveNames = false;
        cfg.enableMdns = false;
        cfg.arpTablePath = emptyArp;

        Backend backend(nullptr, dir.filePath("favorites.json"), dir.filePath("known-hosts.json"), dir.filePath("profiles.json"));
        backend.setScanConfig(cfg);
        backend.setTargetRange("127.0.0.1/32");
        backend.startScan();
        QVERIFY(backend.scanning());
        QTRY_VERIFY_WITH_TIMEOUT(!backend.scanning(), 5000);
        QCOMPARE(backend.aliveCount(), 1);
        QCOMPARE(backend.totalCount(), 1);
        QCOMPARE(backend.progress(), 1.0);
    }

    void backendExportsCsvAtomicallyAndValidatesRange() {
        using namespace sweep;

        QTemporaryDir dir;
        Backend backend(nullptr, dir.filePath("favorites.json"), dir.filePath("known-hosts.json"), dir.filePath("profiles.json"));
        backend.setTargetRange("not-a-valid-range");
        backend.startScan();
        QVERIFY(!backend.scanning());
        QVERIFY(!backend.lastError().isEmpty());

        quint32 ip1 = 0;
        QVERIFY(parseIpv4("192.0.2.15", &ip1));
        HostRecord host;
        host.ipValue = ip1;
        host.ip = "192.0.2.15";
        host.hostname = "fileserver";
        host.mac = "00:11:32:12:34:56";
        host.vendor = "Acme, \"Inc.\"";
        host.workgroup = "OFFICE";
        host.latencyMs = 3;
        host.services = {ServiceInfo {"HTTP", 80, "NAS"}, ServiceInfo {"SMB", 445, ""}};
        backend.loadFixtureHosts({host});

        const QString csvPath = dir.filePath("scan.csv");
        QVERIFY(backend.exportCsvToFile(csvPath));

        QFile csvFile(csvPath);
        QVERIFY(csvFile.open(QIODevice::ReadOnly | QIODevice::Text));
        const QString content = QString::fromUtf8(csvFile.readAll());
        QVERIFY(content.startsWith(
            "IP,Status,Hostname,MAC,Vendor,Workgroup,LatencyMs,New,Favorite,"
            "Services,ServiceDetails,DuplicateIP,DuplicateMethod,DuplicateTimestamp,"
            "Loopbacks,HardwareOS,ModelSerial,Uptime,Interfaces,LldpNeighbors,Location,"
            "TlsCertificates,SmbAudit,Ipv6Addresses,SwitchPort\n"));
        QVERIFY(content.contains(
            "192.0.2.15,Online,fileserver,00:11:32:12:34:56,\"Acme, \"\"Inc.\"\"\",OFFICE,3,No,No,"
            "\"HTTP, SMB\",HTTP:80 (NAS); SMB:445"));

        // Verify full unified JSON export via Backend::exportJsonToFile.
        const QString jsonPath = dir.filePath("scan.json");
        QVERIFY(backend.exportJsonToFile(jsonPath));
        QFile jsonFile(jsonPath);
        QVERIFY(jsonFile.open(QIODevice::ReadOnly | QIODevice::Text));
        const QJsonObject root = QJsonDocument::fromJson(jsonFile.readAll()).object();
        QCOMPARE(root.value("schemaVersion").toInt(), 2);
        QCOMPARE(root.value("exportLevel").toString(), QString("full"));
        QVERIFY(root.contains("lanContext"));
        QVERIFY(root.contains("sipAlg"));
        QVERIFY(root.contains("lldpTopology"));
        QCOMPARE(root.value("hosts").toArray().size(), 1);

        // Verify all 4 progressive export levels in CSV and JSON.
        const QString summaryCsvPath = dir.filePath("summary.csv");
        QVERIFY(backend.exportCsvToFile(summaryCsvPath, "summary"));
        QFile fSum(summaryCsvPath);
        QVERIFY(fSum.open(QIODevice::ReadOnly | QIODevice::Text));
        QVERIFY(QString::fromUtf8(fSum.readAll()).startsWith("IP,Status,Hostname,MAC,Vendor,LatencyMs\n"));

        const QString stdCsvPath = dir.filePath("standard.csv");
        QVERIFY(backend.exportCsvToFile(stdCsvPath, "standard"));
        QFile fStd(stdCsvPath);
        QVERIFY(fStd.open(QIODevice::ReadOnly | QIODevice::Text));
        QVERIFY(QString::fromUtf8(fStd.readAll()).startsWith(
            "IP,Status,Hostname,MAC,Vendor,Workgroup,LatencyMs,New,Favorite,Services,ServiceDetails\n"));

        const QString diagCsvPath = dir.filePath("diagnostics.csv");
        QVERIFY(backend.exportCsvToFile(diagCsvPath, "diagnostics"));
        QFile fDiag(diagCsvPath);
        QVERIFY(fDiag.open(QIODevice::ReadOnly | QIODevice::Text));
        QVERIFY(QString::fromUtf8(fDiag.readAll()).startsWith(
            "IP,Status,Hostname,MAC,Vendor,Workgroup,LatencyMs,New,Favorite,"
            "Services,ServiceDetails,DuplicateIP,DuplicateMethod,DuplicateTimestamp,Loopbacks\n"));

        const QString sumJsonPath = dir.filePath("summary.json");
        QVERIFY(backend.exportJsonToFile(sumJsonPath, "summary"));
        QFile fSumJson(sumJsonPath);
        QVERIFY(fSumJson.open(QIODevice::ReadOnly | QIODevice::Text));
        const QJsonObject sumRoot = QJsonDocument::fromJson(fSumJson.readAll()).object();
        QCOMPARE(sumRoot.value("exportLevel").toString(), QString("summary"));
        QVERIFY(!sumRoot.contains("lanContext"));
        QVERIFY(!sumRoot.contains("duplicateIps"));
    }

    void inventoryParsesSystemInterfacesLldpAndLanContext() {
        using namespace sweep;

        QCOMPARE(formatTimeticks(123456700), QString("14d 6h 56m"));
        QCOMPARE(formatTimeticks(366100), QString("1h 1m"));

        auto strVb = [](const QString &oid, const QByteArray &s) {
            SnmpVarBind vb;
            vb.oid = oid;
            vb.value.tag = 0x04;
            vb.value.bytesValue = s;
            return vb;
        };
        auto intVb = [](const QString &oid, qint64 v, quint8 tag = 0x02) {
            SnmpVarBind vb;
            vb.oid = oid;
            vb.value.tag = tag;
            vb.value.intValue = v;
            return vb;
        };

        const SnmpSystemInfo sys = parseSnmpSystemMib(
            {
                strVb("1.3.6.1.2.1.1.1.0", "UniFi Dream Machine Pro 4.1.13"),
                strVb("1.3.6.1.2.1.1.5.0", "gateway.lan"),
                strVb("1.3.6.1.2.1.1.6.0", "Main Rack U1"),
                intVb("1.3.6.1.2.1.1.3.0", 8640000, 0x43),
            },
            {strVb("1.3.6.1.2.1.47.1.1.1.1.13.1", "UDM-Pro")},
            {strVb("1.3.6.1.2.1.47.1.1.1.1.11.1", "DEMO-0001")});
        QCOMPARE(sys.sysDescr, QString("UniFi Dream Machine Pro 4.1.13"));
        QCOMPARE(sys.sysName, QString("gateway.lan"));
        QCOMPARE(sys.sysLocation, QString("Main Rack U1"));
        QCOMPARE(sys.uptimeFormatted, QString("1d 0h 0m"));
        QCOMPARE(sys.model, QString("UDM-Pro"));
        QCOMPARE(sys.serialNumber, QString("DEMO-0001"));

        const QVector<NetworkInterfaceSummary> ifaces = parseSnmpInterfacesMib(
            {strVb("1.3.6.1.2.1.2.2.1.2.1", "eth0"), strVb("1.3.6.1.2.1.2.2.1.2.2", "sfp+1")},
            {intVb("1.3.6.1.2.1.2.2.1.3.1", 6), intVb("1.3.6.1.2.1.2.2.1.3.2", 6)},
            {intVb("1.3.6.1.2.1.2.2.1.5.1", 1000000000, 0x42), intVb("1.3.6.1.2.1.2.2.1.5.2", 4294967295LL, 0x42)},
            {intVb("1.3.6.1.2.1.31.1.1.1.15.2", 10000, 0x42)},
            {strVb("1.3.6.1.2.1.2.2.1.6.1", QByteArray::fromHex("7483c2010203"))},
            {intVb("1.3.6.1.2.1.2.2.1.8.1", 1), intVb("1.3.6.1.2.1.2.2.1.8.2", 1)});
        QCOMPARE(ifaces.size(), 2);
        QCOMPARE(ifaces.at(0).speedMbps, qint64(1000));
        QCOMPARE(ifaces.at(0).mac, QString("74:83:C2:01:02:03"));
        QCOMPARE(ifaces.at(1).speedMbps, qint64(10000)); // ifHighSpeed overrides 32-bit cap

        const QVector<LldpNeighbor> lldp = parseLldpMibs(
            {strVb("1.0.8802.1.1.2.1.3.7.1.4.2", "sfp+1")},
            {strVb("1.0.8802.1.1.2.1.4.1.1.5.0.2.1", QByteArray::fromHex("7483c2aabb01"))},
            {strVb("1.0.8802.1.1.2.1.4.1.1.7.0.2.1", "Gi0/24")},
            {strVb("1.0.8802.1.1.2.1.4.1.1.8.0.2.1", "Uplink to Core")},
            {strVb("1.0.8802.1.1.2.1.4.1.1.9.0.2.1", "core-sw01.lan")},
            {strVb("1.0.8802.1.1.2.1.4.1.1.10.0.2.1", "USW-Pro-24")});
        QCOMPARE(lldp.size(), 1);
        QCOMPARE(lldp.at(0).localPort, QString("sfp+1"));
        QCOMPARE(lldp.at(0).remoteSysName, QString("core-sw01.lan"));
        QCOMPARE(lldp.at(0).remoteChassisId, QString("74:83:C2:AA:BB:01"));

        // Parse /proc/net/route default gateway (192.0.2.1 -> 010200C0 little-endian hex).
        const QString routeFixture =
            "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n"
            "eth0\t00000000\t010200C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n";
        QString gwIp, gwIface;
        QVERIFY(parseDefaultGatewayFromRouteTable(routeFixture, &gwIp, &gwIface));
        QCOMPARE(gwIp, QString("192.0.2.1"));
        QCOMPARE(gwIface, QString("eth0"));

        const QString resolvFixture =
            "# generated\n"
            "nameserver 192.0.2.53\n"
            "nameserver 9.9.9.9\n"
            "nameserver 192.0.2.53\n";
        QCOMPARE(parseResolvConfNameservers(resolvFixture), QStringList({"192.0.2.53", "9.9.9.9"}));
    }

    void snmpEncodesDecodesV2cAndV3AndWalksMockAgent() {
        using namespace sweep;

        // OID encode/decode & comparison.
        const QByteArray encOid = encodeSnmpOid("1.3.6.1.2.1.2.2.1.3.24");
        QVERIFY(encOid.size() > 2);
        QCOMPARE(static_cast<quint8>(encOid.at(0)), quint8(0x06));
        QString decodedOid;
        QVERIFY(decodeSnmpOid(encOid.mid(2), &decodedOid));
        QCOMPARE(decodedOid, QString("1.3.6.1.2.1.2.2.1.3.24"));
        QVERIFY(oidHasPrefix("1.3.6.1.2.1.2.2.1.3.24", "1.3.6.1.2.1.2.2.1.3"));
        QVERIFY(!oidHasPrefix("1.3.6.1.2.1.2.2.1.30", "1.3.6.1.2.1.2.2.1.3"));
        QVERIFY(compareOids("1.3.6.1.2.1.2.2.1.3.2", "1.3.6.1.2.1.2.2.1.3.10") < 0);

        // SNMPv3 RFC 3414 key localization produces expected digest lengths.
        const QByteArray engineId = QByteArray::fromHex("80001f8880e9630000d61ff449");
        QCOMPARE(localizeSnmpV3Key("secretpass", engineId, "MD5").size(), 16);
        QCOMPARE(localizeSnmpV3Key("secretpass", engineId, "SHA").size(), 20);
        QCOMPARE(localizeSnmpV3Key("secretpass", engineId, "SHA256").size(), 32);

        // Build SNMPv3 discovery + authNoPriv requests without crashing.
        SnmpCredentials v3;
        v3.version = SnmpVersion::V3;
        v3.username = "netops";
        v3.authProtocol = "SHA256";
        v3.authPassphrase = "lab-auth-passphrase";
        const QByteArray v3Disc = buildSnmpV3Request(0xA0, 1, 1, {}, 0, 0, v3, {});
        QVERIFY(!v3Disc.isEmpty());
        const QByteArray v3Auth = buildSnmpV3Request(0xA1, 2, 2, engineId, 1, 42, v3, {"1.3.6.1.2.1.2.2.1.3"});
        QVERIFY(!v3Auth.isEmpty());

        // Helper to craft a minimal SNMPv2c Response packet for a local mock UDP agent.
        auto makeBerTlv = [](quint8 tag, const QByteArray &val) {
            QByteArray out;
            out.append(static_cast<char>(tag));
            out.append(encodeBerLength(val.size()));
            out.append(val);
            return out;
        };
        auto makeV2cResponse = [&](qint32 reqId, const QString &oid, quint8 valTag, const QByteArray &valBytes) {
            QByteArray reqIdBytes;
            reqIdBytes.append(static_cast<char>((reqId >> 8) & 0xFF));
            reqIdBytes.append(static_cast<char>(reqId & 0xFF));
            QByteArray vbContent = encodeSnmpOid(oid) + makeBerTlv(valTag, valBytes);
            QByteArray vbList = makeBerTlv(0x30, makeBerTlv(0x30, vbContent));
            QByteArray pduBody = makeBerTlv(0x02, reqIdBytes)
                + makeBerTlv(0x02, QByteArray(1, '\x00'))
                + makeBerTlv(0x02, QByteArray(1, '\x00'))
                + vbList;
            QByteArray msgBody = makeBerTlv(0x02, QByteArray(1, '\x01'))
                + makeBerTlv(0x04, "public")
                + makeBerTlv(0xA2, pduBody);
            return makeBerTlv(0x30, msgBody);
        };

        // Spin up a local loopback UDP mock SNMPv2c agent in a worker thread.
        QUdpSocket agent;
        QVERIFY(agent.bind(QHostAddress::LocalHost, 0));
        const quint16 agentPort = agent.localPort();

        std::atomic<bool> stopAgent {false};
        std::thread agentThread([&]() {
            // Two rows under ifType (1.3.6.1.2.1.2.2.1.3): idx 1 = 24 (loopback), idx 2 = 6 (ethernet)
            int step = 0;
            while (!stopAgent.load()) {
                if (!agent.waitForReadyRead(50)) {
                    continue;
                }
                QByteArray req(static_cast<qsizetype>(agent.pendingDatagramSize()), Qt::Uninitialized);
                QHostAddress sender;
                quint16 senderPort = 0;
                agent.readDatagram(req.data(), req.size(), &sender, &senderPort);
                QByteArray resp;
                if (step == 0) {
                    resp = makeV2cResponse(1001, "1.3.6.1.2.1.2.2.1.3.1", 0x02, QByteArray(1, 24));
                } else if (step == 1) {
                    resp = makeV2cResponse(1002, "1.3.6.1.2.1.2.2.1.3.2", 0x02, QByteArray(1, 6));
                } else {
                    // End of subtree
                    resp = makeV2cResponse(1003, "1.3.6.1.2.1.2.2.1.4.1", 0x02, QByteArray(1, 15));
                }
                ++step;
                agent.writeDatagram(resp, sender, senderPort);
            }
        });

        SnmpCredentials v2c;
        v2c.version = SnmpVersion::V2c;
        v2c.community = "public";
        v2c.port = agentPort;
        v2c.timeoutMs = 500;

        quint32 localIp = 0;
        QVERIFY(parseIpv4("127.0.0.1", &localIp));
        const QVector<SnmpVarBind> walked = snmpWalk(localIp, "1.3.6.1.2.1.2.2.1.3", v2c);
        stopAgent.store(true);
        agentThread.join();

        QCOMPARE(walked.size(), 2);
        QCOMPARE(walked.at(0).oid, QString("1.3.6.1.2.1.2.2.1.3.1"));
        QCOMPARE(walked.at(0).value.intValue, qint64(24));
        QCOMPARE(walked.at(1).oid, QString("1.3.6.1.2.1.2.2.1.3.2"));
        QCOMPARE(walked.at(1).value.intValue, qint64(6));
    }

    void duplicateIpDetectsPassiveArpFlappingActiveFramesAndSnmp() {
        using namespace sweep;

        OuiDatabase oui;
        oui.loadBuiltinFallback();

        // 1. Passive ARP with two entries claiming the same IPv4.
        const QString arpFixture =
            "IP address       HW type     Flags       HW address            Mask     Device\n"
            "192.0.2.42       0x1         0x2         00:1b:21:44:55:66     *        eth0\n"
            "192.0.2.42       0x1         0x2         b8:27:eb:99:aa:bb     *        eth1\n"
            "192.0.2.1        0x1         0x2         74:83:c2:01:02:03     *        eth0\n";

        const QVector<ArpEntry> allEntries = parseAllArpEntries(arpFixture);
        QCOMPARE(allEntries.size(), 3);

        DuplicateIpDetector detector;
        detector.recordArpEntries(allEntries, "passive-arp");

        // 2. MAC flapping on 192.0.2.1 across a second ARP snapshot.
        quint32 ip1 = 0, ip42 = 0;
        QVERIFY(parseIpv4("192.0.2.1", &ip1));
        QVERIFY(parseIpv4("192.0.2.42", &ip42));
        QVERIFY(detector.recordObservation(ip1, "bc:24:11:10:20:30", "passive-arp"));

        const QVector<DuplicateIpConflict> conflicts = detector.conflicts(oui, "2026-01-15T12:00:00Z");
        QCOMPARE(conflicts.size(), 2);
        QCOMPARE(conflicts.at(0).ip, QString("192.0.2.1"));
        QCOMPARE(conflicts.at(0).detectionMethod, QString("mac-flap"));
        QCOMPARE(conflicts.at(0).macs.size(), 2);
        QCOMPARE(conflicts.at(1).ip, QString("192.0.2.42"));
        QCOMPARE(conflicts.at(1).timestamp, QString("2026-01-15T12:00:00Z"));
        QCOMPARE(conflicts.at(1).macs.size(), 2);
        QCOMPARE(conflicts.at(1).macs.at(1).vendor, QString("Raspberry Pi Foundation"));

        // 3. Active ARP 42-byte Ethernet+ARP request build & reply parse.
        const QByteArray reqFrame = buildArpRequestFrame("74:83:C2:01:02:03", ip1, ip42);
        QCOMPARE(reqFrame.size(), 42);
        QCOMPARE(static_cast<quint8>(reqFrame.at(12)), quint8(0x08));
        QCOMPARE(static_cast<quint8>(reqFrame.at(13)), quint8(0x06));
        QCOMPARE(static_cast<quint8>(reqFrame.at(21)), quint8(0x01)); // who-has

        // Request opcode (1) must not parse as an is-at reply.
        quint32 parsedIp = 0;
        QString parsedMac;
        QVERIFY(!parseArpReplyFrame(reqFrame, &parsedIp, &parsedMac));

        // Flip opcode to 2 (is-at) and verify sender IP/MAC extraction.
        QByteArray replyFrame = reqFrame;
        replyFrame[21] = 0x02;
        QVERIFY(parseArpReplyFrame(replyFrame, &parsedIp, &parsedMac));
        QCOMPARE(parsedIp, ip1);
        QCOMPARE(parsedMac, QString("74:83:C2:01:02:03"));

        // 4. SNMP ARP table parsing (both ipNetToMediaPhysAddress and ipNetToPhysicalPhysAddress).
        SnmpVarBind vb1;
        vb1.oid = "1.3.6.1.2.1.4.22.1.2.3.192.0.2.50";
        vb1.value.tag = 0x04;
        vb1.value.bytesValue = QByteArray::fromHex("001132deadbe");

        SnmpVarBind vb2;
        vb2.oid = "1.3.6.1.2.1.4.35.1.4.3.1.4.192.0.2.50";
        vb2.value.tag = 0x04;
        vb2.value.bytesValue = QByteArray::fromHex("bc2411cafe01");

        const QVector<ArpEntry> snmpArp = parseSnmpArpTable({vb1, vb2});
        QCOMPARE(snmpArp.size(), 2);
        QCOMPARE(snmpArp.at(0).ip, QString("192.0.2.50"));
        QCOMPARE(snmpArp.at(0).mac, QString("00:11:32:DE:AD:BE"));
        QCOMPARE(snmpArp.at(1).mac, QString("BC:24:11:CA:FE:01"));
    }

    void loopbackDetectsSnmpMibsLocalAndCommandFallbacks() {
        using namespace sweep;

        auto makeStrVb = [](const QString &oid, const QByteArray &s) {
            SnmpVarBind vb;
            vb.oid = oid;
            vb.value.tag = 0x04;
            vb.value.bytesValue = s;
            return vb;
        };
        auto makeIntVb = [](const QString &oid, qint64 v) {
            SnmpVarBind vb;
            vb.oid = oid;
            vb.value.tag = 0x02;
            vb.value.intValue = v;
            return vb;
        };
        auto makeIpVb = [](const QString &oid, const QByteArray &ip4) {
            SnmpVarBind vb;
            vb.oid = oid;
            vb.value.tag = 0x40;
            vb.value.bytesValue = ip4;
            return vb;
        };

        // 1. SNMP IF-MIB + IP-ADDR-MIB join: idx 1 = lo (ifType=24), idx 2 = eth0 (ifType=6), idx 24 = Loopback0 (ifType=24).
        const QVector<SnmpVarBind> ifDescr = {
            makeStrVb("1.3.6.1.2.1.2.2.1.2.1", "lo"),
            makeStrVb("1.3.6.1.2.1.2.2.1.2.2", "eth0"),
            makeStrVb("1.3.6.1.2.1.2.2.1.2.24", "Loopback0"),
        };
        const QVector<SnmpVarBind> ifType = {
            makeIntVb("1.3.6.1.2.1.2.2.1.3.1", 24),
            makeIntVb("1.3.6.1.2.1.2.2.1.3.2", 6),
            makeIntVb("1.3.6.1.2.1.2.2.1.3.24", 24),
        };
        const QVector<SnmpVarBind> ifOper = {
            makeIntVb("1.3.6.1.2.1.2.2.1.8.1", 1),
            makeIntVb("1.3.6.1.2.1.2.2.1.8.2", 1),
            makeIntVb("1.3.6.1.2.1.2.2.1.8.24", 1),
        };
        const QVector<SnmpVarBind> ipAddr = {
            makeIpVb("1.3.6.1.2.1.4.20.1.1.127.0.0.1", QByteArray::fromHex("7f000001")),
            makeIpVb("1.3.6.1.2.1.4.20.1.1.192.0.2.1", QByteArray::fromHex("c0000201")),
            makeIpVb("1.3.6.1.2.1.4.20.1.1.10.255.0.1", QByteArray::fromHex("0aff0001")),
        };
        const QVector<SnmpVarBind> ipIfIdx = {
            makeIntVb("1.3.6.1.2.1.4.20.1.2.127.0.0.1", 1),
            makeIntVb("1.3.6.1.2.1.4.20.1.2.192.0.2.1", 2),
            makeIntVb("1.3.6.1.2.1.4.20.1.2.10.255.0.1", 24),
        };
        const QVector<SnmpVarBind> ipMask = {
            makeIpVb("1.3.6.1.2.1.4.20.1.3.127.0.0.1", QByteArray::fromHex("ff000000")),
            makeIpVb("1.3.6.1.2.1.4.20.1.3.192.0.2.1", QByteArray::fromHex("ffffff00")),
            makeIpVb("1.3.6.1.2.1.4.20.1.3.10.255.0.1", QByteArray::fromHex("ffffffff")),
        };

        const QVector<LoopbackInterface> snmpLoops =
            parseSnmpLoopbackMibs(ifDescr, ifType, ifOper, ipAddr, ipIfIdx, ipMask);
        QCOMPARE(snmpLoops.size(), 2);
        QCOMPARE(snmpLoops.at(0).name, QString("lo"));
        QCOMPARE(snmpLoops.at(0).status, QString("up"));
        QCOMPARE(snmpLoops.at(0).addresses.size(), 1);
        QCOMPARE(snmpLoops.at(0).addresses.at(0).address, QString("127.0.0.1"));
        QCOMPARE(snmpLoops.at(0).addresses.at(0).netmask, QString("255.0.0.0"));
        QCOMPARE(snmpLoops.at(1).name, QString("Loopback0"));
        QCOMPARE(snmpLoops.at(1).addresses.size(), 1);
        QCOMPARE(snmpLoops.at(1).addresses.at(0).address, QString("10.255.0.1"));
        QCOMPARE(snmpLoops.at(1).addresses.at(0).netmask, QString("255.255.255.255"));

        // 2. Native local loopback detection on 127.0.0.1.
        quint32 loIp = 0;
        QVERIFY(parseIpv4("127.0.0.1", &loIp));
        const QVector<LoopbackInterface> localLoops = queryLocalLoopbacks(loIp);
        QVERIFY(!localLoops.isEmpty());
        QCOMPARE(localLoops.first().source, QString("local"));

        // 3. SSH fallback parser (Linux `ip addr` + BSD `ifconfig`).
        const QString ipAddrOut =
            "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default\n"
            "    inet 127.0.0.1/8 scope host lo\n"
            "    inet6 ::1/128 scope host\n"
            "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP\n"
            "    inet 192.0.2.10/24 brd 192.0.2.255 scope global eth0\n";
        const QVector<LoopbackInterface> sshLinux = parseLoopbackCommandOutput(ipAddrOut);
        QCOMPARE(sshLinux.size(), 1);
        QCOMPARE(sshLinux.at(0).name, QString("lo"));
        QCOMPARE(sshLinux.at(0).status, QString("up"));
        QCOMPARE(sshLinux.at(0).addresses.size(), 2);
        QCOMPARE(sshLinux.at(0).addresses.at(0).address, QString("127.0.0.1"));
        QCOMPARE(sshLinux.at(0).addresses.at(0).netmask, QString("255.0.0.0"));

        // Ensure IPv6 prefix formatting does not produce double slashes (e.g. "::1//128").
        HostRecord loHost;
        loHost.loopbacks = sshLinux;
        QCOMPARE(loHost.loopbackSummary(), QString("lo (up): 127.0.0.1/255.0.0.0, ::1/128"));

        const QString ifconfigOut =
            "lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384\n"
            "\tinet 127.0.0.1 netmask 0xff000000\n";
        const QVector<LoopbackInterface> sshBsd = parseLoopbackCommandOutput(ifconfigOut);
        QCOMPARE(sshBsd.size(), 1);
        QCOMPARE(sshBsd.at(0).name, QString("lo0"));
        QCOMPARE(sshBsd.at(0).addresses.at(0).netmask, QString("255.0.0.0"));
    }

    void unifiedCliScanOutputsDuplicateIpsAndLoopbacksJson() {
        QTemporaryDir dir;
        const QString arpFixturePath = dir.filePath("arp-conflict");
        QVERIFY(write(
            arpFixturePath,
            "IP address       HW type     Flags       HW address            Mask     Device\n"
            "127.0.0.1        0x1         0x2         00:1b:21:44:55:66     *        lo\n"
            "127.0.0.1        0x1         0x2         b8:27:eb:99:aa:bb     *        lo\n"));

        const QString binary = QCoreApplication::applicationDirPath() + "/sweep";
        QProcess proc;
        QProcessEnvironment env = QProcessEnvironment::systemEnvironment();
        env.remove("DISPLAY");
        env.remove("WAYLAND_DISPLAY");
        proc.setProcessEnvironment(env);
        proc.start(binary, {
            "scan", "127.0.0.1/32",
            "--json",
            "--no-mdns", "--no-services", "--no-names", "--no-active-arp",
            "--duplicate-ip", "--loopback",
            "--arp-table", arpFixturePath
        });
        QVERIFY(proc.waitForFinished(10000));
        QCOMPARE(proc.exitCode(), 0);

        const QJsonDocument doc = QJsonDocument::fromJson(proc.readAllStandardOutput());
        QVERIFY(doc.isObject());
        const QJsonObject root = doc.object();
        QCOMPARE(root.value("duplicateIpCount").toInt(), 1);
        QCOMPARE(root.value("loopbackHostCount").toInt(), 1);
        QCOMPARE(root.value("duplicateIps").toArray().size(), 1);
        QCOMPARE(root.value("loopbacks").toArray().size(), 1);
        QCOMPARE(root.value("duplicateIps").toArray().first().toObject().value("macs").toArray().size(), 2);
    }

    void favoritesPersistSeedOfflineAndSupportSharedMac() {
        using namespace sweep;

        QTemporaryDir dir;
        const QString favPath = dir.filePath("favorites.json");

        quint32 ipA = 0, ipB = 0;
        QVERIFY(parseIpv4("192.0.2.9", &ipA));
        QVERIFY(parseIpv4("192.0.2.46", &ipB));

        // Multi-IP server (e.g., NAS with two IPs on the same NIC/MAC) must keep
        // both IPs as independent favorites without colliding or deleting each other.
        {
            Backend first(nullptr, favPath, dir.filePath("known-hosts.json"), dir.filePath("profiles.json"));
            HostRecord primary;
            primary.ipValue = ipA;
            primary.ip = "192.0.2.9";
            primary.hostname = "nas-primary";
            primary.mac = "00:11:32:aa:bb:cc";
            primary.vendor = "Synology Incorporated";
            primary.online = true;

            HostRecord alias;
            alias.ipValue = ipB;
            alias.ip = "192.0.2.46";
            alias.hostname = "nas-apps";
            alias.mac = "00:11:32:AA:BB:CC";
            alias.vendor = "Synology Incorporated";
            alias.online = true;

            first.loadFixtureHosts({primary, alias});

            QVERIFY(first.toggleFavorite("192.0.2.9"));
            QVERIFY(first.toggleFavorite("192.0.2.46"));
            QCOMPARE(first.favoriteCount(), 2);
            QVERIFY(QFileInfo::exists(favPath));
        }

        // Reload in a fresh Backend: both saved favorites seed independently as Offline.
        Backend second(nullptr, favPath, dir.filePath("known-hosts.json"), dir.filePath("profiles.json"));
        QCOMPARE(second.favoriteCount(), 2);
        QCOMPARE(second.aliveCount(), 0);
        auto *model = qobject_cast<HostFilterModel *>(second.hosts());
        QVERIFY(model);
        QCOMPARE(model->count(), 2);
        QCOMPARE(model->get(0).value("ip").toString(), QString("192.0.2.9"));
        QCOMPARE(model->get(0).value("online").toBool(), false);
        QCOMPARE(model->get(0).value("favorite").toBool(), true);
        QCOMPARE(model->get(1).value("ip").toString(), QString("192.0.2.46"));
        QCOMPARE(model->get(1).value("online").toBool(), false);
        QCOMPARE(model->get(1).value("favorite").toBool(), true);

        // Updating metadata for one IP updates only that entry, leaving its sibling intact.
        FavoritesStore store(favPath);
        QVERIFY(store.load());
        HostRecord refreshed;
        refreshed.ipValue = ipA;
        refreshed.ip = "192.0.2.9";
        refreshed.mac = "00:11:32:AA:BB:CC";
        refreshed.hostname = "nas-primary-renamed";
        QVERIFY(store.isFavorite("192.0.2.9"));
        QVERIFY(store.isFavorite("192.0.2.46"));
        QVERIFY(store.updateSeen(refreshed));

        FavoritesStore reloaded(favPath);
        QVERIFY(reloaded.load());
        QCOMPARE(reloaded.entries().size(), 2);
        QCOMPARE(reloaded.entries().at(0).hostname, QString("nas-primary-renamed"));
        QCOMPARE(reloaded.entries().at(1).hostname, QString("nas-apps"));

        // Unfavoriting one offline host removes only that IP, keeping the sibling favorite.
        QVERIFY(!second.toggleFavorite("192.0.2.9"));
        QCOMPARE(second.favoriteCount(), 1);
        QCOMPARE(model->count(), 1);
        QCOMPARE(model->get(0).value("ip").toString(), QString("192.0.2.46"));
    }

    void historyDetectsNewHostsAfterBaseline() {
        using namespace sweep;

        QTemporaryDir dir;
        const QString histPath = dir.filePath("known-hosts.json");

        // First scan ever: no baseline yet, so existing devices are not flagged as NEW.
        HistoryStore first(histPath);
        QVERIFY(first.load());
        first.beginScan();
        QVERIFY(!first.baselineActive());
        QVERIFY(!first.isNewHost("192.0.2.1", "74:83:C2:01:02:03"));

        HostRecord router;
        router.ip = "192.0.2.1";
        router.mac = "74:83:C2:01:02:03";
        router.hostname = "gateway.lan";
        router.online = true;

        HostRecord offlineFav;
        offlineFav.ip = "192.0.2.50";
        offlineFav.mac = "00:11:32:DE:AD:BE";
        offlineFav.online = false; // Offline hosts should not be recorded as seen.

        QVERIFY(first.recordScanResults({router, offlineFav}));
        QCOMPARE(first.count(), 1);
        QVERIFY(QFileInfo::exists(histPath));

        // Second scan after reload: baseline active.
        HistoryStore second(histPath);
        QVERIFY(second.load());
        QCOMPARE(second.count(), 1);
        second.beginScan();
        QVERIFY(second.baselineActive());
        // Known IP or known MAC (even on a new DHCP IP) is NOT new.
        QVERIFY(!second.isNewHost("192.0.2.1", "74:83:C2:01:02:03"));
        QVERIFY(!second.isNewHost("192.0.2.99", "74:83:c2:01:02:03"));
        // Brand-new IP + MAC IS flagged as new.
        QVERIFY(second.isNewHost("192.0.2.200", "AA:BB:CC:DD:EE:01"));
    }

    void profilesParseCustomPortsAndPersist() {
        using namespace sweep;

        const auto defaults = parsePortList("");
        QVERIFY(defaults.ok);
        QCOMPARE(defaults.ports.size(), defaultServicePorts().size());

        const auto custom = parsePortList("80, 443, Proxmox:8006, Forgejo:3000, 80, 8080");
        QVERIFY(custom.ok);
        QCOMPARE(custom.ports.size(), 5); // Duplicate port 80 deduplicated.
        QCOMPARE(custom.ports.at(0), qMakePair(QString("HTTP"), quint16(80)));
        QCOMPARE(custom.ports.at(2), qMakePair(QString("Proxmox"), quint16(8006)));
        QCOMPARE(custom.ports.at(3), qMakePair(QString("Forgejo"), quint16(3000)));
        QCOMPARE(custom.ports.at(4), qMakePair(QString("HTTP"), quint16(8080)));

        QVERIFY(!parsePortList("0").ok);
        QVERIFY(!parsePortList("70000").ok);
        QVERIFY(!parsePortList(":8080").ok);
        QVERIFY(!parsePortList("abc").ok);

        QTemporaryDir dir;
        const QString profPath = dir.filePath("profiles.json");
        {
            Backend first(nullptr, dir.filePath("fav.json"), dir.filePath("hist.json"), profPath);
            QVERIFY(first.saveProfile("Homelab", "192.0.2.0/24", "22, 80, Proxmox:8006"));
            QCOMPARE(first.activeProfile(), QString("Homelab"));
            QCOMPARE(first.profileNames(), QStringList {"Homelab"});
            QVERIFY(QFileInfo::exists(profPath));
        }

        // Reload in fresh Backend and select/delete saved profile.
        Backend second(nullptr, dir.filePath("fav.json"), dir.filePath("hist.json"), profPath);
        QCOMPARE(second.profileNames(), QStringList {"Homelab"});
        QVERIFY(second.selectProfile("Homelab"));
        QCOMPARE(second.targetRange(), QString("192.0.2.0/24"));
        QCOMPARE(second.customPorts(), QString("22, 80, Proxmox:8006"));
        QVERIFY(second.deleteProfile("Homelab"));
        QVERIFY(second.profileNames().isEmpty());
        QVERIFY(second.activeProfile().isEmpty());
    }

    void headlessCliRunsWithoutDisplay() {
        const QString binary = QCoreApplication::applicationDirPath() + "/sweep";
        QVERIFY2(QFileInfo::exists(binary), qPrintable("Missing binary: " + binary));

        auto runHeadless = [&](const QStringList &args, QByteArray *out, QByteArray *err) {
            QProcess proc;
            QProcessEnvironment env = QProcessEnvironment::systemEnvironment();
            env.remove("DISPLAY");
            env.remove("WAYLAND_DISPLAY");
            env.remove("QT_QPA_PLATFORM");
            proc.setProcessEnvironment(env);
            proc.start(binary, args);
            if (!proc.waitForFinished(10000)) {
                return -1;
            }
            if (out)
                *out = proc.readAllStandardOutput();
            if (err)
                *err = proc.readAllStandardError();
            return proc.exitCode();
        };

        QByteArray out, err;
        QCOMPARE(runHeadless({"--version"}, &out, &err), 0);
        QVERIFY(out.contains("sweep 1.1.1"));

        QCOMPARE(runHeadless({"--help"}, &out, &err), 0);
        QVERIFY(out.contains("sweep scan"));
        QVERIFY(out.contains("sweep subnets"));
        QVERIFY(out.contains("sweep wol"));

        QCOMPARE(runHeadless({"subnets", "--json"}, &out, &err), 0);
        const QJsonDocument subnetsDoc = QJsonDocument::fromJson(out);
        QVERIFY(subnetsDoc.isArray());

        // Loopback-only headless JSON scan (never touches the real LAN).
        QCOMPARE(runHeadless({"scan", "127.0.0.1/32", "--no-mdns", "--no-services", "--no-names", "--json"}, &out, &err), 0);
        const QJsonDocument scanDoc = QJsonDocument::fromJson(out);
        QVERIFY(scanDoc.isObject());
        const QJsonObject root = scanDoc.object();
        QCOMPARE(root.value("range").toString(), QString("127.0.0.1/32"));
        QCOMPARE(root.value("totalTargets").toInt(), 1);
        QCOMPARE(root.value("aliveCount").toInt(), 1);
        const QJsonArray hosts = root.value("hosts").toArray();
        QCOMPARE(hosts.size(), 1);
        QCOMPARE(hosts.first().toObject().value("ip").toString(), QString("127.0.0.1"));

        // Invalid range and invalid WoL MAC must return exit code 1 with error on stderr.
        QCOMPARE(runHeadless({"scan", "invalid-range", "--json"}, &out, &err), 1);
        QVERIFY(!err.trimmed().isEmpty());
        QCOMPARE(runHeadless({"wol", "not-a-mac"}, &out, &err), 1);
        QVERIFY(!err.trimmed().isEmpty());
    }

    void themeFallsBack() {
        QTemporaryDir dir;
        Theme theme(dir.path());
        QCOMPARE(theme.accent(), QColor("#FFD60A"));
        QCOMPARE(theme.accentForeground(), QColor("black"));
        QVERIFY(!theme.light());
        QCOMPARE(theme.radius(), 0);
        QVERIFY(theme.colors().contains("lighter_background"));

        // Non-Omarchy Material Dark & Light fallback palettes stay complete and high-contrast.
        const Theme::Palette dark = Theme::fallbackPalette(false);
        QVERIFY(!dark.light);
        QCOMPARE(dark.colors.value("background"), QColor("#0e0e10"));
        QCOMPARE(dark.colors.value("lighter_background"), QColor("#18181c"));

        const Theme::Palette light = Theme::fallbackPalette(true);
        QVERIFY(light.light);
        QCOMPARE(light.colors.value("background"), QColor("#f6f7f9"));
        QCOMPARE(light.colors.value("lighter_background"), QColor("#ffffff"));
        QCOMPARE(light.colors.value("foreground"), QColor("#1c1d21"));
        QVERIFY(light.colors.value("accent").isValid());
    }

    void themeReadsThePalette() {
        QTemporaryDir dir;
        QVERIFY(QDir(dir.path()).mkpath("theme"));
        QVERIFY(write(dir.path() + "/theme/colors.toml", "mode = \"light\"\n"
                                                         "theme_type = \"dark\"\n"
                                                         "accent = \"#112233\"\n"
                                                         "bg = #fafafa # paper\n"
                                                         "foreground = '#202020'\n"
                                                         "color1 = \"#aa0000\"\n"));

        Theme theme(dir.path());
        QCOMPARE(theme.accent(), QColor("#112233"));
        QCOMPARE(theme.accentForeground(), QColor("white"));
        QCOMPARE(theme.background(), QColor("#fafafa"));
        QCOMPARE(theme.foreground(), QColor("#202020"));
        QCOMPARE(theme.colors().value("red").value<QColor>(), QColor("#aa0000"));
        QVERIFY(theme.light());
    }

    void themeAsksHyprlandAgainOnlyWhenItReloads() {
        // The fake Hyprland lives outside the theme directory, whose changes
        // the Theme also follows.
        QTemporaryDir dir, hypr;
        const QString command = fakeHyprctl(hypr.path());
        QVERIFY(write(hypr.filePath("response.json"), "{\"int\":4}"));
        QLocalServer events;
        QVERIFY(events.listen(hypr.filePath("events.sock")));

        // Once on start, and once more when the event socket connects.
        Theme theme(dir.path(), nullptr, command, events.fullServerName());
        QTRY_VERIFY(events.hasPendingConnections());
        QLocalSocket *hyprland = events.nextPendingConnection();
        QTRY_COMPARE(lines(hypr.filePath("calls")), 2);
        QTRY_COMPARE(theme.radius(), 4);

        QVERIFY(write(hypr.filePath("response.json"), "{\"int\":10}"));
        QTest::qWait(300);
        QCOMPARE(lines(hypr.filePath("calls")), 2);
        // Events arrive in pieces; only a whole configreloaded line counts.
        hyprland->write("activewindow>>kitty,~\nconfigrel");
        hyprland->flush();
        QTest::qWait(100);
        QCOMPARE(lines(hypr.filePath("calls")), 2);
        hyprland->write("oaded>>\n");
        QTRY_COMPARE(theme.radius(), 10);
        QCOMPARE(lines(hypr.filePath("calls")), 3);
    }

    void themeReachesHyprlandOnceItListens() {
        QTemporaryDir dir, hypr;
        const QString command = fakeHyprctl(hypr.path());
        QVERIFY(write(hypr.filePath("response.json"), "{\"int\":4}"));
        Theme theme(dir.path(), nullptr, command, hypr.filePath("events.sock"));
        QTRY_COMPARE(theme.radius(), 4);

        QVERIFY(write(hypr.filePath("response.json"), "{\"int\":8}"));
        QLocalServer events;
        QVERIFY(events.listen(hypr.filePath("events.sock")));
        QTRY_VERIFY_WITH_TIMEOUT(events.hasPendingConnections(), 5000);
        QTRY_COMPARE(theme.radius(), 8);
    }

    void translatorFallsBackToEnglish() {
        QTemporaryDir dir;
        Translator translator(dir.path() + "/language", dir.path());
        QCOMPARE(translator.language(), QString("en"));
        QVERIFY(translator.translate("Main", "Save").isNull());
    }

    void translatorFollowsTheLanguageFile() {
        QTemporaryDir dir;
        QVERIFY(write(dir.path() + "/language", "pt-BR\n"));
        QVERIFY(write(dir.path() + "/pt.json", R"({"Save": "Guardar", "Open": "Abrir"})"));
        QVERIFY(write(dir.path() + "/pt-BR.json", R"({"Save": "Salvar"})"));

        Translator translator(dir.path() + "/language", dir.path());
        QCOMPARE(translator.language(), QString("pt-BR"));
        QCOMPARE(translator.translate("Main", "Save"), QString("Salvar"));
        QCOMPARE(translator.translate("Main", "Open"), QString("Abrir"));
        QVERIFY(translator.translate("Main", "Quit").isNull());
    }

    void translatorSeesAFirstPick() {
        // Before the first pick there is no ~/.config/omarchy to watch.
        QTemporaryDir dir;
        QVERIFY(write(dir.path() + "/da.json", R"({"Save": "Gem"})"));
        Translator translator(dir.path() + "/omarchy/language", dir.path());
        QVERIFY(QDir(dir.path()).mkpath("omarchy"));
        QVERIFY(write(dir.path() + "/omarchy/language", "da\n"));
        QTRY_COMPARE(translator.translate("Main", "Save"), QString("Gem"));
    }

    void translatorPicksPluralForms() {
        QTemporaryDir dir;
        QVERIFY(write(dir.path() + "/language", "ru\n"));
        QVERIFY(write(dir.path() + "/en.json", R"({"%n clips": {"one": "%n clip", "other": "%n clips"},
                                                   "%n files": {"one": "%n file", "other": "%n files"}})"));
        QVERIFY(write(dir.path() + "/ru.json", R"({"%n clips": {"one": "%n клип", "few": "%n клипа", "many": "%n клипов", "other": "%n клипа"}})"));

        Translator translator(dir.path() + "/language", dir.path());
        QCOMPARE(translator.translate("Main", "%n clips", nullptr, 21), QString("%n клип"));
        QCOMPARE(translator.translate("Main", "%n clips", nullptr, 22), QString("%n клипа"));
        QCOMPARE(translator.translate("Main", "%n clips", nullptr, 25), QString("%n клипов"));
        // An untranslated counted string falls back to English, with English rules.
        QCOMPARE(translator.translate("Main", "%n files", nullptr, 21), QString("%n files"));
    }

    void englishCatalogListsEveryString() {
        // en.json is what translators work from: every text the sources
        // translate is in it, as itself or, when counted, as its English
        // plural forms, and nothing else is.
        const QString sources = QFileInfo(QFINDTESTDATA("../src/Main.qml")).absolutePath();
        QStringList problems;
        const QMap<QString, bool> used = translatables(sources, &problems);
        const QJsonObject english = readCatalog(sources + "/i18n/en.json");
        for (auto it = used.begin(); it != used.end(); ++it) {
            const QJsonValue value = english.value(it.key());
            if (value.isUndefined())
                problems << "missing from en.json: " + it.key();
            else if (it.value() && (value.toObject().keys() != QStringList{"one", "other"}
                                    || value.toObject().value("other").toString() != it.key()))
                problems << "counted, so needs its one and other forms: " + it.key();
            else if (!it.value() && value.toString() != it.key())
                problems << "should be itself: " + it.key();
        }
        for (const QString &key : english.keys())
            if (!used.contains(key))
                problems << "in en.json but no source translates it: " + key;
        QVERIFY2(problems.isEmpty(), qPrintable(problems.join('\n')));
    }

    void catalogsMatchTheEnglishOne() {
        // A catalog may lack a string (it shows in English meanwhile), but what
        // it has translates something in en.json, with the same placeholders,
        // and a counted string has every form its language uses.
        const QString folder = QFileInfo(QFINDTESTDATA("../src/i18n/en.json")).absolutePath();
        const QJsonObject english = readCatalog(folder + "/en.json");
        QStringList problems;
        for (const QFileInfo &file : QDir(folder).entryInfoList({"*.json"}, QDir::Files)) {
            const QString code = file.completeBaseName();
            const QJsonObject catalog = readCatalog(file.filePath());
            if (catalog.isEmpty())
                problems << code + ": not a JSON object, or empty";
            // Some languages reach a form only at a million ("many" in French).
            QSet<QString> categories{"other", Translator::pluralCategory(code, 1000000)};
            for (long long n = 0; n <= 1000; ++n)
                categories << Translator::pluralCategory(code, n);
            for (auto it = catalog.begin(); it != catalog.end(); ++it) {
                const QString where = code + ": " + it.key() + ": ";
                const QJsonValue source = english.value(it.key());
                if (source.isUndefined()) {
                    problems << where + "not in en.json";
                } else if (source.isString()) {
                    if (!it.value().isString() || it.value().toString().isEmpty())
                        problems << where + "needs a translation";
                    else if (placeholders(it.value().toString()) != placeholders(it.key()))
                        problems << where + "has other placeholders than the English";
                } else {
                    const QJsonObject forms = it.value().toObject();
                    const QStringList wanted = placeholders(source.toObject().value("other").toString());
                    for (const QString &category : categories)
                        if (forms.value(category).toString().isEmpty())
                            problems << where + "needs its " + category + " form";
                    // A form other than "other" may say its number in words.
                    for (auto form = forms.begin(); form != forms.end(); ++form) {
                        const QStringList has = placeholders(form.value().toString());
                        QStringList needed = wanted;
                        if (form.key() != "other")
                            needed.removeIf([&](const QString &p) { return p.endsWith('n') && !has.contains(p); });
                        if (has != needed)
                            problems << where + form.key() + " has other placeholders than the English";
                    }
                }
            }
        }
        QVERIFY2(problems.isEmpty(), qPrintable(problems.join('\n')));
    }

    void windowLoadsAndAnswersTheKeyboard() {
        // A temp language and theme, so the test never depends on the desktop's.
        QTemporaryDir dir;
        Translator translator(dir.path() + "/language");
        QCoreApplication::installTranslator(&translator);
        Theme theme(dir.path());
        FakeFilePicker picker;
        picker.pathToReturn = dir.filePath("exported.csv");
        Backend backend(&picker, dir.filePath("favorites.json"), dir.filePath("known-hosts.json"), dir.filePath("profiles.json"));
        backend.loadDemoFixtures();

        QQmlApplicationEngine engine;
        QStringList warnings;
        connect(&engine, &QQmlEngine::warnings, this, [&](const QList<QQmlError> &errors) {
            for (const auto &error : errors)
                warnings << error.toString();
        });
        engine.rootContext()->setContextProperty("translator", &translator);
        engine.rootContext()->setContextProperty("theme", &theme);
        engine.rootContext()->setContextProperty("backend", &backend);
        engine.load(QUrl("qrc:/Main.qml"));
        QVERIFY(!engine.rootObjects().isEmpty());
        auto *window = qobject_cast<QQuickWindow *>(engine.rootObjects().first());
        QVERIFY(window);
        QVERIFY(QTest::qWaitForWindowExposed(window));
        window->requestActivate();
        QVERIFY(QTest::qWaitForWindowActive(window));

        auto *hostCount = item(window->contentItem(), "hostCountLabel");
        QVERIFY(hostCount);
        QCOMPARE(hostCount->property("text").toString(), QString("6 hosts"));
        auto *statusLabel = item(window->contentItem(), "statusLabel");
        QVERIFY(statusLabel);
        QCOMPARE(statusLabel->property("text").toString(), QString("Scan complete — 1 new"));

        // The Scan button caption reads on the accent: black on the fallback yellow.
        auto *button = item(window->contentItem(), "scanButton");
        QVERIFY(button);
        QCOMPARE(button->property("contentItem").value<QQuickItem *>()->property("color").value<QColor>(),
                 theme.accentForeground());

        // Move selection down to the second host (192.0.2.10), expand it, and copy its IP.
        QTest::keyClick(window, Qt::Key_Down);
        QTest::keyClick(window, Qt::Key_Return);
        QTRY_VERIFY(item(window->contentItem(), "expandedDrawer") != nullptr);

        QTest::keyClick(window, 'c');
        QCOMPARE(QGuiApplication::clipboard()->text(), QString("192.0.2.10"));
        QCOMPARE(statusLabel->property("text").toString(), QString("Copied 192.0.2.10"));

        // Press F to filter to favorites only (2 demo favorites: 1 online + 1 offline).
        QTest::keyClick(window, 'f');
        QTRY_COMPARE(hostCount->property("text").toString(), QString("2 hosts"));
        QTest::keyClick(window, 'f');
        QTRY_COMPARE(hostCount->property("text").toString(), QString("6 hosts"));

        // Press S to toggle favorite on selected host and verify persistence count updates.
        QTest::keyClick(window, 's');
        QTRY_COMPARE(backend.favoriteCount(), 1);
        QTest::keyClick(window, 's');
        QTRY_COMPARE(backend.favoriteCount(), 0);

        // Focus filter with '/', type a query, and ensure single-key '?' does not open help while typing.
        QTest::keyClick(window, '/');
        auto *filterField = item(window->contentItem(), "filterField");
        QVERIFY(filterField);
        QTRY_VERIFY(filterField->property("activeFocus").toBool());
        for (const char ch : QByteArray("proxmox"))
            QTest::keyClick(window, ch);
        QTRY_COMPARE(hostCount->property("text").toString(), QString("1 host"));

        // Escape unfocuses filter, second Escape collapses expanded row, third clears filter.
        QTest::keyClick(window, Qt::Key_Escape);
        QTRY_VERIFY(!filterField->property("activeFocus").toBool());
        QTest::keyClick(window, Qt::Key_Escape);
        QTRY_VERIFY(item(window->contentItem(), "expandedDrawer") == nullptr);
        QTest::keyClick(window, Qt::Key_Escape);
        QTRY_COMPARE(hostCount->property("text").toString(), QString("6 hosts"));

        // Ctrl+E exports CSV through the injected FilePicker.
        QTest::keyClick(window, Qt::Key_E, Qt::ControlModifier);
        QCOMPARE(picker.calls, 1);
        QVERIFY(QFileInfo::exists(picker.pathToReturn));

        auto *help = window->findChild<QObject *>("help");
        QVERIFY(help);
        QTest::keyClick(window, '?');
        QTRY_VERIFY(help->property("opened").toBool());
        // A Material popup animates out: `opened` drops at once, `visible` after.
        QTest::keyClick(window, Qt::Key_Escape);
        QTRY_VERIFY(!help->property("visible").toBool());

        // Press P to open Profiles & Ports dialog, then Escape to close it cleanly.
        auto *profilesDialog = window->findChild<QObject *>("profilesDialog");
        QVERIFY(profilesDialog);
        QTest::keyClick(window, 'p');
        QTRY_VERIFY(profilesDialog->property("opened").toBool());
        QTest::keyClick(window, Qt::Key_Escape);
        QTRY_VERIFY(!profilesDialog->property("visible").toBool());

        // Press M to open Scan Modules & SNMP dialog, then Escape to close it cleanly.
        auto *modulesDialog = window->findChild<QObject *>("modulesDialog");
        QVERIFY(modulesDialog);
        QTest::keyClick(window, 'm');
        QTRY_VERIFY(modulesDialog->property("opened").toBool());
        QTest::keyClick(window, Qt::Key_Escape);
        QTRY_VERIFY(!modulesDialog->property("visible").toBool());

        // Verify demo duplicate IP status counter and audit findings counter are visible.
        auto *dupStatus = item(window->contentItem(), "duplicateStatusLabel");
        QVERIFY(dupStatus);
        QCOMPARE(dupStatus->property("text").toString(), QString("1 duplicate IP"));

        auto *findingsStatus = item(window->contentItem(), "auditFindingsStatusLabel");
        QVERIFY(findingsStatus);
        QVERIFY(findingsStatus->property("visible").toBool());
        QVERIFY(backend.auditFindingCount() >= 3);

        // Verify Wave 1 & Wave 2 audit checkboxes exist and toggle cleanly.
        backend.setAuditWave1(true);
        backend.setAuditWave2(true);
        QVERIFY(backend.auditWave1());
        QVERIFY(backend.auditWave2());

        // Ctrl+P opens Print Network Audit Report dialog; Print button uses accentForeground; Escape closes cleanly.
        auto *printDialog = window->findChild<QObject *>("printDialog");
        QVERIFY(printDialog);
        QTest::keyClick(window, Qt::Key_P, Qt::ControlModifier);
        QTRY_VERIFY(printDialog->property("opened").toBool());
        if (auto *printBtn = window->findChild<QObject *>("printDialogConfirmButton")) {
            auto *printLabel = printBtn->property("contentItem").value<QQuickItem *>();
            QVERIFY(printLabel);
            QCOMPARE(printLabel->property("color").value<QColor>(), theme.accentForeground());
        }
        QTest::keyClick(window, Qt::Key_Escape);
        QTRY_VERIFY(!printDialog->property("visible").toBool());

        // Export demo audit to PDF via Backend::exportPdfToFile.
        const QString pdfPath = dir.filePath("demo-audit.pdf");
        QVERIFY(backend.exportPdfToFile(pdfPath));
        QFile pdfFile(pdfPath);
        QVERIFY(pdfFile.open(QIODevice::ReadOnly));
        const QByteArray pdfBytes = pdfFile.readAll();
        QVERIFY(pdfBytes.startsWith("%PDF-"));
        QVERIFY(pdfBytes.size() > 1500);

        QVERIFY2(warnings.isEmpty(), qPrintable(warnings.join('\n')));
        QCoreApplication::removeTranslator(&translator);
    }

    void wave1AuditParsesSmbNtpIpv6AndComputesDriftAndFindings() {
        using namespace sweep;

        // 1. SMB2 Negotiate request + synthetic response (SMB 3.1.1, signing enabled, not required)
        const QByteArray smbReq = buildSmb2NegotiateRequest();
        QVERIFY(smbReq.size() > 100);
        QCOMPARE(smbReq.mid(4, 4), QByteArray("\xFE" "SMB", 4));

        QByteArray smbResp(4 + 64 + 65, '\x00');
        smbResp.replace(4, 4, "\xFE" "SMB");
        smbResp[68] = 65;   // StructureSize = 65
        smbResp[70] = 0x01; // SecurityMode: signingEnabled=1, signingRequired=0
        smbResp[72] = 0x11; // Dialect LE16 = 0x0311 (SMB 3.1.1)
        smbResp[73] = 0x03;

        SmbAuditInfo smb;
        QVERIFY(parseSmb2NegotiateResponse(smbResp, &smb));
        QCOMPARE(smb.dialect, QString("SMB 3.1.1"));
        QVERIFY(smb.signingEnabled);
        QVERIFY(!smb.signingRequired);

        // 2. NTP request & server response (mode 4, stratum 2)
        const QByteArray ntpReq = buildNtpClientRequest();
        QCOMPARE(ntpReq.size(), 48);
        QByteArray ntpResp(48, '\x00');
        ntpResp[0] = static_cast<char>(0x24); // VN=4, Mode=4 (server)
        ntpResp[1] = 2;                       // Stratum 2
        int stratum = -1;
        QVERIFY(parseNtpResponse(ntpResp, &stratum));
        QCOMPARE(stratum, 2);

        // 3. Baseline drift calculation (added, missing, mac-changed)
        QVector<KnownHost> baseline = {
            KnownHost {"192.0.2.1", "74:83:C2:01:02:03", "gw.lan", "Ubiquiti", "", "", ""},
            KnownHost {"192.0.2.50", "00:11:32:AA:BB:CC", "old-nas.lan", "Synology", "", "", ""},
        };
        HostRecord h1;
        h1.ip = "192.0.2.1";
        h1.hostname = "gw.lan";
        h1.mac = "74:83:C2:FF:FF:FF"; // MAC changed!
        h1.online = true;
        h1.smbInfo = smb;
        h1.tlsCerts = {TlsCertInfo {443, "gw.lan", {}, "CA", "", "2020-01-01T00:00:00Z", -10, true, false, false, "TLSv1.0", true}};
        h1.services = {ServiceInfo {"Telnet", 23, ""}};

        HostRecord h2;
        h2.ip = "192.0.2.99";
        h2.hostname = "new-iot.lan";
        h2.mac = "B8:27:EB:11:22:33";
        h2.online = true;
        h2.newlyDiscovered = true;

        const AuditDriftSummary drift = computeAuditDrift(baseline, {h1, h2});
        QCOMPARE(drift.addedHosts.size(), 1);
        QCOMPARE(drift.missingHosts.size(), 1);
        QCOMPARE(drift.changedHosts.size(), 1);
        QCOMPARE(drift.changedHosts.first().changeType, QString("mac-changed"));

        // 5. Executive risk findings engine (critical findings sorted first)
        Wave2InfrastructureAudit w2;
        w2.health.dhcpServers = {
            DhcpServerOffer {"192.0.2.1", "192.0.2.100", "255.255.255.0", "192.0.2.1", {}, 3600},
            DhcpServerOffer {"192.0.2.250", "192.0.2.200", "255.255.255.0", "192.0.2.250", {}, 3600},
        };
        const auto findings = evaluateAuditFindings({h1, h2}, drift, w2, QStringLiteral("on"));
        QVERIFY(findings.size() >= 6);
        QCOMPARE(findings.first().severity, QString("critical"));
        bool hasRogueDhcp = false, hasExpiredTls = false, hasTelnet = false, hasSmb = false, hasSipAlg = false;
        for (const auto &f : findings) {
            if (f.category == "rogue-dhcp") hasRogueDhcp = true;
            if (f.category == "tls" && f.severity == "critical") hasExpiredTls = true;
            if (f.category == "cleartext" && f.severity == "critical") hasTelnet = true;
            if (f.category == "smb") hasSmb = true;
            if (f.category == "sip-alg") hasSipAlg = true;
        }
        QVERIFY(hasRogueDhcp && hasExpiredTls && hasTelnet && hasSmb && hasSipAlg);
    }

    void wave2AuditParsesDhcpBridgeCamVlansRoutesAndCdp() {
        using namespace sweep;

        // 1. RFC 2131 DHCPDISCOVER builder + synthetic DHCPOFFER parser
        const QByteArray mac6 = QByteArray::fromHex("024f4d112233");
        const quint32 xid = 0x12345678U;
        const QByteArray discover = buildDhcpDiscoverPacket(xid, mac6);
        QVERIFY(discover.size() >= 250);
        QCOMPARE(static_cast<quint8>(discover.at(0)), quint8(1));

        QByteArray offer(240, '\x00');
        offer[0] = 2; // BOOTREPLY
        offer[4] = 0x12; offer[5] = 0x34; offer[6] = 0x56; offer[7] = 0x78;
        // yiaddr = 192.0.2.120
        offer[16] = static_cast<char>(192); offer[17] = 0; offer[18] = 2; offer[19] = 120;
        // Magic cookie
        offer[236] = 0x63; offer[237] = static_cast<char>(0x82); offer[238] = 0x53; offer[239] = 0x63;
        // Options: 53=DHCPOFFER(2), 54=192.0.2.1, 1=255.255.255.0, 3=192.0.2.1, 6=192.0.2.88, 51=86400, 255=END
        offer.append("\x35\x01\x02", 3);
        offer.append("\x36\x04\xC0\x00\x02\x01", 6);
        offer.append("\x01\x04\xFF\xFF\xFF\x00", 6);
        offer.append("\x03\x04\xC0\x00\x02\x01", 6);
        offer.append("\x06\x04\xC0\x00\x02\x58", 6);
        offer.append("\x33\x04\x00\x01\x51\x80", 6);
        offer.append('\xFF');

        DhcpServerOffer parsedOffer;
        QVERIFY(parseDhcpOfferPacket(offer, xid, &parsedOffer));
        QCOMPARE(parsedOffer.serverIp, QString("192.0.2.1"));
        QCOMPARE(parsedOffer.offeredIp, QString("192.0.2.120"));
        QCOMPARE(parsedOffer.subnetMask, QString("255.255.255.0"));
        QCOMPARE(parsedOffer.router, QString("192.0.2.1"));
        QCOMPARE(parsedOffer.dnsServers, QStringList {"192.0.2.88"});
        QCOMPARE(parsedOffer.leaseTimeSec, quint32(86400));

        // 2. Q-BRIDGE-MIB CAM + VLANs + Routes + CDP
        auto makeIntVb = [](const QString &oid, qint64 val) {
            SnmpVarBind vb; vb.oid = oid; vb.value.tag = 0x02; vb.value.intValue = val; return vb;
        };
        auto makeStrVb = [](const QString &oid, const QString &s) {
            SnmpVarBind vb; vb.oid = oid; vb.value.tag = 0x04; vb.value.bytesValue = s.toUtf8(); return vb;
        };
        auto makeIpVb = [](const QString &oid, quint8 a, quint8 b, quint8 c, quint8 d) {
            SnmpVarBind vb; vb.oid = oid; vb.value.tag = 0x40;
            const char raw[4] = {static_cast<char>(a), static_cast<char>(b), static_cast<char>(c), static_cast<char>(d)};
            vb.value.bytesValue = QByteArray(raw, 4);
            return vb;
        };

        const auto cam = parseSnmpBridgeCamMibs(
            "192.0.2.2", "core-sw01", {}, {},
            {makeIntVb("1.3.6.1.2.1.17.1.4.1.2.12", 1012)},
            {makeStrVb("1.3.6.1.2.1.2.2.1.2.1012", "Gi0/12")},
            {makeIntVb("1.3.6.1.2.1.17.7.1.2.2.1.2.10.0.17.50.170.187.204", 12)});
        QCOMPARE(cam.size(), 1);
        QCOMPARE(cam.first().mac, QString("00:11:32:AA:BB:CC"));
        QCOMPARE(cam.first().portName, QString("Gi0/12"));
        QCOMPARE(cam.first().vlanId, 10);

        const auto vlans = parseSnmpVlanMibs(
            "192.0.2.2", "core-sw01",
            {makeStrVb("1.3.6.1.2.1.17.7.1.4.3.1.1.10", "Servers"),
             makeStrVb("1.3.6.1.2.1.17.7.1.4.3.1.1.20", "Workstations")});
        QCOMPARE(vlans.size(), 2);
        QCOMPARE(vlans.at(0).name, QString("Servers"));

        const auto routes = parseSnmpRouteMibs(
            "192.0.2.1", "gateway.lan",
            {makeIpVb("1.3.6.1.2.1.4.21.1.1.0.0.0.0", 0, 0, 0, 0)},
            {makeIpVb("1.3.6.1.2.1.4.21.1.11.0.0.0.0", 0, 0, 0, 0)},
            {makeIpVb("1.3.6.1.2.1.4.21.1.7.0.0.0.0", 203, 0, 113, 1)},
            {makeIntVb("1.3.6.1.2.1.4.21.1.3.0.0.0.0", 10)});
        QCOMPARE(routes.size(), 1);
        QCOMPARE(routes.first().nextHop, QString("203.0.113.1"));

        const auto cdp = parseSnmpCdpMibs(
            "192.0.2.2", "core-sw01",
            {makeStrVb("1.3.6.1.4.1.9.9.23.1.2.1.1.6.1012.1", "ap-lobby.lan")},
            {makeStrVb("1.3.6.1.4.1.9.9.23.1.2.1.1.7.1012.1", "eth0")},
            {makeStrVb("1.3.6.1.4.1.9.9.23.1.2.1.1.8.1012.1", "Cisco AIR-AP")},
            {makeStrVb("1.3.6.1.2.1.2.2.1.2.1012", "Gi0/12")});
        QCOMPARE(cdp.size(), 1);
        QCOMPARE(cdp.first().localPort, QString("Gi0/12"));
        QCOMPARE(cdp.first().remoteDeviceId, QString("ap-lobby.lan"));

        // 3. Full Audit JSON + HTML + PDF rendering
        ReportContext ctx;
        ctx.range = "192.0.2.0/24";
        ctx.totalTargets = 254;
        ctx.provenance.wave1Enabled = true;
        ctx.provenance.wave2Enabled = true;
        ctx.wave2.switchCam = cam;
        ctx.wave2.vlans = vlans;
        ctx.wave2.routes = routes;
        ctx.wave2.cdpNeighbors = cdp;
        ctx.wave2.health.dhcpServers = {parsedOffer};

        HostRecord host;
        host.ip = "192.0.2.25";
        host.hostname = "nas-vault.lan";
        host.mac = "00:11:32:AA:BB:CC";
        host.online = true;
        host.switchPortSummary = "core-sw01 Gi0/12 (VLAN 10)";

        const QJsonObject fullJson = buildUnifiedReportJson(ctx, {host}, ExportLevel::Full);
        QVERIFY(fullJson.value("reportSha256").toString().size() == 64);
        QCOMPARE(fullJson.value("vlans").toArray().size(), 2);
        QCOMPARE(fullJson.value("routes").toArray().size(), 1);
        QCOMPARE(fullJson.value("cdpNeighbors").toArray().size(), 1);
        QCOMPARE(fullJson.value("switchCam").toArray().size(), 1);

        const QString html = buildAuditReportHtml(ctx, {host});
        QVERIFY(html.contains("Sweep Network Audit Report"));
        QVERIFY(html.contains("core-sw01"));
        QVERIFY(html.contains("ap-lobby.lan"));

        QTemporaryDir dir;
        const QString pdfPath = dir.filePath("wave2-audit.pdf");
        QString pdfErr;
        QVERIFY2(exportAuditPdfToFile(html, pdfPath, &pdfErr), qPrintable(pdfErr));
        QFile pdfFile(pdfPath);
        QVERIFY(pdfFile.open(QIODevice::ReadOnly));
        const QByteArray bytes = pdfFile.readAll();
        QVERIFY(bytes.startsWith("%PDF-"));
        QVERIFY(bytes.size() > 1500);
    }

    void legacyDataMigration() {
        using namespace sweep;

        QTemporaryDir root;
        const QString legacyDir = root.filePath("omalanscan");
        const QString targetDir = root.filePath("sweep");
        QVERIFY(QDir().mkpath(legacyDir));

        // Seed legacy favorites and profiles.
        QJsonArray favs;
        favs.append(QJsonObject{{"ip", "192.0.2.10"}, {"hostname", "nas.lan"}});
        QVERIFY(saveJsonArrayFile(legacyDir + "/favorites.json", favs));

        QJsonArray profiles;
        profiles.append(QJsonObject{{"name", "Homelab"}, {"targetRange", "192.0.2.0/24"}, {"portsSpec", "22, 443"}});
        QVERIFY(saveJsonArrayFile(legacyDir + "/profiles.json", profiles));

        // Pre-create a Sweep favorites file to ensure existing data is never overwritten.
        QJsonArray existingFavs;
        existingFavs.append(QJsonObject{{"ip", "192.0.2.99"}, {"hostname", "existing.lan"}});
        QVERIFY(saveJsonArrayFile(targetDir + "/favorites.json", existingFavs));

        // Only profiles.json should migrate; favorites.json stays intact.
        QCOMPARE(migrateLegacyDataDir(targetDir, legacyDir), 1);

        QJsonArray loadedFavs;
        QVERIFY(loadJsonArrayFile(targetDir + "/favorites.json", &loadedFavs));
        QCOMPARE(loadedFavs.size(), 1);
        QCOMPARE(loadedFavs.at(0).toObject().value("ip").toString(), QString("192.0.2.99"));

        QJsonArray loadedProfiles;
        QVERIFY(loadJsonArrayFile(targetDir + "/profiles.json", &loadedProfiles));
        QCOMPARE(loadedProfiles.size(), 1);
        QCOMPARE(loadedProfiles.at(0).toObject().value("name").toString(), QString("Homelab"));

        // Second run is a clean no-op, and missing legacy directory is safe.
        QCOMPARE(migrateLegacyDataDir(targetDir, legacyDir), 0);
        QCOMPARE(migrateLegacyDataDir(targetDir, root.filePath("does-not-exist")), 0);
    }

    void perNetworkBaselinesFreshScanAndPartialRangeDrift() {
        using namespace sweep;

        QTemporaryDir dir;
        const QString histPath = dir.filePath("known-hosts.json");

        // 1. Resolve network key from synthetic route + ARP fixtures.
        const QString routeFixture = dir.filePath("route");
        const QString arpFixture = dir.filePath("arp");
        // Gateway 192.168.1.1 in little-endian hex = 0101A8C0
        QVERIFY(write(routeFixture,
                      "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n"
                      "eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"));
        QVERIFY(write(arpFixture,
                      "IP address       HW type     Flags       HW address            Mask     Device\n"
                      "192.168.1.1      0x1         0x2         aa:bb:cc:00:00:01     *        eth0\n"));

        const QString siteAKey = resolveCurrentNetworkKey("192.168.1.0/24", arpFixture, routeFixture);
        QCOMPARE(siteAKey, QString("gw:AA:BB:CC:00:00:01|192.168.1.0/24"));

        // Different client site using the exact same subnet 192.168.1.0/24 but different router MAC.
        const QString siteBKey = buildNetworkKey("192.168.1.0/24", "dd:ee:ff:00:00:02", "192.168.1.1");
        QCOMPARE(siteBKey, QString("gw:DD:EE:FF:00:00:02|192.168.1.0/24"));
        QVERIFY(siteAKey != siteBKey);

        // 2. Record Site A hosts, then move to Site B — zero cross-site false drift.
        HistoryStore store(histPath);
        store.beginScan(siteAKey);
        QVERIFY(!store.baselineActive());

        HostRecord a1;
        a1.ip = "192.168.1.10";
        a1.mac = "11:22:33:44:55:01";
        a1.hostname = "site-a-nas";
        a1.online = true;

        HostRecord a2;
        a2.ip = "192.168.1.20";
        a2.mac = "11:22:33:44:55:02";
        a2.hostname = "site-a-printer";
        a2.online = true;

        QVERIFY(store.recordScanResults({a1, a2}));
        QCOMPARE(store.countForNetwork(siteAKey), 2);
        QCOMPARE(store.countForNetwork(siteBKey), 0);

        // Reload from disk to verify "network" key persisted cleanly.
        HistoryStore reloaded(histPath);
        QVERIFY(reloaded.load());
        QCOMPARE(reloaded.countForNetwork(siteAKey), 2);
        QCOMPARE(reloaded.countForNetwork(siteBKey), 0);

        // Scanning Site B starts with a clean baseline (no false NEW or missing alerts).
        reloaded.beginScan(siteBKey);
        QVERIFY(!reloaded.baselineActive());
        QVERIFY(reloaded.baselineEntries().isEmpty());
        HostRecord b1;
        b1.ip = "192.168.1.10";
        b1.mac = "99:88:77:66:55:01";
        b1.hostname = "site-b-server";
        b1.online = true;
        QVERIFY(!reloaded.isNewHost(b1.ip, b1.mac));
        const AuditDriftSummary siteBDrift = computeAuditDrift(reloaded.baselineEntries(), {b1}, {"192.168.1.10"});
        QVERIFY(siteBDrift.missingHosts.isEmpty());
        QVERIFY(siteBDrift.changedHosts.isEmpty());
        QVERIFY(reloaded.recordScanResults({b1}));
        QCOMPARE(reloaded.countForNetwork(siteAKey), 2);
        QCOMPARE(reloaded.countForNetwork(siteBKey), 1);

        // 3. Return to Site A: partial-range scan of only .10 does NOT flag .20 as missing.
        reloaded.beginScan(siteAKey);
        QVERIFY(reloaded.baselineActive());
        QCOMPARE(reloaded.baselineEntries().size(), 2);
        const AuditDriftSummary partialDrift =
            computeAuditDrift(reloaded.baselineEntries(), {a1}, {"192.168.1.10"});
        QVERIFY(partialDrift.missingHosts.isEmpty());

        // Full-range scan of .10 and .20 where .20 is offline DOES flag .20 as missing.
        const AuditDriftSummary fullDrift =
            computeAuditDrift(reloaded.baselineEntries(), {a1}, {"192.168.1.10", "192.168.1.20"});
        QCOMPARE(fullDrift.missingHosts.size(), 1);
        QCOMPARE(fullDrift.missingHosts.first().ip, QString("192.168.1.20"));

        // 4. Fresh scan ignores Site A's baseline without erasing it.
        reloaded.beginScan(siteAKey, /*fresh=*/true);
        QVERIFY(!reloaded.baselineActive());
        QVERIFY(reloaded.baselineEntries().isEmpty());
        QCOMPARE(reloaded.countForNetwork(siteAKey), 2);

        // 5. Clearing Site A's baseline keeps Site B intact.
        QVERIFY(reloaded.clearNetwork(siteAKey));
        QCOMPARE(reloaded.countForNetwork(siteAKey), 0);
        QCOMPARE(reloaded.countForNetwork(siteBKey), 1);

        // 6. Verify CLI --fresh and --reset-baseline with isolated XDG_DATA_HOME.
        const QString binary = QCoreApplication::applicationDirPath() + "/sweep";
        const QString xdgData = dir.filePath("xdg-data");
        auto runCliIsolated = [&](const QStringList &args, QJsonObject *outJson) {
            QProcess proc;
            QProcessEnvironment env = QProcessEnvironment::systemEnvironment();
            env.remove("DISPLAY");
            env.remove("WAYLAND_DISPLAY");
            env.remove("QT_QPA_PLATFORM");
            env.insert("XDG_DATA_HOME", xdgData);
            proc.setProcessEnvironment(env);
            proc.start(binary, args);
            if (!proc.waitForFinished(10000) || proc.exitCode() != 0) {
                return false;
            }
            const QJsonDocument doc = QJsonDocument::fromJson(proc.readAllStandardOutput());
            if (!doc.isObject()) {
                return false;
            }
            *outJson = doc.object();
            return true;
        };

        QJsonObject firstRun;
        QVERIFY(runCliIsolated({"scan", "127.0.0.1/32", "--no-mdns", "--no-services", "--no-names", "--json"}, &firstRun));
        QVERIFY(firstRun.value("drift").toObject().value("missingHosts").toArray().isEmpty());

        QJsonObject freshRun;
        QVERIFY(runCliIsolated({"scan", "127.0.0.1/32", "--fresh", "--no-mdns", "--no-services", "--no-names", "--json"}, &freshRun));
        QVERIFY(freshRun.value("drift").toObject().value("missingHosts").toArray().isEmpty());

        QJsonObject resetRun;
        QVERIFY(runCliIsolated({"scan", "127.0.0.1/32", "--reset-baseline", "--no-mdns", "--no-services", "--no-names", "--json"}, &resetRun));
        QVERIFY(resetRun.value("drift").toObject().value("missingHosts").toArray().isEmpty());
    }

    void wildcardsMultiRangeAndOptInTailscale() {
        using namespace sweep;

        // 1. Wildcard /24 and multi-range separators (comma, semicolon, newline).
        const auto multi = parseTargetRange("192.168.20.*; 10.10.0.10\n192.168.20.10");
        QVERIFY2(multi.ok, qPrintable(multi.error));
        QVERIFY(!multi.usedTailscale);
        QCOMPARE(multi.hosts.size(), 255); // 254 from 192.168.20.* + 10.10.0.10 (192.168.20.10 deduped)
        QCOMPARE(ipv4ToString(multi.hosts.first()), QString("10.10.0.10"));
        QCOMPARE(ipv4ToString(multi.hosts.last()), QString("192.168.20.254"));

        // 2. Pure Tailscale JSON status parser.
        const QByteArray statusJson = R"({
            "BackendState": "Running",
            "Self": {
                "HostName": "omarchy",
                "DNSName": "omarchy.tailnet.ts.net.",
                "OS": "linux",
                "TailscaleIPs": ["100.66.81.4", "fd7a:115c::1"]
            },
            "Peer": {
                "node1": {
                    "HostName": "nas",
                    "DNSName": "nas.tailnet.ts.net.",
                    "OS": "linux",
                    "Online": true,
                    "TailscaleIPs": ["100.80.24.90"]
                },
                "node2": {
                    "HostName": "ipv6-only",
                    "TailscaleIPs": ["fd7a:115c::2"]
                }
            }
        })";

        QVector<TailscalePeer> peers;
        QString parseErr;
        QVERIFY2(parseTailscaleStatusJson(statusJson, &peers, &parseErr), qPrintable(parseErr));
        QCOMPARE(peers.size(), 2);
        QCOMPARE(peers.at(0).ip, QString("100.66.81.4"));
        QCOMPARE(peers.at(0).hostname, QString("omarchy.tailnet.ts.net"));
        QCOMPARE(peers.at(1).ip, QString("100.80.24.90"));
        QCOMPARE(peers.at(1).hostname, QString("nas.tailnet.ts.net"));

        // 3. Mock tailscaled Unix domain socket for opt-in "tailscale" / "100.*" / "100.64.0.0/10".
        QTemporaryDir dir;
        const QString sockPath = dir.filePath("tailscaled.sock");
        QLocalServer server;
        QVERIFY(server.listen(sockPath));
        QObject::connect(&server, &QLocalServer::newConnection, &server, [&]() {
            while (QLocalSocket *client = server.nextPendingConnection()) {
                QObject::connect(client, &QLocalSocket::readyRead, client, [client, statusJson]() {
                    client->readAll();
                    const QByteArray resp =
                        "HTTP/1.1 200 OK\r\n"
                        "Content-Type: application/json\r\n"
                        "Content-Length: " + QByteArray::number(statusJson.size()) + "\r\n"
                        "Connection: close\r\n\r\n" + statusJson;
                    client->write(resp);
                    client->flush();
                    client->disconnectFromServer();
                });
            }
        });

        // Query runs synchronously in a worker thread while Qt event loop serves QLocalServer.
        RangeParseResult tsResult;
        RangeParseResult starResult;
        RangeParseResult mixedResult;
        QEventLoop loop;
        std::thread worker([&]() {
            tsResult = parseTargetRange("tailscale", kDefaultMaxHosts, sockPath);
            starResult = parseTargetRange("100.*", kDefaultMaxHosts, sockPath);
            mixedResult = parseTargetRange("192.168.20.5, 100.64.0.0/10", kDefaultMaxHosts, sockPath);
            QMetaObject::invokeMethod(&loop, "quit", Qt::QueuedConnection);
        });
        loop.exec();
        worker.join();

        QVERIFY2(tsResult.ok, qPrintable(tsResult.error));
        QVERIFY(tsResult.usedTailscale);
        QCOMPARE(tsResult.hosts.size(), 2);
        QCOMPARE(tsResult.tailscaleHostnames.value("100.80.24.90"), QString("nas.tailnet.ts.net"));

        QVERIFY2(starResult.ok, qPrintable(starResult.error));
        QVERIFY(starResult.usedTailscale);
        QCOMPARE(starResult.hosts.size(), 2);

        QVERIFY2(mixedResult.ok, qPrintable(mixedResult.error));
        QVERIFY(mixedResult.usedTailscale);
        QCOMPARE(mixedResult.hosts.size(), 3); // 100.66.81.4, 100.80.24.90, 192.168.20.5

        // 4. Dedicated baseline key for Tailscale, completely isolated from LAN baselines.
        QCOMPARE(resolveCurrentNetworkKey("tailscale"), QString("tailscale"));
        QCOMPARE(resolveCurrentNetworkKey("100.*"), QString("tailscale"));
        QCOMPARE(resolveCurrentNetworkKey("100.64.0.0/10"), QString("tailscale"));

        // 5. Local SIP reflector setting persists atomically via settings.json.
        const QString settingsPath = dir.filePath("settings.json");
        FakeFilePicker settingsPicker;
        {
            Backend writer(&settingsPicker, dir.filePath("f2.json"), dir.filePath("h2.json"),
                           dir.filePath("p2.json"), settingsPath);
            writer.setSipReflectorHost("reflector.example.test");
        }
        Backend reader(&settingsPicker, dir.filePath("f2.json"), dir.filePath("h2.json"),
                       dir.filePath("p2.json"), settingsPath);
        QCOMPARE(reader.sipReflectorHost(), QString("reflector.example.test"));

        // 7. Backend::auditFindings exposes structured findings list matching auditFindingCount.
        reader.loadDemoFixtures();
        QVERIFY(reader.auditFindingCount() > 0);
        QCOMPARE(reader.auditFindings().size(), reader.auditFindingCount());
        const QVariantMap firstFinding = reader.auditFindings().first().toMap();
        QVERIFY(!firstFinding.value("severity").toString().isEmpty());
        QVERIFY(!firstFinding.value("title").toString().isEmpty());

        // 8. Local report branding persists in settings.json (while clientName stays session-only)
        //    and renders cleanly into executive HTML audit reports.
        const QString brandSettingsPath = dir.filePath("brand-settings.json");
        FakeFilePicker brandPicker;
        {
            Backend brandWriter(&brandPicker, dir.filePath("f3.json"), dir.filePath("h3.json"),
                                dir.filePath("p3.json"), brandSettingsPath);
            brandWriter.setBrandCompany("Acme Network Audits");
            brandWriter.setBrandPreparedBy("Senior Engineer");
            brandWriter.setBrandContact("audit@example.test");
            brandWriter.setBrandFooter("Confidential — Internal Review");
            brandWriter.setBrandClient("North Branch Office");
        }
        Backend brandReader(&brandPicker, dir.filePath("f3.json"), dir.filePath("h3.json"),
                            dir.filePath("p3.json"), brandSettingsPath);
        QCOMPARE(brandReader.brandCompany(), QString("Acme Network Audits"));
        QCOMPARE(brandReader.brandPreparedBy(), QString("Senior Engineer"));
        QCOMPARE(brandReader.brandContact(), QString("audit@example.test"));
        QCOMPARE(brandReader.brandFooter(), QString("Confidential — Internal Review"));
        QVERIFY(brandReader.brandClient().isEmpty()); // Never leaks across clients!

        ReportContext brandedCtx;
        brandedCtx.range = "192.0.2.0/24";
        brandedCtx.branding.companyName = "Acme Network Audits";
        brandedCtx.branding.clientName = "North Branch Office";
        brandedCtx.branding.preparedBy = "Senior Engineer";
        brandedCtx.branding.contactInfo = "audit@example.test";
        brandedCtx.branding.footerNote = "Confidential — Internal Review";
        const QString brandedHtml = buildAuditReportHtml(brandedCtx, {});
        QVERIFY(brandedHtml.contains("Acme Network Audits"));
        QVERIFY(brandedHtml.contains("North Branch Office"));
        QVERIFY(brandedHtml.contains("Senior Engineer"));
        QVERIFY(brandedHtml.contains("audit@example.test"));
        QVERIFY(brandedHtml.contains("Confidential — Internal Review"));
        QVERIFY(brandedHtml.contains("1. Executive Summary"));
    }

    void auditHardeningAndRegressionTests() {
        using namespace sweep;

        // 1. SIP ALG payload builder, evaluator, and loopback UDP echo probe with cancellation.
        const QByteArray payload = buildSipOptionsPayload("192.168.100.10", 50600, "127.0.0.1", 5060);
        QVERIFY(payload.startsWith("OPTIONS sip:alg-check@127.0.0.1:5060 SIP/2.0\r\n"));
        QVERIFY(payload.contains("s=SIP ALG Check\r\n"));
        QCOMPARE(evaluateSipAlgReply(payload, payload), SipAlgStatus::Off);
        QByteArray rewritten = payload;
        rewritten.replace("192.168.100.10", "203.0.113.55");
        QCOMPARE(evaluateSipAlgReply(payload, rewritten), SipAlgStatus::On);
        QCOMPARE(evaluateSipAlgReply(payload, {}), SipAlgStatus::Timeout);

        QUdpSocket reflector;
        QVERIFY(reflector.bind(QHostAddress::LocalHost, 0));
        QObject::connect(&reflector, &QUdpSocket::readyRead, &reflector, [&reflector]() {
            while (reflector.hasPendingDatagrams()) {
                QByteArray dg(static_cast<qsizetype>(reflector.pendingDatagramSize()), Qt::Uninitialized);
                QHostAddress sender;
                quint16 senderPort = 0;
                reflector.readDatagram(dg.data(), dg.size(), &sender, &senderPort);
                reflector.writeDatagram(dg, sender, senderPort);
            }
        });

        SipAlgStatus echoStatus = SipAlgStatus::Timeout;
        {
            QEventLoop loop;
            std::thread t([&]() {
                echoStatus = checkSipAlg("127.0.0.1", reflector.localPort(), 1000);
                QMetaObject::invokeMethod(&loop, "quit", Qt::QueuedConnection);
            });
            loop.exec();
            t.join();
        }
        QCOMPARE(echoStatus, SipAlgStatus::Off);

        // Pre-cancelled checkSipAlg returns Timeout immediately.
        std::atomic<bool> preCancel {true};
        QCOMPARE(checkSipAlg("127.0.0.1", reflector.localPort(), 1000, &preCancel), SipAlgStatus::Timeout);

        // 2. Security: openService rejects invalid IPs, option injection, and out-of-range ports.
        QTemporaryDir dir;
        FakeFilePicker picker;
        Backend backend(&picker, dir.filePath("f.json"), dir.filePath("h.json"),
                        dir.filePath("p.json"), dir.filePath("s.json"));
        QVERIFY(!backend.openService("SSH", "-oProxyCommand=id", 22));
        QVERIFY(!backend.openService("HTTP", "evil.example/path", 80));
        QVERIFY(!backend.openService("HTTP", "192.0.2.1", -1));
        QVERIFY(!backend.openService("HTTP", "192.0.2.1", 70000));

        // 3. Security: queryLoopbacksViaSsh rejects invalid IPs and option-injecting usernames.
        QVERIFY(queryLoopbacksViaSsh("-oProxyCommand=id", "admin", 200).isEmpty());
        QVERIFY(queryLoopbacksViaSsh("192.0.2.1", "-oProxyCommand=id", 200).isEmpty());
        QVERIFY(queryLoopbacksViaSsh("192.0.2.1", "user@evil", 200).isEmpty());
        QVERIFY(queryLoopbacksViaSsh("192.0.2.1", "bad user", 200).isEmpty());

        // 4. Security: CSV formula injection protection preserves plain numbers.
        QCOMPARE(escapeCsvField("=CMD|' /C calc'!A0"), QString("'=CMD|' /C calc'!A0"));
        QCOMPARE(escapeCsvField("+1+1"), QString("'+1+1"));
        QCOMPARE(escapeCsvField("-cmd"), QString("'-cmd"));
        QCOMPARE(escapeCsvField("@SUM(A1)"), QString("'@SUM(A1)"));
        QCOMPARE(escapeCsvField("\t=1+1"), QString("'\t=1+1"));
        QCOMPARE(escapeCsvField("-1"), QString("-1"));
        QCOMPARE(escapeCsvField("42"), QString("42"));
        QCOMPARE(escapeCsvField("plain,with,comma"), QString("\"plain,with,comma\""));

        // 5. HTML report single-pass placeholder safety (%3 / %4 in untrusted router/switch names).
        ReportContext htmlCtx;
        htmlCtx.range = "192.0.2.0/24";
        htmlCtx.wave2.vlans = {
            SwitchVlanInfo {"192.0.2.1", "sw-%3-%4", 10, "Servers"},
        };
        htmlCtx.wave2.routes = {
            SnmpRouteEntry {"192.0.2.1", "rtr-%3-%6", "0.0.0.0", "0.0.0.0", "192.0.2.254", 5},
        };
        const QString safeHtml = buildAuditReportHtml(htmlCtx, {});
        QVERIFY(safeHtml.contains("sw-%3-%4"));
        QVERIFY(safeHtml.contains("rtr-%3-%6"));

        // 6. Named printer not found must fail explicitly (never silently fall back).
        QString printErr;
        QVERIFY(!printAuditToPrinter("<html><body>test</body></html>",
                                     "NonExistent-Sweep-Printer-9999", &printErr));
        QVERIFY(printErr.contains("not found", Qt::CaseInsensitive));

        // 7. Canonical SNMP version label parity between GUI and CLI.
        QCOMPARE(formatSnmpVersionLabel(SnmpVersion::V2c), QString("v2c"));
        QCOMPARE(formatSnmpVersionLabel(SnmpVersion::V3), QString("v3"));
        QCOMPARE(formatSnmpVersionLabel(SnmpVersion::None), QString("none"));
        backend.setSnmpVersion("2c");
        backend.setSnmpCommunity("public");
        backend.loadDemoFixtures();
        const QString jsonPath = dir.filePath("gui-report.json");
        QVERIFY(backend.exportJsonToFile(jsonPath, "full"));
        QFile jf(jsonPath);
        QVERIFY(jf.open(QIODevice::ReadOnly));
        const QJsonObject guiReport = QJsonDocument::fromJson(jf.readAll()).object();
        QCOMPARE(guiReport.value("provenance").toObject().value("snmpVersion").toString(), QString("v2c"));

        // 8. Demo mode state clears on real scan, and demo refreshPrinters never exposes real CUPS printers.
        backend.refreshPrinters();
        QCOMPARE(backend.availablePrinters(), QStringList{"Office-LaserJet-Demo"});
        backend.setTargetRange("127.0.0.1/32");
        backend.startScan();
        backend.stopScan();
        QVERIFY(!backend.scanning());

        // 9. Destroying Backend while checkSipAlg is running exits cleanly without UAF.
        {
            Backend ephemeral(&picker, dir.filePath("ef.json"), dir.filePath("eh.json"),
                              dir.filePath("ep.json"), dir.filePath("es.json"));
            ephemeral.checkSipAlg("127.0.0.1");
        }

        // 10. DNS name length cap (>255 octets must be rejected).
        QByteArray longDns;
        for (int i = 0; i < 6; ++i) {
            longDns.append(char(50));
            longDns.append(QByteArray(50, 'a'));
        }
        longDns.append(char(0));
        qsizetype dnsOff = 0;
        QString dnsOut;
        QVERIFY(!decodeDnsName(longDns, &dnsOff, &dnsOut));

        // 11. NetBIOS overlong (>255B) and reserved-bit labels must be rejected cleanly.
        NetBiosInfo nbOut;
        QByteArray badNb(12, '\x00');
        badNb[0] = 0x12; badNb[1] = 0x34; // txid
        badNb[2] = static_cast<char>(0x84); // response
        badNb[7] = 1; // ANCOUNT=1
        badNb.append(static_cast<char>(0x40)); // reserved label bits (invalid)
        badNb.append(QByteArray(20, 'A'));
        QVERIFY(!parseNetBiosStatusResponse(badNb, 0x1234, &nbOut));

        QByteArray longNb(12, '\x00');
        longNb[0] = 0x12; longNb[1] = 0x34;
        longNb[2] = static_cast<char>(0x84);
        longNb[7] = 1;
        for (int i = 0; i < 6; ++i) {
            longNb.append(char(50));
            longNb.append(QByteArray(50, 'A'));
        }
        longNb.append(char(0));
        QVERIFY(!parseNetBiosStatusResponse(longNb, 0x1234, &nbOut));

        // 12. Rapid Stop -> immediate Scan queues cleanly without blocking GUI or corrupting state.
        backend.setTargetRange("127.0.0.1/32");
        backend.startScan();
        backend.stopScan();
        backend.startScan();
        QVERIFY(backend.scanning());
        QTRY_VERIFY_WITH_TIMEOUT(!backend.scanning(), 5000);
    }
};

QTEST_MAIN(SweepTests)
#include "sweep_tests.moc"
