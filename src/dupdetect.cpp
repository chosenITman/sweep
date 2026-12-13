#include "dupdetect.h"

#include "range.h"

#include <QDateTime>
#include <QFile>
#include <QNetworkAddressEntry>
#include <QNetworkInterface>
#include <QRegularExpression>
#include <QSet>
#include <QStringList>

#include <arpa/inet.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstring>

namespace omalanscan {

namespace {

using SteadyClock = std::chrono::steady_clock;

bool macToSixBytes(const QString &mac, quint8 out[6]) {
    const QString norm = normalizeMac(mac);
    if (norm.size() != 17) {
        return false;
    }
    const QStringList parts = norm.split(':');
    if (parts.size() != 6) {
        return false;
    }
    for (int i = 0; i < 6; ++i) {
        bool ok = false;
        const uint val = parts.at(i).toUInt(&ok, 16);
        if (!ok || val > 0xFFU) {
            return false;
        }
        out[i] = static_cast<quint8>(val);
    }
    return true;
}

quint16 icmpChecksum(const unsigned char *data, size_t len) {
    quint32 sum = 0;
    size_t i = 0;
    while (i + 1 < len) {
        sum += (static_cast<quint32>(data[i]) << 8) | static_cast<quint32>(data[i + 1]);
        i += 2;
    }
    if (i < len) {
        sum += static_cast<quint32>(data[i]) << 8;
    }
    while (sum >> 16) {
        sum = (sum & 0xFFFFU) + (sum >> 16);
    }
    return static_cast<quint16>(~sum & 0xFFFFU);
}

struct LocalInterfaceInfo {
    QString name;
    unsigned int ifIndex = 0;
    QString mac;
    quint32 ipValue = 0;
    quint32 netmask = 0;
};

QVector<LocalInterfaceInfo> enumerateLocalEthernetInterfaces() {
    QVector<LocalInterfaceInfo> list;
    const auto ifaces = QNetworkInterface::allInterfaces();
    for (const QNetworkInterface &iface : ifaces) {
        const auto flags = iface.flags();
        if (!flags.testFlag(QNetworkInterface::IsUp)
            || !flags.testFlag(QNetworkInterface::IsRunning)
            || flags.testFlag(QNetworkInterface::IsLoopBack)
            || flags.testFlag(QNetworkInterface::IsPointToPoint)) {
            continue;
        }
        const QString mac = normalizeMac(iface.hardwareAddress());
        if (mac.isEmpty()) {
            continue;
        }
        const QByteArray nameBytes = iface.name().toUtf8();
        const unsigned int idx = ::if_nametoindex(nameBytes.constData());
        if (idx == 0) {
            continue;
        }
        for (const QNetworkAddressEntry &entry : iface.addressEntries()) {
            if (entry.ip().protocol() != QAbstractSocket::IPv4Protocol) {
                continue;
            }
            const quint32 ipVal = entry.ip().toIPv4Address();
            const quint32 maskVal = entry.netmask().toIPv4Address();
            if (ipVal == 0 || maskVal == 0) {
                continue;
            }
            LocalInterfaceInfo info;
            info.name = iface.name();
            info.ifIndex = idx;
            info.mac = mac;
            info.ipValue = ipVal;
            info.netmask = maskVal;
            list.append(info);
        }
    }
    return list;
}

} // namespace

QVector<ArpEntry> parseAllArpEntries(const QString &content) {
    static const QRegularExpression whitespace(QStringLiteral("\\s+"));
    QVector<ArpEntry> entries;

    const QStringList lines = content.split('\n');
    for (const QString &rawLine : lines) {
        const QString line = rawLine.trimmed();
        if (line.isEmpty() || line.startsWith(QStringLiteral("IP address"))) {
            continue;
        }

        const QStringList cols = line.split(whitespace, Qt::SkipEmptyParts);
        if (cols.size() < 6) {
            continue;
        }

        quint32 ipValue = 0;
        if (!parseIpv4(cols.at(0), &ipValue)) {
            continue;
        }

        bool flagsOk = false;
        const unsigned int flags = cols.at(2).toUInt(&flagsOk, 0);
        if (!flagsOk || (flags & 0x2U) == 0U) {
            continue;
        }

        const QString mac = normalizeMac(cols.at(3));
        if (mac.isEmpty()) {
            continue;
        }

        ArpEntry entry;
        entry.ip = ipv4ToString(ipValue);
        entry.ipValue = ipValue;
        entry.mac = mac;
        entry.flags = flags;
        entry.interfaceName = cols.at(5);
        entries.append(entry);
    }
    return entries;
}

QVector<ArpEntry> readAllSystemArpEntries(const QString &path) {
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly | QIODevice::Text)) {
        return {};
    }
    return parseAllArpEntries(QString::fromUtf8(file.readAll()));
}

QByteArray buildArpRequestFrame(const QString &sourceMac,
                                quint32 sourceIpv4HostOrder,
                                quint32 targetIpv4HostOrder) {
    quint8 srcMacBytes[6] {};
    if (!macToSixBytes(sourceMac, srcMacBytes) || targetIpv4HostOrder == 0) {
        return {};
    }

    // 14-byte Ethernet II header + 28-byte ARP payload = 42 bytes.
    QByteArray frame(42, '\x00');
    auto *p = reinterpret_cast<quint8 *>(frame.data());

    // Ethernet Destination: broadcast FF:FF:FF:FF:FF:FF
    std::memset(p, 0xFF, 6);
    // Ethernet Source: sourceMac
    std::memcpy(p + 6, srcMacBytes, 6);
    // EtherType: ARP (0x0806)
    p[12] = 0x08;
    p[13] = 0x06;

    // ARP Header: HTYPE=1 (Ethernet), PTYPE=0x0800 (IPv4), HLEN=6, PLEN=4, OPER=1 (request)
    p[14] = 0x00;
    p[15] = 0x01;
    p[16] = 0x08;
    p[17] = 0x00;
    p[18] = 0x06;
    p[19] = 0x04;
    p[20] = 0x00;
    p[21] = 0x01;

    // Sender hardware address (SHA) & sender protocol address (SPA)
    std::memcpy(p + 22, srcMacBytes, 6);
    const quint32 spaNet = htonl(sourceIpv4HostOrder);
    std::memcpy(p + 28, &spaNet, 4);

    // Target hardware address (THA) = 00:00:00:00:00:00, target protocol address (TPA)
    std::memset(p + 32, 0x00, 6);
    const quint32 tpaNet = htonl(targetIpv4HostOrder);
    std::memcpy(p + 38, &tpaNet, 4);

    return frame;
}

bool parseArpReplyFrame(const QByteArray &frame,
                        quint32 *senderIpv4HostOrderOut,
                        QString *senderMacOut) {
    if (frame.size() < 42) {
        return false;
    }
    const auto *p = reinterpret_cast<const quint8 *>(frame.constData());

    // EtherType must be ARP (0x0806).
    if (p[12] != 0x08 || p[13] != 0x06) {
        return false;
    }
    // HTYPE=Ethernet(1), PTYPE=IPv4(0x0800), HLEN=6, PLEN=4, OPER=Reply(2).
    if (p[14] != 0x00 || p[15] != 0x01 || p[16] != 0x08 || p[17] != 0x00
        || p[18] != 0x06 || p[19] != 0x04 || p[20] != 0x00 || p[21] != 0x02) {
        return false;
    }

    const QString rawMac = QStringLiteral("%1:%2:%3:%4:%5:%6")
                               .arg(p[22], 2, 16, QChar('0'))
                               .arg(p[23], 2, 16, QChar('0'))
                               .arg(p[24], 2, 16, QChar('0'))
                               .arg(p[25], 2, 16, QChar('0'))
                               .arg(p[26], 2, 16, QChar('0'))
                               .arg(p[27], 2, 16, QChar('0'));
    const QString normMac = normalizeMac(rawMac);
    if (normMac.isEmpty()) {
        return false;
    }

    quint32 spaNet = 0;
    std::memcpy(&spaNet, p + 28, 4);
    const quint32 spaHost = ntohl(spaNet);
    if (spaHost == 0) {
        return false;
    }

    if (senderIpv4HostOrderOut) {
        *senderIpv4HostOrderOut = spaHost;
    }
    if (senderMacOut) {
        *senderMacOut = normMac;
    }
    return true;
}

QVector<ArpEntry> parseSnmpArpTable(const QVector<SnmpVarBind> &varBinds) {
    static const QString kIpNetToMediaPhys = QStringLiteral("1.3.6.1.2.1.4.22.1.2");
    static const QString kIpNetToPhysicalPhys = QStringLiteral("1.3.6.1.2.1.4.35.1.4");

    QVector<ArpEntry> entries;
    for (const SnmpVarBind &vb : varBinds) {
        const QString mac = vb.value.asMacAddress();
        if (mac.isEmpty()) {
            continue;
        }

        QString suffix;
        bool isPhysical = false;
        if (oidHasPrefix(vb.oid, kIpNetToMediaPhys) && vb.oid.size() > kIpNetToMediaPhys.size() + 1) {
            // Suffix format: <ifIndex>.<a>.<b>.<c>.<d>
            suffix = vb.oid.mid(kIpNetToMediaPhys.size() + 1);
        } else if (oidHasPrefix(vb.oid, kIpNetToPhysicalPhys) && vb.oid.size() > kIpNetToPhysicalPhys.size() + 1) {
            // Suffix format: <ifIndex>.<addrType=1>.<len=4>.<a>.<b>.<c>.<d>
            suffix = vb.oid.mid(kIpNetToPhysicalPhys.size() + 1);
            isPhysical = true;
        } else {
            continue;
        }

        const QStringList parts = suffix.split('.', Qt::SkipEmptyParts);
        QString ipStr;
        QString ifName;
        if (!isPhysical && parts.size() == 5) {
            ifName = QStringLiteral("if%1").arg(parts.at(0));
            ipStr = QStringLiteral("%1.%2.%3.%4").arg(parts.at(1), parts.at(2), parts.at(3), parts.at(4));
        } else if (isPhysical && parts.size() == 7 && parts.at(1) == QLatin1String("1")
                   && parts.at(2) == QLatin1String("4")) {
            ifName = QStringLiteral("if%1").arg(parts.at(0));
            ipStr = QStringLiteral("%1.%2.%3.%4").arg(parts.at(3), parts.at(4), parts.at(5), parts.at(6));
        } else {
            continue;
        }

        quint32 ipValue = 0;
        if (!parseIpv4(ipStr, &ipValue)) {
            continue;
        }

        ArpEntry entry;
        entry.ip = ipv4ToString(ipValue);
        entry.ipValue = ipValue;
        entry.mac = mac;
        entry.interfaceName = ifName;
        entry.flags = 0x2U;
        entries.append(entry);
    }
    return entries;
}

QVector<ArpEntry> querySnmpArpTable(quint32 targetIpv4,
                                    const SnmpCredentials &creds,
                                    const std::atomic<bool> *cancel) {
    if (!creds.isConfigured()) {
        return {};
    }
    QVector<SnmpVarBind> binds = snmpWalk(targetIpv4, QStringLiteral("1.3.6.1.2.1.4.22.1.2"),
                                          creds, nullptr, cancel);
    if (binds.isEmpty() && (!cancel || !cancel->load())) {
        binds = snmpWalk(targetIpv4, QStringLiteral("1.3.6.1.2.1.4.35.1.4"),
                         creds, nullptr, cancel);
    }
    return parseSnmpArpTable(binds);
}

bool DuplicateIpDetector::recordObservation(quint32 ipValue, const QString &rawMac, const QString &source) {
    if (ipValue == 0) {
        return false;
    }
    const QString mac = normalizeMac(rawMac);
    if (mac.isEmpty()) {
        return false;
    }

    ObservedIp &obs = m_observed[ipValue];
    if (!obs.lastMac.isEmpty() && obs.lastMac != mac) {
        ++obs.snapshotChanges;
    }
    obs.lastMac = mac;

    if (!obs.macSources.contains(mac)) {
        obs.macOrder.append(mac);
        obs.macSources.insert(mac, source);
    }
    return obs.macOrder.size() >= 2;
}

void DuplicateIpDetector::recordArpEntries(const QVector<ArpEntry> &entries, const QString &source) {
    for (const ArpEntry &e : entries) {
        recordObservation(e.ipValue, e.mac, source);
    }
}

QVector<DuplicateIpConflict> DuplicateIpDetector::conflicts(const OuiDatabase &oui,
                                                            const QString &timestampIso) const {
    const QString stamp = timestampIso.isEmpty()
        ? QDateTime::currentDateTimeUtc().toString(Qt::ISODate)
        : timestampIso;

    QVector<DuplicateIpConflict> out;
    for (auto it = m_observed.constBegin(); it != m_observed.constEnd(); ++it) {
        const ObservedIp &obs = it.value();
        if (obs.macOrder.size() < 2) {
            continue;
        }

        DuplicateIpConflict conflict;
        conflict.ipValue = it.key();
        conflict.ip = ipv4ToString(it.key());
        conflict.timestamp = stamp;

        QStringList methods;
        for (const QString &mac : obs.macOrder) {
            MacVendorEntry entry;
            entry.mac = mac;
            entry.vendor = oui.lookup(mac);
            entry.source = obs.macSources.value(mac);
            if (!entry.source.isEmpty() && !methods.contains(entry.source)) {
                methods.append(entry.source);
            }
            conflict.macs.append(std::move(entry));
        }

        if (methods.size() == 1 && methods.first() == QLatin1String("passive-arp") && obs.snapshotChanges > 0) {
            conflict.detectionMethod = QStringLiteral("mac-flap");
        } else {
            conflict.detectionMethod = methods.join(QStringLiteral("+"));
        }
        out.append(std::move(conflict));
    }

    std::sort(out.begin(), out.end(), [](const DuplicateIpConflict &a, const DuplicateIpConflict &b) {
        return a.ipValue < b.ipValue;
    });
    return out;
}

bool DuplicateIpDetector::hasConflicts() const {
    for (auto it = m_observed.constBegin(); it != m_observed.constEnd(); ++it) {
        if (it.value().macOrder.size() >= 2) {
            return true;
        }
    }
    return false;
}

void DuplicateIpDetector::clear() {
    m_observed.clear();
}

void probeActiveArp(const QVector<quint32> &targets,
                    int listenTimeoutMs,
                    DuplicateIpDetector *detector,
                    bool *rawSocketAvailable,
                    const std::atomic<bool> *cancel) {
    if (!detector || targets.isEmpty()) {
        return;
    }

    const int fd = ::socket(AF_PACKET, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, htons(ETH_P_ARP));
    if (fd < 0) {
        if (rawSocketAvailable) {
            *rawSocketAvailable = false;
        }
        return;
    }
    if (rawSocketAvailable) {
        *rawSocketAvailable = true;
    }

    const QVector<LocalInterfaceInfo> localIfaces = enumerateLocalEthernetInterfaces();
    QSet<quint32> targetSet;
    targetSet.reserve(targets.size());
    for (const quint32 ip : targets) {
        targetSet.insert(ip);
    }

    int probesSent = 0;
    for (const LocalInterfaceInfo &iface : localIfaces) {
        if (cancel && cancel->load()) {
            break;
        }
        const quint32 localNet = iface.ipValue & iface.netmask;

        sockaddr_ll sll {};
        sll.sll_family = AF_PACKET;
        sll.sll_protocol = htons(ETH_P_ARP);
        sll.sll_ifindex = static_cast<int>(iface.ifIndex);
        sll.sll_halen = ETH_ALEN;
        std::memset(sll.sll_addr, 0xFF, ETH_ALEN);

        for (const quint32 targetIp : targets) {
            if (cancel && cancel->load()) {
                break;
            }
            if ((targetIp & iface.netmask) != localNet || targetIp == iface.ipValue) {
                continue;
            }
            const QByteArray frame = buildArpRequestFrame(iface.mac, iface.ipValue, targetIp);
            if (frame.isEmpty()) {
                continue;
            }
            if (::sendto(fd, frame.constData(), static_cast<size_t>(frame.size()), 0,
                         reinterpret_cast<const sockaddr *>(&sll), sizeof(sll)) > 0) {
                ++probesSent;
            }
        }
    }

    if (probesSent == 0) {
        ::close(fd);
        return;
    }

    const auto start = SteadyClock::now();
    const int waitBudget = std::max(100, listenTimeoutMs);
    while (!cancel || !cancel->load()) {
        const auto elapsed = static_cast<int>(
            std::chrono::duration_cast<std::chrono::milliseconds>(SteadyClock::now() - start).count());
        const int remaining = waitBudget - elapsed;
        if (remaining <= 0) {
            break;
        }

        pollfd pfd {};
        pfd.fd = fd;
        pfd.events = POLLIN;
        const int ready = ::poll(&pfd, 1, std::min(remaining, 100));
        if (ready < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (ready == 0 || !(pfd.revents & POLLIN)) {
            continue;
        }

        char buf[1500];
        const ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
        if (n < 42) {
            continue;
        }
        quint32 senderIp = 0;
        QString senderMac;
        if (parseArpReplyFrame(QByteArray(buf, static_cast<qsizetype>(n)), &senderIp, &senderMac)) {
            if (targetSet.contains(senderIp)) {
                detector->recordObservation(senderIp, senderMac, QStringLiteral("active-arp"));
            }
        }
    }

    ::close(fd);
}

bool sendSubnetBroadcastPing(quint32 broadcastIpv4HostOrder,
                             int timeoutMs,
                             const std::atomic<bool> *cancel) {
    if (broadcastIpv4HostOrder == 0) {
        return false;
    }

    const int fd = ::socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_ICMP);
    if (fd < 0) {
        return false;
    }

    const int yes = 1;
    if (::setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &yes, sizeof(yes)) < 0) {
        ::close(fd);
        return false;
    }

    unsigned char packet[16] {};
    packet[0] = 8; // ICMP_ECHO
    packet[1] = 0;
    packet[6] = 0x00;
    packet[7] = 0x42;
    std::memcpy(packet + 8, "OMALBCPG", 8);
    const quint16 csum = icmpChecksum(packet, sizeof(packet));
    packet[2] = static_cast<unsigned char>((csum >> 8) & 0xFFU);
    packet[3] = static_cast<unsigned char>(csum & 0xFFU);

    sockaddr_in addr {};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(broadcastIpv4HostOrder);

    const ssize_t sent = ::sendto(fd, packet, sizeof(packet), 0,
                                  reinterpret_cast<const sockaddr *>(&addr), sizeof(addr));
    if (sent != static_cast<ssize_t>(sizeof(packet))) {
        ::close(fd);
        return false;
    }

    // Drain any broadcast echo replies briefly so the kernel populates ARP entries.
    const auto start = SteadyClock::now();
    const int waitBudget = std::max(50, timeoutMs);
    while (!cancel || !cancel->load()) {
        const auto elapsed = static_cast<int>(
            std::chrono::duration_cast<std::chrono::milliseconds>(SteadyClock::now() - start).count());
        const int remaining = waitBudget - elapsed;
        if (remaining <= 0) {
            break;
        }
        pollfd pfd {};
        pfd.fd = fd;
        pfd.events = POLLIN;
        const int ready = ::poll(&pfd, 1, std::min(remaining, 80));
        if (ready <= 0) {
            continue;
        }
        char reply[256];
        ::recvfrom(fd, reply, sizeof(reply), 0, nullptr, nullptr);
    }

    ::close(fd);
    return true;
}

} // namespace omalanscan
