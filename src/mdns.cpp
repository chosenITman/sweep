#include "mdns.h"

#include "range.h"

#include <QStringList>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>

namespace sweep {

namespace {

using SteadyClock = std::chrono::steady_clock;

constexpr quint16 kDnsTypeA = 1;
constexpr quint16 kDnsTypePtr = 12;
constexpr quint16 kDnsTypeSrv = 33;

quint16 readU16Be(const QByteArray &data, qsizetype offset) {
    const auto hi = static_cast<unsigned char>(data.at(offset));
    const auto lo = static_cast<unsigned char>(data.at(offset + 1));
    return static_cast<quint16>((hi << 8) | lo);
}

quint32 readU32Be(const QByteArray &data, qsizetype offset) {
    const auto b0 = static_cast<unsigned char>(data.at(offset));
    const auto b1 = static_cast<unsigned char>(data.at(offset + 1));
    const auto b2 = static_cast<unsigned char>(data.at(offset + 2));
    const auto b3 = static_cast<unsigned char>(data.at(offset + 3));
    return (static_cast<quint32>(b0) << 24) | (static_cast<quint32>(b1) << 16)
        | (static_cast<quint32>(b2) << 8) | static_cast<quint32>(b3);
}

// Parses "<d>.<c>.<b>.<a>.in-addr.arpa" back into host-order IPv4.
bool parseReverseArpaName(const QString &name, quint32 *ipOut) {
    const QString lower = name.trimmed().toLower();
    const QString suffix = QStringLiteral(".in-addr.arpa");
    if (!lower.endsWith(suffix)) {
        return false;
    }
    const QStringList parts = lower.left(lower.size() - suffix.size()).split('.');
    if (parts.size() != 4) {
        return false;
    }
    const QString dotted = QStringLiteral("%1.%2.%3.%4")
                               .arg(parts.at(3), parts.at(2), parts.at(1), parts.at(0));
    return parseIpv4(dotted, ipOut);
}

QString mapMdnsServiceName(const QString &serviceTypeLower) {
    if (serviceTypeLower.startsWith(QStringLiteral("_http._tcp"))) {
        return QStringLiteral("HTTP");
    }
    if (serviceTypeLower.startsWith(QStringLiteral("_https._tcp"))) {
        return QStringLiteral("HTTPS");
    }
    if (serviceTypeLower.startsWith(QStringLiteral("_ssh._tcp"))) {
        return QStringLiteral("SSH");
    }
    if (serviceTypeLower.startsWith(QStringLiteral("_smb._tcp"))) {
        return QStringLiteral("SMB");
    }
    if (serviceTypeLower.startsWith(QStringLiteral("_rfb._tcp"))) {
        return QStringLiteral("VNC");
    }
    if (serviceTypeLower.startsWith(QStringLiteral("_ftp._tcp"))) {
        return QStringLiteral("FTP");
    }
    if (serviceTypeLower.startsWith(QStringLiteral("_ipp._tcp"))
        || serviceTypeLower.startsWith(QStringLiteral("_ipps._tcp"))) {
        return QStringLiteral("IPP");
    }
    return {};
}

// Splits "My NAS._http._tcp.local" into instance="My NAS" and serviceType="_http._tcp.local".
void splitServiceInstance(const QString &fullName, QString *instanceOut, QString *serviceTypeOut) {
    const qsizetype dotUnderscore = fullName.indexOf(QStringLiteral("._"));
    if (dotUnderscore <= 0) {
        *instanceOut = fullName;
        *serviceTypeOut = {};
        return;
    }
    *instanceOut = fullName.left(dotUnderscore);
    *serviceTypeOut = fullName.mid(dotUnderscore + 1).toLower();
}

} // namespace

QString reverseArpaName(quint32 ipv4HostOrder) {
    return QStringLiteral("%1.%2.%3.%4.in-addr.arpa")
        .arg(ipv4HostOrder & 0xFFU)
        .arg((ipv4HostOrder >> 8) & 0xFFU)
        .arg((ipv4HostOrder >> 16) & 0xFFU)
        .arg((ipv4HostOrder >> 24) & 0xFFU);
}

QByteArray buildMdnsQuery(const QString &qname, quint16 qtype, bool unicastResponse) {
    QByteArray packet;
    packet.reserve(64);

    // 12-byte RFC 6762 mDNS header: ID=0, Flags=0, QDCOUNT=1, AN/NS/AR=0.
    packet.append(4, '\x00');
    packet.append('\x00');
    packet.append('\x01');
    packet.append(6, '\x00');

    const QStringList labels = qname.trimmed().split('.', Qt::SkipEmptyParts);
    for (const QString &label : labels) {
        const QByteArray utf8 = label.toUtf8();
        if (utf8.isEmpty() || utf8.size() > 63) {
            return {};
        }
        packet.append(static_cast<char>(utf8.size()));
        packet.append(utf8);
    }
    packet.append('\x00'); // Root label terminator.

    const quint16 qclass = unicastResponse ? 0x8001U : 0x0001U;
    packet.append(static_cast<char>((qtype >> 8) & 0xFFU));
    packet.append(static_cast<char>(qtype & 0xFFU));
    packet.append(static_cast<char>((qclass >> 8) & 0xFFU));
    packet.append(static_cast<char>(qclass & 0xFFU));

    return packet;
}

bool decodeDnsName(const QByteArray &packet, qsizetype *offset, QString *outName) {
    if (!offset || !outName || *offset < 0 || *offset >= packet.size()) {
        return false;
    }

    QStringList labels;
    qsizetype pos = *offset;
    qsizetype afterFirstPointer = -1;
    int jumps = 0;
    qsizetype totalLen = 0;

    while (pos < packet.size()) {
        const auto len = static_cast<unsigned char>(packet.at(pos));
        if (len == 0) {
            if (totalLen + 1 > 255) {
                return false;
            }
            if (afterFirstPointer < 0) {
                *offset = pos + 1;
            } else {
                *offset = afterFirstPointer;
            }
            *outName = labels.join('.');
            return true;
        }

        if ((len & 0xC0U) == 0xC0U) {
            if (pos + 1 >= packet.size()) {
                return false;
            }
            if (++jumps > 32) {
                // Guard against malformed or cyclic compression pointers.
                return false;
            }
            const quint16 ptr = static_cast<quint16>(((len & 0x3FU) << 8)
                                                     | static_cast<unsigned char>(packet.at(pos + 1)));
            if (ptr >= packet.size()) {
                return false;
            }
            if (afterFirstPointer < 0) {
                afterFirstPointer = pos + 2;
            }
            pos = ptr;
            continue;
        }

        if ((len & 0xC0U) != 0 || pos + 1 + len > packet.size()) {
            return false;
        }
        // RFC 1035 §2.3.4 limits: max 255 wire octets and max 127 labels.
        totalLen += 1 + len;
        if (totalLen + 1 > 255 || labels.size() >= 127) {
            return false;
        }
        labels.append(QString::fromUtf8(packet.constData() + pos + 1, len));
        pos += 1 + len;
    }

    return false;
}

bool parseMdnsPacket(const QByteArray &packet, MdnsParseState *state) {
    if (!state || packet.size() < 12) {
        return false;
    }

    const quint16 flags = readU16Be(packet, 2);
    if ((flags & 0x8000U) == 0U) {
        return false; // Not a response packet.
    }

    const quint16 qdCount = readU16Be(packet, 4);
    const quint16 anCount = readU16Be(packet, 6);
    const quint16 nsCount = readU16Be(packet, 8);
    const quint16 arCount = readU16Be(packet, 10);

    qsizetype pos = 12;
    for (quint16 i = 0; i < qdCount; ++i) {
        QString skipped;
        if (!decodeDnsName(packet, &pos, &skipped) || pos + 4 > packet.size()) {
            return false;
        }
        pos += 4;
    }

    const quint32 totalRecords = static_cast<quint32>(anCount) + nsCount + arCount;
    bool parsedAny = false;

    for (quint32 i = 0; i < totalRecords; ++i) {
        QString rrName;
        if (!decodeDnsName(packet, &pos, &rrName) || pos + 10 > packet.size()) {
            break;
        }
        const quint16 rrType = readU16Be(packet, pos);
        const quint16 rdLength = readU16Be(packet, pos + 8);
        pos += 10;

        if (pos + rdLength > packet.size()) {
            break;
        }
        const qsizetype rdataStart = pos;

        if (rrType == kDnsTypeA && rdLength == 4) {
            const quint32 ipVal = readU32Be(packet, rdataStart);
            const QString hostKey = rrName.trimmed().toLower();
            if (!hostKey.isEmpty()) {
                state->hostToIp.insert(hostKey, ipVal);
                if (!state->reverseNames.contains(ipVal)) {
                    state->reverseNames.insert(ipVal, rrName.trimmed());
                }
                parsedAny = true;
            }
        } else if (rrType == kDnsTypePtr) {
            qsizetype ptrPos = rdataStart;
            QString target;
            if (decodeDnsName(packet, &ptrPos, &target) && !target.isEmpty()) {
                quint32 revIp = 0;
                if (parseReverseArpaName(rrName, &revIp)) {
                    state->reverseNames.insert(revIp, target.trimmed());
                    state->hostToIp.insert(target.trimmed().toLower(), revIp);
                    parsedAny = true;
                } else {
                    const QString key = target.trimmed().toLower();
                    auto &srv = state->srvByFullName[key];
                    if (srv.instanceName.isEmpty()) {
                        splitServiceInstance(target.trimmed(), &srv.instanceName, &srv.serviceType);
                    }
                    if (srv.serviceType.isEmpty()) {
                        srv.serviceType = rrName.trimmed().toLower();
                    }
                    parsedAny = true;
                }
            }
        } else if (rrType == kDnsTypeSrv && rdLength >= 7) {
            const quint16 port = readU16Be(packet, rdataStart + 4);
            qsizetype targetPos = rdataStart + 6;
            QString targetHost;
            if (decodeDnsName(packet, &targetPos, &targetHost) && !targetHost.isEmpty()) {
                const QString key = rrName.trimmed().toLower();
                auto &srv = state->srvByFullName[key];
                if (srv.instanceName.isEmpty()) {
                    splitServiceInstance(rrName.trimmed(), &srv.instanceName, &srv.serviceType);
                }
                srv.targetHost = targetHost.trimmed();
                srv.port = port;
                parsedAny = true;
            }
        }

        pos = rdataStart + rdLength;
    }

    return parsedAny;
}

QHash<quint32, MdnsHostInfo> MdnsParseState::finalize() const {
    QHash<quint32, MdnsHostInfo> hosts;

    for (auto it = reverseNames.constBegin(); it != reverseNames.constEnd(); ++it) {
        hosts[it.key()].hostname = it.value();
    }

    for (auto it = srvByFullName.constBegin(); it != srvByFullName.constEnd(); ++it) {
        const SrvRecord &srv = it.value();
        if (srv.targetHost.isEmpty() || srv.port == 0) {
            continue;
        }
        const auto ipIt = hostToIp.constFind(srv.targetHost.toLower());
        if (ipIt == hostToIp.constEnd()) {
            continue;
        }
        const quint32 ipVal = ipIt.value();
        MdnsHostInfo &info = hosts[ipVal];
        if (info.hostname.isEmpty()) {
            info.hostname = srv.targetHost;
        }

        const QString mappedName = mapMdnsServiceName(srv.serviceType);
        if (mappedName.isEmpty()) {
            continue;
        }
        bool duplicate = false;
        for (const ServiceInfo &existing : info.services) {
            if (existing.port == srv.port && existing.name == mappedName) {
                duplicate = true;
                break;
            }
        }
        if (!duplicate) {
            info.services.append(ServiceInfo {mappedName, srv.port, srv.instanceName});
        }
    }

    return hosts;
}

QString parseMdnsReverseResponse(const QByteArray &packet) {
    MdnsParseState state;
    if (!parseMdnsPacket(packet, &state) || state.reverseNames.isEmpty()) {
        return {};
    }
    return state.reverseNames.constBegin().value();
}

QString queryMdnsReverseName(quint32 ipv4HostOrder, int timeoutMs) {
    const QByteArray query = buildMdnsQuery(reverseArpaName(ipv4HostOrder), kDnsTypePtr, true);
    if (query.isEmpty()) {
        return {};
    }

    const int fd = ::socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return {};
    }

    sockaddr_in addr {};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(5353);
    addr.sin_addr.s_addr = htonl(ipv4HostOrder);

    const ssize_t sent = ::sendto(fd, query.constData(), static_cast<size_t>(query.size()), 0,
                                  reinterpret_cast<const sockaddr *>(&addr), sizeof(addr));
    if (sent != query.size()) {
        ::close(fd);
        return {};
    }

    const auto deadline = SteadyClock::now() + std::chrono::milliseconds(std::max(1, timeoutMs));
    for (;;) {
        const auto now = SteadyClock::now();
        if (now >= deadline) {
            break;
        }
        const int remaining = static_cast<int>(
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
        if (remaining <= 0) {
            break;
        }

        pollfd pfd {};
        pfd.fd = fd;
        pfd.events = POLLIN;
        const int ready = ::poll(&pfd, 1, remaining);
        if (ready < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (ready == 0) {
            break;
        }
        if ((pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
            break;
        }
        if (!(pfd.revents & POLLIN)) {
            continue;
        }

        char buf[1500];
        sockaddr_in from {};
        socklen_t fromLen = sizeof(from);
        const ssize_t received = ::recvfrom(fd, buf, sizeof(buf), 0,
                                            reinterpret_cast<sockaddr *>(&from), &fromLen);
        if (received < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            break;
        }
        if (received == 0) {
            continue;
        }
        if (fromLen < static_cast<socklen_t>(sizeof(from))
            || from.sin_family != AF_INET
            || from.sin_addr.s_addr != addr.sin_addr.s_addr) {
            continue;
        }

        const QString name = parseMdnsReverseResponse(QByteArray(buf, static_cast<qsizetype>(received)));
        if (!name.isEmpty()) {
            ::close(fd);
            return name;
        }
    }

    ::close(fd);
    return {};
}

QHash<quint32, MdnsHostInfo> discoverMdnsHosts(int timeoutMs, const std::atomic<bool> *cancel) {
    static const QStringList kServiceQueries = {
        QStringLiteral("_http._tcp.local"),
        QStringLiteral("_https._tcp.local"),
        QStringLiteral("_ssh._tcp.local"),
        QStringLiteral("_smb._tcp.local"),
        QStringLiteral("_rfb._tcp.local"),
        QStringLiteral("_ftp._tcp.local"),
        QStringLiteral("_ipp._tcp.local"),
    };

    const int fd = ::socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return {};
    }

    const unsigned char ttl = 255;
    ::setsockopt(fd, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, sizeof(ttl));

    sockaddr_in mcast {};
    mcast.sin_family = AF_INET;
    mcast.sin_port = htons(5353);
    mcast.sin_addr.s_addr = htonl(0xE00000FBU); // 224.0.0.251

    for (const QString &qname : kServiceQueries) {
        const QByteArray query = buildMdnsQuery(qname, kDnsTypePtr, true);
        if (!query.isEmpty()) {
            ::sendto(fd, query.constData(), static_cast<size_t>(query.size()), 0,
                     reinterpret_cast<const sockaddr *>(&mcast), sizeof(mcast));
        }
    }

    constexpr int kMaxPacketsPerSweep = 2048;
    constexpr int kMaxStateEntries = 1024;
    int packetsProcessed = 0;

    MdnsParseState state;
    const auto deadline = SteadyClock::now() + std::chrono::milliseconds(std::max(0, timeoutMs));
    while (!cancel || !cancel->load()) {
        if (packetsProcessed >= kMaxPacketsPerSweep
            || state.reverseNames.size() >= kMaxStateEntries
            || state.hostToIp.size() >= kMaxStateEntries
            || state.srvByFullName.size() >= kMaxStateEntries) {
            break;
        }
        const auto now = SteadyClock::now();
        if (now >= deadline) {
            break;
        }
        const int remaining = static_cast<int>(
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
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
        if (ready == 0) {
            continue;
        }
        if ((pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
            break;
        }
        if (!(pfd.revents & POLLIN)) {
            continue;
        }

        char buf[4096];
        for (;;) {
            if ((cancel && cancel->load())
                || SteadyClock::now() >= deadline
                || packetsProcessed >= kMaxPacketsPerSweep
                || state.reverseNames.size() >= kMaxStateEntries
                || state.hostToIp.size() >= kMaxStateEntries
                || state.srvByFullName.size() >= kMaxStateEntries) {
                break;
            }
            const ssize_t n = ::recvfrom(fd, buf, sizeof(buf), 0, nullptr, nullptr);
            if (n <= 0) {
                if (n < 0 && errno == EINTR) {
                    continue;
                }
                break;
            }
            ++packetsProcessed;
            parseMdnsPacket(QByteArray(buf, static_cast<qsizetype>(n)), &state);
        }
    }

    ::close(fd);
    return state.finalize();
}

} // namespace sweep
