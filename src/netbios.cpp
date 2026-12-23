#include "netbios.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstring>

namespace sweep {

namespace {

quint16 readU16Be(const QByteArray &data, qsizetype offset) {
    const auto hi = static_cast<unsigned char>(data.at(offset));
    const auto lo = static_cast<unsigned char>(data.at(offset + 1));
    return static_cast<quint16>((hi << 8) | lo);
}

// Advances offset past an RFC 1002 / DNS encoded name (handles compression pointers
// and enforces the RFC 1002/1035 255-byte wire-length limit).
bool skipEncodedName(const QByteArray &packet, qsizetype *offset) {
    const qsizetype start = *offset;
    qsizetype pos = start;
    while (pos < packet.size()) {
        if (pos - start > 255) {
            return false;
        }
        const auto len = static_cast<unsigned char>(packet.at(pos));
        if (len == 0) {
            *offset = pos + 1;
            return true;
        }
        if ((len & 0xC0U) == 0xC0U) {
            if (pos + 2 > packet.size()) {
                return false;
            }
            *offset = pos + 2;
            return true;
        }
        if ((len & 0xC0U) != 0U || pos + 1 + len > packet.size()) {
            return false;
        }
        pos += 1 + len;
    }
    return false;
}

} // namespace

QByteArray buildNetBiosStatusRequest(quint16 transactionId) {
    QByteArray packet;
    packet.reserve(50);

    // 12-byte RFC 1002 header: Transaction ID, Flags (0x0000), QDCOUNT=1, AN/NS/AR=0.
    packet.append(static_cast<char>((transactionId >> 8) & 0xFFU));
    packet.append(static_cast<char>(transactionId & 0xFFU));
    packet.append('\x00');
    packet.append('\x00');
    packet.append('\x00');
    packet.append('\x01');
    packet.append(6, '\x00');

    // Encoded wildcard NetBIOS name "*" padded with NULs (length 32: "CK" + 30x "A").
    packet.append(static_cast<char>(32));
    packet.append("CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", 32);
    packet.append('\x00'); // Root label terminator.

    // QTYPE = NBSTAT (0x0021), QCLASS = IN (0x0001).
    packet.append('\x00');
    packet.append('\x21');
    packet.append('\x00');
    packet.append('\x01');

    return packet;
}

bool parseNetBiosStatusResponse(const QByteArray &packet, quint16 expectedTransactionId, NetBiosInfo *out) {
    if (!out || packet.size() < 12) {
        return false;
    }

    const quint16 txId = readU16Be(packet, 0);
    if (expectedTransactionId != 0 && txId != expectedTransactionId) {
        return false;
    }

    const quint16 flags = readU16Be(packet, 2);
    if ((flags & 0x8000U) == 0U) {
        return false; // Not a response packet.
    }

    const quint16 qdCount = readU16Be(packet, 4);
    const quint16 anCount = readU16Be(packet, 6);
    if (anCount == 0) {
        return false;
    }

    qsizetype pos = 12;
    for (quint16 i = 0; i < qdCount; ++i) {
        if (!skipEncodedName(packet, &pos) || pos + 4 > packet.size()) {
            return false;
        }
        pos += 4; // QTYPE + QCLASS.
    }

    // Parse the first NBSTAT answer record.
    if (!skipEncodedName(packet, &pos) || pos + 10 > packet.size()) {
        return false;
    }
    const quint16 rrType = readU16Be(packet, pos);
    const quint16 rdLength = readU16Be(packet, pos + 8);
    pos += 10;

    if (rrType != 0x0021U || rdLength < 1 || pos + rdLength > packet.size()) {
        return false;
    }

    const qsizetype rdataStart = pos;
    const qsizetype rdataEnd = std::min(packet.size(), rdataStart + static_cast<qsizetype>(rdLength));

    const auto numNames = static_cast<unsigned char>(packet.at(pos));
    const int cappedNames = std::min<int>(numNames, 64);
    pos += 1;

    NetBiosInfo info;
    for (int i = 0; i < cappedNames; ++i) {
        if (pos + 18 > rdataEnd) {
            break;
        }

        QString name;
        name.reserve(15);
        for (int j = 0; j < 15; ++j) {
            const auto ch = static_cast<unsigned char>(packet.at(pos + j));
            if (ch < 0x20U || ch == 0x7FU) {
                continue;
            }
            name.append(QLatin1Char(static_cast<char>(ch)));
        }
        name = name.trimmed();
        const auto suffix = static_cast<unsigned char>(packet.at(pos + 15));
        const quint16 nameFlags = readU16Be(packet, pos + 16);
        const bool isGroup = (nameFlags & 0x8000U) != 0U;
        pos += 18;

        if (name.isEmpty()) {
            continue;
        }

        // Prefer unique Workstation (0x00) or File Server (0x20) name for the host,
        // and group 0x00 for the workgroup/domain name.
        if (!isGroup && (suffix == 0x00U || suffix == 0x20U) && info.hostName.isEmpty()) {
            info.hostName = name;
        } else if (isGroup && suffix == 0x00U && info.workgroup.isEmpty()) {
            info.workgroup = name;
        }
    }

    if (info.hostName.isEmpty() && info.workgroup.isEmpty()) {
        return false;
    }

    *out = info;
    return true;
}

std::optional<NetBiosInfo> queryNetBiosName(quint32 ipv4HostOrder, int timeoutMs) {
    const int fd = ::socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return std::nullopt;
    }

    sockaddr_in addr {};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(137);
    addr.sin_addr.s_addr = htonl(ipv4HostOrder);

    const quint16 txId = static_cast<quint16>((ipv4HostOrder & 0xFFFFU) ^ 0xA55AU);
    const QByteArray request = buildNetBiosStatusRequest(txId);
    const ssize_t sent = ::sendto(fd, request.constData(), static_cast<size_t>(request.size()), 0,
                                  reinterpret_cast<const sockaddr *>(&addr), sizeof(addr));
    if (sent != request.size()) {
        ::close(fd);
        return std::nullopt;
    }

    const auto deadline = std::chrono::steady_clock::now()
        + std::chrono::milliseconds(std::max(1, timeoutMs));
    for (;;) {
        const auto now = std::chrono::steady_clock::now();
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

        char buffer[1024];
        sockaddr_in from {};
        socklen_t fromLen = sizeof(from);
        const ssize_t received = ::recvfrom(fd, buffer, sizeof(buffer), 0,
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

        NetBiosInfo info;
        if (parseNetBiosStatusResponse(QByteArray(buffer, static_cast<qsizetype>(received)), txId, &info)) {
            ::close(fd);
            return info;
        }
    }

    ::close(fd);
    return std::nullopt;
}

} // namespace sweep
