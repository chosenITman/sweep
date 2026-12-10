#include "wol.h"

#include "arp.h"
#include "range.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>

namespace omalanscan {

QByteArray buildWakeOnLanPacket(const QString &mac) {
    const QString normalized = normalizeMac(mac);
    if (normalized.isEmpty()) {
        return {};
    }

    QByteArray macBytes;
    macBytes.reserve(6);
    const QStringList octets = normalized.split(':');
    for (const QString &octet : octets) {
        bool ok = false;
        const unsigned int value = octet.toUInt(&ok, 16);
        if (!ok || value > 0xFFU) {
            return {};
        }
        macBytes.append(static_cast<char>(value));
    }

    QByteArray packet;
    packet.reserve(102);
    packet.append(6, static_cast<char>(0xFF));
    for (int i = 0; i < 16; ++i) {
        packet.append(macBytes);
    }
    return packet;
}

bool sendWakeOnLan(const QString &mac, const QString &broadcastIp, quint16 port, QString *errorOut) {
    const QByteArray packet = buildWakeOnLanPacket(mac);
    if (packet.isEmpty()) {
        if (errorOut) {
            *errorOut = QStringLiteral("Invalid MAC address: %1").arg(mac);
        }
        return false;
    }

    quint32 ipValue = 0;
    if (!parseIpv4(broadcastIp, &ipValue)) {
        if (errorOut) {
            *errorOut = QStringLiteral("Invalid broadcast IPv4 address: %1").arg(broadcastIp);
        }
        return false;
    }

    const int fd = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        if (errorOut) {
            *errorOut = QString::fromLocal8Bit(std::strerror(errno));
        }
        return false;
    }

    const int enable = 1;
    if (::setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &enable, sizeof(enable)) < 0) {
        if (errorOut) {
            *errorOut = QString::fromLocal8Bit(std::strerror(errno));
        }
        ::close(fd);
        return false;
    }

    sockaddr_in addr {};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(ipValue);

    const ssize_t sent = ::sendto(fd, packet.constData(), static_cast<size_t>(packet.size()), 0,
                                  reinterpret_cast<const sockaddr *>(&addr), sizeof(addr));
    const int savedErrno = errno;
    ::close(fd);

    if (sent != packet.size()) {
        if (errorOut) {
            *errorOut = QString::fromLocal8Bit(std::strerror(savedErrno));
        }
        return false;
    }
    return true;
}

} // namespace omalanscan
