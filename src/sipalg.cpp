#include "sipalg.h"

#include <QRandomGenerator>

#include <algorithm>
#include <arpa/inet.h>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

namespace sweep {

QByteArray buildSipOptionsPayload(const QString &localIp,
                                  uint16_t localPort,
                                  const QString &reflectorIp,
                                  uint16_t reflectorPort) {
    const QString token = QString::number(QRandomGenerator::global()->generate64(), 16);
    const QByteArray sdp =
        QStringLiteral(
            "v=0\r\n"
            "o=sweep 0 0 IN IP4 %1\r\n"
            "s=SIP ALG Check\r\n"
            "c=IN IP4 %1\r\n"
            "t=0 0\r\n"
            "m=audio %2 RTP/AVP 0\r\n")
            .arg(localIp)
            .arg(localPort)
            .toUtf8();

    const QByteArray headers =
        QStringLiteral(
            "OPTIONS sip:alg-check@%1:%2 SIP/2.0\r\n"
            "Via: SIP/2.0/UDP %3:%4;branch=z9hG4bK%5;rport\r\n"
            "From: <sip:sweep@%3:%4>;tag=%5\r\n"
            "To: <sip:alg-check@%1:%2>\r\n"
            "Call-ID: %5@%3\r\n"
            "CSeq: 1 OPTIONS\r\n"
            "Contact: <sip:sweep@%3:%4>\r\n"
            "Content-Type: application/sdp\r\n"
            "Content-Length: %6\r\n"
            "\r\n")
            .arg(reflectorIp)
            .arg(reflectorPort)
            .arg(localIp)
            .arg(localPort)
            .arg(token)
            .arg(sdp.size())
            .toUtf8();

    return headers + sdp;
}

SipAlgStatus evaluateSipAlgReply(const QByteArray &sentPayload,
                                 const QByteArray &receivedPayload) {
    if (receivedPayload.isEmpty()) {
        return SipAlgStatus::Timeout;
    }
    return (receivedPayload == sentPayload) ? SipAlgStatus::Off : SipAlgStatus::On;
}

SipAlgStatus checkSipAlg(const QString &reflectorHost,
                         uint16_t reflectorPort,
                         int timeoutMs,
                         const std::atomic<bool> *cancel) {
    const QString trimmed = reflectorHost.trimmed();
    if (trimmed.isEmpty() || reflectorPort == 0 || (cancel && cancel->load())) {
        return SipAlgStatus::Timeout;
    }

    struct addrinfo hints {};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    hints.ai_protocol = IPPROTO_UDP;

    struct addrinfo *res = nullptr;
    const QByteArray hostBytes = trimmed.toUtf8();
    const QByteArray portBytes = QByteArray::number(reflectorPort);
    if (getaddrinfo(hostBytes.constData(), portBytes.constData(), &hints, &res) != 0 || !res) {
        return SipAlgStatus::Timeout;
    }

    if (cancel && cancel->load()) {
        freeaddrinfo(res);
        return SipAlgStatus::Timeout;
    }

    const auto *destAddr = reinterpret_cast<const struct sockaddr_in *>(res->ai_addr);
    char destIpBuf[INET_ADDRSTRLEN] = {};
    if (!inet_ntop(AF_INET, &destAddr->sin_addr, destIpBuf, sizeof(destIpBuf))) {
        freeaddrinfo(res);
        return SipAlgStatus::Timeout;
    }

    const int fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        freeaddrinfo(res);
        return SipAlgStatus::Timeout;
    }

    if (connect(fd, res->ai_addr, res->ai_addrlen) < 0) {
        close(fd);
        freeaddrinfo(res);
        return SipAlgStatus::Timeout;
    }
    freeaddrinfo(res);

    struct sockaddr_in localAddr {};
    socklen_t localLen = sizeof(localAddr);
    if (getsockname(fd, reinterpret_cast<struct sockaddr *>(&localAddr), &localLen) < 0) {
        close(fd);
        return SipAlgStatus::Timeout;
    }

    char localIpBuf[INET_ADDRSTRLEN] = {};
    if (!inet_ntop(AF_INET, &localAddr.sin_addr, localIpBuf, sizeof(localIpBuf))) {
        close(fd);
        return SipAlgStatus::Timeout;
    }
    const uint16_t localPort = ntohs(localAddr.sin_port);

    const QByteArray payload = buildSipOptionsPayload(
        QString::fromLatin1(localIpBuf),
        localPort,
        QString::fromLatin1(destIpBuf),
        reflectorPort);

    ssize_t sent = -1;
    do {
        sent = send(fd, payload.constData(), static_cast<size_t>(payload.size()), 0);
    } while (sent < 0 && errno == EINTR);
    if (sent != payload.size()) {
        close(fd);
        return SipAlgStatus::Timeout;
    }

    const auto deadline = std::chrono::steady_clock::now()
        + std::chrono::milliseconds(std::max(1, timeoutMs));
    while (!cancel || !cancel->load()) {
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) {
            break;
        }
        const int remaining = static_cast<int>(
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
        if (remaining <= 0) {
            break;
        }

        struct pollfd pfd {};
        pfd.fd = fd;
        pfd.events = POLLIN;
        const int ready = poll(&pfd, 1, std::min(remaining, 100));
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
        const ssize_t n = recv(fd, buf, sizeof(buf), 0);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            break;
        }
        if (n == 0) {
            continue;
        }

        close(fd);
        return evaluateSipAlgReply(payload, QByteArray(buf, static_cast<qsizetype>(n)));
    }

    close(fd);
    return SipAlgStatus::Timeout;
}

}  // namespace sweep
