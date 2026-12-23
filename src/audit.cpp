#include "audit.h"

#include "history.h"
#include "hostmodel.h"
#include "range.h"

#include <QDateTime>
#include <QElapsedTimer>
#include <QHash>
#include <QNetworkInterface>
#include <QRandomGenerator>
#include <QSet>
#include <QSslCertificate>
#include <QSslConfiguration>
#include <QSslSocket>
#include <QStringList>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstring>

#include <arpa/inet.h>
#include <fcntl.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

namespace sweep {

namespace {

int connectTcpNonBlocking(quint32 ipv4HostOrder, quint16 port, int timeoutMs, const std::atomic<bool> *cancel) {
    if (cancel && cancel->load()) {
        return -1;
    }
    const int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -1;
    }

    sockaddr_in addr {};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(ipv4HostOrder);

    const int rc = ::connect(fd, reinterpret_cast<const sockaddr *>(&addr), sizeof(addr));
    if (rc < 0 && errno != EINPROGRESS) {
        ::close(fd);
        return -1;
    }
    if (rc < 0) {
        pollfd pfd {};
        pfd.fd = fd;
        pfd.events = POLLOUT;
        const int prc = ::poll(&pfd, 1, timeoutMs);
        if (prc <= 0) {
            ::close(fd);
            return -1;
        }
        int soErr = 0;
        socklen_t len = sizeof(soErr);
        if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &soErr, &len) < 0 || soErr != 0) {
            ::close(fd);
            return -1;
        }
    }
    return fd;
}

QString sslProtocolToString(QSsl::SslProtocol proto, bool *legacyOut) {
    if (legacyOut) {
        *legacyOut = false;
    }
    QT_WARNING_PUSH
    QT_WARNING_DISABLE_DEPRECATED
    switch (proto) {
    case QSsl::TlsV1_3:
        return QStringLiteral("TLSv1.3");
    case QSsl::TlsV1_2:
        return QStringLiteral("TLSv1.2");
    case QSsl::TlsV1_1:
        if (legacyOut) *legacyOut = true;
        return QStringLiteral("TLSv1.1");
    case QSsl::TlsV1_0:
        if (legacyOut) *legacyOut = true;
        return QStringLiteral("TLSv1.0");
    default:
        return QStringLiteral("TLS");
    }
    QT_WARNING_POP
}

quint16 readLe16(const QByteArray &b, qsizetype offset) {
    return static_cast<quint16>(static_cast<quint8>(b.at(offset))
                                | (static_cast<quint16>(static_cast<quint8>(b.at(offset + 1))) << 8));
}

quint32 readBe32(const QByteArray &b, qsizetype offset) {
    return (static_cast<quint32>(static_cast<quint8>(b.at(offset))) << 24)
        | (static_cast<quint32>(static_cast<quint8>(b.at(offset + 1))) << 16)
        | (static_cast<quint32>(static_cast<quint8>(b.at(offset + 2))) << 8)
        | static_cast<quint32>(static_cast<quint8>(b.at(offset + 3)));
}

QString ipv4FromBytes(const QByteArray &b, qsizetype offset) {
    if (offset + 4 > b.size()) {
        return {};
    }
    return QStringLiteral("%1.%2.%3.%4")
        .arg(static_cast<quint8>(b.at(offset)))
        .arg(static_cast<quint8>(b.at(offset + 1)))
        .arg(static_cast<quint8>(b.at(offset + 2)))
        .arg(static_cast<quint8>(b.at(offset + 3)));
}

QString macFromOidSuffix(const QString &suffix) {
    const QStringList parts = suffix.split('.', Qt::SkipEmptyParts);
    if (parts.size() < 6) {
        return {};
    }
    QStringList hex;
    hex.reserve(6);
    const qsizetype start = parts.size() - 6;
    for (qsizetype i = start; i < parts.size(); ++i) {
        bool ok = false;
        const int v = parts.at(i).toInt(&ok);
        if (!ok || v < 0 || v > 255) {
            return {};
        }
        hex.append(QStringLiteral("%1").arg(v, 2, 16, QLatin1Char('0')).toUpper());
    }
    return normalizeMac(hex.join(':'));
}

quint16 internetChecksum(const unsigned char *data, size_t len) {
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

QByteArray buildDnsStandardQuery(quint16 txId) {
    // Minimal RFC 1035 A query for "localhost" (works universally against DNS resolvers)
    QByteArray pkt;
    pkt.append(static_cast<char>((txId >> 8) & 0xFF));
    pkt.append(static_cast<char>(txId & 0xFF));
    pkt.append("\x01\x00", 2); // Standard query, RD=1
    pkt.append("\x00\x01", 2); // QDCOUNT=1
    pkt.append("\x00\x00\x00\x00\x00\x00", 6);
    pkt.append('\x09');
    pkt.append("localhost");
    pkt.append('\x00');
    pkt.append("\x00\x01", 2); // QTYPE=A
    pkt.append("\x00\x01", 2); // QCLASS=IN
    return pkt;
}

} // namespace

// ============================================================================
// Wave 1 Implementations
// ============================================================================

bool probeTlsCertificate(const QString &hostIp,
                         quint16 port,
                         TlsCertInfo *out,
                         int timeoutMs,
                         const std::atomic<bool> *cancel) {
    if (!out || hostIp.trimmed().isEmpty() || port == 0 || (cancel && cancel->load())) {
        return false;
    }

    QSslSocket socket;
    QSslConfiguration cfg = socket.sslConfiguration();
    cfg.setPeerVerifyMode(QSslSocket::VerifyNone);
    socket.setSslConfiguration(cfg);
    socket.connectToHostEncrypted(hostIp, port);

    QElapsedTimer timer;
    timer.start();
    const int budgetMs = std::max(100, timeoutMs);

    while (socket.state() != QAbstractSocket::ConnectedState) {
        if (cancel && cancel->load()) {
            socket.abort();
            return false;
        }
        const int rem = budgetMs - static_cast<int>(timer.elapsed());
        if (rem <= 0) {
            socket.abort();
            return false;
        }
        if (socket.waitForConnected(std::min(rem, 100))) {
            break;
        }
        if (socket.state() == QAbstractSocket::UnconnectedState
            || (socket.error() != QAbstractSocket::SocketTimeoutError
                && socket.error() != QAbstractSocket::UnknownSocketError)) {
            socket.abort();
            return false;
        }
    }

    while (!socket.isEncrypted()) {
        if (cancel && cancel->load()) {
            socket.abort();
            return false;
        }
        const int rem = budgetMs - static_cast<int>(timer.elapsed());
        if (rem <= 0) {
            socket.abort();
            return false;
        }
        if (socket.waitForEncrypted(std::min(rem, 100))) {
            break;
        }
        if (socket.state() != QAbstractSocket::ConnectedState
            || (socket.error() != QAbstractSocket::SocketTimeoutError
                && socket.error() != QAbstractSocket::UnknownSocketError)) {
            socket.abort();
            return false;
        }
    }

    const QSslCertificate cert = socket.peerCertificate();
    if (cert.isNull()) {
        socket.disconnectFromHost();
        return false;
    }

    TlsCertInfo info;
    info.port = port;

    const QStringList cns = cert.subjectInfo(QSslCertificate::CommonName);
    info.subjectCn = cns.isEmpty() ? cert.subjectDisplayName() : cns.first();

    const auto altNames = cert.subjectAlternativeNames();
    for (auto it = altNames.cbegin(); it != altNames.cend(); ++it) {
        if (it.key() == QSsl::DnsEntry || it.key() == QSsl::IpAddressEntry) {
            if (!info.sans.contains(it.value())) {
                info.sans.append(it.value());
            }
        }
    }

    const QStringList issuerCns = cert.issuerInfo(QSslCertificate::CommonName);
    const QStringList issuerOrgs = cert.issuerInfo(QSslCertificate::Organization);
    if (!issuerCns.isEmpty()) {
        info.issuer = issuerCns.first();
    } else if (!issuerOrgs.isEmpty()) {
        info.issuer = issuerOrgs.first();
    } else {
        info.issuer = cert.issuerDisplayName();
    }

    const QDateTime now = QDateTime::currentDateTimeUtc();
    const QDateTime eff = cert.effectiveDate().toUTC();
    const QDateTime exp = cert.expiryDate().toUTC();
    info.notBefore = eff.toString(Qt::ISODate);
    info.notAfter = exp.toString(Qt::ISODate);

    if (exp.isValid()) {
        const qint64 secs = now.secsTo(exp);
        info.daysUntilExpiry = static_cast<int>(secs / 86400);
        info.expired = (secs < 0);
        info.expiringSoon = (!info.expired && info.daysUntilExpiry <= 30);
    }

    info.selfSigned = cert.isSelfSigned();
    info.tlsProtocol = sslProtocolToString(socket.sessionProtocol(), &info.legacyTls);

    socket.disconnectFromHost();
    *out = std::move(info);
    return true;
}

QString probeTextBanner(quint32 ipv4HostOrder, quint16 port, int timeoutMs, const std::atomic<bool> *cancel) {
    const int fd = connectTcpNonBlocking(ipv4HostOrder, port, timeoutMs, cancel);
    if (fd < 0) {
        return {};
    }

    pollfd pfd {};
    pfd.fd = fd;
    pfd.events = POLLIN;
    QString banner;
    if (::poll(&pfd, 1, timeoutMs) > 0 && (pfd.revents & POLLIN)) {
        char buf[256];
        const ssize_t n = ::recv(fd, buf, sizeof(buf) - 1, 0);
        if (n > 0) {
            buf[n] = '\0';
            QString raw = QString::fromLatin1(buf, static_cast<int>(n));
            const qsizetype nl = raw.indexOf('\n');
            if (nl >= 0) {
                raw = raw.left(nl);
            }
            banner = raw.trimmed().simplified().left(120);
        }
    }
    ::close(fd);
    return banner;
}

QByteArray buildSmb2NegotiateRequest() {
    // SMB2 Negotiate Request (MS-SMB2 §2.2.3) offering dialects 2.0.2, 2.1, 3.0, 3.0.2, 3.1.1
    QByteArray smb;
    smb.reserve(116);

    // SMB2 Header (64 bytes)
    smb.append("\xFE" "SMB", 4);            // ProtocolId
    smb.append("\x40\x00", 2);              // StructureSize = 64
    smb.append("\x00\x00", 2);              // CreditCharge
    smb.append("\x00\x00\x00\x00", 4);      // Status
    smb.append("\x00\x00", 2);              // Command = NEGOTIATE (0)
    smb.append("\x00\x00", 2);              // CreditRequest
    smb.append("\x00\x00\x00\x00", 4);      // Flags
    smb.append("\x00\x00\x00\x00", 4);      // NextCommand
    smb.append(QByteArray(8, '\x00'));      // MessageId = 0
    smb.append(QByteArray(4, '\x00'));      // Reserved
    smb.append(QByteArray(4, '\x00'));      // TreeId
    smb.append(QByteArray(8, '\x00'));      // SessionId
    smb.append(QByteArray(16, '\x00'));     // Signature

    // SMB2 Negotiate Request Body (36 bytes fixed + 5 * 2 bytes dialects = 46 bytes)
    smb.append("\x24\x00", 2);              // StructureSize = 36
    smb.append("\x05\x00", 2);              // DialectCount = 5
    smb.append("\x01\x00", 2);              // SecurityMode = SigningEnabled
    smb.append("\x00\x00", 2);              // Reserved
    smb.append("\x00\x00\x00\x00", 4);      // Capabilities
    smb.append(QByteArray(16, '\x00'));     // ClientGuid
    smb.append(QByteArray(8, '\x00'));      // NegotiateContextOffset/Count/Reserved

    // Dialects (LE16): 0x0202, 0x0210, 0x0300, 0x0302, 0x0311
    smb.append("\x02\x02\x10\x02\x00\x03\x02\x03\x11\x03", 10);

    // NetBIOS Session Service header (4 bytes: 0x00 + 24-bit BE length)
    QByteArray frame;
    const quint32 len = static_cast<quint32>(smb.size());
    frame.append('\x00');
    frame.append(static_cast<char>((len >> 16) & 0xFF));
    frame.append(static_cast<char>((len >> 8) & 0xFF));
    frame.append(static_cast<char>(len & 0xFF));
    frame.append(smb);
    return frame;
}

bool parseSmb2NegotiateResponse(const QByteArray &response, SmbAuditInfo *out) {
    if (!out || response.size() < 74) {
        return false;
    }

    // Locate SMB2 magic "\xFESMB" (either at offset 4 after NetBIOS header or offset 0)
    qsizetype hdr = -1;
    if (response.mid(4, 4) == QByteArray("\xFE" "SMB", 4)) {
        hdr = 4;
    } else if (response.mid(0, 4) == QByteArray("\xFE" "SMB", 4)) {
        hdr = 0;
    } else {
        return false;
    }

    const qsizetype body = hdr + 64;
    if (body + 6 > response.size()) {
        return false;
    }

    const quint16 structSize = readLe16(response, body);
    if (structSize != 65) {
        return false;
    }

    const quint16 secMode = readLe16(response, body + 2);
    const quint16 dialect = readLe16(response, body + 4);

    SmbAuditInfo info;
    info.signingEnabled = (secMode & 0x0001) != 0;
    info.signingRequired = (secMode & 0x0002) != 0;

    switch (dialect) {
    case 0x0202: info.dialect = QStringLiteral("SMB 2.0.2"); break;
    case 0x0210: info.dialect = QStringLiteral("SMB 2.1"); break;
    case 0x0300: info.dialect = QStringLiteral("SMB 3.0"); break;
    case 0x0302: info.dialect = QStringLiteral("SMB 3.0.2"); break;
    case 0x0311: info.dialect = QStringLiteral("SMB 3.1.1"); break;
    case 0x02FF: info.dialect = QStringLiteral("SMB 2.x"); break;
    default:
        info.dialect = QStringLiteral("SMB 0x%1").arg(dialect, 4, 16, QLatin1Char('0')).toUpper();
        break;
    }

    *out = info;
    return true;
}

bool probeSmbAudit(quint32 ipv4HostOrder, SmbAuditInfo *out, int timeoutMs, const std::atomic<bool> *cancel) {
    if (!out) {
        return false;
    }
    const int fd = connectTcpNonBlocking(ipv4HostOrder, 445, timeoutMs, cancel);
    if (fd < 0) {
        return false;
    }

    const QByteArray req = buildSmb2NegotiateRequest();
    const ssize_t sent = ::send(fd, req.constData(), static_cast<size_t>(req.size()), MSG_NOSIGNAL);
    if (sent != req.size()) {
        ::close(fd);
        return false;
    }

    bool ok = false;
    pollfd pfd {};
    pfd.fd = fd;
    pfd.events = POLLIN;
    if (::poll(&pfd, 1, timeoutMs) > 0 && (pfd.revents & POLLIN)) {
        char buf[512];
        const ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
        if (n > 0) {
            ok = parseSmb2NegotiateResponse(QByteArray(buf, static_cast<int>(n)), out);
        }
    }
    ::close(fd);
    return ok;
}

QByteArray buildNtpClientRequest() {
    QByteArray pkt(48, '\x00');
    pkt[0] = static_cast<char>(0x23); // LI=0, VN=4, Mode=3 (client)
    return pkt;
}

bool parseNtpResponse(const QByteArray &response, int *stratumOut) {
    if (response.size() < 48) {
        return false;
    }
    const quint8 first = static_cast<quint8>(response.at(0));
    const int mode = first & 0x07;
    if (mode != 4 && mode != 5) { // Server (4) or Broadcast (5)
        return false;
    }
    if (stratumOut) {
        *stratumOut = static_cast<quint8>(response.at(1));
    }
    return true;
}

bool probeUdpDnsService(quint32 ipv4HostOrder, int *latencyMsOut, int timeoutMs) {
    const int fd = ::socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return false;
    }

    sockaddr_in addr {};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(53);
    addr.sin_addr.s_addr = htonl(ipv4HostOrder);

    const quint16 txId = static_cast<quint16>(QRandomGenerator::global()->generate() & 0xFFFF);
    const QByteArray query = buildDnsStandardQuery(txId);

    QElapsedTimer timer;
    timer.start();
    const ssize_t sent = ::sendto(fd, query.constData(), static_cast<size_t>(query.size()), 0,
                                  reinterpret_cast<const sockaddr *>(&addr), sizeof(addr));
    if (sent != query.size()) {
        ::close(fd);
        return false;
    }

    bool ok = false;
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

        char buf[512];
        sockaddr_in from {};
        socklen_t fromLen = sizeof(from);
        const ssize_t n = ::recvfrom(fd, buf, sizeof(buf), 0,
                                     reinterpret_cast<sockaddr *>(&from), &fromLen);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            break;
        }
        if (fromLen < static_cast<socklen_t>(sizeof(from))
            || from.sin_family != AF_INET
            || from.sin_addr.s_addr != addr.sin_addr.s_addr) {
            continue;
        }
        if (n >= 12) {
            const quint16 respId = static_cast<quint16>((static_cast<quint8>(buf[0]) << 8)
                                                        | static_cast<quint8>(buf[1]));
            const bool isResponse = (static_cast<quint8>(buf[2]) & 0x80) != 0;
            if (respId == txId && isResponse) {
                ok = true;
                if (latencyMsOut) {
                    *latencyMsOut = static_cast<int>(timer.elapsed());
                }
                break;
            }
        }
    }
    ::close(fd);
    return ok;
}

bool probeUdpNtpService(quint32 ipv4HostOrder, int *stratumOut, int timeoutMs) {
    const int fd = ::socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return false;
    }

    sockaddr_in addr {};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(123);
    addr.sin_addr.s_addr = htonl(ipv4HostOrder);

    const QByteArray req = buildNtpClientRequest();
    const ssize_t sent = ::sendto(fd, req.constData(), static_cast<size_t>(req.size()), 0,
                                  reinterpret_cast<const sockaddr *>(&addr), sizeof(addr));
    if (sent != req.size()) {
        ::close(fd);
        return false;
    }

    bool ok = false;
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

        char buf[128];
        sockaddr_in from {};
        socklen_t fromLen = sizeof(from);
        const ssize_t n = ::recvfrom(fd, buf, sizeof(buf), 0,
                                     reinterpret_cast<sockaddr *>(&from), &fromLen);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            break;
        }
        if (fromLen < static_cast<socklen_t>(sizeof(from))
            || from.sin_family != AF_INET
            || from.sin_addr.s_addr != addr.sin_addr.s_addr) {
            continue;
        }
        if (n >= 48 && parseNtpResponse(QByteArray(buf, static_cast<int>(n)), stratumOut)) {
            ok = true;
            break;
        }
    }
    ::close(fd);
    return ok;
}

QVector<Ipv6Neighbor> readSystemIpv6Neighbors() {
    QVector<Ipv6Neighbor> out;
    const int fd = ::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (fd < 0) {
        return out;
    }

    struct {
        nlmsghdr nlh;
        ndmsg ndm;
    } req {};
    req.nlh.nlmsg_len = NLMSG_LENGTH(sizeof(ndmsg));
    req.nlh.nlmsg_type = RTM_GETNEIGH;
    req.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    req.nlh.nlmsg_seq = 1;
    req.ndm.ndm_family = AF_INET6;

    if (::send(fd, &req, req.nlh.nlmsg_len, 0) < 0) {
        ::close(fd);
        return out;
    }

    char buf[16384];
    bool done = false;
    while (!done) {
        pollfd pfd {};
        pfd.fd = fd;
        pfd.events = POLLIN;
        if (::poll(&pfd, 1, 500) <= 0) {
            break;
        }
        ssize_t len = ::recv(fd, buf, sizeof(buf), 0);
        if (len <= 0) {
            break;
        }

        for (nlmsghdr *nlh = reinterpret_cast<nlmsghdr *>(buf);
             NLMSG_OK(nlh, static_cast<unsigned int>(len));
             nlh = NLMSG_NEXT(nlh, len)) {
            if (nlh->nlmsg_type == NLMSG_DONE) {
                done = true;
                break;
            }
            if (nlh->nlmsg_type == NLMSG_ERROR || nlh->nlmsg_type != RTM_NEWNEIGH) {
                continue;
            }
            const auto *ndm = static_cast<const ndmsg *>(NLMSG_DATA(nlh));
            if (ndm->ndm_family != AF_INET6) {
                continue;
            }
            if ((ndm->ndm_state & (NUD_FAILED | NUD_INCOMPLETE | NUD_NOARP)) != 0) {
                continue;
            }

            QString ip6;
            QString mac;
            int rtaLen = static_cast<int>(nlh->nlmsg_len) - static_cast<int>(NLMSG_LENGTH(sizeof(ndmsg)));
            for (const rtattr *rta = reinterpret_cast<const rtattr *>(
                     reinterpret_cast<const char *>(ndm) + NLMSG_ALIGN(sizeof(ndmsg)));
                 RTA_OK(rta, rtaLen);
                 rta = RTA_NEXT(rta, rtaLen)) {
                if (rta->rta_type == NDA_DST && RTA_PAYLOAD(rta) >= 16) {
                    char ipBuf[INET6_ADDRSTRLEN] {};
                    if (::inet_ntop(AF_INET6, RTA_DATA(rta), ipBuf, sizeof(ipBuf))) {
                        ip6 = QString::fromLatin1(ipBuf);
                    }
                } else if (rta->rta_type == NDA_LLADDR && RTA_PAYLOAD(rta) >= 6) {
                    const auto *m = static_cast<const unsigned char *>(RTA_DATA(rta));
                    mac = QStringLiteral("%1:%2:%3:%4:%5:%6")
                              .arg(m[0], 2, 16, QLatin1Char('0'))
                              .arg(m[1], 2, 16, QLatin1Char('0'))
                              .arg(m[2], 2, 16, QLatin1Char('0'))
                              .arg(m[3], 2, 16, QLatin1Char('0'))
                              .arg(m[4], 2, 16, QLatin1Char('0'))
                              .arg(m[5], 2, 16, QLatin1Char('0'))
                              .toUpper();
                }
            }

            if (!ip6.isEmpty() && !mac.isEmpty() && mac != QLatin1String("00:00:00:00:00:00")) {
                char ifName[IF_NAMESIZE] {};
                const QString dev = ::if_indextoname(static_cast<unsigned int>(ndm->ndm_ifindex), ifName)
                    ? QString::fromLatin1(ifName)
                    : QString();
                out.append(Ipv6Neighbor {ip6, mac, dev});
            }
        }
    }

    ::close(fd);
    return out;
}

AuditDriftSummary computeAuditDrift(const QVector<KnownHost> &baseline,
                                    const QVector<HostRecord> &currentHosts,
                                    const QSet<QString> &scannedTargetIps) {
    AuditDriftSummary drift;
    if (baseline.isEmpty()) {
        return drift;
    }

    QHash<QString, KnownHost> byIp;
    QSet<QString> baselineMacs;
    for (const KnownHost &k : baseline) {
        if (!k.ip.isEmpty()) {
            byIp.insert(k.ip, k);
        }
        const QString m = normalizeMac(k.mac);
        if (!m.isEmpty()) {
            baselineMacs.insert(m);
        }
    }

    QSet<QString> seenOnlineIps;
    for (const HostRecord &h : currentHosts) {
        if (!h.online) {
            continue;
        }
        seenOnlineIps.insert(h.ip);
        const QString normMac = normalizeMac(h.mac);
        if (!byIp.contains(h.ip)) {
            if (normMac.isEmpty() || !baselineMacs.contains(normMac)) {
                drift.addedHosts.append(DriftChange {
                    h.ip, h.hostname, QStringLiteral("added"), {}, normMac
                });
            }
        } else {
            const KnownHost prev = byIp.value(h.ip);
            const QString prevMac = normalizeMac(prev.mac);
            if (!prevMac.isEmpty() && !normMac.isEmpty() && prevMac != normMac) {
                drift.changedHosts.append(DriftChange {
                    h.ip, h.hostname, QStringLiteral("mac-changed"), prevMac, normMac
                });
            } else if (!prev.hostname.isEmpty() && !h.hostname.isEmpty()
                       && prev.hostname.compare(h.hostname, Qt::CaseInsensitive) != 0) {
                drift.changedHosts.append(DriftChange {
                    h.ip, h.hostname, QStringLiteral("hostname-changed"), prev.hostname, h.hostname
                });
            }
        }
    }

    for (const KnownHost &k : baseline) {
        if (k.ip.isEmpty() || seenOnlineIps.contains(k.ip)) {
            continue;
        }
        if (!scannedTargetIps.isEmpty() && !scannedTargetIps.contains(k.ip)) {
            continue;
        }
        drift.missingHosts.append(DriftChange {
            k.ip, k.hostname, QStringLiteral("missing"), k.mac, {}
        });
    }
    return drift;
}

// ============================================================================
// Wave 2 Implementations
// ============================================================================

QByteArray buildDhcpDiscoverPacket(quint32 xid, const QByteArray &clientMac6) {
    QByteArray pkt(240, '\x00');
    pkt[0] = 1;  // op = BOOTREQUEST
    pkt[1] = 1;  // htype = Ethernet
    pkt[2] = 6;  // hlen = 6
    pkt[3] = 0;  // hops
    pkt[4] = static_cast<char>((xid >> 24) & 0xFF);
    pkt[5] = static_cast<char>((xid >> 16) & 0xFF);
    pkt[6] = static_cast<char>((xid >> 8) & 0xFF);
    pkt[7] = static_cast<char>(xid & 0xFF);
    pkt[10] = static_cast<char>(0x80); // flags = Broadcast (0x8000)

    for (int i = 0; i < 6 && i < clientMac6.size(); ++i) {
        pkt[28 + i] = clientMac6.at(i);
    }

    // DHCP Magic Cookie: 99.130.83.99
    pkt[236] = static_cast<char>(0x63);
    pkt[237] = static_cast<char>(0x82);
    pkt[238] = static_cast<char>(0x53);
    pkt[239] = static_cast<char>(0x63);

    // Option 53: DHCP Message Type = DISCOVER (1)
    pkt.append("\x35\x01\x01", 3);
    // Option 55: Parameter Request List (Subnet Mask=1, Router=3, DNS=6, Lease=51)
    pkt.append("\x37\x04\x01\x03\x06\x33", 6);
    // Option 255: End
    pkt.append('\xFF');
    return pkt;
}

bool parseDhcpOfferPacket(const QByteArray &packet, quint32 expectedXid, DhcpServerOffer *out) {
    if (!out || packet.size() < 244) {
        return false;
    }
    if (static_cast<quint8>(packet.at(0)) != 2) { // BOOTREPLY
        return false;
    }
    const quint32 xid = readBe32(packet, 4);
    if (expectedXid != 0 && xid != expectedXid) {
        return false;
    }
    if (static_cast<quint8>(packet.at(236)) != 0x63
        || static_cast<quint8>(packet.at(237)) != 0x82
        || static_cast<quint8>(packet.at(238)) != 0x53
        || static_cast<quint8>(packet.at(239)) != 0x63) {
        return false;
    }

    DhcpServerOffer offer;
    offer.offeredIp = ipv4FromBytes(packet, 16); // yiaddr
    const QString siaddr = ipv4FromBytes(packet, 20);
    if (siaddr != QLatin1String("0.0.0.0")) {
        offer.serverIp = siaddr;
    }

    int msgType = 0;
    qsizetype pos = 240;
    while (pos < packet.size()) {
        const quint8 opt = static_cast<quint8>(packet.at(pos++));
        if (opt == 0) { // Pad
            continue;
        }
        if (opt == 255) { // End
            break;
        }
        if (pos >= packet.size()) {
            break;
        }
        const quint8 optLen = static_cast<quint8>(packet.at(pos++));
        if (pos + optLen > packet.size()) {
            break;
        }
        switch (opt) {
        case 53: // Message Type
            if (optLen >= 1) {
                msgType = static_cast<quint8>(packet.at(pos));
            }
            break;
        case 54: // Server Identifier
            if (optLen == 4) {
                offer.serverIp = ipv4FromBytes(packet, pos);
            }
            break;
        case 1: // Subnet Mask
            if (optLen == 4) {
                offer.subnetMask = ipv4FromBytes(packet, pos);
            }
            break;
        case 3: // Router
            if (optLen >= 4) {
                offer.router = ipv4FromBytes(packet, pos);
            }
            break;
        case 6: // DNS Servers
            for (int i = 0; i + 4 <= optLen; i += 4) {
                const QString ns = ipv4FromBytes(packet, pos + i);
                if (!ns.isEmpty() && !offer.dnsServers.contains(ns)) {
                    offer.dnsServers.append(ns);
                }
            }
            break;
        case 51: // IP Address Lease Time
            if (optLen == 4) {
                offer.leaseTimeSec = readBe32(packet, pos);
            }
            break;
        default:
            break;
        }
        pos += optLen;
    }

    if (msgType != 2) { // DHCPOFFER
        return false;
    }
    if (offer.serverIp.isEmpty()) {
        return false;
    }
    *out = std::move(offer);
    return true;
}

QVector<DhcpServerOffer> probeDhcpServers(int listenTimeoutMs,
                                          bool *probeAvailableOut,
                                          const std::atomic<bool> *cancel) {
    QVector<DhcpServerOffer> offers;
    if (probeAvailableOut) {
        *probeAvailableOut = false;
    }
    if (cancel && cancel->load()) {
        return offers;
    }

    const int fd = ::socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return offers;
    }

    int one = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &one, sizeof(one));
    ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    sockaddr_in localAddr {};
    localAddr.sin_family = AF_INET;
    localAddr.sin_port = htons(68);
    localAddr.sin_addr.s_addr = htonl(INADDR_ANY);
    if (::bind(fd, reinterpret_cast<const sockaddr *>(&localAddr), sizeof(localAddr)) < 0) {
        // Binding UDP/68 requires root or CAP_NET_BIND_SERVICE — degrade gracefully.
        ::close(fd);
        return offers;
    }

    if (probeAvailableOut) {
        *probeAvailableOut = true;
    }

    // Grab first non-loopback local MAC for the DHCP client hardware address
    QByteArray mac6(6, '\x00');
    mac6[0] = 0x02;
    mac6[1] = 0x53;
    mac6[2] = 0x57;
    for (const QNetworkInterface &iface : QNetworkInterface::allInterfaces()) {
        if ((iface.flags() & QNetworkInterface::IsUp)
            && !(iface.flags() & QNetworkInterface::IsLoopBack)) {
            const QStringList parts = iface.hardwareAddress().split(':');
            if (parts.size() == 6) {
                for (int i = 0; i < 6; ++i) {
                    mac6[i] = static_cast<char>(parts.at(i).toUInt(nullptr, 16));
                }
                break;
            }
        }
    }

    const quint32 xid = QRandomGenerator::global()->generate();
    const QByteArray discover = buildDhcpDiscoverPacket(xid, mac6);

    sockaddr_in bcast {};
    bcast.sin_family = AF_INET;
    bcast.sin_port = htons(67);
    bcast.sin_addr.s_addr = htonl(INADDR_BROADCAST);
    ::sendto(fd, discover.constData(), static_cast<size_t>(discover.size()), 0,
             reinterpret_cast<const sockaddr *>(&bcast), sizeof(bcast));

    QSet<QString> seenServers;
    QElapsedTimer timer;
    timer.start();
    while (timer.elapsed() < listenTimeoutMs) {
        if (cancel && cancel->load()) {
            break;
        }
        const int rem = std::max(10, static_cast<int>(listenTimeoutMs - timer.elapsed()));
        pollfd pfd {};
        pfd.fd = fd;
        pfd.events = POLLIN;
        if (::poll(&pfd, 1, std::min(rem, 150)) <= 0) {
            continue;
        }
        char buf[1024];
        sockaddr_in from {};
        socklen_t fromLen = sizeof(from);
        const ssize_t n = ::recvfrom(fd, buf, sizeof(buf), 0,
                                     reinterpret_cast<sockaddr *>(&from), &fromLen);
        if (n <= 0) {
            continue;
        }
        DhcpServerOffer offer;
        if (parseDhcpOfferPacket(QByteArray(buf, static_cast<int>(n)), xid, &offer)) {
            if (!seenServers.contains(offer.serverIp)) {
                seenServers.insert(offer.serverIp);
                offers.append(std::move(offer));
            }
        }
    }

    ::close(fd);
    return offers;
}

InfrastructureHealth probeInfrastructureHealth(const LanContextInfo &lanContext,
                                               bool runDhcpProbe,
                                               const std::atomic<bool> *cancel) {
    InfrastructureHealth h;
    h.gatewayIp = lanContext.defaultGateway;

    // 1. Gateway reachability & RTT via unprivileged ICMP or TCP probe
    quint32 gwVal = 0;
    if (!h.gatewayIp.isEmpty() && parseIpv4(h.gatewayIp, &gwVal)) {
        const int sock = ::socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_ICMP);
        if (sock >= 0) {
            struct {
                quint8 type;
                quint8 code;
                quint16 csum;
                quint16 id;
                quint16 seq;
            } icmp {8, 0, 0, htons(0x5357), htons(1)};
            icmp.csum = htons(internetChecksum(
                reinterpret_cast<const unsigned char *>(&icmp), sizeof(icmp)));

            sockaddr_in addr {};
            addr.sin_family = AF_INET;
            addr.sin_addr.s_addr = htonl(gwVal);
            QElapsedTimer timer;
            timer.start();
            if (::sendto(sock, &icmp, sizeof(icmp), 0,
                         reinterpret_cast<const sockaddr *>(&addr), sizeof(addr)) > 0) {
                pollfd pfd {sock, POLLIN, 0};
                if (::poll(&pfd, 1, 600) > 0 && (pfd.revents & POLLIN)) {
                    char buf[128];
                    if (::recv(sock, buf, sizeof(buf), 0) > 0) {
                        h.gatewayReachable = true;
                        h.gatewayLatencyMs = static_cast<int>(timer.elapsed());
                    }
                }
            }
            ::close(sock);
        }
        if (!h.gatewayReachable) {
            // Fallback TCP reachability check on gateway 80/443/53
            for (quint16 p : {quint16(53), quint16(443), quint16(80)}) {
                QElapsedTimer timer;
                timer.start();
                const int fd = connectTcpNonBlocking(gwVal, p, 400, cancel);
                if (fd >= 0) {
                    ::close(fd);
                    h.gatewayReachable = true;
                    h.gatewayLatencyMs = static_cast<int>(timer.elapsed());
                    break;
                }
            }
        }
    }

    // 2. DNS resolver latency checks
    for (const QString &ns : lanContext.dnsServers) {
        if (cancel && cancel->load()) {
            break;
        }
        quint32 nsVal = 0;
        if (!parseIpv4(ns, &nsVal)) {
            continue;
        }
        DnsResolverHealth dh;
        dh.serverIp = ns;
        int ms = -1;
        dh.reachable = probeUdpDnsService(nsVal, &ms, 600);
        dh.latencyMs = ms;
        h.dnsResolvers.append(dh);
    }

    // 3. Optional DHCP rogue server probe
    if (runDhcpProbe && !(cancel && cancel->load())) {
        h.dhcpServers = probeDhcpServers(1000, &h.dhcpProbeAvailable, cancel);
    }

    return h;
}

QVector<SwitchCamEntry> parseSnmpBridgeCamMibs(const QString &switchIp,
                                               const QString &switchName,
                                               const QVector<SnmpVarBind> &fdbAddrBinds,
                                               const QVector<SnmpVarBind> &fdbPortBinds,
                                               const QVector<SnmpVarBind> &basePortIfIdxBinds,
                                               const QVector<SnmpVarBind> &ifDescrBinds,
                                               const QVector<SnmpVarBind> &qBridgeFdbBinds) {
    // Map ifIndex -> ifDescr
    QHash<int, QString> ifDescrByIndex;
    static const QString kIfDescr = QStringLiteral("1.3.6.1.2.1.2.2.1.2.");
    for (const SnmpVarBind &vb : ifDescrBinds) {
        if (vb.oid.startsWith(kIfDescr)) {
            bool ok = false;
            const int idx = vb.oid.mid(kIfDescr.size()).toInt(&ok);
            if (ok) {
                ifDescrByIndex.insert(idx, vb.value.asString().trimmed());
            }
        }
    }

    // Map dot1dBasePort -> ifIndex
    QHash<int, int> basePortToIfIndex;
    static const QString kBasePortIf = QStringLiteral("1.3.6.1.2.1.17.1.4.1.2.");
    for (const SnmpVarBind &vb : basePortIfIdxBinds) {
        if (vb.oid.startsWith(kBasePortIf)) {
            bool ok = false;
            const int bp = vb.oid.mid(kBasePortIf.size()).toInt(&ok);
            if (ok) {
                basePortToIfIndex.insert(bp, static_cast<int>(vb.value.intValue));
            }
        }
    }

    auto resolvePortName = [&](int bridgePort) -> QString {
        const int ifIdx = basePortToIfIndex.value(bridgePort, bridgePort);
        return ifDescrByIndex.value(ifIdx, QStringLiteral("Port %1").arg(bridgePort));
    };

    QVector<SwitchCamEntry> out;
    QSet<QString> seen;

    // Prefer Q-BRIDGE-MIB (includes VLAN ID): 1.3.6.1.2.1.17.7.1.2.2.1.2.<vlan>.<m1>.<m2>.<m3>.<m4>.<m5>.<m6> -> bridgePort
    static const QString kQFdb = QStringLiteral("1.3.6.1.2.1.17.7.1.2.2.1.2.");
    for (const SnmpVarBind &vb : qBridgeFdbBinds) {
        if (!vb.oid.startsWith(kQFdb)) {
            continue;
        }
        const QString suffix = vb.oid.mid(kQFdb.size());
        const QStringList parts = suffix.split('.', Qt::SkipEmptyParts);
        if (parts.size() < 7) {
            continue;
        }
        bool ok = false;
        const int vlanId = parts.at(0).toInt(&ok);
        if (!ok) {
            continue;
        }
        const QString mac = macFromOidSuffix(suffix);
        const int bridgePort = static_cast<int>(vb.value.intValue);
        if (mac.isEmpty() || bridgePort <= 0) {
            continue;
        }
        const QString key = QStringLiteral("%1|%2").arg(mac).arg(vlanId);
        if (seen.contains(key)) {
            continue;
        }
        seen.insert(key);
        out.append(SwitchCamEntry {
            switchIp, switchName, mac, resolvePortName(bridgePort), vlanId
        });
    }

    if (!out.isEmpty()) {
        return out;
    }

    // Fallback BRIDGE-MIB: dot1dTpFdbAddress (..17.4.3.1.1.<mac6>) + dot1dTpFdbPort (..17.4.3.1.2.<mac6>)
    QHash<QString, QString> macBySuffix;
    static const QString kFdbAddr = QStringLiteral("1.3.6.1.2.1.17.4.3.1.1.");
    for (const SnmpVarBind &vb : fdbAddrBinds) {
        if (vb.oid.startsWith(kFdbAddr)) {
            const QString suf = vb.oid.mid(kFdbAddr.size());
            const QString m = vb.value.asMacAddress();
            macBySuffix.insert(suf, m.isEmpty() ? macFromOidSuffix(suf) : m);
        }
    }

    static const QString kFdbPort = QStringLiteral("1.3.6.1.2.1.17.4.3.1.2.");
    for (const SnmpVarBind &vb : fdbPortBinds) {
        if (!vb.oid.startsWith(kFdbPort)) {
            continue;
        }
        const QString suf = vb.oid.mid(kFdbPort.size());
        const QString mac = macBySuffix.value(suf, macFromOidSuffix(suf));
        const int bridgePort = static_cast<int>(vb.value.intValue);
        if (mac.isEmpty() || bridgePort <= 0 || seen.contains(mac)) {
            continue;
        }
        seen.insert(mac);
        out.append(SwitchCamEntry {
            switchIp, switchName, mac, resolvePortName(bridgePort), 0
        });
    }

    return out;
}

QVector<SwitchVlanInfo> parseSnmpVlanMibs(const QString &switchIp,
                                          const QString &switchName,
                                          const QVector<SnmpVarBind> &vlanNameBinds) {
    QVector<SwitchVlanInfo> out;
    static const QString kVlanName = QStringLiteral("1.3.6.1.2.1.17.7.1.4.3.1.1.");
    for (const SnmpVarBind &vb : vlanNameBinds) {
        if (!vb.oid.startsWith(kVlanName)) {
            continue;
        }
        bool ok = false;
        const int vlanId = vb.oid.mid(kVlanName.size()).toInt(&ok);
        if (!ok || vlanId <= 0) {
            continue;
        }
        out.append(SwitchVlanInfo {
            switchIp, switchName, vlanId, vb.value.asString().trimmed()
        });
    }
    std::sort(out.begin(), out.end(), [](const SwitchVlanInfo &a, const SwitchVlanInfo &b) {
        return a.vlanId < b.vlanId;
    });
    return out;
}

QVector<SnmpRouteEntry> parseSnmpRouteMibs(const QString &routerIp,
                                           const QString &routerName,
                                           const QVector<SnmpVarBind> &destBinds,
                                           const QVector<SnmpVarBind> &maskBinds,
                                           const QVector<SnmpVarBind> &nextHopBinds,
                                           const QVector<SnmpVarBind> &metricBinds) {
    QHash<QString, SnmpRouteEntry> byKey;
    static const QString kDest = QStringLiteral("1.3.6.1.2.1.4.21.1.1.");
    static const QString kMetric = QStringLiteral("1.3.6.1.2.1.4.21.1.3.");
    static const QString kNext = QStringLiteral("1.3.6.1.2.1.4.21.1.7.");
    static const QString kMask = QStringLiteral("1.3.6.1.2.1.4.21.1.11.");

    for (const SnmpVarBind &vb : destBinds) {
        if (vb.oid.startsWith(kDest)) {
            const QString key = vb.oid.mid(kDest.size());
            auto &r = byKey[key];
            r.routerIp = routerIp;
            r.routerName = routerName;
            r.destination = vb.value.asIpAddress();
        }
    }
    for (const SnmpVarBind &vb : maskBinds) {
        if (vb.oid.startsWith(kMask)) {
            const QString key = vb.oid.mid(kMask.size());
            if (byKey.contains(key)) {
                byKey[key].netmask = vb.value.asIpAddress();
            }
        }
    }
    for (const SnmpVarBind &vb : nextHopBinds) {
        if (vb.oid.startsWith(kNext)) {
            const QString key = vb.oid.mid(kNext.size());
            if (byKey.contains(key)) {
                byKey[key].nextHop = vb.value.asIpAddress();
            }
        }
    }
    for (const SnmpVarBind &vb : metricBinds) {
        if (vb.oid.startsWith(kMetric)) {
            const QString key = vb.oid.mid(kMetric.size());
            if (byKey.contains(key)) {
                byKey[key].metric = static_cast<int>(vb.value.intValue);
            }
        }
    }

    QVector<SnmpRouteEntry> out;
    for (auto it = byKey.cbegin(); it != byKey.cend(); ++it) {
        if (!it.value().destination.isEmpty()) {
            out.append(it.value());
        }
    }
    std::sort(out.begin(), out.end(), [](const SnmpRouteEntry &a, const SnmpRouteEntry &b) {
        return a.destination < b.destination;
    });
    return out;
}

QVector<CdpNeighbor> parseSnmpCdpMibs(const QString &hostIp,
                                      const QString &hostname,
                                      const QVector<SnmpVarBind> &deviceIdBinds,
                                      const QVector<SnmpVarBind> &portIdBinds,
                                      const QVector<SnmpVarBind> &platformBinds,
                                      const QVector<SnmpVarBind> &ifDescrBinds) {
    QHash<int, QString> ifDescrByIdx;
    static const QString kIfDescr = QStringLiteral("1.3.6.1.2.1.2.2.1.2.");
    for (const SnmpVarBind &vb : ifDescrBinds) {
        if (vb.oid.startsWith(kIfDescr)) {
            bool ok = false;
            const int idx = vb.oid.mid(kIfDescr.size()).toInt(&ok);
            if (ok) {
                ifDescrByIdx.insert(idx, vb.value.asString().trimmed());
            }
        }
    }

    QHash<QString, CdpNeighbor> byKey;
    static const QString kDev = QStringLiteral("1.3.6.1.4.1.9.9.23.1.2.1.1.6.");
    static const QString kPort = QStringLiteral("1.3.6.1.4.1.9.9.23.1.2.1.1.7.");
    static const QString kPlat = QStringLiteral("1.3.6.1.4.1.9.9.23.1.2.1.1.8.");

    auto ensureEntry = [&](const QString &suffix) -> CdpNeighbor & {
        auto &entry = byKey[suffix];
        if (entry.hostIp.isEmpty()) {
            entry.hostIp = hostIp;
            entry.hostname = hostname;
            const int dot = static_cast<int>(suffix.indexOf('.'));
            if (dot > 0) {
                const int ifIdx = suffix.left(dot).toInt();
                entry.localPort = ifDescrByIdx.value(ifIdx, QStringLiteral("if%1").arg(ifIdx));
            }
        }
        return entry;
    };

    for (const SnmpVarBind &vb : deviceIdBinds) {
        if (vb.oid.startsWith(kDev)) {
            ensureEntry(vb.oid.mid(kDev.size())).remoteDeviceId = vb.value.asString().trimmed();
        }
    }
    for (const SnmpVarBind &vb : portIdBinds) {
        if (vb.oid.startsWith(kPort)) {
            ensureEntry(vb.oid.mid(kPort.size())).remotePortId = vb.value.asString().trimmed();
        }
    }
    for (const SnmpVarBind &vb : platformBinds) {
        if (vb.oid.startsWith(kPlat)) {
            ensureEntry(vb.oid.mid(kPlat.size())).remotePlatform = vb.value.asString().trimmed();
        }
    }

    QVector<CdpNeighbor> out;
    for (auto it = byKey.cbegin(); it != byKey.cend(); ++it) {
        if (!it.value().remoteDeviceId.isEmpty()) {
            out.append(it.value());
        }
    }
    return out;
}

void queryHostWave2Snmp(quint32 targetIpv4,
                        const QString &hostname,
                        const SnmpCredentials &creds,
                        Wave2InfrastructureAudit *out,
                        const std::atomic<bool> *cancel) {
    if (!out || !creds.isConfigured() || (cancel && cancel->load())) {
        return;
    }

    const QString hostIp = ipv4ToString(targetIpv4);
    const QString label = hostname.isEmpty() ? hostIp : hostname;

    // Fetch ifDescr once to map port indexes cleanly across CAM & CDP
    const auto ifDescrBinds = snmpWalk(targetIpv4, QStringLiteral("1.3.6.1.2.1.2.2.1.2"), creds, nullptr, cancel);
    if (ifDescrBinds.isEmpty() || (cancel && cancel->load())) {
        return;
    }

    // 1. Switch CAM (try Q-BRIDGE-MIB first, then BRIDGE-MIB)
    const auto basePortIfBinds = snmpWalk(targetIpv4, QStringLiteral("1.3.6.1.2.1.17.1.4.1.2"), creds, nullptr, cancel);
    const auto qFdbBinds = snmpWalk(targetIpv4, QStringLiteral("1.3.6.1.2.1.17.7.1.2.2.1.2"), creds, nullptr, cancel);
    QVector<SnmpVarBind> fdbAddrBinds;
    QVector<SnmpVarBind> fdbPortBinds;
    if (qFdbBinds.isEmpty() && !(cancel && cancel->load())) {
        fdbAddrBinds = snmpWalk(targetIpv4, QStringLiteral("1.3.6.1.2.1.17.4.3.1.1"), creds, nullptr, cancel);
        if (!fdbAddrBinds.isEmpty()) {
            fdbPortBinds = snmpWalk(targetIpv4, QStringLiteral("1.3.6.1.2.1.17.4.3.1.2"), creds, nullptr, cancel);
        }
    }
    const auto camEntries = parseSnmpBridgeCamMibs(
        hostIp, label, fdbAddrBinds, fdbPortBinds, basePortIfBinds, ifDescrBinds, qFdbBinds);
    for (const auto &c : camEntries) {
        out->switchCam.append(c);
    }

    // 2. VLANs (Q-BRIDGE-MIB dot1qVlanStaticName)
    if (!(cancel && cancel->load())) {
        const auto vlanBinds = snmpWalk(targetIpv4, QStringLiteral("1.3.6.1.2.1.17.7.1.4.3.1.1"), creds, nullptr, cancel);
        for (const auto &v : parseSnmpVlanMibs(hostIp, label, vlanBinds)) {
            out->vlans.append(v);
        }
    }

    // 3. IPv4 Routing Table (RFC1213-MIB ipRouteTable)
    if (!(cancel && cancel->load())) {
        SnmpCredentials routeCreds = creds;
        routeCreds.maxWalkRows = 128;
        const auto destBinds = snmpWalk(targetIpv4, QStringLiteral("1.3.6.1.2.1.4.21.1.1"), routeCreds, nullptr, cancel);
        if (!destBinds.isEmpty() && !(cancel && cancel->load())) {
            const auto metricBinds = snmpWalk(targetIpv4, QStringLiteral("1.3.6.1.2.1.4.21.1.3"), routeCreds, nullptr, cancel);
            const auto nextBinds = snmpWalk(targetIpv4, QStringLiteral("1.3.6.1.2.1.4.21.1.7"), routeCreds, nullptr, cancel);
            const auto maskBinds = snmpWalk(targetIpv4, QStringLiteral("1.3.6.1.2.1.4.21.1.11"), routeCreds, nullptr, cancel);
            for (const auto &r : parseSnmpRouteMibs(hostIp, label, destBinds, maskBinds, nextBinds, metricBinds)) {
                out->routes.append(r);
            }
        }
    }

    // 4. Cisco CDP Neighbors
    if (!(cancel && cancel->load())) {
        const auto cdpDev = snmpWalk(targetIpv4, QStringLiteral("1.3.6.1.4.1.9.9.23.1.2.1.1.6"), creds, nullptr, cancel);
        if (!cdpDev.isEmpty() && !(cancel && cancel->load())) {
            const auto cdpPort = snmpWalk(targetIpv4, QStringLiteral("1.3.6.1.4.1.9.9.23.1.2.1.1.7"), creds, nullptr, cancel);
            const auto cdpPlat = snmpWalk(targetIpv4, QStringLiteral("1.3.6.1.4.1.9.9.23.1.2.1.1.8"), creds, nullptr, cancel);
            for (const auto &n : parseSnmpCdpMibs(hostIp, label, cdpDev, cdpPort, cdpPlat, ifDescrBinds)) {
                out->cdpNeighbors.append(n);
            }
        }
    }
}

// ============================================================================
// Executive Findings Engine
// ============================================================================

QVector<AuditFinding> evaluateAuditFindings(const QVector<HostRecord> &hosts,
                                            const AuditDriftSummary &drift,
                                            const Wave2InfrastructureAudit &wave2,
                                            const QString &sipAlgStatus) {
    QVector<AuditFinding> findings;

    // 1. LAN-wide checks (Rogue DHCP, SIP ALG, Gateway/DNS health)
    if (wave2.health.dhcpServers.size() > 1) {
        QStringList servers;
        for (const auto &d : wave2.health.dhcpServers) {
            servers.append(d.serverIp);
        }
        findings.append(AuditFinding {
            QStringLiteral("critical"),
            QStringLiteral("rogue-dhcp"),
            {},
            QStringLiteral("Multiple DHCP servers detected (%1)").arg(servers.size()),
            QStringLiteral("DHCP servers responded from: %1. Verify no rogue router or unauthorized DHCP service is active.")
                .arg(servers.join(QStringLiteral(", ")))
        });
    }

    if (sipAlgStatus.compare(QStringLiteral("on"), Qt::CaseInsensitive) == 0) {
        findings.append(AuditFinding {
            QStringLiteral("warning"),
            QStringLiteral("sip-alg"),
            {},
            QStringLiteral("SIP ALG is active on the gateway"),
            QStringLiteral("UDP 5060 SIP/SDP headers were rewritten in transit, which can break VoIP registration and cause one-way audio.")
        });
    }

    if (!wave2.health.gatewayIp.isEmpty() && !wave2.health.gatewayReachable) {
        findings.append(AuditFinding {
            QStringLiteral("warning"),
            QStringLiteral("health"),
            wave2.health.gatewayIp,
            QStringLiteral("Default gateway did not respond to health probe"),
            QStringLiteral("Gateway %1 did not answer ICMP or common TCP probes.").arg(wave2.health.gatewayIp)
        });
    } else if (wave2.health.gatewayLatencyMs > 50) {
        findings.append(AuditFinding {
            QStringLiteral("info"),
            QStringLiteral("health"),
            wave2.health.gatewayIp,
            QStringLiteral("Elevated gateway latency (%1 ms)").arg(wave2.health.gatewayLatencyMs),
            QStringLiteral("Default gateway %1 responded in %2 ms.").arg(wave2.health.gatewayIp).arg(wave2.health.gatewayLatencyMs)
        });
    }

    for (const auto &dns : wave2.health.dnsResolvers) {
        if (!dns.reachable) {
            findings.append(AuditFinding {
                QStringLiteral("warning"),
                QStringLiteral("health"),
                dns.serverIp,
                QStringLiteral("Configured DNS resolver unreachable"),
                QStringLiteral("DNS server %1 did not respond to a UDP/53 query.").arg(dns.serverIp)
            });
        }
    }

    // 2. Per-host checks
    for (const HostRecord &h : hosts) {
        const QString hostLabel = h.hostname.isEmpty() ? h.ip : QStringLiteral("%1 (%2)").arg(h.ip, h.hostname);

        if (h.hasDuplicateIp) {
            findings.append(AuditFinding {
                QStringLiteral("critical"),
                QStringLiteral("duplicate-ip"),
                h.ip,
                QStringLiteral("Duplicate IPv4 conflict on %1").arg(h.ip),
                QStringLiteral("Multiple MACs claimed %1 via %2: %3.")
                    .arg(hostLabel, h.duplicateMethod, h.duplicateSummary())
            });
        }

        // TLS Certificate findings
        for (const TlsCertInfo &cert : h.tlsCerts) {
            if (cert.expired) {
                findings.append(AuditFinding {
                    QStringLiteral("critical"),
                    QStringLiteral("tls"),
                    h.ip,
                    QStringLiteral("Expired TLS certificate on %1:%2").arg(h.ip).arg(cert.port),
                    QStringLiteral("CN=%1 expired on %2 (%3 days ago).")
                        .arg(cert.subjectCn, cert.notAfter).arg(-cert.daysUntilExpiry)
                });
            } else if (cert.expiringSoon) {
                findings.append(AuditFinding {
                    QStringLiteral("warning"),
                    QStringLiteral("tls"),
                    h.ip,
                    QStringLiteral("TLS certificate expiring in %1d on %2:%3")
                        .arg(cert.daysUntilExpiry).arg(h.ip).arg(cert.port),
                    QStringLiteral("CN=%1 expires on %2.").arg(cert.subjectCn, cert.notAfter)
                });
            }
            if (cert.legacyTls) {
                findings.append(AuditFinding {
                    QStringLiteral("warning"),
                    QStringLiteral("tls"),
                    h.ip,
                    QStringLiteral("Legacy %1 negotiated on %2:%3").arg(cert.tlsProtocol, h.ip).arg(cert.port),
                    QStringLiteral("Upgrade %1 port %2 to TLSv1.2 or TLSv1.3.").arg(hostLabel).arg(cert.port)
                });
            }
            if (cert.selfSigned) {
                findings.append(AuditFinding {
                    QStringLiteral("info"),
                    QStringLiteral("tls"),
                    h.ip,
                    QStringLiteral("Self-signed TLS certificate on %1:%2").arg(h.ip).arg(cert.port),
                    QStringLiteral("CN=%1 (Issuer: %2).").arg(cert.subjectCn, cert.issuer)
                });
            }
        }

        // SMB signing audit
        if (!h.smbInfo.dialect.isEmpty() && !h.smbInfo.signingRequired) {
            findings.append(AuditFinding {
                QStringLiteral("warning"),
                QStringLiteral("smb"),
                h.ip,
                QStringLiteral("SMB signing not required on %1").arg(h.ip),
                QStringLiteral("%1 negotiated %2 with signing required=false (vulnerable to SMB relay).")
                    .arg(hostLabel, h.smbInfo.dialect)
            });
        }

        // Risky / cleartext services
        for (const ServiceInfo &svc : h.services) {
            if (svc.port == 23) {
                findings.append(AuditFinding {
                    QStringLiteral("critical"),
                    QStringLiteral("cleartext"),
                    h.ip,
                    QStringLiteral("Cleartext Telnet (port 23) open on %1").arg(h.ip),
                    QStringLiteral("Replace Telnet on %1 with SSH.").arg(hostLabel)
                });
            } else if (svc.port == 21) {
                findings.append(AuditFinding {
                    QStringLiteral("warning"),
                    QStringLiteral("cleartext"),
                    h.ip,
                    QStringLiteral("Cleartext FTP (port 21) open on %1").arg(h.ip),
                    QStringLiteral("FTP transmits credentials unencrypted on %1; prefer SFTP/FTPS.").arg(hostLabel)
                });
            } else if (svc.port == 5900) {
                findings.append(AuditFinding {
                    QStringLiteral("warning"),
                    QStringLiteral("cleartext"),
                    h.ip,
                    QStringLiteral("VNC (port 5900) exposed on %1").arg(h.ip),
                    QStringLiteral("Verify VNC on %1 requires encryption or SSH tunneling.").arg(hostLabel)
                });
            } else if (svc.port == 3306 || svc.port == 5432 || svc.port == 6379 || svc.port == 27017) {
                findings.append(AuditFinding {
                    QStringLiteral("info"),
                    QStringLiteral("exposure"),
                    h.ip,
                    QStringLiteral("Database port %1 (%2) reachable on %3").arg(svc.port).arg(svc.name, h.ip),
                    QStringLiteral("Confirm %1:%2 is intentionally exposed to the LAN.").arg(hostLabel).arg(svc.port)
                });
            }
        }

        if (h.online && h.newlyDiscovered) {
            findings.append(AuditFinding {
                QStringLiteral("info"),
                QStringLiteral("drift"),
                h.ip,
                QStringLiteral("New device joined LAN: %1").arg(hostLabel),
                QStringLiteral("MAC %1 (%2) was not in the previous scan baseline.")
                    .arg(h.mac.isEmpty() ? QStringLiteral("unknown") : h.mac,
                         h.vendor.isEmpty() ? QStringLiteral("unknown vendor") : h.vendor)
            });
        }
    }

    // 3. Baseline drift warnings (MAC changes & missing hosts)
    for (const DriftChange &chg : drift.changedHosts) {
        if (chg.changeType == QLatin1String("mac-changed")) {
            findings.append(AuditFinding {
                QStringLiteral("warning"),
                QStringLiteral("drift"),
                chg.ip,
                QStringLiteral("MAC address changed for %1").arg(chg.ip),
                QStringLiteral("Previous MAC %1 changed to %2.").arg(chg.previousValue, chg.currentValue)
            });
        }
    }
    if (!drift.missingHosts.isEmpty()) {
        QStringList ips;
        for (const DriftChange &m : drift.missingHosts) {
            ips.append(m.hostname.isEmpty() ? m.ip : QStringLiteral("%1 (%2)").arg(m.ip, m.hostname));
        }
        findings.append(AuditFinding {
            QStringLiteral("info"),
            QStringLiteral("drift"),
            {},
            QStringLiteral("%1 previously known host(s) offline").arg(drift.missingHosts.size()),
            ips.join(QStringLiteral(", "))
        });
    }

    // Sort by severity: critical -> warning -> info
    auto rank = [](const QString &sev) {
        if (sev == QLatin1String("critical")) return 0;
        if (sev == QLatin1String("warning")) return 1;
        return 2;
    };
    std::stable_sort(findings.begin(), findings.end(), [&](const AuditFinding &a, const AuditFinding &b) {
        return rank(a.severity) < rank(b.severity);
    });

    return findings;
}

} // namespace sweep
