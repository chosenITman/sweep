#include "scanner.h"

#include "arp.h"
#include "dupdetect.h"
#include "inventory.h"
#include "loopback.h"
#include "mdns.h"
#include "netbios.h"
#include "range.h"

#include <QDateTime>
#include <QElapsedTimer>
#include <QRegularExpression>
#include <QSet>

#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <mutex>
#include <vector>

namespace sweep {

namespace {

using SteadyClock = std::chrono::steady_clock;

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

// Sends a single unprivileged ICMP echo via SOCK_DGRAM/IPPROTO_ICMP.
// Sets *supported = false if the kernel forbids unprivileged ping sockets.
bool probeIcmp(quint32 ipv4HostOrder, int timeoutMs, int *latencyMs, bool *supported) {
    const int fd = ::socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_ICMP);
    if (fd < 0) {
        if (errno == EACCES || errno == EPERM || errno == EPROTONOSUPPORT || errno == EAFNOSUPPORT) {
            *supported = false;
        }
        return false;
    }

    unsigned char packet[16] {};
    const quint16 seq = static_cast<quint16>(ipv4HostOrder & 0xFFFFU);
    packet[0] = 8; // ICMP_ECHO
    packet[1] = 0;
    packet[4] = 0x53; // 'S'
    packet[5] = 0x57; // 'W'
    packet[6] = static_cast<unsigned char>((seq >> 8) & 0xFFU);
    packet[7] = static_cast<unsigned char>(seq & 0xFFU);
    std::memcpy(packet + 8, "SWEEPPNG", 8);
    const quint16 csum = internetChecksum(packet, sizeof(packet));
    packet[2] = static_cast<unsigned char>((csum >> 8) & 0xFFU);
    packet[3] = static_cast<unsigned char>(csum & 0xFFU);

    sockaddr_in addr {};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(ipv4HostOrder);

    const auto start = SteadyClock::now();
    const ssize_t sent = ::sendto(fd, packet, sizeof(packet), 0,
                                  reinterpret_cast<const sockaddr *>(&addr), sizeof(addr));
    if (sent != static_cast<ssize_t>(sizeof(packet))) {
        ::close(fd);
        return false;
    }

    pollfd pfd {};
    pfd.fd = fd;
    pfd.events = POLLIN;
    const int ready = ::poll(&pfd, 1, timeoutMs);
    if (ready <= 0 || !(pfd.revents & POLLIN)) {
        ::close(fd);
        return false;
    }

    unsigned char reply[128];
    sockaddr_in from {};
    socklen_t fromLen = sizeof(from);
    const ssize_t recvd = ::recvfrom(fd, reply, sizeof(reply), 0,
                                     reinterpret_cast<sockaddr *>(&from), &fromLen);
    ::close(fd);

    if (recvd < 8 || from.sin_addr.s_addr != addr.sin_addr.s_addr
        || reply[0] != 0 || reply[1] != 0) {
        return false;
    }
    const quint16 replySeq = static_cast<quint16>((static_cast<quint16>(reply[6]) << 8) | reply[7]);
    if (replySeq != seq) {
        return false;
    }

    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(SteadyClock::now() - start);
    *latencyMs = std::max(1, static_cast<int>(elapsed.count()));
    return true;
}

// Probes several common TCP ports concurrently on one poll() call to detect live
// hosts even when ICMP is blocked. Either a successful connect or a TCP RST
// (ECONNREFUSED) proves the host is reachable on the network.
bool probeTcpReachability(quint32 ipv4HostOrder, int timeoutMs, int *latencyMs,
                          const std::atomic<bool> *cancel) {
    static constexpr quint16 kReachabilityPorts[] = {80, 443, 22, 445, 3389, 139};
    constexpr size_t kCount = sizeof(kReachabilityPorts) / sizeof(kReachabilityPorts[0]);

    int fds[kCount];
    pollfd pfds[kCount];
    size_t active = 0;
    const auto start = SteadyClock::now();

    for (size_t i = 0; i < kCount; ++i) {
        fds[i] = -1;
        const int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (fd < 0) {
            continue;
        }
        sockaddr_in addr {};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(kReachabilityPorts[i]);
        addr.sin_addr.s_addr = htonl(ipv4HostOrder);

        const int rc = ::connect(fd, reinterpret_cast<const sockaddr *>(&addr), sizeof(addr));
        if (rc == 0) {
            ::close(fd);
            for (size_t j = 0; j < i; ++j) {
                if (fds[j] >= 0) {
                    ::close(fds[j]);
                }
            }
            *latencyMs = 1;
            return true;
        }
        if (errno == EINPROGRESS) {
            fds[i] = fd;
            pfds[active].fd = fd;
            pfds[active].events = POLLOUT;
            pfds[active].revents = 0;
            ++active;
        } else if (errno == ECONNREFUSED) {
            ::close(fd);
            for (size_t j = 0; j < i; ++j) {
                if (fds[j] >= 0) {
                    ::close(fds[j]);
                }
            }
            *latencyMs = 1;
            return true;
        } else {
            ::close(fd);
        }
    }

    bool alive = false;
    while (active > 0 && !alive && (!cancel || !cancel->load())) {
        const auto elapsedMs = static_cast<int>(
            std::chrono::duration_cast<std::chrono::milliseconds>(SteadyClock::now() - start).count());
        const int remaining = timeoutMs - elapsedMs;
        if (remaining <= 0) {
            break;
        }
        const int slice = std::min(remaining, 100);
        const int ready = ::poll(pfds, static_cast<nfds_t>(active), slice);
        if (ready < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (ready == 0) {
            continue;
        }

        size_t nextActive = 0;
        for (size_t i = 0; i < active; ++i) {
            if (pfds[i].revents == 0) {
                pfds[nextActive++] = pfds[i];
                continue;
            }
            int soErr = 0;
            socklen_t len = sizeof(soErr);
            if (::getsockopt(pfds[i].fd, SOL_SOCKET, SO_ERROR, &soErr, &len) == 0
                && (soErr == 0 || soErr == ECONNREFUSED)) {
                alive = true;
                const auto doneMs = std::chrono::duration_cast<std::chrono::milliseconds>(
                    SteadyClock::now() - start);
                *latencyMs = std::max(1, static_cast<int>(doneMs.count()));
            }
        }
        active = nextActive;
    }

    for (size_t i = 0; i < kCount; ++i) {
        if (fds[i] >= 0) {
            ::close(fds[i]);
        }
    }
    return alive;
}

QString resolveReverseDns(quint32 ipv4HostOrder) {
    sockaddr_in addr {};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(ipv4HostOrder);

    char host[NI_MAXHOST] {};
    const int rc = ::getnameinfo(reinterpret_cast<const sockaddr *>(&addr), sizeof(addr),
                                 host, sizeof(host), nullptr, 0, NI_NAMEREQD);
    if (rc != 0) {
        return {};
    }
    return QString::fromUtf8(host).trimmed();
}

QString grabHttpBanner(quint32 ipv4HostOrder, quint16 port, int timeoutMs) {
    const int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return {};
    }

    sockaddr_in addr {};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(ipv4HostOrder);

    const int rc = ::connect(fd, reinterpret_cast<const sockaddr *>(&addr), sizeof(addr));
    if (rc < 0 && errno != EINPROGRESS) {
        ::close(fd);
        return {};
    }

    pollfd pfd {};
    pfd.fd = fd;
    pfd.events = POLLOUT;
    if (::poll(&pfd, 1, timeoutMs) <= 0) {
        ::close(fd);
        return {};
    }

    int soErr = 0;
    socklen_t len = sizeof(soErr);
    if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &soErr, &len) != 0 || soErr != 0) {
        ::close(fd);
        return {};
    }

    const QByteArray req = "GET / HTTP/1.0\r\nHost: " + ipv4ToString(ipv4HostOrder).toLatin1()
        + "\r\nUser-Agent: Sweep/1.2.0\r\nConnection: close\r\n\r\n";
    if (::send(fd, req.constData(), static_cast<size_t>(req.size()), MSG_NOSIGNAL) <= 0) {
        ::close(fd);
        return {};
    }

    QByteArray response;
    response.reserve(4096);
    const auto start = SteadyClock::now();
    while (response.size() < 4096) {
        const auto elapsed = static_cast<int>(
            std::chrono::duration_cast<std::chrono::milliseconds>(SteadyClock::now() - start).count());
        if (elapsed >= timeoutMs) {
            break;
        }
        pfd.events = POLLIN;
        pfd.revents = 0;
        if (::poll(&pfd, 1, timeoutMs - elapsed) <= 0 || !(pfd.revents & POLLIN)) {
            break;
        }
        char buf[1024];
        const ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
        if (n <= 0) {
            break;
        }
        response.append(buf, static_cast<qsizetype>(n));
    }
    ::close(fd);

    return extractHttpSummary(response);
}

} // namespace

QVector<QPair<QString, quint16>> defaultServicePorts() {
    return {
        {QStringLiteral("HTTP"), 80},
        {QStringLiteral("HTTPS"), 443},
        {QStringLiteral("SSH"), 22},
        {QStringLiteral("RDP"), 3389},
        {QStringLiteral("SMB"), 445},
        {QStringLiteral("VNC"), 5900},
        {QStringLiteral("FTP"), 21},
    };
}

QVector<ServiceInfo> probeTcpServices(quint32 ipv4HostOrder,
                                      const QVector<QPair<QString, quint16>> &ports,
                                      int timeoutMs,
                                      const std::atomic<bool> *cancel) {
    struct Pending {
        int fd = -1;
        QString name;
        quint16 port = 0;
        bool open = false;
        bool done = false;
    };

    std::vector<Pending> probes;
    probes.reserve(static_cast<size_t>(ports.size()));
    const auto start = SteadyClock::now();

    for (const auto &entry : ports) {
        Pending p;
        p.name = entry.first;
        p.port = entry.second;

        const int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (fd < 0) {
            continue;
        }

        sockaddr_in addr {};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(entry.second);
        addr.sin_addr.s_addr = htonl(ipv4HostOrder);

        const int rc = ::connect(fd, reinterpret_cast<const sockaddr *>(&addr), sizeof(addr));
        if (rc == 0) {
            ::close(fd);
            p.open = true;
            p.done = true;
        } else if (errno == EINPROGRESS) {
            p.fd = fd;
        } else {
            ::close(fd);
            p.done = true;
        }
        probes.push_back(std::move(p));
    }

    std::vector<pollfd> pfds;
    std::vector<size_t> indexMap;
    while (!cancel || !cancel->load()) {
        pfds.clear();
        indexMap.clear();
        for (size_t i = 0; i < probes.size(); ++i) {
            if (!probes[i].done && probes[i].fd >= 0) {
                pollfd pfd {};
                pfd.fd = probes[i].fd;
                pfd.events = POLLOUT;
                pfds.push_back(pfd);
                indexMap.push_back(i);
            }
        }
        if (pfds.empty()) {
            break;
        }

        const auto elapsed = static_cast<int>(
            std::chrono::duration_cast<std::chrono::milliseconds>(SteadyClock::now() - start).count());
        const int remaining = timeoutMs - elapsed;
        if (remaining <= 0) {
            break;
        }

        const int ready = ::poll(pfds.data(), static_cast<nfds_t>(pfds.size()), std::min(remaining, 100));
        if (ready < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (ready == 0) {
            continue;
        }

        for (size_t i = 0; i < pfds.size(); ++i) {
            if (pfds[i].revents == 0) {
                continue;
            }
            Pending &p = probes[indexMap[i]];
            int soErr = 0;
            socklen_t len = sizeof(soErr);
            if (::getsockopt(p.fd, SOL_SOCKET, SO_ERROR, &soErr, &len) == 0 && soErr == 0) {
                p.open = true;
            }
            ::close(p.fd);
            p.fd = -1;
            p.done = true;
        }
    }

    QVector<ServiceInfo> found;
    for (Pending &p : probes) {
        if (p.fd >= 0) {
            ::close(p.fd);
        }
        if (p.open) {
            found.append(ServiceInfo {p.name, p.port, {}});
        }
    }
    return found;
}

QString extractHttpSummary(const QByteArray &rawHttp) {
    if (rawHttp.isEmpty()) {
        return {};
    }
    const QString text = QString::fromUtf8(rawHttp);

    static const QRegularExpression titleRe(
        QStringLiteral("<title[^>]*>([^<]{1,120})</title>"),
        QRegularExpression::CaseInsensitiveOption);
    const auto titleMatch = titleRe.match(text);
    if (titleMatch.hasMatch()) {
        const QString title = titleMatch.captured(1).simplified();
        if (!title.isEmpty()) {
            return title;
        }
    }

    static const QRegularExpression serverRe(
        QStringLiteral("(?m)^Server:\\s*([^\\r\\n]{1,80})"),
        QRegularExpression::CaseInsensitiveOption);
    const auto serverMatch = serverRe.match(text);
    if (serverMatch.hasMatch()) {
        return serverMatch.captured(1).trimmed();
    }

    return {};
}

Scanner::Scanner(QObject *parent)
    : QObject(parent) {
    qRegisterMetaType<sweep::ServiceInfo>("sweep::ServiceInfo");
    qRegisterMetaType<sweep::HostRecord>("sweep::HostRecord");
    qRegisterMetaType<sweep::MacVendorEntry>("sweep::MacVendorEntry");
    qRegisterMetaType<sweep::DuplicateIpConflict>("sweep::DuplicateIpConflict");
    qRegisterMetaType<sweep::LoopbackAddress>("sweep::LoopbackAddress");
    qRegisterMetaType<sweep::LoopbackInterface>("sweep::LoopbackInterface");
    qRegisterMetaType<sweep::HostLoopbackReport>("sweep::HostLoopbackReport");
    qRegisterMetaType<sweep::SnmpSystemInfo>("sweep::SnmpSystemInfo");
    qRegisterMetaType<sweep::NetworkInterfaceSummary>("sweep::NetworkInterfaceSummary");
    qRegisterMetaType<sweep::LldpNeighbor>("sweep::LldpNeighbor");
    qRegisterMetaType<sweep::HostInventoryResult>("sweep::HostInventoryResult");
}

Scanner::~Scanner() {
    stop();
}

Wave2InfrastructureAudit Scanner::lastWave2Audit() const {
    std::lock_guard<std::mutex> lock(m_resultMutex);
    return m_lastWave2Audit;
}

QVector<Ipv6Neighbor> Scanner::lastIpv6Neighbors() const {
    std::lock_guard<std::mutex> lock(m_resultMutex);
    return m_lastIpv6Neighbors;
}

QString Scanner::lastScanStartedAt() const {
    std::lock_guard<std::mutex> lock(m_resultMutex);
    return m_lastScanStartedAt;
}

QString Scanner::lastScanCompletedAt() const {
    std::lock_guard<std::mutex> lock(m_resultMutex);
    return m_lastScanCompletedAt;
}

void Scanner::start(const QVector<quint32> &targets, const ScanConfig &config, quint64 generation) {
    stop();
    m_cancel.store(false);
    m_running.store(true);
    m_coordinator = std::thread(&Scanner::runScan, this, targets, config, generation);
}

void Scanner::requestStop() {
    m_cancel.store(true);
}

void Scanner::stop() {
    m_cancel.store(true);
    if (m_coordinator.joinable()) {
        m_coordinator.join();
    }
    m_running.store(false);
}

void Scanner::runScan(QVector<quint32> targets, ScanConfig config, quint64 generation) {
    QElapsedTimer totalTimer;
    totalTimer.start();
    const QString startedAt = QDateTime::currentDateTimeUtc().toString(Qt::ISODate);
    {
        std::lock_guard<std::mutex> lock(m_resultMutex);
        m_lastWave2Audit = Wave2InfrastructureAudit {};
        m_lastIpv6Neighbors.clear();
        m_lastScanStartedAt = startedAt;
        m_lastScanCompletedAt.clear();
    }
    m_lastScanDurationMs.store(0);

    const int total = targets.size();
    if (total == 0) {
        m_running.store(false);
        emit progressChanged(0, 0, generation);
        emit finished(false, generation);
        return;
    }

    // Load the 6 MB system OUI database once on the worker thread so the first Scan never
    // stalls the Qt GUI thread.
    std::call_once(m_ouiOnce, [this]() {
        m_oui.loadSystemDefault();
    });

    QSet<quint32> targetSet;
    targetSet.reserve(total);
    for (const quint32 ipVal : targets) {
        targetSet.insert(ipVal);
    }

    // Pre-scan passive ARP baseline for live MAC flapping and multi-MAC detection.
    std::mutex dupMutex;
    DuplicateIpDetector dupDetector;
    if (config.detectDuplicateIps) {
        dupDetector.recordArpEntries(readAllSystemArpEntries(config.arpTablePath),
                                     QStringLiteral("passive-arp"));
    }

    // Run LAN-wide mDNS sweep in parallel with Phase 1 reachability so it adds zero
    // extra wall-clock latency to the scan.
    QHash<quint32, MdnsHostInfo> mdnsHosts;
    std::thread mdnsThread;
    if (config.enableMdns && !m_cancel.load()) {
        mdnsThread = std::thread([&]() {
            mdnsHosts = discoverMdnsHosts(config.mdnsTimeoutMs, &m_cancel);
        });
    }

    std::atomic<int> nextIndex {0};
    std::atomic<int> scanned {0};
    std::atomic<bool> icmpSupported {true};
    std::mutex aliveMutex;
    QHash<quint32, HostRecord> alive;

    const int workerCount = std::max(1, std::min(config.maxConcurrency, total));
    std::vector<std::thread> workers;
    workers.reserve(static_cast<size_t>(workerCount));

    // Phase 1: Parallel host reachability (ICMP echo + non-blocking TCP probes).
    for (int w = 0; w < workerCount; ++w) {
        workers.emplace_back([&]() {
            while (!m_cancel.load()) {
                const int idx = nextIndex.fetch_add(1);
                if (idx >= total) {
                    break;
                }
                const quint32 ipVal = targets.at(idx);
                int latency = -1;
                bool reachable = false;

                if (icmpSupported.load()) {
                    bool supported = true;
                    reachable = probeIcmp(ipVal, config.icmpTimeoutMs, &latency, &supported);
                    if (!supported) {
                        icmpSupported.store(false);
                    }
                }
                if (!reachable && !m_cancel.load()) {
                    reachable = probeTcpReachability(ipVal, config.connectTimeoutMs, &latency, &m_cancel);
                }

                if (reachable && !m_cancel.load()) {
                    HostRecord rec;
                    rec.ipValue = ipVal;
                    rec.ip = ipv4ToString(ipVal);
                    rec.latencyMs = latency;
                    {
                        std::lock_guard<std::mutex> lock(aliveMutex);
                        alive.insert(ipVal, rec);
                    }
                    emit hostFound(rec, generation);
                }

                const int done = scanned.fetch_add(1) + 1;
                if (done == total || done % 4 == 0) {
                    emit progressChanged(done, total, generation);
                }
            }
        });
    }
    for (std::thread &t : workers) {
        t.join();
    }
    if (mdnsThread.joinable()) {
        mdnsThread.join();
    }

    if (m_cancel.load()) {
        m_running.store(false);
        emit finished(true, generation);
        return;
    }

    // Phase 2: Read /proc/net/arp to attach MAC + OUI vendor and catch firewalled
    // local neighbors that responded to ARP during Phase 1.
    const QVector<ArpEntry> phase2AllArp = readAllSystemArpEntries(config.arpTablePath);
    if (config.detectDuplicateIps) {
        std::lock_guard<std::mutex> lock(dupMutex);
        dupDetector.recordArpEntries(phase2AllArp, QStringLiteral("passive-arp"));
    }

    QHash<quint32, ArpEntry> arpTable;
    for (const ArpEntry &entry : phase2AllArp) {
        arpTable.insert(entry.ipValue, entry);
    }
    for (const quint32 ipVal : targets) {
        const auto arpIt = arpTable.constFind(ipVal);
        if (arpIt == arpTable.constEnd()) {
            continue;
        }
        const bool existed = alive.contains(ipVal);
        HostRecord &rec = alive[ipVal];
        if (!existed) {
            rec.ipValue = ipVal;
            rec.ip = ipv4ToString(ipVal);
        }
        rec.mac = arpIt->mac;
        rec.vendor = m_oui.lookup(rec.mac);
        if (existed) {
            emit hostUpdated(rec, generation);
        } else {
            emit hostFound(rec, generation);
        }
    }

    // Optional Duplicate IP active probing (ICMP broadcast + AF_PACKET ARP who-has).
    m_lastActiveArpAvailable.store(false);
    if (config.detectDuplicateIps && !m_cancel.load()) {
        if (config.icmpBroadcastProbe) {
            const auto localSubnets = detectLocalSubnets();
            for (const LocalSubnet &subnet : localSubnets) {
                if (m_cancel.load()) {
                    break;
                }
                quint32 localIp = 0;
                if (!parseIpv4(subnet.address, &localIp) || subnet.prefixLength >= 31) {
                    continue;
                }
                const quint32 mask = subnet.prefixLength == 0 ? 0U : (~0U << (32 - subnet.prefixLength));
                const quint32 network = localIp & mask;
                const quint32 broadcast = network | ~mask;
                bool overlapsTargets = false;
                for (const quint32 ipVal : targets) {
                    if ((ipVal & mask) == network) {
                        overlapsTargets = true;
                        break;
                    }
                }
                if (overlapsTargets && sendSubnetBroadcastPing(broadcast, 250, &m_cancel)) {
                    std::lock_guard<std::mutex> lock(dupMutex);
                    dupDetector.recordArpEntries(readAllSystemArpEntries(config.arpTablePath),
                                                 QStringLiteral("icmp-broadcast"));
                }
            }
        }

        if (config.activeArpProbe && !m_cancel.load()) {
            QVector<quint32> probeTargets = alive.keys().toVector();
            if (probeTargets.isEmpty()) {
                probeTargets = targets;
            }
            bool rawAvailable = false;
            probeActiveArp(probeTargets, 350, &dupDetector, &rawAvailable, &m_cancel);
            m_lastActiveArpAvailable.store(rawAvailable);
        }
    }

    // Phase 3: Parallel enrichment of alive hosts (reverse DNS, mDNS, NetBIOS, services).
    QVector<quint32> aliveIps = alive.keys().toVector();
    std::sort(aliveIps.begin(), aliveIps.end());
    std::atomic<int> enrichIdx {0};
    const int enrichWorkers = std::max(1, std::min(32, static_cast<int>(aliveIps.size())));
    const auto servicePorts = config.customServicePorts.isEmpty()
        ? defaultServicePorts()
        : config.customServicePorts;

    std::vector<std::thread> enrichPool;
    enrichPool.reserve(static_cast<size_t>(enrichWorkers));
    std::mutex wave2Mutex;
    Wave2InfrastructureAudit wave2Audit;
    for (int w = 0; w < enrichWorkers; ++w) {
        enrichPool.emplace_back([&]() {
            while (!m_cancel.load()) {
                const int idx = enrichIdx.fetch_add(1);
                if (idx >= aliveIps.size()) {
                    break;
                }
                const quint32 ipVal = aliveIps.at(idx);
                HostRecord rec;
                {
                    std::lock_guard<std::mutex> lock(aliveMutex);
                    rec = alive.value(ipVal);
                }

                const auto mdnsIt = mdnsHosts.constFind(ipVal);
                if (config.resolveNames && !m_cancel.load()) {
                    const QString rdns = resolveReverseDns(ipVal);
                    if (!rdns.isEmpty()) {
                        rec.hostname = rdns;
                    }
                    if (rec.hostname.isEmpty() && mdnsIt != mdnsHosts.constEnd() && !mdnsIt->hostname.isEmpty()) {
                        rec.hostname = mdnsIt->hostname;
                    }
                    if (!m_cancel.load()) {
                        const auto nb = queryNetBiosName(ipVal, config.netbiosTimeoutMs);
                        if (nb.has_value()) {
                            if (rec.hostname.isEmpty() && !nb->hostName.isEmpty()) {
                                rec.hostname = nb->hostName;
                            }
                            if (!nb->workgroup.isEmpty()) {
                                rec.workgroup = nb->workgroup;
                            }
                        }
                    }
                    if (rec.hostname.isEmpty() && config.enableMdns && !m_cancel.load()) {
                        const QString mdnsName = queryMdnsReverseName(ipVal, 200);
                        if (!mdnsName.isEmpty()) {
                            rec.hostname = mdnsName;
                        }
                    }
                }

                if (config.probeServices && !m_cancel.load()) {
                    rec.services = probeTcpServices(ipVal, servicePorts, config.serviceTimeoutMs, &m_cancel);
                    if (config.grabHttpTitles && !m_cancel.load()) {
                        for (ServiceInfo &svc : rec.services) {
                            if (svc.name.compare(QStringLiteral("HTTP"), Qt::CaseInsensitive) == 0) {
                                svc.detail = grabHttpBanner(ipVal, svc.port, config.serviceTimeoutMs);
                            }
                        }
                    }
                    if (mdnsIt != mdnsHosts.constEnd()) {
                        for (const ServiceInfo &mdnsSvc : mdnsIt->services) {
                            bool merged = false;
                            for (ServiceInfo &existing : rec.services) {
                                if (existing.port == mdnsSvc.port) {
                                    if (existing.detail.isEmpty() && !mdnsSvc.detail.isEmpty()) {
                                        existing.detail = mdnsSvc.detail;
                                    }
                                    merged = true;
                                    break;
                                }
                            }
                            if (!merged) {
                                rec.services.append(mdnsSvc);
                            }
                        }
                    }
                }

                if (config.detectDuplicateIps && config.snmp.isConfigured() && !m_cancel.load()) {
                    const QVector<ArpEntry> snmpArp = querySnmpArpTable(ipVal, config.snmp, &m_cancel);
                    if (!snmpArp.isEmpty()) {
                        std::lock_guard<std::mutex> lock(dupMutex);
                        dupDetector.recordArpEntries(snmpArp, QStringLiteral("snmp-arp"));
                    }
                }

                if (config.collectSnmpInventory && config.snmp.isConfigured() && !m_cancel.load()) {
                    const HostInventoryResult inv = queryHostSnmpInventory(ipVal, config.snmp, &m_cancel);
                    if (!inv.isEmpty()) {
                        rec.systemInfo = inv.systemInfo;
                        rec.interfaces = inv.interfaces;
                        rec.lldpNeighbors = inv.lldpNeighbors;
                        if (rec.hostname.isEmpty() && !inv.systemInfo.sysName.isEmpty()) {
                            rec.hostname = inv.systemInfo.sysName;
                        }
                    }
                }

                if (config.detectLoopbacks && !m_cancel.load()) {
                    const bool canTrySsh = !config.probeServices || rec.hasService(QStringLiteral("SSH"));
                    const HostLoopbackReport loReport = detectHostLoopbacks(
                        ipVal,
                        rec.hostname,
                        config.snmp,
                        config.loopbackSshFallback,
                        config.sshUsername,
                        canTrySsh,
                        &m_cancel);
                    if (!loReport.interfaces.isEmpty()) {
                        rec.loopbacks = loReport.interfaces;
                    }
                }

                if (config.auditWave1 && !m_cancel.load()) {
                    for (ServiceInfo &svc : rec.services) {
                        if (m_cancel.load()) {
                            break;
                        }
                        const bool isTlsPort = (svc.port == 443 || svc.port == 8443 || svc.port == 8006
                                                || svc.port == 9443 || svc.port == 636
                                                || svc.name.compare(QStringLiteral("HTTPS"), Qt::CaseInsensitive) == 0
                                                || svc.name.compare(QStringLiteral("TLS"), Qt::CaseInsensitive) == 0);
                        if (isTlsPort) {
                            TlsCertInfo cert;
                            if (probeTlsCertificate(rec.ip, svc.port, &cert, 1200, &m_cancel)) {
                                rec.tlsCerts.append(cert);
                                if (svc.detail.isEmpty() && !cert.subjectCn.isEmpty()) {
                                    svc.detail = QStringLiteral("%1 CN=%2").arg(cert.tlsProtocol, cert.subjectCn);
                                }
                            }
                        } else if ((svc.port == 22 || svc.port == 21 || svc.port == 25 || svc.port == 587)
                                   && svc.detail.isEmpty()) {
                            const QString banner = probeTextBanner(ipVal, svc.port, 500, &m_cancel);
                            if (!banner.isEmpty()) {
                                svc.detail = banner;
                            }
                        } else if (svc.port == 445) {
                            SmbAuditInfo smb;
                            if (probeSmbAudit(ipVal, &smb, 500, &m_cancel)) {
                                rec.smbInfo = smb;
                                if (svc.detail.isEmpty()) {
                                    svc.detail = rec.smbSummary();
                                }
                            }
                        }
                    }

                    if (!m_cancel.load() && probeUdpDnsService(ipVal, nullptr, 300)) {
                        bool hasDns = false;
                        for (const auto &s : rec.services) {
                            if (s.port == 53) {
                                hasDns = true;
                                break;
                            }
                        }
                        if (!hasDns) {
                            rec.services.append(ServiceInfo {QStringLiteral("DNS"), 53, QStringLiteral("UDP/53")});
                        }
                    }
                    if (!m_cancel.load()) {
                        int stratum = 0;
                        if (probeUdpNtpService(ipVal, &stratum, 300)) {
                            bool hasNtp = false;
                            for (ServiceInfo &s : rec.services) {
                                if (s.port == 123) {
                                    if (s.detail.isEmpty()) {
                                        s.detail = QStringLiteral("Stratum %1").arg(stratum);
                                    }
                                    hasNtp = true;
                                    break;
                                }
                            }
                            if (!hasNtp) {
                                rec.services.append(ServiceInfo {
                                    QStringLiteral("NTP"), 123, QStringLiteral("Stratum %1").arg(stratum)
                                });
                            }
                        }
                    }
                }

                if (config.auditWave2 && config.snmp.isConfigured() && !m_cancel.load()) {
                    Wave2InfrastructureAudit hostWave2;
                    queryHostWave2Snmp(ipVal, rec.hostname, config.snmp, &hostWave2, &m_cancel);
                    if (!hostWave2.isEmpty()) {
                        std::lock_guard<std::mutex> lock(wave2Mutex);
                        for (const auto &c : hostWave2.switchCam) wave2Audit.switchCam.append(c);
                        for (const auto &v : hostWave2.vlans) wave2Audit.vlans.append(v);
                        for (const auto &r : hostWave2.routes) wave2Audit.routes.append(r);
                        for (const auto &n : hostWave2.cdpNeighbors) wave2Audit.cdpNeighbors.append(n);
                    }
                }

                if (!m_cancel.load()) {
                    {
                        std::lock_guard<std::mutex> lock(aliveMutex);
                        alive.insert(ipVal, rec);
                    }
                    emit hostUpdated(rec, generation);
                }
            }
        });
    }
    for (std::thread &t : enrichPool) {
        t.join();
    }

    // Final ARP pass for any host whose MAC arrived during service probing,
    // plus final Duplicate IP conflict resolution & emission.
    if (!m_cancel.load()) {
        const QVector<ArpEntry> finalAllArp = readAllSystemArpEntries(config.arpTablePath);
        if (config.detectDuplicateIps) {
            std::lock_guard<std::mutex> lock(dupMutex);
            dupDetector.recordArpEntries(finalAllArp, QStringLiteral("passive-arp"));
        }

        QHash<quint32, ArpEntry> finalArp;
        for (const ArpEntry &entry : finalAllArp) {
            finalArp.insert(entry.ipValue, entry);
        }
        for (const quint32 ipVal : aliveIps) {
            const auto arpIt = finalArp.constFind(ipVal);
            if (arpIt == finalArp.constEnd()) {
                continue;
            }
            HostRecord rec = alive.value(ipVal);
            if (rec.mac.isEmpty()) {
                rec.mac = arpIt->mac;
                rec.vendor = m_oui.lookup(rec.mac);
                alive.insert(ipVal, rec);
                emit hostUpdated(rec, generation);
            }
        }

        if (config.detectDuplicateIps) {
            const QVector<DuplicateIpConflict> allConflicts = dupDetector.conflicts(m_oui);
            for (const DuplicateIpConflict &conflict : allConflicts) {
                if (!targetSet.contains(conflict.ipValue) && !alive.contains(conflict.ipValue)) {
                    continue;
                }
                const bool existed = alive.contains(conflict.ipValue);
                HostRecord &rec = alive[conflict.ipValue];
                if (!existed) {
                    rec.ipValue = conflict.ipValue;
                    rec.ip = conflict.ip;
                }
                rec.hasDuplicateIp = true;
                rec.duplicateMacs = conflict.macs;
                rec.duplicateTimestamp = conflict.timestamp;
                rec.duplicateMethod = conflict.detectionMethod;
                if (rec.mac.isEmpty() && !conflict.macs.isEmpty()) {
                    rec.mac = conflict.macs.first().mac;
                    rec.vendor = conflict.macs.first().vendor;
                }
                if (existed) {
                    emit hostUpdated(rec, generation);
                } else {
                    emit hostFound(rec, generation);
                }
            }
        }
        if (config.auditWave1 && !m_cancel.load()) {
            const QVector<Ipv6Neighbor> v6List = readSystemIpv6Neighbors();
            QHash<QString, QStringList> v6ByMac;
            for (const Ipv6Neighbor &n : v6List) {
                auto &list = v6ByMac[n.mac];
                if (!list.contains(n.ipv6)) {
                    list.append(n.ipv6);
                }
            }
            for (const quint32 ipVal : aliveIps) {
                HostRecord rec = alive.value(ipVal);
                const QString mac = normalizeMac(rec.mac);
                if (!mac.isEmpty() && v6ByMac.contains(mac)) {
                    rec.ipv6Addresses = v6ByMac.value(mac);
                    alive.insert(ipVal, rec);
                    emit hostUpdated(rec, generation);
                }
            }
            std::lock_guard<std::mutex> lock(m_resultMutex);
            m_lastIpv6Neighbors = v6List;
        }

        if (config.auditWave2 && !m_cancel.load()) {
            const LanContextInfo lanCtx = collectLanContext(config.arpTablePath);
            wave2Audit.health = probeInfrastructureHealth(lanCtx, true, &m_cancel);

            QHash<QString, SwitchCamEntry> camByMac;
            for (const SwitchCamEntry &c : wave2Audit.switchCam) {
                if (!c.mac.isEmpty() && !camByMac.contains(c.mac)) {
                    camByMac.insert(c.mac, c);
                }
            }
            for (const quint32 ipVal : aliveIps) {
                HostRecord rec = alive.value(ipVal);
                const QString mac = normalizeMac(rec.mac);
                if (!mac.isEmpty() && camByMac.contains(mac)) {
                    const SwitchCamEntry c = camByMac.value(mac);
                    QString summary = QStringLiteral("%1 %2").arg(c.switchName, c.portName);
                    if (c.vlanId > 0) {
                        summary += QStringLiteral(" (VLAN %1)").arg(c.vlanId);
                    }
                    rec.switchPortSummary = summary;
                    alive.insert(ipVal, rec);
                    emit hostUpdated(rec, generation);
                }
            }

            std::lock_guard<std::mutex> lock(m_resultMutex);
            m_lastWave2Audit = wave2Audit;
        }
    }

    const QString completedAt = QDateTime::currentDateTimeUtc().toString(Qt::ISODate);
    {
        std::lock_guard<std::mutex> lock(m_resultMutex);
        m_lastScanCompletedAt = completedAt;
    }
    m_lastScanDurationMs.store(totalTimer.elapsed());

    const bool cancelled = m_cancel.load();
    m_running.store(false);
    emit progressChanged(total, total, generation);
    emit finished(cancelled, generation);
}

} // namespace sweep
