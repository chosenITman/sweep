#include "backend.h"

#include "portalfilepicker.h"
#include "range.h"
#include "sipalg.h"
#include "wol.h"

#include <QClipboard>
#include <QDateTime>
#include <QDesktopServices>
#include <QFileInfo>
#include <QGuiApplication>
#include <QMetaObject>
#include <QPointer>
#include <QProcess>
#include <QSaveFile>
#include <QStandardPaths>
#include <QUrl>

#include <thread>

Backend::Backend(omalanscan::FilePicker *filePicker,
                 const QString &favoritesPath,
                 const QString &historyPath,
                 const QString &profilesPath,
                 QObject *parent)
    : QObject(parent)
    , m_customPorts(omalanscan::defaultPortsSpec())
    , m_filePicker(filePicker ? filePicker : new omalanscan::PortalFilePicker(this))
    , m_favorites(favoritesPath)
    , m_history(historyPath)
    , m_profiles(profilesPath)
    , m_hostModel(this)
    , m_filterModel(this)
    , m_scanner(this) {
    m_filterModel.setSourceModel(&m_hostModel);

    connect(&m_hostModel, &omalanscan::HostModel::countChanged, this, &Backend::aliveCountChanged);
    connect(&m_hostModel, &QAbstractItemModel::dataChanged, this, &Backend::aliveCountChanged);
    connect(&m_filterModel, &omalanscan::HostFilterModel::filterTextChanged, this, &Backend::filterTextChanged);
    connect(&m_filterModel, &omalanscan::HostFilterModel::favoritesOnlyChanged, this, &Backend::favoritesOnlyChanged);

    connect(&m_scanner, &omalanscan::Scanner::hostFound, this,
            [this](const omalanscan::HostRecord &record) { ingestDiscoveredHost(record); },
            Qt::QueuedConnection);
    connect(&m_scanner, &omalanscan::Scanner::hostUpdated, this,
            [this](const omalanscan::HostRecord &record) { ingestDiscoveredHost(record); },
            Qt::QueuedConnection);
    connect(&m_scanner, &omalanscan::Scanner::progressChanged, this,
            [this](int scanned, int total) {
                m_scannedCount = scanned;
                m_totalCount = total;
                emit progressChanged();
            },
            Qt::QueuedConnection);
    connect(&m_scanner, &omalanscan::Scanner::finished, this,
            [this](bool cancelled) {
                if (!cancelled) {
                    m_history.recordScanResults(m_hostModel.records());
                }
                m_scanning = false;
                emit scanningChanged();
                setNotice(cancelled ? QStringLiteral("stopped") : QStringLiteral("complete"));
            },
            Qt::QueuedConnection);

    m_favorites.load();
    m_history.load();
    m_profiles.load();
    seedOfflineFavorites();
    refreshLocalSubnets();
}

Backend::~Backend() {
    m_scanner.stop();
}

double Backend::progress() const {
    if (m_totalCount <= 0) {
        return 0.0;
    }
    return static_cast<double>(m_scannedCount) / static_cast<double>(m_totalCount);
}

int Backend::aliveCount() const {
    int count = 0;
    for (const auto &host : m_hostModel.records()) {
        if (host.online) {
            ++count;
        }
    }
    return count;
}

int Backend::newCount() const {
    int count = 0;
    for (const auto &host : m_hostModel.records()) {
        if (host.online && host.newlyDiscovered) {
            ++count;
        }
    }
    return count;
}

void Backend::setFavoritesOnly(bool enabled) {
    m_filterModel.setFavoritesOnly(enabled);
}

void Backend::toggleFavoritesOnly() {
    setFavoritesOnly(!favoritesOnly());
}

void Backend::setTargetRange(const QString &range) {
    if (m_targetRange == range) {
        return;
    }
    m_targetRange = range;
    emit targetRangeChanged();
}

void Backend::setCustomPorts(const QString &ports) {
    if (m_customPorts == ports) {
        return;
    }
    m_customPorts = ports;
    emit customPortsChanged();
}

QStringList Backend::profileNames() const {
    QStringList names;
    names.reserve(m_profiles.count());
    for (const auto &p : m_profiles.entries()) {
        names.append(p.name);
    }
    return names;
}

bool Backend::saveProfile(const QString &name, const QString &range, const QString &ports) {
    omalanscan::ScanProfile profile;
    profile.name = name.trimmed();
    profile.targetRange = range.trimmed();
    profile.portsSpec = ports.trimmed().isEmpty() ? omalanscan::defaultPortsSpec() : ports.trimmed();

    QString error;
    if (!m_profiles.saveProfile(profile, &error)) {
        setLastError(error);
        return false;
    }

    setLastError({});
    if (!profile.targetRange.isEmpty()) {
        setTargetRange(profile.targetRange);
    }
    setCustomPorts(profile.portsSpec);
    if (m_activeProfile != profile.name) {
        m_activeProfile = profile.name;
        emit activeProfileChanged();
    }
    emit profilesChanged();
    setNotice(QStringLiteral("profileSaved"), profile.name);
    return true;
}

bool Backend::selectProfile(const QString &name) {
    const auto found = m_profiles.findByName(name);
    if (!found.has_value()) {
        return false;
    }
    if (!found->targetRange.isEmpty()) {
        setTargetRange(found->targetRange);
    }
    setCustomPorts(found->portsSpec.isEmpty() ? omalanscan::defaultPortsSpec() : found->portsSpec);
    if (m_activeProfile != found->name) {
        m_activeProfile = found->name;
        emit activeProfileChanged();
    }
    setLastError({});
    setNotice(QStringLiteral("profileLoaded"), found->name);
    return true;
}

bool Backend::deleteProfile(const QString &name) {
    QString error;
    if (!m_profiles.removeProfile(name, &error)) {
        if (!error.isEmpty()) {
            setLastError(error);
        }
        return false;
    }
    if (m_activeProfile.compare(name.trimmed(), Qt::CaseInsensitive) == 0) {
        m_activeProfile.clear();
        emit activeProfileChanged();
    }
    emit profilesChanged();
    setLastError({});
    setNotice(QStringLiteral("profileDeleted"), name.trimmed());
    return true;
}

void Backend::resetDefaultPorts() {
    setCustomPorts(omalanscan::defaultPortsSpec());
}

void Backend::setFilterText(const QString &text) {
    m_filterModel.setFilterText(text);
}

void Backend::setLastError(const QString &error) {
    if (m_lastError == error) {
        return;
    }
    m_lastError = error;
    emit lastErrorChanged();
}

void Backend::setNotice(const QString &kind, const QString &arg) {
    if (m_noticeKind == kind && m_noticeArg == arg) {
        return;
    }
    m_noticeKind = kind;
    m_noticeArg = arg;
    emit noticeChanged();
}

void Backend::seedOfflineFavorites() {
    for (const auto &fav : m_favorites.entries()) {
        omalanscan::HostRecord rec;
        rec.ipValue = fav.ipValue;
        rec.ip = fav.ip;
        rec.hostname = fav.hostname;
        rec.mac = fav.mac;
        rec.vendor = fav.vendor;
        rec.workgroup = fav.workgroup;
        rec.latencyMs = -1;
        rec.online = false;
        rec.favorite = true;
        m_hostModel.upsertHost(rec);
    }
}

void Backend::ingestDiscoveredHost(omalanscan::HostRecord record) {
    record.online = true;
    record.newlyDiscovered = m_history.isNewHost(record.ip, record.mac);
    if (m_favorites.isFavorite(record.ip)) {
        record.favorite = true;
        m_favorites.updateSeen(record);
    }
    m_hostModel.upsertHost(record);
}

void Backend::refreshLocalSubnets() {
    const auto subnets = omalanscan::detectLocalSubnets();
    QStringList cidrs;
    cidrs.reserve(subnets.size());
    for (const auto &subnet : subnets) {
        if (!cidrs.contains(subnet.cidr)) {
            cidrs.append(subnet.cidr);
        }
    }
    if (m_detectedSubnets != cidrs) {
        m_detectedSubnets = cidrs;
        emit detectedSubnetsChanged();
    }
    if (m_targetRange.isEmpty() && !cidrs.isEmpty()) {
        setTargetRange(cidrs.first());
    }
}

void Backend::startScan() {
    if (m_scanning) {
        return;
    }

    const auto parsed = omalanscan::parseTargetRange(m_targetRange);
    if (!parsed.ok) {
        setLastError(parsed.error);
        return;
    }

    const auto parsedPorts = omalanscan::parsePortList(m_customPorts);
    if (!parsedPorts.ok) {
        setLastError(parsedPorts.error);
        return;
    }

    setLastError({});
    setNotice({});
    m_history.beginScan();
    m_hostModel.clear();
    seedOfflineFavorites();
    m_scannedCount = 0;
    m_totalCount = parsed.hosts.size();
    m_scanning = true;
    emit progressChanged();
    emit scanningChanged();

    omalanscan::ScanConfig effectiveConfig = m_scanConfig;
    effectiveConfig.customServicePorts = parsedPorts.ports;
    m_scanner.start(parsed.hosts, effectiveConfig);
}

void Backend::stopScan() {
    if (!m_scanning && !m_scanner.isRunning()) {
        return;
    }
    m_scanner.stop();
    if (m_scanning) {
        m_scanning = false;
        emit scanningChanged();
        setNotice(QStringLiteral("stopped"));
    }
}

void Backend::toggleScan() {
    if (m_scanning) {
        stopScan();
    } else {
        startScan();
    }
}

bool Backend::toggleFavorite(const QString &ip) {
    const auto host = m_hostModel.hostByIp(ip);
    if (!host.has_value()) {
        return false;
    }

    QString error;
    const bool added = m_favorites.toggle(*host, &error);
    if (!error.isEmpty()) {
        setLastError(error);
    } else {
        setLastError({});
    }

    m_hostModel.setFavoriteFlag(ip, added, /*removeIfOffline=*/true);
    emit favoriteCountChanged();
    setNotice(added ? QStringLiteral("favorited") : QStringLiteral("unfavorited"), ip);
    return added;
}

bool Backend::sendWakeOnLan(const QString &mac) {
    QString error;
    if (!omalanscan::sendWakeOnLan(mac, QStringLiteral("255.255.255.255"), 9, &error)) {
        setLastError(error);
        return false;
    }
    setLastError({});
    setNotice(QStringLiteral("wol"), mac);
    return true;
}

void Backend::copyText(const QString &text) {
    if (text.isEmpty()) {
        return;
    }
    if (QClipboard *clipboard = QGuiApplication::clipboard()) {
        clipboard->setText(text);
        setLastError({});
        setNotice(QStringLiteral("copied"), text);
    }
}

bool Backend::openService(const QString &serviceName, const QString &ip, int port) {
    if (ip.isEmpty()) {
        return false;
    }
    const QString svc = serviceName.trimmed().toUpper();

    if (svc == QStringLiteral("HTTP") || svc == QStringLiteral("HTTPS")) {
        const QString scheme = svc.toLower();
        const int defaultPort = (svc == QStringLiteral("HTTPS")) ? 443 : 80;
        const QString url = (port > 0 && port != defaultPort)
            ? QStringLiteral("%1://%2:%3").arg(scheme, ip).arg(port)
            : QStringLiteral("%1://%2").arg(scheme, ip);
        return QDesktopServices::openUrl(QUrl(url));
    }

    if (svc == QStringLiteral("SMB")) {
        return QDesktopServices::openUrl(QUrl(QStringLiteral("smb://%1").arg(ip)));
    }
    if (svc == QStringLiteral("VNC")) {
        return QDesktopServices::openUrl(QUrl(QStringLiteral("vnc://%1").arg(ip)));
    }
    if (svc == QStringLiteral("FTP")) {
        return QDesktopServices::openUrl(QUrl(QStringLiteral("ftp://%1").arg(ip)));
    }
    if (svc == QStringLiteral("IPP")) {
        const int targetPort = port > 0 ? port : 631;
        return QDesktopServices::openUrl(QUrl(QStringLiteral("http://%1:%2").arg(ip).arg(targetPort)));
    }

    if (svc == QStringLiteral("RDP")) {
        const QString rdpUrl = QStringLiteral("rdp://%1").arg(ip);
        if (!QStandardPaths::findExecutable(QStringLiteral("remmina")).isEmpty()) {
            return QProcess::startDetached(QStringLiteral("remmina"), {QStringLiteral("-c"), rdpUrl});
        }
        return QDesktopServices::openUrl(QUrl(rdpUrl));
    }

    if (svc == QStringLiteral("SSH")) {
        if (!QStandardPaths::findExecutable(QStringLiteral("xdg-terminal-exec")).isEmpty()) {
            return QProcess::startDetached(QStringLiteral("xdg-terminal-exec"), {QStringLiteral("ssh"), ip});
        }
        const QString terminal = qEnvironmentVariable("TERMINAL");
        if (!terminal.isEmpty()) {
            return QProcess::startDetached(terminal, {QStringLiteral("-e"), QStringLiteral("ssh"), ip});
        }
        setLastError(QStringLiteral("No terminal launcher found for SSH"));
        return false;
    }

    if (port > 0) {
        const QString scheme = (port == 443 || port == 8443 || port == 8006)
            ? QStringLiteral("https")
            : QStringLiteral("http");
        return QDesktopServices::openUrl(QUrl(QStringLiteral("%1://%2:%3").arg(scheme, ip).arg(port)));
    }

    setLastError(QStringLiteral("Unsupported service: %1").arg(serviceName));
    return false;
}

void Backend::exportCsv() {
    if (m_hostModel.rowCount() == 0) {
        return;
    }
    const QString stamp = QDateTime::currentDateTime().toString(QStringLiteral("yyyyMMdd-HHmm"));
    const QString suggested = QStringLiteral("omalanscan-%1.csv").arg(stamp);
    m_filePicker->saveFile(
        QStringLiteral("Export CSV"),
        suggested,
        QStringLiteral("CSV files"),
        QStringLiteral("*.csv"),
        [this](const QString &path, const QString &error) {
            if (!error.isEmpty()) {
                setLastError(error);
                return;
            }
            if (!path.isEmpty()) {
                exportCsvToFile(path);
            }
        });
}

QString Backend::escapeCsvField(const QString &value) {
    if (!value.contains(',') && !value.contains('"') && !value.contains('\n') && !value.contains('\r')) {
        return value;
    }
    QString escaped = value;
    escaped.replace(QStringLiteral("\""), QStringLiteral("\"\""));
    return QStringLiteral("\"%1\"").arg(escaped);
}

bool Backend::exportCsvToFile(const QString &filePath) {
    if (filePath.trimmed().isEmpty()) {
        setLastError(QStringLiteral("Export path is empty"));
        return false;
    }

    QSaveFile file(filePath);
    file.setDirectWriteFallback(false);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Text)) {
        setLastError(file.errorString());
        return false;
    }

    QByteArray out = "IP,Hostname,MAC,Vendor,Workgroup,LatencyMs,Services\n";
    for (const auto &host : m_hostModel.records()) {
        const QString latency = host.latencyMs >= 0 ? QString::number(host.latencyMs) : QString();
        const QStringList cols = {
            escapeCsvField(host.ip),
            escapeCsvField(host.hostname),
            escapeCsvField(host.mac),
            escapeCsvField(host.vendor),
            escapeCsvField(host.workgroup),
            escapeCsvField(latency),
            escapeCsvField(host.serviceSummary()),
        };
        out.append(cols.join(',').toUtf8());
        out.append('\n');
    }

    if (file.write(out) != out.size() || !file.commit()) {
        setLastError(file.errorString());
        return false;
    }

    setLastError({});
    setNotice(QStringLiteral("exported"), QFileInfo(filePath).fileName());
    return true;
}

void Backend::setSipReflectorHost(const QString &host) {
    if (m_sipReflectorHost == host) {
        return;
    }
    m_sipReflectorHost = host;
    emit sipReflectorHostChanged();
}

void Backend::checkSipAlg(const QString &reflectorHost) {
    if (sipAlgChecking()) {
        return;
    }
    if (!reflectorHost.isEmpty()) {
        setSipReflectorHost(reflectorHost);
    }
    const QString target = m_sipReflectorHost.trimmed();
    m_sipAlgState = QStringLiteral("checking");
    emit sipAlgStateChanged();

    QPointer<Backend> guard(this);
    std::thread([guard, target]() {
        const auto result = omalanscan::checkSipAlg(target, 5060, 2000);
        QString state = QStringLiteral("timeout");
        if (result == omalanscan::SipAlgStatus::Off) {
            state = QStringLiteral("off");
        } else if (result == omalanscan::SipAlgStatus::On) {
            state = QStringLiteral("on");
        }
        if (guard) {
            QMetaObject::invokeMethod(
                guard.data(),
                [guard, state]() {
                    if (!guard) {
                        return;
                    }
                    guard->m_sipAlgState = state;
                    emit guard->sipAlgStateChanged();
                },
                Qt::QueuedConnection);
        }
    }).detach();
}

void Backend::loadFixtureHosts(const QVector<omalanscan::HostRecord> &records) {
    m_hostModel.clear();
    for (const auto &rec : records) {
        m_hostModel.upsertHost(rec);
    }
}

void Backend::loadDemoFixtures() {
    using namespace omalanscan;
    setTargetRange(QStringLiteral("192.0.2.0/24"));

    auto makeHost = [](const char *ipStr, const char *name, const char *mac,
                       const char *vendor, const char *wg, int ms, bool online, bool favorite,
                       bool newlyDiscovered, QVector<ServiceInfo> services) {
        HostRecord r;
        parseIpv4(QString::fromLatin1(ipStr), &r.ipValue);
        r.ip = QString::fromLatin1(ipStr);
        r.hostname = QString::fromLatin1(name);
        r.mac = QString::fromLatin1(mac);
        r.vendor = QString::fromLatin1(vendor);
        r.workgroup = QString::fromLatin1(wg);
        r.latencyMs = ms;
        r.online = online;
        r.favorite = favorite;
        r.newlyDiscovered = newlyDiscovered;
        r.services = std::move(services);
        return r;
    };

    loadFixtureHosts({
        makeHost("192.0.2.1", "gateway.lan", "74:83:C2:01:02:03", "Ubiquiti Inc", "", 1, true, false, false,
                 {{"HTTPS", 443, ""}, {"SSH", 22, ""}}),
        makeHost("192.0.2.10", "pve-node01.lan", "BC:24:11:10:20:30", "Proxmox Server Solutions GmbH", "", 2, true, true, false,
                 {{"HTTP", 80, "Proxmox Virtual Environment"}, {"HTTPS", 443, ""}, {"SSH", 22, ""}}),
        makeHost("192.0.2.25", "nas-vault.lan", "00:11:32:AA:BB:CC", "Synology Incorporated", "OFFICE", 3, true, false, false,
                 {{"HTTP", 80, "DiskStation"}, {"SSH", 22, ""}, {"SMB", 445, ""}}),
        makeHost("192.0.2.42", "win-workstation", "00:1B:21:44:55:66", "Intel Corporate", "OFFICE", 4, true, false, false,
                 {{"RDP", 3389, ""}, {"SMB", 445, ""}}),
        makeHost("192.0.2.50", "backup-nas.lan", "00:11:32:DE:AD:BE", "Synology Incorporated", "OFFICE", -1, false, true, false,
                 {}),
        makeHost("192.0.2.88", "pihole.lan", "B8:27:EB:77:88:99", "Raspberry Pi Foundation", "", 2, true, false, true,
                 {{"HTTP", 80, "Pi-hole Admin"}, {"SSH", 22, ""}}),
    });
    m_scannedCount = 254;
    m_totalCount = 254;
    emit progressChanged();
    setNotice(QStringLiteral("complete"));
}
