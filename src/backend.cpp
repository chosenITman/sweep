#include "backend.h"

#include "jsonstore.h"
#include "portalfilepicker.h"
#include "printer.h"
#include "range.h"
#include "report.h"
#include "sipalg.h"
#include "tailscale.h"
#include "wol.h"

#include <QClipboard>
#include <QCoreApplication>
#include <QDateTime>
#include <QDesktopServices>
#include <QFileInfo>
#include <QGuiApplication>
#include <QJsonDocument>
#include <QMetaObject>
#include <QPointer>
#include <QProcess>
#include <QRegularExpression>
#include <QSaveFile>
#include <QStandardPaths>
#include <QUrl>

#include <thread>

Backend::Backend(sweep::FilePicker *filePicker,
                 const QString &favoritesPath,
                 const QString &historyPath,
                 const QString &profilesPath,
                 const QString &settingsPath,
                 QObject *parent)
    : QObject(parent)
    , m_customPorts(sweep::defaultPortsSpec())
    , m_settingsPath(settingsPath.isEmpty()
                         ? (QStandardPaths::writableLocation(QStandardPaths::AppDataLocation)
                            + QStringLiteral("/settings.json"))
                         : settingsPath)
    , m_filePicker(filePicker ? filePicker : new sweep::PortalFilePicker(this))
    , m_favorites(favoritesPath)
    , m_history(historyPath)
    , m_profiles(profilesPath)
    , m_hostModel(this)
    , m_filterModel(this)
    , m_scanner(this) {
    m_filterModel.setSourceModel(&m_hostModel);

    m_findingsDebounce.setSingleShot(true);
    m_findingsDebounce.setInterval(150);
    connect(&m_findingsDebounce, &QTimer::timeout, this, [this]() {
        refreshCachedFindings();
        emit aliveCountChanged();
    });

    auto onModelMutated = [this]() {
        if (m_scanning) {
            scheduleFindingsRefresh();
        } else {
            refreshCachedFindings();
        }
        emit aliveCountChanged();
    };
    connect(&m_hostModel, &sweep::HostModel::countChanged, this, onModelMutated);
    connect(&m_hostModel, &QAbstractItemModel::dataChanged, this, onModelMutated);
    connect(&m_filterModel, &sweep::HostFilterModel::filterTextChanged, this, &Backend::filterTextChanged);
    connect(&m_filterModel, &sweep::HostFilterModel::favoritesOnlyChanged, this, &Backend::favoritesOnlyChanged);

    connect(&m_scanner, &sweep::Scanner::hostFound, this,
            [this](const sweep::HostRecord &record, quint64 generation) {
                if (generation != m_scanGeneration) {
                    return;
                }
                ingestDiscoveredHost(record);
            },
            Qt::QueuedConnection);
    connect(&m_scanner, &sweep::Scanner::hostUpdated, this,
            [this](const sweep::HostRecord &record, quint64 generation) {
                if (generation != m_scanGeneration) {
                    return;
                }
                ingestDiscoveredHost(record);
            },
            Qt::QueuedConnection);
    connect(&m_scanner, &sweep::Scanner::progressChanged, this,
            [this](int scanned, int total, quint64 generation) {
                if (generation != m_scanGeneration) {
                    return;
                }
                m_scannedCount = scanned;
                m_totalCount = total;
                emit progressChanged();
            },
            Qt::QueuedConnection);
    connect(&m_scanner, &sweep::Scanner::finished, this,
            [this](bool cancelled, quint64 generation) {
                if (m_pendingStart && generation != m_pendingGeneration) {
                    m_pendingStart = false;
                    const QVector<quint32> targets = std::move(m_pendingTargets);
                    const sweep::ScanConfig cfg = std::move(m_pendingConfig);
                    const quint64 gen = m_pendingGeneration;
                    m_pendingTargets.clear();
                    if (m_scanning && gen == m_scanGeneration) {
                        m_scanner.start(targets, cfg, gen);
                    }
                    return;
                }
                if (generation != m_scanGeneration) {
                    return;
                }
                if (!cancelled) {
                    if (m_freshScan) {
                        m_lastDrift = {};
                    } else {
                        m_lastDrift = sweep::computeAuditDrift(
                            m_history.baselineEntries(),
                            m_hostModel.records(),
                            m_lastTargetIps);
                        m_history.recordScanResults(m_hostModel.records(), nullptr, m_activeNetworkKey);
                        emit baselineChanged();
                    }
                }
                m_findingsDebounce.stop();
                m_scanning = false;
                refreshCachedFindings();
                emit scanningChanged();
                emit aliveCountChanged();
                setNotice(cancelled ? QStringLiteral("stopped") : QStringLiteral("complete"));
            },
            Qt::QueuedConnection);

    m_favorites.load();
    m_history.load();
    m_profiles.load();
    loadLocalSettings();
    seedOfflineFavorites();
    refreshLocalSubnets();
}

Backend::~Backend() {
    m_findingsDebounce.stop();
    m_sipCancel.store(true);
    if (m_sipThread.joinable()) {
        m_sipThread.join();
    }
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

int Backend::duplicateCount() const {
    int count = 0;
    for (const auto &host : m_hostModel.records()) {
        if (host.hasDuplicateIp) {
            ++count;
        }
    }
    return count;
}

int Backend::loopbackHostCount() const {
    int count = 0;
    for (const auto &host : m_hostModel.records()) {
        if (!host.loopbacks.isEmpty()) {
            ++count;
        }
    }
    return count;
}

void Backend::scheduleFindingsRefresh() {
    if (!m_findingsDebounce.isActive()) {
        m_findingsDebounce.start();
    }
}

void Backend::refreshCachedFindings() {
    const auto wave2 = m_demoMode ? m_demoWave2 : m_scanner.lastWave2Audit();
    m_cachedFindings = sweep::evaluateAuditFindings(m_hostModel.records(), m_lastDrift, wave2, m_sipAlgState);
    QVariantList out;
    out.reserve(m_cachedFindings.size());
    for (const sweep::AuditFinding &f : m_cachedFindings) {
        QVariantMap item;
        item.insert(QStringLiteral("severity"), f.severity);
        item.insert(QStringLiteral("category"), f.category);
        item.insert(QStringLiteral("hostIp"), f.hostIp);
        item.insert(QStringLiteral("title"), f.title);
        item.insert(QStringLiteral("detail"), f.detail);
        out.append(item);
    }
    m_cachedFindingsVariant = std::move(out);
}

int Backend::auditFindingCount() const {
    return m_cachedFindings.size();
}

QVariantList Backend::auditFindings() const {
    return m_cachedFindingsVariant;
}

void Backend::setDetectDuplicateIps(bool enabled) {
    if (m_scanConfig.detectDuplicateIps == enabled) {
        return;
    }
    m_scanConfig.detectDuplicateIps = enabled;
    emit moduleConfigChanged();
}

void Backend::setActiveArpProbe(bool enabled) {
    if (m_scanConfig.activeArpProbe == enabled) {
        return;
    }
    m_scanConfig.activeArpProbe = enabled;
    emit moduleConfigChanged();
}

void Backend::setIcmpBroadcastProbe(bool enabled) {
    if (m_scanConfig.icmpBroadcastProbe == enabled) {
        return;
    }
    m_scanConfig.icmpBroadcastProbe = enabled;
    emit moduleConfigChanged();
}

void Backend::setDetectLoopbacks(bool enabled) {
    if (m_scanConfig.detectLoopbacks == enabled) {
        return;
    }
    m_scanConfig.detectLoopbacks = enabled;
    emit moduleConfigChanged();
}

void Backend::setLoopbackSshFallback(bool enabled) {
    if (m_scanConfig.loopbackSshFallback == enabled) {
        return;
    }
    m_scanConfig.loopbackSshFallback = enabled;
    emit moduleConfigChanged();
}

void Backend::setCollectSnmpInventory(bool enabled) {
    if (m_scanConfig.collectSnmpInventory == enabled) {
        return;
    }
    m_scanConfig.collectSnmpInventory = enabled;
    emit moduleConfigChanged();
}

void Backend::setAuditWave1(bool enabled) {
    if (m_scanConfig.auditWave1 == enabled) {
        return;
    }
    m_scanConfig.auditWave1 = enabled;
    emit moduleConfigChanged();
}

void Backend::setAuditWave2(bool enabled) {
    if (m_scanConfig.auditWave2 == enabled) {
        return;
    }
    m_scanConfig.auditWave2 = enabled;
    emit moduleConfigChanged();
}

void Backend::setFreshScan(bool enabled) {
    if (m_freshScan == enabled) {
        return;
    }
    m_freshScan = enabled;
    emit moduleConfigChanged();
}

QString Backend::resolveNetworkKeyForTarget() const {
    return sweep::resolveCurrentNetworkKey(m_targetRange, m_scanConfig.arpTablePath);
}

int Backend::currentBaselineCount() const {
    return m_history.countForNetwork(resolveNetworkKeyForTarget());
}

void Backend::resetCurrentBaseline() {
    QString err;
    if (!m_history.clearNetwork(resolveNetworkKeyForTarget(), &err)) {
        setLastError(err);
        return;
    }
    m_lastDrift = {};
    setLastError({});
    refreshCachedFindings();
    emit baselineChanged();
    emit aliveCountChanged();
    setNotice(QStringLiteral("baselineReset"));
}

void Backend::setSshUsername(const QString &user) {
    const QString trimmed = user.trimmed();
    if (m_scanConfig.sshUsername == trimmed) {
        return;
    }
    m_scanConfig.sshUsername = trimmed;
    emit moduleConfigChanged();
}

QString Backend::snmpVersion() const {
    if (m_scanConfig.snmp.version == sweep::SnmpVersion::V2c) {
        return QStringLiteral("2c");
    }
    if (m_scanConfig.snmp.version == sweep::SnmpVersion::V3) {
        return QStringLiteral("3");
    }
    return QStringLiteral("none");
}

void Backend::setSnmpVersion(const QString &version) {
    const QString v = version.trimmed().toLower();
    sweep::SnmpVersion target = sweep::SnmpVersion::None;
    if (v == QLatin1String("2c") || v == QLatin1String("2")) {
        target = sweep::SnmpVersion::V2c;
    } else if (v == QLatin1String("3")) {
        target = sweep::SnmpVersion::V3;
    }
    if (m_scanConfig.snmp.version == target) {
        return;
    }
    m_scanConfig.snmp.version = target;
    emit moduleConfigChanged();
}

void Backend::setSnmpCommunity(const QString &community) {
    if (m_scanConfig.snmp.community == community) {
        return;
    }
    m_scanConfig.snmp.community = community;
    emit moduleConfigChanged();
}

void Backend::setSnmpUsername(const QString &username) {
    if (m_scanConfig.snmp.username == username) {
        return;
    }
    m_scanConfig.snmp.username = username;
    emit moduleConfigChanged();
}

void Backend::setSnmpAuthProtocol(const QString &protocol) {
    if (m_scanConfig.snmp.authProtocol == protocol) {
        return;
    }
    m_scanConfig.snmp.authProtocol = protocol;
    emit moduleConfigChanged();
}

void Backend::setSnmpAuthPassphrase(const QString &passphrase) {
    if (m_scanConfig.snmp.authPassphrase == passphrase) {
        return;
    }
    m_scanConfig.snmp.authPassphrase = passphrase;
    emit moduleConfigChanged();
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
    emit baselineChanged();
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
    sweep::ScanProfile profile;
    profile.name = name.trimmed();
    profile.targetRange = range.trimmed();
    profile.portsSpec = ports.trimmed().isEmpty() ? sweep::defaultPortsSpec() : ports.trimmed();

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
    setCustomPorts(found->portsSpec.isEmpty() ? sweep::defaultPortsSpec() : found->portsSpec);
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
    setCustomPorts(sweep::defaultPortsSpec());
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
        sweep::HostRecord rec;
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

void Backend::ingestDiscoveredHost(sweep::HostRecord record) {
    record.online = true;
    if (record.hostname.isEmpty() && m_tailscaleHostnames.contains(record.ip)) {
        record.hostname = m_tailscaleHostnames.value(record.ip);
    }
    record.newlyDiscovered = m_history.isNewHost(record.ip, record.mac);
    if (m_favorites.isFavorite(record.ip)) {
        record.favorite = true;
        m_favorites.updateSeen(record);
    }
    m_hostModel.upsertHost(record);
}

void Backend::refreshLocalSubnets() {
    const auto subnets = sweep::detectLocalSubnets();
    QStringList cidrs;
    cidrs.reserve(subnets.size() + 1);
    for (const auto &subnet : subnets) {
        if (!cidrs.contains(subnet.cidr)) {
            cidrs.append(subnet.cidr);
        }
    }
    // Always default to a physical LAN subnet (never auto-select Tailscale on client networks).
    if (m_targetRange.isEmpty() && !cidrs.isEmpty()) {
        setTargetRange(cidrs.first());
    }
    // Append Tailscale at the end of the picker only as an explicit opt-in option.
    if (sweep::isTailscaleSocketAvailable() && !cidrs.contains(QStringLiteral("Tailscale"))) {
        cidrs.append(QStringLiteral("Tailscale"));
    }
    if (m_detectedSubnets != cidrs) {
        m_detectedSubnets = cidrs;
        emit detectedSubnetsChanged();
    }
}

void Backend::startScan() {
    if (m_scanning) {
        return;
    }

    const auto parsed = sweep::parseTargetRange(m_targetRange);
    if (!parsed.ok) {
        setLastError(parsed.error);
        return;
    }

    const auto parsedPorts = sweep::parsePortList(m_customPorts);
    if (!parsedPorts.ok) {
        setLastError(parsedPorts.error);
        return;
    }

    setLastError({});
    setNotice({});
    m_demoMode = false;
    m_demoWave2 = {};
    m_demoIpv6.clear();
    m_lastDrift = {};
    m_lastScanUsedTailscale = parsed.usedTailscale;
    m_tailscaleHostnames = parsed.tailscaleHostnames;
    m_activeNetworkKey = resolveNetworkKeyForTarget();
    m_lastTargetIps.clear();
    m_lastTargetIps.reserve(parsed.hosts.size());
    for (const quint32 ipVal : parsed.hosts) {
        m_lastTargetIps.insert(sweep::ipv4ToString(ipVal));
    }
    const quint64 generation = ++m_scanGeneration;
    m_history.beginScan(m_activeNetworkKey, m_freshScan);
    m_hostModel.clear();
    seedOfflineFavorites();
    refreshCachedFindings();
    m_scannedCount = 0;
    m_totalCount = parsed.hosts.size();
    m_scanning = true;
    emit progressChanged();
    emit scanningChanged();
    emit aliveCountChanged();

    sweep::ScanConfig effectiveConfig = m_scanConfig;
    effectiveConfig.customServicePorts = parsedPorts.ports;
    if (m_scanner.isRunning()) {
        // Queue launch until the cancelling coordinator finishes so the GUI thread never blocks on join().
        m_pendingStart = true;
        m_pendingTargets = parsed.hosts;
        m_pendingConfig = effectiveConfig;
        m_pendingGeneration = generation;
        m_scanner.requestStop();
        return;
    }
    m_pendingStart = false;
    m_pendingTargets.clear();
    m_scanner.start(parsed.hosts, effectiveConfig, generation);
}

void Backend::stopScan() {
    if (!m_scanning && !m_scanner.isRunning() && !m_pendingStart) {
        return;
    }
    m_pendingStart = false;
    m_pendingTargets.clear();
    ++m_scanGeneration;
    m_findingsDebounce.stop();
    m_scanner.requestStop();
    if (m_scanning) {
        m_scanning = false;
        refreshCachedFindings();
        emit scanningChanged();
        emit aliveCountChanged();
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
    if (!sweep::sendWakeOnLan(mac, QStringLiteral("255.255.255.255"), 9, &error)) {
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
    quint32 ipVal = 0;
    if (!sweep::parseIpv4(ip, &ipVal) || port < 0 || port > 65535) {
        setLastError(QStringLiteral("Invalid host address or port"));
        return false;
    }
    const QString safeIp = sweep::ipv4ToString(ipVal);
    const QString svc = serviceName.trimmed().toUpper();

    if (svc == QStringLiteral("HTTP") || svc == QStringLiteral("HTTPS")) {
        const QString scheme = svc.toLower();
        const int defaultPort = (svc == QStringLiteral("HTTPS")) ? 443 : 80;
        const QString url = (port > 0 && port != defaultPort)
            ? QStringLiteral("%1://%2:%3").arg(scheme, safeIp).arg(port)
            : QStringLiteral("%1://%2").arg(scheme, safeIp);
        return QDesktopServices::openUrl(QUrl(url));
    }

    if (svc == QStringLiteral("SMB")) {
        return QDesktopServices::openUrl(QUrl(QStringLiteral("smb://%1").arg(safeIp)));
    }
    if (svc == QStringLiteral("VNC")) {
        return QDesktopServices::openUrl(QUrl(QStringLiteral("vnc://%1").arg(safeIp)));
    }
    if (svc == QStringLiteral("FTP")) {
        return QDesktopServices::openUrl(QUrl(QStringLiteral("ftp://%1").arg(safeIp)));
    }
    if (svc == QStringLiteral("IPP")) {
        const int targetPort = port > 0 ? port : 631;
        return QDesktopServices::openUrl(QUrl(QStringLiteral("http://%1:%2").arg(safeIp).arg(targetPort)));
    }

    if (svc == QStringLiteral("RDP")) {
        const QString rdpUrl = QStringLiteral("rdp://%1").arg(safeIp);
        if (!QStandardPaths::findExecutable(QStringLiteral("remmina")).isEmpty()) {
            return QProcess::startDetached(QStringLiteral("remmina"), {QStringLiteral("-c"), rdpUrl});
        }
        return QDesktopServices::openUrl(QUrl(rdpUrl));
    }

    if (svc == QStringLiteral("SSH")) {
        if (!QStandardPaths::findExecutable(QStringLiteral("xdg-terminal-exec")).isEmpty()) {
            return QProcess::startDetached(QStringLiteral("xdg-terminal-exec"),
                                           {QStringLiteral("ssh"), QStringLiteral("--"), safeIp});
        }
        const QString terminal = qEnvironmentVariable("TERMINAL").trimmed();
        if (!terminal.isEmpty()) {
            return QProcess::startDetached(terminal,
                                           {QStringLiteral("-e"), QStringLiteral("ssh"), QStringLiteral("--"), safeIp});
        }
        struct TerminalCandidate {
            const char *binary;
            const char *execFlag;
        };
        static constexpr TerminalCandidate kFallbacks[] = {
            {"x-terminal-emulator", "-e"},
            {"ptyxis", "--"},
            {"kgx", "-e"},
            {"gnome-terminal", "--"},
            {"konsole", "-e"},
            {"xfce4-terminal", "-x"},
            {"mate-terminal", "-x"},
            {"alacritty", "-e"},
            {"kitty", "-e"},
            {"ghostty", "-e"},
            {"foot", "-e"},
            {"xterm", "-e"},
        };
        for (const TerminalCandidate &cand : kFallbacks) {
            const QString bin = QString::fromLatin1(cand.binary);
            if (!QStandardPaths::findExecutable(bin).isEmpty()) {
                return QProcess::startDetached(bin,
                                               {QString::fromLatin1(cand.execFlag),
                                                QStringLiteral("ssh"),
                                                QStringLiteral("--"),
                                                safeIp});
            }
        }
        setLastError(QStringLiteral("No terminal launcher found for SSH"));
        return false;
    }

    if (port > 0) {
        const QString scheme = (port == 443 || port == 8443 || port == 8006)
            ? QStringLiteral("https")
            : QStringLiteral("http");
        return QDesktopServices::openUrl(QUrl(QStringLiteral("%1://%2:%3").arg(scheme, safeIp).arg(port)));
    }

    setLastError(QStringLiteral("Unsupported service: %1").arg(serviceName));
    return false;
}

void Backend::exportCsv(const QString &level) {
    if (m_hostModel.rowCount() == 0) {
        return;
    }
    const QString cleanLevel = level.trimmed().isEmpty() ? QStringLiteral("full") : level.trimmed().toLower();
    const QString stamp = QDateTime::currentDateTime().toString(QStringLiteral("yyyyMMdd-HHmm"));
    const QString suggested = QStringLiteral("sweep-%1-%2.csv").arg(cleanLevel, stamp);
    QPointer<Backend> self(this);
    m_filePicker->saveFile(
        QStringLiteral("Export CSV"),
        suggested,
        QStringLiteral("CSV files"),
        QStringLiteral("*.csv"),
        [self, cleanLevel](const QString &path, const QString &error) {
            if (!self) {
                return;
            }
            if (!error.isEmpty()) {
                self->setLastError(error);
                return;
            }
            if (!path.isEmpty()) {
                self->exportCsvToFile(path, cleanLevel);
            }
        });
}

bool Backend::writeAtomicTextFile(const QString &filePath, const QByteArray &bytes) {
    if (filePath.trimmed().isEmpty()) {
        setLastError(QStringLiteral("Export path is empty"));
        return false;
    }
    QString err;
    if (!sweep::saveBytesAtomically(filePath, bytes, &err, QIODevice::WriteOnly | QIODevice::Text)) {
        setLastError(err);
        return false;
    }
    setLastError({});
    setNotice(QStringLiteral("exported"), QFileInfo(filePath).fileName());
    return true;
}

bool Backend::exportCsvToFile(const QString &filePath, const QString &level) {
    return writeAtomicTextFile(filePath, sweep::buildComprehensiveCsv(m_hostModel.records(), sweep::parseExportLevel(level)));
}

void Backend::exportJson(const QString &level) {
    if (m_hostModel.rowCount() == 0) {
        return;
    }
    const QString cleanLevel = level.trimmed().isEmpty() ? QStringLiteral("full") : level.trimmed().toLower();
    const QString stamp = QDateTime::currentDateTime().toString(QStringLiteral("yyyyMMdd-HHmm"));
    const QString suggested = QStringLiteral("sweep-%1-%2.json").arg(cleanLevel, stamp);
    QPointer<Backend> self(this);
    m_filePicker->saveFile(
        QStringLiteral("Export JSON"),
        suggested,
        QStringLiteral("JSON files"),
        QStringLiteral("*.json"),
        [self, cleanLevel](const QString &path, const QString &error) {
            if (!self) {
                return;
            }
            if (!error.isEmpty()) {
                self->setLastError(error);
                return;
            }
            if (!path.isEmpty()) {
                self->exportJsonToFile(path, cleanLevel);
            }
        });
}

sweep::ReportContext Backend::buildReportContext() const {
    sweep::ReportContext ctx;
    const QString ver = QCoreApplication::applicationVersion();
    ctx.appVersion = ver.isEmpty() ? QStringLiteral("1.2.0") : ver;
    ctx.range = m_targetRange;
    ctx.totalTargets = m_totalCount;
    ctx.activeArpAvailable = m_scanner.lastActiveArpAvailable();
    ctx.sipReflectorHost = m_sipReflectorHost;
    ctx.sipAlgStatus = m_sipAlgState;
    ctx.lanContext = sweep::collectLanContext(
        m_scanConfig.arpTablePath,
        QStringLiteral("/proc/net/route"),
        QStringLiteral("/etc/resolv.conf"),
        m_lastScanUsedTailscale);
    ctx.branding = m_branding;
    ctx.drift = m_lastDrift;
    ctx.ipv6Neighbors = m_demoMode ? m_demoIpv6 : m_scanner.lastIpv6Neighbors();
    ctx.wave2 = m_demoMode ? m_demoWave2 : m_scanner.lastWave2Audit();

    ctx.provenance.scanStartedAt = m_scanner.lastScanStartedAt();
    ctx.provenance.scanCompletedAt = m_scanner.lastScanCompletedAt();
    ctx.provenance.scanDurationMs = m_scanner.lastScanDurationMs();
    ctx.provenance.wave1Enabled = m_demoMode ? true : m_scanConfig.auditWave1;
    ctx.provenance.wave2Enabled = m_demoMode ? true : m_scanConfig.auditWave2;
    ctx.provenance.duplicateIpEnabled = m_scanConfig.detectDuplicateIps;
    ctx.provenance.loopbackEnabled = m_scanConfig.detectLoopbacks;
    ctx.provenance.snmpEnabled = m_scanConfig.snmp.isConfigured();
    ctx.provenance.snmpVersionLabel = sweep::formatSnmpVersionLabel(m_scanConfig.snmp.version);
    ctx.provenance.portsSpec = m_customPorts;
    return ctx;
}

bool Backend::exportJsonToFile(const QString &filePath, const QString &level) {
    const QJsonObject root = sweep::buildUnifiedReportJson(
        buildReportContext(), m_hostModel.records(), sweep::parseExportLevel(level));
    return writeAtomicTextFile(filePath, QJsonDocument(root).toJson(QJsonDocument::Indented));
}

void Backend::exportPdf() {
    if (m_hostModel.rowCount() == 0) {
        return;
    }
    const QString stamp = QDateTime::currentDateTime().toString(QStringLiteral("yyyyMMdd-HHmm"));
    const QString suggested = QStringLiteral("sweep-audit-%1.pdf").arg(stamp);
    QPointer<Backend> self(this);
    m_filePicker->saveFile(
        QStringLiteral("Export Audit PDF"),
        suggested,
        QStringLiteral("PDF documents"),
        QStringLiteral("*.pdf"),
        [self](const QString &path, const QString &error) {
            if (!self) {
                return;
            }
            if (!error.isEmpty()) {
                self->setLastError(error);
                return;
            }
            if (!path.isEmpty()) {
                self->exportPdfToFile(path);
            }
        });
}

bool Backend::exportPdfToFile(const QString &filePath) {
    const sweep::ReportContext ctx = buildReportContext();
    const QString html = sweep::buildAuditReportHtml(ctx, m_hostModel.records());
    QString err;
    if (!sweep::exportAuditPdfToFile(html, filePath, &err)) {
        setLastError(err);
        return false;
    }
    setLastError({});
    setNotice(QStringLiteral("exported"), QFileInfo(filePath).fileName());
    return true;
}

void Backend::refreshPrinters() {
    if (m_demoMode) {
        m_availablePrinters = {QStringLiteral("Office-LaserJet-Demo")};
        m_defaultPrinter = QStringLiteral("Office-LaserJet-Demo");
        emit printersChanged();
        return;
    }
    m_availablePrinters = sweep::availablePrinters();
    m_defaultPrinter = sweep::defaultPrinterName();
    emit printersChanged();
}

bool Backend::printAuditReport(const QString &printerName) {
    if (m_hostModel.rowCount() == 0) {
        setLastError(QStringLiteral("No scan results to print"));
        return false;
    }
    const sweep::ReportContext ctx = buildReportContext();
    const QString html = sweep::buildAuditReportHtml(ctx, m_hostModel.records());
    QString err;
    if (!sweep::printAuditToPrinter(html, printerName, &err)) {
        setLastError(err);
        return false;
    }
    setLastError({});
    const QString target = printerName.trimmed().isEmpty()
        ? (m_defaultPrinter.isEmpty() ? QStringLiteral("printer") : m_defaultPrinter)
        : printerName.trimmed();
    setNotice(QStringLiteral("printed"), target);
    return true;
}

void Backend::loadLocalSettings() {
    QJsonObject obj;
    if (!sweep::loadJsonObjectFile(m_settingsPath, &obj)) {
        return;
    }
    const QString savedReflector = obj.value(QStringLiteral("sipReflectorHost")).toString().trimmed();
    if (!savedReflector.isEmpty()) {
        m_sipReflectorHost = savedReflector;
    }
    m_branding.companyName = obj.value(QStringLiteral("brandCompany")).toString().trimmed();
    m_branding.preparedBy = obj.value(QStringLiteral("brandPreparedBy")).toString().trimmed();
    m_branding.contactInfo = obj.value(QStringLiteral("brandContact")).toString().trimmed();
    m_branding.footerNote = obj.value(QStringLiteral("brandFooter")).toString().trimmed();
}

void Backend::saveLocalSettings() const {
    if (m_settingsPath.isEmpty()) {
        return;
    }
    QJsonObject obj;
    obj.insert(QStringLiteral("sipReflectorHost"), m_sipReflectorHost.trimmed());
    obj.insert(QStringLiteral("brandCompany"), m_branding.companyName.trimmed());
    obj.insert(QStringLiteral("brandPreparedBy"), m_branding.preparedBy.trimmed());
    obj.insert(QStringLiteral("brandContact"), m_branding.contactInfo.trimmed());
    obj.insert(QStringLiteral("brandFooter"), m_branding.footerNote.trimmed());
    sweep::saveJsonObjectFile(m_settingsPath, obj);
}

void Backend::setBrandCompany(const QString &value) {
    if (m_branding.companyName == value) {
        return;
    }
    m_branding.companyName = value;
    emit brandingChanged();
    saveLocalSettings();
}

void Backend::setBrandPreparedBy(const QString &value) {
    if (m_branding.preparedBy == value) {
        return;
    }
    m_branding.preparedBy = value;
    emit brandingChanged();
    saveLocalSettings();
}

void Backend::setBrandContact(const QString &value) {
    if (m_branding.contactInfo == value) {
        return;
    }
    m_branding.contactInfo = value;
    emit brandingChanged();
    saveLocalSettings();
}

void Backend::setBrandClient(const QString &value) {
    if (m_branding.clientName == value) {
        return;
    }
    m_branding.clientName = value;
    emit brandingChanged();
    // Intentionally session-only so one client's name never carries over to another client's audit.
}

void Backend::setBrandFooter(const QString &value) {
    if (m_branding.footerNote == value) {
        return;
    }
    m_branding.footerNote = value;
    emit brandingChanged();
    saveLocalSettings();
}

void Backend::clearBranding() {
    m_branding = {};
    emit brandingChanged();
    saveLocalSettings();
}

void Backend::setSipReflectorHost(const QString &host) {
    if (m_sipReflectorHost == host) {
        return;
    }
    m_sipReflectorHost = host;
    emit sipReflectorHostChanged();
    saveLocalSettings();
}

void Backend::checkSipAlg(const QString &reflectorHost) {
    if (sipAlgChecking()) {
        return;
    }
    if (!reflectorHost.isEmpty()) {
        setSipReflectorHost(reflectorHost);
    }
    if (m_sipThread.joinable()) {
        m_sipThread.join();
    }
    const QString target = m_sipReflectorHost.trimmed();
    m_sipCancel.store(false);
    m_sipAlgState = QStringLiteral("checking");
    emit sipAlgStateChanged();

    m_sipThread = std::thread([this, target]() {
        const auto result = sweep::checkSipAlg(target, 5060, 2000, &m_sipCancel);
        if (m_sipCancel.load()) {
            return;
        }
        QString state = QStringLiteral("timeout");
        if (result == sweep::SipAlgStatus::Off) {
            state = QStringLiteral("off");
        } else if (result == sweep::SipAlgStatus::On) {
            state = QStringLiteral("on");
        }
        QMetaObject::invokeMethod(
            this,
            [this, state]() {
                if (m_sipCancel.load()) {
                    return;
                }
                m_sipAlgState = state;
                refreshCachedFindings();
                emit sipAlgStateChanged();
                emit aliveCountChanged();
            },
            Qt::QueuedConnection);
    });
}

void Backend::loadFixtureHosts(const QVector<sweep::HostRecord> &records) {
    m_hostModel.clear();
    for (const auto &rec : records) {
        m_hostModel.upsertHost(rec);
    }
    refreshCachedFindings();
    emit aliveCountChanged();
}

void Backend::loadDemoFixtures() {
    using namespace sweep;
    m_demoMode = true;
    m_detectedSubnets = {QStringLiteral("192.0.2.0/24")};
    emit detectedSubnetsChanged();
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

    HostRecord gw = makeHost("192.0.2.1", "gateway.lan", "74:83:C2:01:02:03", "Ubiquiti Inc", "", 1, true, false, false,
                             {{"HTTPS", 443, ""}, {"SSH", 22, ""}});
    gw.loopbacks = {
        LoopbackInterface {24, QStringLiteral("Loopback0"), QStringLiteral("up"),
                           {LoopbackAddress {QStringLiteral("10.255.0.1"), QStringLiteral("255.255.255.255")}},
                           QStringLiteral("snmp")},
    };
    gw.systemInfo.sysDescr = QStringLiteral("UniFi Dream Machine Pro 4.1.13");
    gw.systemInfo.sysName = QStringLiteral("gateway.lan");
    gw.systemInfo.sysLocation = QStringLiteral("Main Rack U1");
    gw.systemInfo.uptimeTicks = 123456700;
    gw.systemInfo.uptimeFormatted = formatTimeticks(gw.systemInfo.uptimeTicks);
    gw.systemInfo.model = QStringLiteral("UDM-Pro");
    gw.systemInfo.serialNumber = QStringLiteral("DEMO-0001");
    gw.interfaces = {
        NetworkInterfaceSummary {1, QStringLiteral("eth0"), 6, QStringLiteral("up"), 1000, QStringLiteral("74:83:C2:01:02:03")},
        NetworkInterfaceSummary {2, QStringLiteral("sfp+1"), 6, QStringLiteral("up"), 10000, QStringLiteral("74:83:C2:01:02:04")},
    };
    gw.lldpNeighbors = {
        LldpNeighbor {QStringLiteral("sfp+1"), QStringLiteral("core-sw01.lan"), QStringLiteral("Gi0/24"),
                      QStringLiteral("Uplink to Core"), QStringLiteral("74:83:C2:AA:BB:01"), QStringLiteral("USW-Pro-24")},
    };
    gw.tlsCerts = {
        TlsCertInfo {443, QStringLiteral("gateway.lan"), {QStringLiteral("gateway.lan")},
                     QStringLiteral("HomeLab CA"), QStringLiteral("2026-01-01T00:00:00Z"),
                     QStringLiteral("2027-01-01T00:00:00Z"), 180, false, false, false,
                     QStringLiteral("TLSv1.3"), false},
    };
    gw.ipv6Addresses = {QStringLiteral("fe80::7683:c2ff:fe01:203")};

    HostRecord pve = makeHost("192.0.2.10", "pve-node01.lan", "BC:24:11:10:20:30", "Proxmox Server Solutions GmbH", "", 2, true, true, false,
                              {{"HTTP", 80, "Proxmox Virtual Environment"}, {"HTTPS", 443, ""}, {"SSH", 22, "SSH-2.0-OpenSSH_9.9p1 Debian"}});
    pve.loopbacks = {
        LoopbackInterface {1, QStringLiteral("lo"), QStringLiteral("up"),
                           {LoopbackAddress {QStringLiteral("127.0.0.1"), QStringLiteral("255.0.0.0")}},
                           QStringLiteral("snmp")},
    };
    pve.systemInfo.sysDescr = QStringLiteral("Linux pve-node01 6.12.118-pve x86_64");
    pve.systemInfo.uptimeTicks = 246912000;
    pve.systemInfo.uptimeFormatted = formatTimeticks(pve.systemInfo.uptimeTicks);
    pve.tlsCerts = {
        TlsCertInfo {443, QStringLiteral("pve-node01.lan"), {QStringLiteral("pve-node01.lan")},
                     QStringLiteral("pve-node01.lan"), QStringLiteral("2025-12-01T00:00:00Z"),
                     QStringLiteral("2026-12-25T00:00:00Z"), 12, false, true, true,
                     QStringLiteral("TLSv1.3"), false},
    };
    pve.switchPortSummary = QStringLiteral("core-sw01.lan Gi0/2 (VLAN 10)");

    HostRecord ws = makeHost("192.0.2.42", "win-workstation", "00:1B:21:44:55:66", "Intel Corporate", "OFFICE", 4, true, false, false,
                             {{"RDP", 3389, ""}, {"SMB", 445, "SMB 3.1.1 (signing optional)"}});
    ws.smbInfo = SmbAuditInfo {QStringLiteral("SMB 3.1.1"), true, false};
    ws.switchPortSummary = QStringLiteral("core-sw01.lan Gi0/12 (VLAN 20)");
    ws.hasDuplicateIp = true;
    ws.duplicateMethod = QStringLiteral("active-arp");
    ws.duplicateTimestamp = QStringLiteral("2026-01-15T12:00:00Z");
    ws.duplicateMacs = {
        MacVendorEntry {QStringLiteral("00:1B:21:44:55:66"), QStringLiteral("Intel Corporate"), QStringLiteral("active-arp")},
        MacVendorEntry {QStringLiteral("B8:27:EB:99:AA:BB"), QStringLiteral("Raspberry Pi Foundation"), QStringLiteral("active-arp")},
    };

    m_demoWave2 = Wave2InfrastructureAudit {};
    m_demoWave2.health.gatewayIp = QStringLiteral("192.0.2.1");
    m_demoWave2.health.gatewayReachable = true;
    m_demoWave2.health.gatewayLatencyMs = 1;
    m_demoWave2.health.dnsResolvers = {DnsResolverHealth {QStringLiteral("192.0.2.88"), true, 2}};
    m_demoWave2.health.dhcpProbeAvailable = true;
    m_demoWave2.health.dhcpServers = {
        DhcpServerOffer {QStringLiteral("192.0.2.1"),
                         QStringLiteral("192.0.2.150"), QStringLiteral("255.255.255.0"),
                         QStringLiteral("192.0.2.1"), {QStringLiteral("192.0.2.88")}, 86400},
    };
    m_demoWave2.vlans = {
        SwitchVlanInfo {QStringLiteral("192.0.2.1"), QStringLiteral("core-sw01.lan"), 10, QStringLiteral("Servers")},
        SwitchVlanInfo {QStringLiteral("192.0.2.1"), QStringLiteral("core-sw01.lan"), 20, QStringLiteral("Workstations")},
    };
    m_demoWave2.routes = {
        SnmpRouteEntry {QStringLiteral("192.0.2.1"), QStringLiteral("gateway.lan"),
                        QStringLiteral("0.0.0.0"), QStringLiteral("0.0.0.0"), QStringLiteral("203.0.113.1"), 0},
    };
    m_demoIpv6 = {Ipv6Neighbor {QStringLiteral("fe80::7683:c2ff:fe01:203"), QStringLiteral("74:83:C2:01:02:03"), QStringLiteral("eth0")}};

    loadFixtureHosts({
        gw,
        pve,
        makeHost("192.0.2.25", "nas-vault.lan", "00:11:32:AA:BB:CC", "Synology Incorporated", "OFFICE", 3, true, false, false,
                 {{"HTTP", 80, "DiskStation"}, {"SSH", 22, ""}, {"SMB", 445, ""}}),
        ws,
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
