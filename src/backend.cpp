#include "backend.h"

#include "range.h"
#include "wol.h"

#include <QClipboard>
#include <QDesktopServices>
#include <QGuiApplication>
#include <QProcess>
#include <QSaveFile>
#include <QStandardPaths>
#include <QUrl>

Backend::Backend(QObject *parent)
    : QObject(parent)
    , m_hostModel(this)
    , m_filterModel(this)
    , m_scanner(this) {
    m_filterModel.setSourceModel(&m_hostModel);

    connect(&m_hostModel, &omalanscan::HostModel::countChanged, this, &Backend::aliveCountChanged);
    connect(&m_filterModel, &omalanscan::HostFilterModel::filterTextChanged, this, &Backend::filterTextChanged);

    connect(&m_scanner, &omalanscan::Scanner::hostFound, this,
            [this](const omalanscan::HostRecord &record) { m_hostModel.upsertHost(record); },
            Qt::QueuedConnection);
    connect(&m_scanner, &omalanscan::Scanner::hostUpdated, this,
            [this](const omalanscan::HostRecord &record) { m_hostModel.upsertHost(record); },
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
                m_scanning = false;
                emit scanningChanged();
                if (cancelled) {
                    setStatusMessage(QStringLiteral("Scan stopped"));
                } else {
                    setStatusMessage(QStringLiteral("Scan complete"));
                }
            },
            Qt::QueuedConnection);

    refreshLocalSubnets();
}

Backend::~Backend() {
    m_scanner.stop();
}

void Backend::primaryAction() {
    ++m_count;
    emit countChanged();
}

double Backend::progress() const {
    if (m_totalCount <= 0) {
        return 0.0;
    }
    return static_cast<double>(m_scannedCount) / static_cast<double>(m_totalCount);
}

void Backend::setTargetRange(const QString &range) {
    if (m_targetRange == range) {
        return;
    }
    m_targetRange = range;
    emit targetRangeChanged();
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

void Backend::setStatusMessage(const QString &message) {
    if (m_statusMessage == message) {
        return;
    }
    m_statusMessage = message;
    emit statusMessageChanged();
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
        setStatusMessage(parsed.error);
        return;
    }

    setLastError({});
    m_hostModel.clear();
    m_scannedCount = 0;
    m_totalCount = parsed.hosts.size();
    m_scanning = true;
    emit progressChanged();
    emit scanningChanged();
    setStatusMessage(QStringLiteral("Scanning %1").arg(m_targetRange.trimmed()));

    m_scanner.start(parsed.hosts, m_scanConfig);
}

void Backend::stopScan() {
    if (!m_scanning && !m_scanner.isRunning()) {
        return;
    }
    m_scanner.stop();
    if (m_scanning) {
        m_scanning = false;
        emit scanningChanged();
        setStatusMessage(QStringLiteral("Scan stopped"));
    }
}

void Backend::toggleScan() {
    if (m_scanning) {
        stopScan();
    } else {
        startScan();
    }
}

bool Backend::sendWakeOnLan(const QString &mac) {
    QString error;
    if (!omalanscan::sendWakeOnLan(mac, QStringLiteral("255.255.255.255"), 9, &error)) {
        setLastError(error);
        setStatusMessage(error);
        return false;
    }
    setLastError({});
    setStatusMessage(QStringLiteral("Wake-on-LAN sent to %1").arg(mac));
    return true;
}

void Backend::copyText(const QString &text) {
    if (text.isEmpty()) {
        return;
    }
    if (QClipboard *clipboard = QGuiApplication::clipboard()) {
        clipboard->setText(text);
        setStatusMessage(QStringLiteral("Copied %1").arg(text));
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

    setLastError(QStringLiteral("Unsupported service: %1").arg(serviceName));
    return false;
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
    setStatusMessage(QStringLiteral("Exported CSV to %1").arg(filePath));
    return true;
}

void Backend::loadFixtureHosts(const QVector<omalanscan::HostRecord> &records) {
    m_hostModel.clear();
    for (const auto &rec : records) {
        m_hostModel.upsertHost(rec);
    }
}
