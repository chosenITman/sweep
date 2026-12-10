#include "profiles.h"

#include "scanner.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QRegularExpression>
#include <QSaveFile>
#include <QSet>
#include <QStandardPaths>

namespace omalanscan {

namespace {

QString defaultNameForPort(quint16 port) {
    switch (port) {
    case 21:
        return QStringLiteral("FTP");
    case 22:
        return QStringLiteral("SSH");
    case 80:
    case 8080:
        return QStringLiteral("HTTP");
    case 443:
    case 8006:
    case 8443:
        return QStringLiteral("HTTPS");
    case 445:
        return QStringLiteral("SMB");
    case 631:
        return QStringLiteral("IPP");
    case 3389:
        return QStringLiteral("RDP");
    case 5900:
        return QStringLiteral("VNC");
    default:
        return QStringLiteral("TCP");
    }
}

} // namespace

QString defaultPortsSpec() {
    return QStringLiteral("80, 443, 22, 3389, 445, 5900, 21");
}

PortListParseResult parsePortList(const QString &spec) {
    PortListParseResult result;
    const QString trimmed = spec.trimmed();
    if (trimmed.isEmpty()) {
        result.ok = true;
        result.ports = defaultServicePorts();
        return result;
    }

    static const QRegularExpression separator(QStringLiteral("[,\\s]+"));
    const QStringList tokens = trimmed.split(separator, Qt::SkipEmptyParts);
    QSet<quint16> seenPorts;

    for (const QString &token : tokens) {
        QString label;
        QString portText = token;
        const qsizetype colon = token.lastIndexOf(':');
        if (colon >= 0) {
            label = token.left(colon).trimmed();
            portText = token.mid(colon + 1).trimmed();
            if (label.isEmpty()) {
                result.error = QStringLiteral("Missing service label before ':' in: %1").arg(token);
                result.ports.clear();
                return result;
            }
        }

        bool ok = false;
        const int portNum = portText.toInt(&ok);
        if (!ok || portNum < 1 || portNum > 65535) {
            result.error = QStringLiteral("Invalid TCP port: %1").arg(token);
            result.ports.clear();
            return result;
        }

        const auto port = static_cast<quint16>(portNum);
        if (seenPorts.contains(port)) {
            continue;
        }
        seenPorts.insert(port);

        if (label.isEmpty()) {
            label = defaultNameForPort(port);
        }
        result.ports.append({label, port});
    }

    if (result.ports.isEmpty()) {
        result.error = QStringLiteral("Port list is empty");
        return result;
    }

    result.ok = true;
    return result;
}

QString ProfileStore::defaultStoragePath() {
    const QString base = QStandardPaths::writableLocation(QStandardPaths::AppDataLocation);
    return base + QStringLiteral("/profiles.json");
}

ProfileStore::ProfileStore(QString storagePath)
    : m_path(storagePath.isEmpty() ? defaultStoragePath() : std::move(storagePath)) {}

int ProfileStore::findIndex(const QString &name) const {
    const QString needle = name.trimmed();
    for (int i = 0; i < m_entries.size(); ++i) {
        if (m_entries.at(i).name.compare(needle, Qt::CaseInsensitive) == 0) {
            return i;
        }
    }
    return -1;
}

bool ProfileStore::load() {
    m_entries.clear();
    QFile file(m_path);
    if (!file.exists()) {
        return true;
    }
    if (!file.open(QIODevice::ReadOnly)) {
        return false;
    }

    const QJsonDocument doc = QJsonDocument::fromJson(file.readAll());
    if (!doc.isArray()) {
        return false;
    }

    for (const QJsonValue &val : doc.array()) {
        if (!val.isObject()) {
            continue;
        }
        const QJsonObject obj = val.toObject();
        ScanProfile p;
        p.name = obj.value(QStringLiteral("name")).toString().trimmed();
        p.targetRange = obj.value(QStringLiteral("targetRange")).toString().trimmed();
        p.portsSpec = obj.value(QStringLiteral("portsSpec")).toString().trimmed();
        if (!p.name.isEmpty() && findIndex(p.name) < 0) {
            m_entries.append(p);
        }
    }
    return true;
}

bool ProfileStore::save(QString *errorOut) const {
    const QFileInfo info(m_path);
    if (!QDir().mkpath(info.absolutePath())) {
        if (errorOut) {
            *errorOut = QStringLiteral("Could not create directory: %1").arg(info.absolutePath());
        }
        return false;
    }

    QJsonArray array;
    for (const ScanProfile &p : m_entries) {
        QJsonObject obj;
        obj.insert(QStringLiteral("name"), p.name);
        obj.insert(QStringLiteral("targetRange"), p.targetRange);
        obj.insert(QStringLiteral("portsSpec"), p.portsSpec);
        array.append(obj);
    }

    const QByteArray payload = QJsonDocument(array).toJson(QJsonDocument::Indented);
    QSaveFile file(m_path);
    file.setDirectWriteFallback(false);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Text)) {
        if (errorOut) {
            *errorOut = file.errorString();
        }
        return false;
    }
    if (file.write(payload) != payload.size() || !file.commit()) {
        if (errorOut) {
            *errorOut = file.errorString();
        }
        return false;
    }
    return true;
}

std::optional<ScanProfile> ProfileStore::findByName(const QString &name) const {
    const int idx = findIndex(name);
    if (idx < 0) {
        return std::nullopt;
    }
    return m_entries.at(idx);
}

bool ProfileStore::saveProfile(const ScanProfile &profile, QString *errorOut) {
    ScanProfile clean = profile;
    clean.name = clean.name.trimmed();
    clean.targetRange = clean.targetRange.trimmed();
    clean.portsSpec = clean.portsSpec.trimmed();

    if (clean.name.isEmpty()) {
        if (errorOut) {
            *errorOut = QStringLiteral("Profile name is required");
        }
        return false;
    }

    const auto parsed = parsePortList(clean.portsSpec);
    if (!parsed.ok) {
        if (errorOut) {
            *errorOut = parsed.error;
        }
        return false;
    }

    const int idx = findIndex(clean.name);
    if (idx >= 0) {
        m_entries[idx] = clean;
    } else {
        m_entries.append(clean);
    }
    return save(errorOut);
}

bool ProfileStore::removeProfile(const QString &name, QString *errorOut) {
    const int idx = findIndex(name);
    if (idx < 0) {
        return false;
    }
    m_entries.removeAt(idx);
    return save(errorOut);
}

} // namespace omalanscan
