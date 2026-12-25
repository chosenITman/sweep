#pragma once

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSaveFile>
#include <QStandardPaths>
#include <QString>
#include <QStringList>

namespace sweep {

// Loads a JSON array from path. Treats a missing file as an empty array (returns true).
inline bool loadJsonArrayFile(const QString &path, QJsonArray *outArray) {
    *outArray = QJsonArray();
    QFile file(path);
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
    *outArray = doc.array();
    return true;
}

// Writes raw bytes atomically via QSaveFile with direct-write fallback disabled.
inline bool saveBytesAtomically(const QString &path,
                                const QByteArray &payload,
                                QString *errorOut = nullptr,
                                QIODevice::OpenMode mode = QIODevice::WriteOnly) {
    const QFileInfo info(path);
    if (!QDir().mkpath(info.absolutePath())) {
        if (errorOut) {
            *errorOut = QStringLiteral("Could not create directory: %1").arg(info.absolutePath());
        }
        return false;
    }

    QSaveFile file(path);
    file.setDirectWriteFallback(false);
    if (!file.open(mode) || file.write(payload) != payload.size() || !file.commit()) {
        if (errorOut) {
            *errorOut = file.errorString();
        }
        return false;
    }
    return true;
}

// Writes a JSON array atomically via QSaveFile with direct-write fallback disabled.
inline bool saveJsonArrayFile(const QString &path, const QJsonArray &array, QString *errorOut = nullptr) {
    return saveBytesAtomically(path,
                               QJsonDocument(array).toJson(QJsonDocument::Indented),
                               errorOut,
                               QIODevice::WriteOnly | QIODevice::Text);
}

// Loads a JSON object from path. Treats a missing file as an empty object (returns true).
inline bool loadJsonObjectFile(const QString &path, QJsonObject *outObject) {
    *outObject = QJsonObject();
    QFile file(path);
    if (!file.exists()) {
        return true;
    }
    if (!file.open(QIODevice::ReadOnly)) {
        return false;
    }
    const QJsonDocument doc = QJsonDocument::fromJson(file.readAll());
    if (!doc.isObject()) {
        return false;
    }
    *outObject = doc.object();
    return true;
}

// Writes a JSON object atomically via QSaveFile with direct-write fallback disabled.
inline bool saveJsonObjectFile(const QString &path, const QJsonObject &object, QString *errorOut = nullptr) {
    return saveBytesAtomically(path,
                               QJsonDocument(object).toJson(QJsonDocument::Indented),
                               errorOut,
                               QIODevice::WriteOnly | QIODevice::Text);
}

// Copies legacy Omalanscan JSON stores into Sweep's data directory when not yet present.
// Never overwrites existing Sweep files and leaves legacy files intact as a fallback.
inline int migrateLegacyDataDir(const QString &targetDir, const QString &legacyDir) {
    if (targetDir.isEmpty() || legacyDir.isEmpty() || targetDir == legacyDir) {
        return 0;
    }
    const QDir legacy(legacyDir);
    if (!legacy.exists()) {
        return 0;
    }

    static const QStringList kDataFiles = {
        QStringLiteral("favorites.json"),
        QStringLiteral("known-hosts.json"),
        QStringLiteral("profiles.json"),
    };

    int migrated = 0;
    for (const QString &name : kDataFiles) {
        const QString srcPath = legacy.filePath(name);
        const QString dstPath = QDir(targetDir).filePath(name);
        if (!QFileInfo::exists(srcPath) || QFileInfo::exists(dstPath)) {
            continue;
        }
        QFile src(srcPath);
        if (!src.open(QIODevice::ReadOnly)) {
            continue;
        }
        const QByteArray payload = src.readAll();
        if (saveBytesAtomically(dstPath, payload)) {
            ++migrated;
        }
    }
    return migrated;
}

inline int migrateLegacyAppDataIfNeeded() {
    const QString targetDir = QStandardPaths::writableLocation(QStandardPaths::AppDataLocation);
    const QString genericData = QStandardPaths::writableLocation(QStandardPaths::GenericDataLocation);
    if (targetDir.isEmpty() || genericData.isEmpty()) {
        return 0;
    }
    const QString legacyDir = QDir(genericData).filePath(QStringLiteral("omalanscan"));
    return migrateLegacyDataDir(targetDir, legacyDir);
}

} // namespace sweep
