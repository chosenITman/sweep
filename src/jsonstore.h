#pragma once

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QSaveFile>
#include <QString>

namespace omalanscan {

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

// Writes a JSON array atomically via QSaveFile with direct-write fallback disabled.
inline bool saveJsonArrayFile(const QString &path, const QJsonArray &array, QString *errorOut = nullptr) {
    const QFileInfo info(path);
    if (!QDir().mkpath(info.absolutePath())) {
        if (errorOut) {
            *errorOut = QStringLiteral("Could not create directory: %1").arg(info.absolutePath());
        }
        return false;
    }

    const QByteArray payload = QJsonDocument(array).toJson(QJsonDocument::Indented);
    QSaveFile file(path);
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

} // namespace omalanscan
