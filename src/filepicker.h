#pragma once

#include <QObject>
#include <QString>

#include <functional>

namespace omalanscan {

// Abstract native file save dialog interface so Backend uses xdg-desktop-portal
// at runtime while unit tests can inject a deterministic fake picker.
class FilePicker : public QObject {
    Q_OBJECT

public:
    explicit FilePicker(QObject *parent = nullptr) : QObject(parent) {}
    ~FilePicker() override = default;

    // Requests a save destination path asynchronously. Calls callback with the
    // chosen local file path, or empty string if cancelled or failed.
    virtual void saveFile(const QString &title,
                          const QString &suggestedName,
                          const QString &filterName,
                          const QString &globPattern,
                          std::function<void(const QString &path, const QString &error)> callback) = 0;
};

} // namespace omalanscan
