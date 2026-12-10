#pragma once

#include "filepicker.h"

#include <QDBusObjectPath>
#include <QDBusServiceWatcher>

namespace omalanscan {

// Native SaveFile dialog via org.freedesktop.portal.FileChooser over session D-Bus.
// Handles portal cancellation, missing portal service, and portal owner restarts
// cleanly without blocking the Qt GUI thread.
class PortalFilePicker : public FilePicker {
    Q_OBJECT

public:
    explicit PortalFilePicker(QObject *parent = nullptr);

    void saveFile(const QString &title,
                  const QString &suggestedName,
                  const QString &filterName,
                  const QString &globPattern,
                  std::function<void(const QString &path, const QString &error)> callback) override;

private slots:
    void onPortalResponse(uint response, const QVariantMap &results);
    void onPortalOwnerChanged(const QString &service, const QString &oldOwner, const QString &newOwner);

private:
    void finishPending(const QString &path, const QString &error);

    QDBusServiceWatcher m_watcher;
    QString m_activeRequestPath;
    std::function<void(const QString &, const QString &)> m_pendingCallback;
};

} // namespace omalanscan
