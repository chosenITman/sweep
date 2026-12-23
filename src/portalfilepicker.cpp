#include "portalfilepicker.h"

#include <QDBusArgument>
#include <QDBusConnection>
#include <QDBusInterface>
#include <QDBusMetaType>
#include <QDBusPendingCallWatcher>
#include <QDBusPendingReply>
#include <QRandomGenerator>
#include <QUrl>

namespace sweep {

namespace {

constexpr const char *kPortalService = "org.freedesktop.portal.Desktop";
constexpr const char *kPortalPath = "/org/freedesktop/portal/desktop";
constexpr const char *kFileChooserIface = "org.freedesktop.portal.FileChooser";
constexpr const char *kRequestIface = "org.freedesktop.portal.Request";

// D-Bus filter types for org.freedesktop.portal.FileChooser: a(sa(us))
struct PortalFilterRule {
    uint type = 0; // 0 = glob pattern
    QString pattern;
};

struct PortalFilter {
    QString label;
    QList<PortalFilterRule> rules;
};

const QDBusArgument &operator>>(const QDBusArgument &arg, PortalFilterRule &rule) {
    arg.beginStructure();
    arg >> rule.type >> rule.pattern;
    arg.endStructure();
    return arg;
}

QDBusArgument &operator<<(QDBusArgument &arg, const PortalFilterRule &rule) {
    arg.beginStructure();
    arg << rule.type << rule.pattern;
    arg.endStructure();
    return arg;
}

const QDBusArgument &operator>>(const QDBusArgument &arg, PortalFilter &filter) {
    arg.beginStructure();
    arg >> filter.label >> filter.rules;
    arg.endStructure();
    return arg;
}

QDBusArgument &operator<<(QDBusArgument &arg, const PortalFilter &filter) {
    arg.beginStructure();
    arg << filter.label << filter.rules;
    arg.endStructure();
    return arg;
}

} // namespace

} // namespace sweep

Q_DECLARE_METATYPE(sweep::PortalFilterRule)
Q_DECLARE_METATYPE(sweep::PortalFilter)
Q_DECLARE_METATYPE(QList<sweep::PortalFilterRule>)
Q_DECLARE_METATYPE(QList<sweep::PortalFilter>)

namespace sweep {

PortalFilePicker::PortalFilePicker(QObject *parent)
    : FilePicker(parent)
    , m_watcher(QString::fromLatin1(kPortalService),
                QDBusConnection::sessionBus(),
                QDBusServiceWatcher::WatchForOwnerChange,
                this) {
    qDBusRegisterMetaType<PortalFilterRule>();
    qDBusRegisterMetaType<PortalFilter>();
    qDBusRegisterMetaType<QList<PortalFilterRule>>();
    qDBusRegisterMetaType<QList<PortalFilter>>();

    connect(&m_watcher, &QDBusServiceWatcher::serviceOwnerChanged,
            this, &PortalFilePicker::onPortalOwnerChanged);
}

void PortalFilePicker::saveFile(const QString &title,
                                const QString &suggestedName,
                                const QString &filterName,
                                const QString &globPattern,
                                std::function<void(const QString &path, const QString &error)> callback) {
    if (m_pendingCallback) {
        finishPending({}, {});
    }

    QDBusConnection bus = QDBusConnection::sessionBus();
    if (!bus.isConnected()) {
        if (callback) {
            callback({}, QStringLiteral("Session D-Bus is not available"));
        }
        return;
    }

    const QString token = QStringLiteral("sweep_%1").arg(QRandomGenerator::global()->generate());
    QString sender = bus.baseService();
    if (sender.startsWith(':')) {
        sender.remove(0, 1);
    }
    sender.replace('.', '_');
    const QString expectedPath = QStringLiteral("/org/freedesktop/portal/desktop/request/%1/%2")
                                     .arg(sender, token);

    const quint64 seq = ++m_requestSeq;
    m_pendingCallback = std::move(callback);
    m_activeRequestPath = expectedPath;

    bus.connect(QString::fromLatin1(kPortalService),
                expectedPath,
                QString::fromLatin1(kRequestIface),
                QStringLiteral("Response"),
                this,
                SLOT(onPortalResponse(uint, QVariantMap)));

    QVariantMap options;
    options.insert(QStringLiteral("handle_token"), token);
    options.insert(QStringLiteral("current_name"), suggestedName);

    if (!filterName.isEmpty() && !globPattern.isEmpty()) {
        PortalFilter filter;
        filter.label = filterName;
        filter.rules.append(PortalFilterRule {0U, globPattern});
        QList<PortalFilter> filters {filter};
        options.insert(QStringLiteral("filters"), QVariant::fromValue(filters));
    }

    QDBusInterface iface(QString::fromLatin1(kPortalService),
                         QString::fromLatin1(kPortalPath),
                         QString::fromLatin1(kFileChooserIface),
                         bus);
    QDBusPendingCall pending = iface.asyncCall(QStringLiteral("SaveFile"), QString(), title, options);
    auto *watcher = new QDBusPendingCallWatcher(pending, this);
    connect(watcher, &QDBusPendingCallWatcher::finished, this, [this, seq, watcher]() {
        const QDBusPendingReply<QDBusObjectPath> reply = *watcher;
        watcher->deleteLater();
        if (seq != m_requestSeq || !m_pendingCallback) {
            return;
        }
        if (!reply.isValid()) {
            finishPending({}, reply.error().message());
            return;
        }

        const QString actualPath = reply.value().path();
        if (!actualPath.isEmpty() && actualPath != m_activeRequestPath) {
            QDBusConnection session = QDBusConnection::sessionBus();
            session.disconnect(QString::fromLatin1(kPortalService),
                               m_activeRequestPath,
                               QString::fromLatin1(kRequestIface),
                               QStringLiteral("Response"),
                               this,
                               SLOT(onPortalResponse(uint, QVariantMap)));
            m_activeRequestPath = actualPath;
            session.connect(QString::fromLatin1(kPortalService),
                            m_activeRequestPath,
                            QString::fromLatin1(kRequestIface),
                            QStringLiteral("Response"),
                            this,
                            SLOT(onPortalResponse(uint, QVariantMap)));
        }
    });
}

void PortalFilePicker::onPortalResponse(uint response, const QVariantMap &results) {
    if (response != 0) {
        finishPending({}, {});
        return;
    }
    const QStringList uris = results.value(QStringLiteral("uris")).toStringList();
    if (uris.isEmpty()) {
        finishPending({}, {});
        return;
    }
    const QUrl url(uris.first());
    if (!url.isLocalFile()) {
        finishPending({}, QStringLiteral("Selected destination is not a local file"));
        return;
    }
    finishPending(url.toLocalFile(), {});
}

void PortalFilePicker::onPortalOwnerChanged(const QString &, const QString &, const QString &) {
    if (m_pendingCallback) {
        finishPending({}, QStringLiteral("File chooser portal closed unexpectedly"));
    }
}

void PortalFilePicker::finishPending(const QString &path, const QString &error) {
    if (!m_activeRequestPath.isEmpty()) {
        QDBusConnection::sessionBus().disconnect(QString::fromLatin1(kPortalService),
                                                 m_activeRequestPath,
                                                 QString::fromLatin1(kRequestIface),
                                                 QStringLiteral("Response"),
                                                 this,
                                                 SLOT(onPortalResponse(uint, QVariantMap)));
        m_activeRequestPath.clear();
    }
    auto cb = std::move(m_pendingCallback);
    m_pendingCallback = nullptr;
    if (cb) {
        cb(path, error);
    }
}

} // namespace sweep
