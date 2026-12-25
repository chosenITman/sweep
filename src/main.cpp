// sweep — fast, native Linux LAN scanner and network audit suite.

#include <QCoreApplication>
#include <QGuiApplication>
#include <QIcon>
#include <QKeySequence>
#include <QQmlApplicationEngine>
#include <QQmlContext>
#include <QQuickStyle>
#include <QQuickWindow>
#include <QTemporaryDir>
#include <QTimer>
#include <QUrl>

#include "backend.h"
#include "cli.h"
#include "jsonstore.h"
#include "theme.h"
#include "translator.h"

int main(int argc, char *argv[]) {
    const QString version = QStringLiteral("1.2.0");

    // Headless CLI commands run on QCoreApplication without needing a display server.
    // When --pdf or --print is requested on CLI, use an offscreen QGuiApplication so
    // QPdfWriter/QTextDocument font & print engines work without a display server.
    if (sweep::isCliInvocation(argc, argv)) {
        bool needsGuiEngine = false;
        for (int i = 1; i < argc; ++i) {
            const QString a = QString::fromLocal8Bit(argv[i]);
            if (a == QLatin1String("--pdf") || a == QLatin1String("--print") || a == QLatin1String("--printer")) {
                needsGuiEngine = true;
                break;
            }
        }
        if (needsGuiEngine) {
            qputenv("QT_QPA_PLATFORM", "offscreen");
            QGuiApplication cliApp(argc, argv);
            cliApp.setApplicationName("sweep");
            cliApp.setApplicationVersion(version);
            sweep::migrateLegacyAppDataIfNeeded();
            return sweep::runCli(cliApp.arguments(), version);
        }
        QCoreApplication cliApp(argc, argv);
        cliApp.setApplicationName("sweep");
        cliApp.setApplicationVersion(version);
        sweep::migrateLegacyAppDataIfNeeded();
        return sweep::runCli(cliApp.arguments(), version);
    }

    QGuiApplication app(argc, argv);
    app.setApplicationName("sweep");
    app.setApplicationVersion(version);

    // Matches the window to sweep.desktop, so the compositor (Wayland app_id)
    // and the launcher pick up the installed icon. The compiled-in copy covers
    // a run from build/, and needs qt6-svg's icon engine.
    app.setDesktopFileName("sweep");
    app.setWindowIcon(QIcon::fromTheme("sweep", QIcon(":/sweep.svg")));

    QQuickStyle::setStyle("Material");

    // Installed before anything is translated, and every qsTr() binding is
    // re-evaluated when the Omarchy language changes.
    Translator translator;
    app.installTranslator(&translator);

    const bool demoMode = app.arguments().contains(QStringLiteral("--demo"));
    if (!demoMode) {
        sweep::migrateLegacyAppDataIfNeeded();
    }
    QTemporaryDir demoDir;
    Theme theme;
    Backend backend(nullptr,
                    demoMode ? demoDir.filePath(QStringLiteral("favorites.json")) : QString(),
                    demoMode ? demoDir.filePath(QStringLiteral("known-hosts.json")) : QString(),
                    demoMode ? demoDir.filePath(QStringLiteral("profiles.json")) : QString(),
                    demoMode ? demoDir.filePath(QStringLiteral("settings.json")) : QString());
    if (demoMode) {
        backend.loadDemoFixtures();
    }

    QQmlApplicationEngine engine;
    QObject::connect(&translator, &Translator::changed, &engine, &QQmlEngine::retranslate);
    engine.rootContext()->setContextProperty("translator", &translator);
    engine.rootContext()->setContextProperty("theme", &theme);
    engine.rootContext()->setContextProperty("backend", &backend);
    engine.load(QUrl("qrc:/Main.qml"));
    if (engine.rootObjects().isEmpty())
        return 1;

    // `omarchy agent look app` runs the app offscreen with these set, to see
    // the window without a display: size it to OMARCHY_LOOK_SIZE when given,
    // press the keys in OMARCHY_LOOK_KEYS through the window's Shortcuts,
    // save it once it has settled, and quit.
    if (const QString shot = qEnvironmentVariable("OMARCHY_LOOK_SCREENSHOT"); !shot.isEmpty()) {
        const QStringList size = qEnvironmentVariable("OMARCHY_LOOK_SIZE").split('x');
        if (auto *window = qobject_cast<QQuickWindow *>(engine.rootObjects().constFirst()); window && size.size() == 2)
            window->resize(size[0].toInt(), size[1].toInt());
        const QStringList keys = qEnvironmentVariable("OMARCHY_LOOK_KEYS").split(' ', Qt::SkipEmptyParts);
        for (int i = 0; i < keys.size(); ++i) {
            QTimer::singleShot(800 + i * 300, &app, [&engine, key = QKeySequence(keys[i])] {
                for (QObject *shortcut : engine.rootObjects().constFirst()->findChildren<QObject *>()) {
                    if (qstrcmp(shortcut->metaObject()->className(), "QQuickShortcut") == 0
                        && shortcut->property("enabled").toBool()
                        && QKeySequence(shortcut->property("sequence").toString()) == key) {
                        QMetaObject::invokeMethod(shortcut, "activated");
                        break;
                    }
                }
            });
        }
        const int delay = qEnvironmentVariableIsSet("OMARCHY_LOOK_DELAY_MS") ? qEnvironmentVariableIntValue("OMARCHY_LOOK_DELAY_MS") : 1500;
        QTimer::singleShot(800 + keys.size() * 300 + delay, &app, [&engine, shot] {
            if (auto *window = qobject_cast<QQuickWindow *>(engine.rootObjects().constFirst()))
                window->grabWindow().save(shot);
            QCoreApplication::quit();
        });
    }

    return app.exec();
}
