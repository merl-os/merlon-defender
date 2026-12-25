#include "application.h"

#include <KAboutData>
#include <KCrash>
#include <KDBusService>
#include <KIconTheme>
#include <KLocalizedString>
#include <QApplication>
#include <QCommandLineParser>
#include <QDir>
#include <QQuickStyle>
#include <QQuickWindow>
#include <QTimer>

using namespace Qt::StringLiterals;

int main(int argc, char **argv)
{
    KIconTheme::initTheme();
    // With QApplication, the platform theme of Plasma chooses the style of the controls: that of the global theme.
    QApplication app(argc, argv);
    if (const QString style = QQuickStyle::name(); style.isEmpty() || style == "Fusion"_L1) {
        QQuickStyle::setStyle(u"org.kde.desktop"_s); // outside Plasma
    }

    // When running from the build directory, translations are not installed yet.
    const QDir buildLocale(QCoreApplication::applicationDirPath() + "/../locale"_L1);
    if (buildLocale.exists()) {
        KLocalizedString::addDomainLocaleDir("aegis-ui", buildLocale.absolutePath());
    }
    KLocalizedString::setApplicationDomain("aegis-ui");

    // Together they are io.aegis.ControlCenter, the name that the rest of the programs know.
    KAboutData about(u"ControlCenter"_s, i18nc("@title application name", "Security"), u"0.1.0"_s);
    about.setOrganizationDomain("aegis.io");
    about.setDesktopFileName(u"io.aegis.ControlCenter"_s);
    about.setLicense(KAboutLicense::GPL_V3, KAboutLicense::OrLaterVersions);
    KAboutData::setApplicationData(about);
    QApplication::setWindowIcon(QIcon::fromTheme(u"merlon-security"_s, QIcon(u":/qt/qml/org/merlon/security/ui/merlon-security.svg"_s)));
    KCrash::initialize();

    QCommandLineParser parser;
    about.setupCommandLine(&parser);
    parser.addOption({u"page"_s,
                      i18nc("@info:shell", "Page to open: home, activity, edr, vaults, connections, dns, vpn, opensnitch, system, services, firmware or plan"),
                      u"page"_s});
    parser.addOption({u"toggle"_s, i18nc("@info:shell", "Minimize the window if it is the active one")});
    parser.addOption({u"notice"_s, i18nc("@info:shell", "Notice to show, by its time in microseconds"), u"time"_s});
    parser.addOption({u"screenshot"_s, i18nc("@info:shell", "Save a picture of the window to a file and quit"), u"file"_s});
    parser.addOption({u"size"_s, i18nc("@info:shell", "Size of the window in the picture"), u"1100x760"_s});
    parser.process(app);
    about.processCommandLine(&parser);

    const auto page = [&parser] {
        if (const qint64 notice = parser.value(u"notice"_s).toLongLong(); notice > 0) {
            return u"activity/%1"_s.arg(notice);
        }
        return parser.isSet(u"page"_s) ? pageFor(parser.value(u"page"_s)) : QString();
    };
    if (parser.isSet(u"screenshot"_s)) {
        Application application;
        if (!application.load()) {
            return 1;
        }
        if (const QStringList size = parser.value(u"size"_s).split(u'x'); size.size() == 2) {
            application.window()->resize(size[0].toInt(), size[1].toInt());
        }
        application.show(page());
        const auto save = [&] {
            const bool saved = application.window()->grabWindow().save(parser.value(u"screenshot"_s));
            QCoreApplication::exit(saved ? 0 : 1);
        };
        // Once there is something to see, and the animations have ended.
        QObject::connect(&application.security(), &Security::changed, &app, [&] {
            QTimer::singleShot(1500, &app, save);
        });
        return app.exec();
    }

    KDBusService service(KDBusService::Unique);
    Application application;
    if (!application.load()) {
        return 1;
    }
    QObject::connect(&service, &KDBusService::activateRequested, &application, [&](const QStringList &arguments) {
        parser.parse(arguments);
        parser.isSet(u"toggle"_s) ? application.toggle(page()) : application.show(page());
    });
    application.show(page());
    return app.exec();
}
