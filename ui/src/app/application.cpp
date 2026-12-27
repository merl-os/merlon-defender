#include "application.h"

#include <KLocalizedQmlContext>
#include <KWindowSystem>
#include <QHash>
#include <QQuickWindow>

using namespace Qt::StringLiterals;

Application::Application(QObject *parent)
    : QObject(parent)
{
    qmlRegisterSingletonInstance("org.merlon.security.core", 1, 0, "Security", &m_security);
    qmlRegisterSingletonInstance("org.merlon.security.core", 1, 0, "Activity", &m_activity);
    qmlRegisterSingletonInstance("org.merlon.security.core", 1, 0, "Vaults", &m_vaults);
    qmlRegisterType<Source>("org.merlon.security.core", 1, 0, "Source");
    connect(&m_activity, &Activity::message, &m_security, &Security::message);
    connect(&m_vaults, &Vaults::message, &m_security, &Security::message);
    connect(&m_activity, &Activity::alertsChanged, &m_security, &Security::refreshAlerts);
    connect(&m_listener, &NoticeListener::received, this, [this](qint64 time) {
        m_security.announce(time);
        m_activity.refresh();
    });
    KLocalization::setupLocalizedContext(&m_engine);
    m_security.refresh(); // it is read while the window is prepared
}

bool Application::load()
{
    m_engine.loadFromModule("org.merlon.security.ui", "Main");
    if (!window()) {
        return false;
    }
    connect(window(), &QWindow::activeChanged, &m_listener, [this] {
        m_listener.setListening(window()->isActive());
    });
    return true;
}

QQuickWindow *Application::window() const
{
    return m_engine.rootObjects().isEmpty() ? nullptr : qobject_cast<QQuickWindow *>(m_engine.rootObjects().constFirst());
}

Security &Application::security()
{
    return m_security;
}

Activity &Application::activity()
{
    return m_activity;
}

void Application::show(const QString &page)
{
    QQuickWindow *window = this->window();
    if (!page.isEmpty()) {
        QMetaObject::invokeMethod(window, "open", Q_ARG(QString, page));
    }
    window->setVisible(true);
    window->setWindowStates(window->windowStates() & ~Qt::WindowMinimized);
    KWindowSystem::updateStartupId(window);
    KWindowSystem::activateWindow(window);
}

void Application::toggle(const QString &page)
{
    if (window()->isActive()) {
        window()->showMinimized();
    } else {
        show(page);
    }
}

QString pageFor(const QString &name)
{
    static const QHash<QString, QString> names{
        {u"overview"_s, u"home"_s},
        {u"alerts"_s, u"activity"_s},
        {u"alertas"_s, u"activity"_s},
        {u"actividad"_s, u"activity"_s},
        {u"notices"_s, u"activity"_s},
        {u"live"_s, u"activity/all"_s},
        {u"events"_s, u"activity/all"_s},
        {u"eventos"_s, u"activity/all"_s},
        {u"history"_s, u"activity/changes"_s},
        {u"historial"_s, u"activity/changes"_s},
        {u"activity-edr"_s, u"activity/edr"_s},
        {u"activity-unread"_s, u"activity/pending"_s},
        {u"activity-alerts"_s, u"activity/pending"_s},
        {u"conexiones"_s, u"connections"_s},
        {u"blocky"_s, u"dns"_s},
        {u"warp"_s, u"vpn"_s},
        {u"firewall"_s, u"opensnitch"_s},
        {u"cortafuegos"_s, u"opensnitch"_s},
        {u"amenazas"_s, u"edr"_s},
        {u"threats"_s, u"edr"_s},
        {u"sensores"_s, u"edr"_s},
        {u"vault"_s, u"vaults"_s},
        {u"bovedas"_s, u"vaults"_s},
        {u"sistema"_s, u"system"_s},
        {u"daemons"_s, u"system/services"_s},
        {u"services"_s, u"system/services"_s},
        {u"servicios"_s, u"system/services"_s},
        {u"bios"_s, u"system/firmware"_s},
        {u"firmware"_s, u"system/firmware"_s},
        {u"provision"_s, u"system/plan"_s},
        {u"plan"_s, u"system/plan"_s},
    };
    static const QStringList pages{u"home"_s, u"activity"_s, u"edr"_s, u"vaults"_s, u"connections"_s, u"dns"_s, u"vpn"_s,
                                   u"opensnitch"_s, u"system"_s, u"setup"_s};
    const QString page = name.trimmed().toLower();
    const QString known = names.value(page, page);
    return pages.contains(known.section(u'/', 0, 0)) ? known : u"home"_s;
}
