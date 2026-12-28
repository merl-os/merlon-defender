#include "connectionprompt.h"

#include <KLocalizedQmlContext>
#include <LayerShellQt/Window>
#include <QGuiApplication>
#include <QJsonDocument>
#include <QJsonObject>
#include <QQuickWindow>
#include <QSocketNotifier>
#include <unistd.h>

using namespace Qt::StringLiterals;

ConnectionPrompt::ConnectionPrompt(int input, int output, QObject *parent)
    : QObject(parent)
    , m_input(input)
    , m_output(output)
    , m_notifier(std::make_unique<QSocketNotifier>(input, QSocketNotifier::Read))
{
    qmlRegisterSingletonInstance("org.merlon.security.core", 1, 0, "Prompt", this);
    KLocalization::setupLocalizedContext(&m_engine);
    connect(m_notifier.get(), &QSocketNotifier::activated, this, &ConnectionPrompt::read);
}

ConnectionPrompt::~ConnectionPrompt() = default;

bool ConnectionPrompt::load()
{
    m_engine.loadFromModule("org.merlon.security.ui", "ConnectionWindow");
    QQuickWindow *window = this->window();
    if (!window) {
        return false;
    }
    if (QGuiApplication::platformName() == "wayland"_L1) {
        // Where the notifications are, also over what fills the screen: the program waits for the answer. Like them, it never has
        // the keyboard. KWin would give it as soon as it appears, and what was being written would answer the question.
        using Shell = LayerShellQt::Window;
        Shell *shell = Shell::get(window);
        shell->setScope(u"dialog"_s);
        shell->setLayer(Shell::LayerOverlay);
        shell->setAnchors({Shell::AnchorBottom, Shell::AnchorRight});
        shell->setKeyboardInteractivity(Shell::KeyboardInteractivityNone);
        shell->setWantsToBeOnActiveScreen(true);
        // The desktop takes it away when its screen goes, also when a monitor sleeps. Nobody has answered then.
        shell->setCloseOnDismissed(false);
    } else {
        window->setFlags(Qt::Dialog | Qt::FramelessWindowHint | Qt::WindowStaysOnTopHint | Qt::WindowDoesNotAcceptFocus);
    }
    const auto update = [this, window] {
        window->setVisible(!m_question.isEmpty());
    };
    connect(this, &ConnectionPrompt::changed, window, update);
    update();

    // What was asked without a screen, or in one that has gone, is asked again in those that there are.
    m_screens.setSingleShot(true);
    m_screens.setInterval(300);
    connect(&m_screens, &QTimer::timeout, window, [window] {
        if (window->isVisible()) {
            window->setVisible(false);
            window->setVisible(true);
        }
    });
    connect(qGuiApp, &QGuiApplication::screenAdded, &m_screens, qOverload<>(&QTimer::start));
    connect(qGuiApp, &QGuiApplication::screenRemoved, &m_screens, qOverload<>(&QTimer::start));
    return true;
}

QQuickWindow *ConnectionPrompt::window() const
{
    return m_engine.rootObjects().isEmpty() ? nullptr : qobject_cast<QQuickWindow *>(m_engine.rootObjects().constFirst());
}

QVariantMap ConnectionPrompt::question() const
{
    return m_question;
}

int ConnectionPrompt::more() const
{
    return m_more;
}

QString ConnectionPrompt::byDefault() const
{
    return m_byDefault;
}

void ConnectionPrompt::answer(const QString &answer, const QString &scope, const QString &duration)
{
    if (m_question.isEmpty()) {
        return;
    }
    QJsonObject reply{{u"id"_s, m_question[u"id"_s].toJsonValue()}, {u"answer"_s, answer}};
    if (answer != "later"_L1) {
        reply[u"scope"_s] = scope;
        reply[u"duration"_s] = duration;
    }
    const QByteArray line = QJsonDocument(reply).toJson(QJsonDocument::Compact) + '\n';
    if (::write(m_output, line.constData(), line.size()) != line.size()) {
        Q_EMIT ended();
    }
    // Until the monitor says what comes next, so that it cannot be answered twice.
    m_question.clear();
    Q_EMIT changed();
}

void ConnectionPrompt::read()
{
    char bytes[4096];
    const ssize_t size = ::read(m_input, bytes, sizeof bytes);
    if (size <= 0) {
        if (size == 0 || (errno != EINTR && errno != EAGAIN)) {
            m_notifier->setEnabled(false);
            Q_EMIT ended();
        }
        return;
    }
    m_unread.append(bytes, size);
    qsizetype end;
    while ((end = m_unread.indexOf('\n')) >= 0) {
        show(m_unread.first(end));
        m_unread.remove(0, end + 1);
    }
}

void ConnectionPrompt::show(const QByteArray &line)
{
    const QJsonObject state = QJsonDocument::fromJson(line).object();
    m_question = state[u"question"_s].toObject().toVariantMap();
    m_more = state[u"more"_s].toInt();
    m_byDefault = state[u"default"_s].toString();
    Q_EMIT changed();
}
