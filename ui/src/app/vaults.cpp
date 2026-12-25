#include "vaults.h"

#include "vaultview.h"

#include <KLocalizedString>
#include <QCoreApplication>
#include <QDBusConnection>
#include <QDir>
#include <QPointer>
#include <QProcess>
#include <QStandardPaths>

using namespace Qt::StringLiterals;

namespace
{
/** The one that came with this program, before any other that is installed. */
QString controlProgram()
{
    const QString name = u"aegisctl"_s;
    const QString found = QStandardPaths::findExecutable(name, {QCoreApplication::applicationDirPath(), QDir::home().filePath(u".local/bin"_s)});
    return found.isEmpty() ? name : found;
}
}

Vaults::Vaults(QObject *parent)
    : QObject(parent)
{
    QDBusConnection::sessionBus().connect(u"org.freedesktop.ScreenSaver"_s, u"/ScreenSaver"_s, u"org.freedesktop.ScreenSaver"_s, u"ActiveChanged"_s, this, SLOT(screenChanged(bool)));
}

QStringList Vaults::sessions() const
{
    return m_sessions;
}

QVariant Vaults::shown(const QVariant &answer) const
{
    return VaultView::from(QJsonObject::fromVariantMap(answer.toMap())).toVariantMap();
}

void Vaults::openPrivately(const QString &app)
{
    if (m_sessions.contains(app)) {
        return;
    }
    m_sessions.append(app);
    Q_EMIT sessionsChanged();
    // Without a parent, on purpose: destroying it would end the session.
    auto process = new QProcess;
    process->setProcessChannelMode(QProcess::ForwardedChannels);
    const auto end = [window = QPointer(this), process, app](bool done) {
        process->deleteLater();
        if (window && window->m_sessions.removeOne(app)) {
            Q_EMIT window->sessionsChanged();
            if (!done) {
                Q_EMIT window->message(i18nc("@info", "The private session failed or was cancelled. The vault has not been opened in the desktop instead."), true);
            }
        }
    };
    connect(process, &QProcess::finished, process, [end](int code, QProcess::ExitStatus status) {
        end(code == 0 && status == QProcess::NormalExit);
    });
    connect(process, &QProcess::errorOccurred, process, [end](QProcess::ProcessError error) {
        if (error == QProcess::FailedToStart) {
            end(false);
        }
    });
    process->start(controlProgram(), {u"vault"_s, u"run-private"_s, app});
}

void Vaults::screenChanged(bool locked)
{
    if (!locked) {
        Q_EMIT unlocked();
    }
}
