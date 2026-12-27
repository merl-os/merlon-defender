#include "noticelistener.h"

#include <QDir>
#include <QFile>
#include <QSocketNotifier>
#include <QtEndian>
#include <cstring>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

using namespace Qt::StringLiterals;

NoticeListener::NoticeListener(QObject *parent)
    : QObject(parent)
{
}

NoticeListener::~NoticeListener()
{
    setListening(false);
}

void NoticeListener::setListening(bool listening)
{
    if (listening == (m_socket >= 0)) {
        return;
    }
    if (!listening) {
        // With nobody at the other end, the monitor goes back to the notifications.
        m_notifier.reset();
        ::close(m_socket);
        m_socket = -1;
        return;
    }
    const QString runtime = qEnvironmentVariable("XDG_RUNTIME_DIR");
    if (!QDir::isAbsolutePath(runtime)) {
        return;
    }
    const QString folder = runtime + "/aegis-notices"_L1;
    const QByteArray path = QFile::encodeName(folder + "/foreground"_L1);
    sockaddr_un address{.sun_family = AF_UNIX, .sun_path = {}};
    if (path.size() >= qsizetype(sizeof address.sun_path)) {
        return;
    }
    std::memcpy(address.sun_path, path.constData(), path.size());

    QDir().mkpath(folder);
    QFile::remove(folder + "/foreground"_L1); // that of the last time
    m_socket = ::socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (m_socket < 0) {
        return;
    }
    if (::bind(m_socket, reinterpret_cast<const sockaddr *>(&address), sizeof address) < 0) {
        ::close(m_socket);
        m_socket = -1;
        return;
    }
    m_notifier = std::make_unique<QSocketNotifier>(m_socket, QSocketNotifier::Read);
    connect(m_notifier.get(), &QSocketNotifier::activated, this, &NoticeListener::read);
}

void NoticeListener::read()
{
    uchar bytes[sizeof(qint64) + 1]; // one more, to notice what is longer than it should
    if (::recv(m_socket, bytes, sizeof bytes, 0) == sizeof(qint64)) {
        Q_EMIT received(qFromLittleEndian<qint64>(bytes));
    }
}
