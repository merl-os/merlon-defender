#pragma once

#include <QObject>
#include <memory>

class QSocketNotifier;

/** While the window is active, the monitor (aegis-watchd) tells it here what it would otherwise send as a notification
 * of the desktop. */
class NoticeListener : public QObject
{
    Q_OBJECT
public:
    explicit NoticeListener(QObject *parent = nullptr);
    ~NoticeListener() override;

    void setListening(bool listening);

Q_SIGNALS:
    /** @param time the notice, or 0 if something changed without one */
    void received(qint64 time);

private:
    void read();

    int m_socket = -1;
    std::unique_ptr<QSocketNotifier> m_notifier;
};
