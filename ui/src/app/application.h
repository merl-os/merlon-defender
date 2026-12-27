#pragma once

#include "activity.h"
#include "noticelistener.h"
#include "security.h"
#include "source.h"
#include "vaults.h"

#include <QQmlApplicationEngine>

class QQuickWindow;

/** Puts the pieces together. Everything but the command line, so that the tests can use it too. */
class Application : public QObject
{
    Q_OBJECT
public:
    explicit Application(QObject *parent = nullptr);

    /** @return false if the interface could not be loaded */
    bool load();
    QQuickWindow *window() const;
    Security &security();
    Activity &activity();
    /** Opens it, or brings it to the front, on this page if it is not empty. @param page as pageFor() gives it */
    void show(const QString &page = {});
    /** From the icon beside the clock: the second time it hides it. */
    void toggle(const QString &page = {});

private:
    Security m_security;
    Activity m_activity;
    Vaults m_vaults;
    NoticeListener m_listener;
    QQmlApplicationEngine m_engine;
};

/** Page for a name in the command line, which can be one of those that the older versions had. After a slash goes a part of
 * it: "activity/history". */
QString pageFor(const QString &name);
