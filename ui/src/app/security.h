#pragma once

#include "report.h"

#include <QObject>
#include <QVariantList>
#include <QVariantMap>

/** How the computer is, for all the pages, and what can be done about it. */
class Security : public QObject
{
    Q_OBJECT
    /** Whether there is something to show already. */
    Q_PROPERTY(bool loaded READ isLoaded NOTIFY changed)
    /** Reading, or changing something. */
    Q_PROPERTY(bool busy READ isBusy NOTIFY busyChanged)
    /** Changing something: another change has to wait. */
    Q_PROPERTY(bool acting READ isActing NOTIFY actingChanged)
    Q_PROPERTY(QString severity READ severity NOTIFY changed)
    Q_PROPERTY(QString title READ title NOTIFY changed)
    Q_PROPERTY(QString subtitle READ subtitle NOTIFY changed)
    /** Checks and pending alerts that need attention. */
    Q_PROPERTY(QVariantList pending READ pending NOTIFY changed)
    Q_PROPERTY(QVariantList areas READ areas NOTIFY changed)
    /** The last things that happened. */
    Q_PROPERTY(QVariantList recent READ recent NOTIFY changed)
    /** Of each page: how many things there are to review, and how bad they are. */
    Q_PROPERTY(QVariantMap badges READ badges NOTIFY changed)
    /** Settings that could not be applied. */
    Q_PROPERTY(QStringList diagnostics READ diagnostics NOTIFY changed)
public:
    using QObject::QObject;

    bool isLoaded() const;
    bool isBusy() const;
    bool isActing() const;
    QString severity() const;
    QString title() const;
    QString subtitle() const;
    QVariantList pending() const;
    QVariantList areas() const;
    QVariantList recent() const;
    QVariantMap badges() const;
    QStringList diagnostics() const;

    void setReport(const Report &report);

    /** Reads everything again. If it was already reading, it starts over at the end. */
    Q_INVOKABLE void refresh();
    /** Reads only the alerts, for when they are what has changed. */
    void refreshAlerts();
    /** Tells about a notice that has just come, and what it has changed. */
    void announce(qint64 notice);
    /** Runs an action of the engine, which may ask for the password of an administrator. */
    Q_INVOKABLE void run(const QString &action);
    /** Runs what fixes something. What can bring trouble is asked about first, with fixAsked(). */
    Q_INVOKABLE void fix(const QString &action);
    /** Fixes at once everything in a page that needs no question. */
    Q_INVOKABLE void fixAll(const QString &page);
    /** Asks the engine for a change, tells how it went, and reads everything again. */
    Q_INVOKABLE void act(const QString &method, const QVariantMap &arguments = {});
    /** Tells something for a while. */
    Q_INVOKABLE void tell(const QString &text, bool failed = false);
    Q_INVOKABLE void copy(const QString &text);
    /** Saves a report in the downloads folder. @param format "md" or "json" */
    Q_INVOKABLE void saveReport(const QString &format);
    Q_INVOKABLE QString pageTitle(const QString &page) const;

Q_SIGNALS:
    void changed();
    void busyChanged();
    void actingChanged();
    /** A change has ended, well or not. @param value what the engine answered */
    void acted(const QString &method, bool done, const QVariant &value);
    /** The window has to ask whether to run this action. */
    void fixAsked(const QString &action);
    /** Something to tell for a while. */
    void message(const QString &text, bool failed);
    /** A new notice, with its time to open it. */
    void noticed(const QString &text, const QString &severity, qint64 time);

private:
    void work(int change);

    Report m_report;
    QJsonObject m_audit;
    qint64 m_announced = 0;
    QStringList m_diagnostics;
    int m_working = 0;
    int m_acting = 0;
    bool m_loaded = false;
    bool m_reading = false;
    bool m_again = false;
};
