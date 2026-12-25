#pragma once

#include "report.h"

/** Something that happened: a notice, an alert, a change made with these programs, or what a service wrote. */
struct Event {
    QString id;
    /** Microseconds since 1970. */
    qint64 time = 0;
    Severity severity = Severity::None;
    /** "edr", "dns", "vpn", "firewall", "vaults", "system" or "changes". */
    QString source;
    QString title;
    QString summary;
    /** Everything that is known, to be copied. */
    QString details;
    /** Page where something can be done about it. */
    QString page;
    /** What the services write all the time. */
    bool live = false;
    bool unread = false;
    /** When it was solved, or 0. */
    qint64 resolved = 0;

    /** What marks it as read: the notice, and the key of the alert. */
    qint64 notice = 0;
    QString mark;

    /** The process, if it was running and can be ended or allowed. */
    QString process;
    qint64 pid = 0;
    QByteArray started;

    bool operator==(const Event &) const = default;
};

/** @param json as the engine gives it, with the most recent first in the result
 *  @param marks keys of the alerts that were read */
QList<Event> timelineFrom(const QJsonObject &json, const QSet<QString> &marks);

struct EventFilter {
    /** "relevant" (all but what the services write), "unread", "all", "alerts", or a source. */
    QString kind = QStringLiteral("relevant");
    QString words;
    /** The one being read: it stays in the list although it is no longer unread. */
    QString open;

    bool matches(const Event &event) const;
    /** Whether it can show what the services write. */
    bool needsLive() const;
};

QString sourceName(const QString &source);
