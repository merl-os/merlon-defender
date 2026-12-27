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
    /** Neither dismissed nor solved. The rest is the history. */
    bool pending = false;
    /** When it was solved, or 0. */
    qint64 resolved = 0;

    /** What marks it as dismissed: the notice, and the key of the alert. */
    qint64 notice = 0;
    QString mark;
    /** Of an alert without a notice: its id and its rule, to save it in the history. */
    QString alert;
    QString rule;

    /** The process, if it was running and can be ended or allowed. */
    QString process;
    qint64 pid = 0;
    QByteArray started;

    bool operator==(const Event &) const = default;
};

/** @param json as the engine gives it, with the most recent first in the result
 *  @param marks keys of the alerts that were dismissed */
QList<Event> timelineFrom(const QJsonObject &json, const QSet<QString> &marks);

struct EventFilter {
    /** What is no longer pending, instead of what is. */
    bool history = false;
    /** In the history: "relevant" (all but what the services write), "all", "alerts", or a source. */
    QString kind = QStringLiteral("relevant");
    QString words;

    bool matches(const Event &event) const;
    /** Whether it can show what the services write. */
    bool needsLive() const;
};

QString sourceName(const QString &source);
