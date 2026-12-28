#pragma once

#include <QJsonObject>
#include <QList>
#include <QSet>
#include <QString>

/** From the worst to the one that matters least: they are compared and sorted by it. */
enum class Severity {
    Critical,
    Warning,
    Unknown,
    Ok,
    None,
};

/** Name that the interface gives a colour and a badge to. */
QString severityName(Severity severity);
bool needsReview(Severity severity);

/** Whether the action has to be confirmed before: it restarts the computer, or can leave something not working. */
bool fixAsksFirst(const QString &fix);
/** Whether it can be done with others, in one go. */
bool fixesTogether(const QString &fix);

/** One thing that was looked at: a check of the audit, or a sensor. */
struct Check {
    QString id;
    Severity severity = Severity::Unknown;
    QString title;
    QString detail;
    QString suggestion;
    /** Page where it is managed. */
    QString page;
    /** Action of the engine that fixes it, and the text of its button. */
    QString fix;
    QString fixText;
};

/** Checks about the same matter. */
struct Area {
    QString id;
    QString name;
    QString glyph;
    /** Pages where it is managed. */
    QStringList pages;
    QList<Check> checks;
    bool flatpak = false;

    Severity severity() const;
    /** Its status in a few words. */
    QString summary() const;
};

struct Notice {
    /** Microseconds since 1970, which is also what tells it from the others. */
    qint64 time = 0;
    QString title;
    QString body;
    QString page;
    QString details;
    bool critical = false;
    bool review = false;
    /** Dismissed, so it is only in the history. */
    bool read = false;
    /** Microseconds since 1970, or 0 if it is not. */
    qint64 resolved = 0;
    QStringList rules;
    QStringList alerts;
    /** How many times it was seen while it was pending, or 0 if only once. */
    int times = 0;
    /** Microseconds since 1970 of the last of them. */
    qint64 last = 0;

    static Notice from(const QJsonObject &json);
    /** Whether it waits for somebody: neither dismissed nor solved. */
    bool pending() const;
    Severity severity() const;
};

/** Something that a sensor saw. */
struct Alert {
    QString id;
    QString rule;
    QString process;
    QString program;
    QString target;
    QString title;
    QString body;
    QString detail;
    /** Name of the sensor. */
    QString sensor;
    /** Microseconds since 1970. */
    qint64 time = 0;
    /** 0 if it is not known. */
    qint64 pid = 0;
    /** Seen in the programs that are running, so something can be done about the process. */
    bool running = false;
    Severity severity = Severity::Warning;
    /** Tells it from the others in the list of those that were dismissed. */
    QString key;

    static Alert from(const QJsonObject &json);
};

/** A pending notice, or an alert that has no notice yet. */
struct PendingAlert {
    Severity severity = Severity::Warning;
    QString title;
    QString body;
    qint64 time = 0;
    /** 0 if it has none. */
    qint64 notice = 0;
    bool fromSensor = false;
};

/** Everything that was read in one go, so that no two parts of the window contradict each other. */
struct Report {
    QString computer;
    QString system;
    int done = 0;
    int unverified = 0;
    /** With the worst first; the sensors are one more. */
    QList<Area> areas;
    QList<Notice> notices;
    QList<PendingAlert> alerts;

    /** @param marks keys of the alerts that were dismissed */
    static Report from(const QJsonObject &audit, const QJsonObject &sensors, const QJsonArray &notices, const QSet<QString> &marks);

    /** What needs review, with the worst first. */
    QList<Check> pending() const;
    Severity severity() const;
    QString title() const;
};

/** Whether the notice already tells about that alert. */
bool sameEvent(const Notice &notice, const Alert &alert);
/** The file of the marks outlives the program, so the way to make a key must not change. */
QString alertKey(const QJsonObject &alert);
QSet<QString> readMarks();
/** @return false if they could not be saved */
bool addReadMarks(const QStringList &keys);
/** When a process started, or nothing if it is not running: its number alone can be of another one later. */
QByteArray processStart(qint64 pid);
QString pageTitle(const QString &page);
QString shortTime(qint64 microseconds);
