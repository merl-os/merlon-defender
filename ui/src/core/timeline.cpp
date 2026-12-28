#include "timeline.h"

#include <KLocalizedString>
#include <QDateTime>
#include <QHash>
#include <QJsonArray>
#include <algorithm>

using namespace Qt::StringLiterals;

namespace
{
QString sourceOf(const QString &page)
{
    if (page == "opensnitch"_L1) {
        return u"firewall"_s;
    }
    static const QStringList known{u"edr"_s, u"dns"_s, u"vpn"_s, u"vaults"_s};
    return known.contains(page) ? page : u"system"_s;
}

QString everythingAbout(const Alert &alert)
{
    QStringList lines{i18nc("@info %2 is a sensor", "Rule: %1 (%2)", alert.rule, alert.sensor),
                      alert.pid > 0 ? i18nc("@info %2 is its number", "Process: %1 (PID %2)", alert.process, QString::number(alert.pid))
                                    : i18nc("@info", "Process: %1", alert.process)};
    const auto add = [&lines](const QString &value, const QString &line) {
        if (!value.isEmpty()) {
            lines.append(line);
        }
    };
    add(alert.program, i18nc("@info", "Program: %1", alert.program));
    add(alert.target, i18nc("@info what it used", "Target: %1", alert.target));
    add(alert.detail, i18nc("@info", "Details: %1", alert.detail));
    return lines.join(u'\n');
}

void addProcess(Event &event, const Alert &alert)
{
    event.mark = alert.key;
    if (alert.running) {
        event.process = alert.process;
        event.pid = alert.pid;
        event.started = processStart(alert.pid);
    }
}

Event fromNotice(const Notice &notice)
{
    // Those that only tell that something was solved have nothing pending.
    const bool recovery = !notice.review && notice.resolved > 0;
    QString details = notice.details.isEmpty() ? notice.body : notice.details;
    if (!details.startsWith(notice.title)) {
        details.prepend(notice.title + u'\n');
    }
    // How many goes first: the row cuts what does not fit.
    QStringList summary;
    if (notice.times > 1) {
        summary.append(i18ncp("@info %2 is a time, with its date if it was not today", "%1 time, the last one: %2", "%1 times, the last one: %2", notice.times, shortTime(notice.last)));
    }
    if (notice.body != notice.title) {
        summary.append(notice.body);
    }
    return {.id = u"notice:%1"_s.arg(notice.time),
            .time = notice.time,
            .severity = notice.critical ? Severity::Critical
                : notice.review         ? Severity::Warning
                : recovery              ? Severity::Ok
                                        : Severity::None,
            .source = sourceOf(notice.page),
            .title = notice.title,
            .summary = summary.join(u" · "_s),
            .details = details,
            .page = notice.page == "overview"_L1 ? QString() : notice.page,
            .pending = notice.pending(),
            .resolved = recovery ? 0 : notice.resolved,
            .notice = notice.time};
}

Event fromAlert(const Alert &alert, bool read)
{
    Event event{.id = u"alert:"_s + alert.key,
                .time = alert.time,
                .severity = alert.severity,
                .source = u"edr"_s,
                .title = alert.title,
                .summary = alert.body,
                .details = everythingAbout(alert),
                .page = u"edr"_s,
                .pending = !read,
                .alert = alert.id,
                .rule = alert.rule};
    addProcess(event, alert);
    return event;
}

Event fromChange(const QJsonObject &json)
{
    const qint64 time = json["time"_L1].toInteger();
    const bool done = json["success"_L1].toBool();
    const QString from =
        json["window"_L1].toBool() ? i18nc("@info where a change was made", "From the window") : i18nc("@info where a change was made", "From the terminal");
    const QString result = done ? i18nc("@info result of a change", "Done") : i18nc("@info result of a change", "Failed");
    return {.id = u"change:%1"_s.arg(time),
            .time = time,
            .severity = done ? Severity::Ok : Severity::Warning,
            .source = u"changes"_s,
            .title = json["label"_L1].toString(),
            .summary = u"%1 · %2"_s.arg(from, result),
            .details = u"%1\n%2 · %3"_s.arg(json["label"_L1].toString(), from, result)};
}

Event fromService(const QJsonObject &json)
{
    const QString name = json["source"_L1].toString();
    const QString status = json["severity"_L1].toString();
    const QString summary = json["summary"_L1].toString();
    const QString detail = json["detail"_L1].toString();
    const qint64 seconds = json["sort_key"_L1].toInteger();
    const QString raw = json["raw"_L1].toString();
    return {.id = u"live:%1:%2:%3:%4"_s.arg(name, QString::number(seconds), summary, detail),
            .time = seconds > 0 ? seconds * 1'000'000 : QDateTime::currentMSecsSinceEpoch() * 1000,
            .severity = status == "critical"_L1               ? Severity::Critical
                : status == "warn"_L1 || status == "error"_L1 ? Severity::Warning
                : status == "ok"_L1                           ? Severity::Ok
                                                              : Severity::None,
            .source = name == "blocky"_L1 ? u"dns"_s
                : name == "opensnitch"_L1 ? u"firewall"_s
                                          : u"vaults"_s,
            .title = summary,
            .summary = detail,
            .details = raw.isEmpty() ? u"%1\n%2"_s.arg(summary, detail) : raw,
            .live = true};
}
}

QList<Event> timelineFrom(const QJsonObject &json, const QSet<QString> &marks)
{
    QList<Event> events;
    QList<Alert> alerts;
    for (const QJsonArray seen = json["alerts"_L1].toArray(); const QJsonValue &alert : seen) {
        alerts.append(Alert::from(alert.toObject()));
    }
    // An alert that has a notice is not told twice, but the notice gets its process.
    for (const QJsonArray notices = json["notices"_L1].toArray(); const QJsonValue &value : notices) {
        const Notice notice = Notice::from(value.toObject());
        Event event = fromNotice(notice);
        alerts.removeIf([&](const Alert &alert) {
            const bool same = sameEvent(notice, alert);
            if (same && (event.mark.isEmpty() || alert.running)) {
                addProcess(event, alert);
            }
            return same;
        });
        events.append(event);
    }
    for (const Alert &alert : std::as_const(alerts)) {
        events.append(fromAlert(alert, marks.contains(alert.key)));
    }
    for (const QJsonArray changes = json["changes"_L1].toArray(); const QJsonValue &change : changes) {
        events.append(fromChange(change.toObject()));
    }
    for (const QJsonArray live = json["events"_L1].toArray(); const QJsonValue &event : live) {
        if (event["source"_L1].toString() != "edr"_L1) { // they are the alerts
            events.append(fromService(event.toObject()));
        }
    }
    std::ranges::stable_sort(events, std::greater(), &Event::time);

    QHash<QString, int> times;
    for (Event &event : events) {
        if (const int before = times[event.id]++; before > 0) {
            event.id += u"#%1"_s.arg(before);
        }
    }
    return events;
}

bool EventFilter::matches(const Event &event) const
{
    const auto isKind = [&] {
        if (kind == "relevant"_L1) {
            return !event.live;
        } else if (kind == "alerts"_L1) {
            return needsReview(event.severity) && !event.live;
        }
        return kind == "all"_L1 || kind == event.source;
    };
    if (event.pending == history || (history && !isKind())) {
        return false;
    }
    const QString text = QStringList{event.title, event.summary, event.details, sourceName(event.source)}.join(u'\n');
    return std::ranges::all_of(words.split(u' ', Qt::SkipEmptyParts), [&text](const QString &word) {
        return text.contains(word, Qt::CaseInsensitive);
    });
}

bool EventFilter::needsLive() const
{
    static const QStringList kinds{u"all"_s, u"dns"_s, u"firewall"_s, u"vaults"_s};
    return history && kinds.contains(kind);
}

QString sourceName(const QString &source)
{
    if (source == "firewall"_L1) {
        return pageTitle(u"opensnitch"_s);
    } else if (source == "changes"_L1) {
        return i18nc("@label where an event comes from", "Changes");
    }
    return pageTitle(source);
}
