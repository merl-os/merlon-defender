#include "activity.h"

#include "engine.h"

#include <KLocalizedString>
#include <QClipboard>
#include <QDateTime>
#include <QGuiApplication>
#include <QJsonArray>
#include <QLocale>
#include <QtConcurrentRun>

using namespace Qt::StringLiterals;
using namespace std::chrono_literals;

namespace
{
QDateTime dateTime(qint64 microseconds)
{
    return QDateTime::fromMSecsSinceEpoch(microseconds / 1000);
}

QString dayName(const QDate &day)
{
    const QDate today = QDate::currentDate();
    if (day == today) {
        return i18nc("@title:group day", "Today");
    } else if (day == today.addDays(-1)) {
        return i18nc("@title:group day", "Yesterday");
    }
    QString name = QLocale().toString(day, QLocale::LongFormat);
    name[0] = name[0].toUpper();
    return name;
}
}

Activity::Activity(QObject *parent)
    : QAbstractListModel(parent)
{
    m_timer.setInterval(5s);
    connect(&m_timer, &QTimer::timeout, this, &Activity::refresh);
}

QHash<int, QByteArray> Activity::roleNames() const
{
    return {
        {IdRole, "eventId"},
        {SeverityRole, "severity"},
        {TitleRole, "title"},
        {SummaryRole, "summary"},
        {DetailsRole, "details"},
        {SourceRole, "source"},
        {TimeRole, "time"},
        {FullTimeRole, "fullTime"},
        {DayRole, "day"},
        {PendingRole, "pending"},
        {ResolvedRole, "resolved"},
        {PageRole, "page"},
        {ProcessRole, "process"},
        {PidRole, "pid"},
    };
}

int Activity::rowCount(const QModelIndex &parent) const
{
    return parent.isValid() ? 0 : int(m_shown.size());
}

QVariant Activity::data(const QModelIndex &index, int role) const
{
    if (!checkIndex(index, CheckIndexOption::IndexIsValid)) {
        return {};
    }
    const Event &event = m_shown[index.row()];
    switch (role) {
    case IdRole:
        return event.id;
    case SeverityRole:
        return event.severity == Severity::None ? u"info"_s : severityName(event.severity);
    case TitleRole:
        return event.title;
    case SummaryRole:
        return event.summary;
    case DetailsRole:
        return event.details;
    case SourceRole:
        return sourceName(event.source);
    case TimeRole:
        return QLocale().toString(dateTime(event.time).time(), QLocale::ShortFormat);
    case FullTimeRole:
        return QLocale().toString(dateTime(event.time), QLocale::LongFormat);
    case DayRole:
        return dayName(dateTime(event.time).date());
    case PendingRole:
        return event.pending;
    case ResolvedRole:
        return event.resolved > 0 ? shortTime(event.resolved) : QString();
    case PageRole:
        return event.page;
    case ProcessRole:
        return event.process;
    case PidRole:
        return event.started.isEmpty() ? 0 : event.pid;
    }
    return {};
}

bool Activity::isHistory() const
{
    return m_filter.history;
}

void Activity::setHistory(bool history)
{
    if (history == m_filter.history) {
        return;
    }
    m_filter.history = history;
    setOpen({});
    Q_EMIT filterChanged();
    filter();
    updateTimer();
    if (m_filter.needsLive()) {
        refresh();
    }
}

QString Activity::kind() const
{
    return m_filter.kind;
}

void Activity::setKind(const QString &kind)
{
    if (kind == m_filter.kind) {
        return;
    }
    m_filter.kind = kind;
    Q_EMIT filterChanged();
    filter();
    updateTimer();
    if (m_filter.needsLive()) {
        refresh();
    }
}

QString Activity::words() const
{
    return m_filter.words;
}

void Activity::setWords(const QString &words)
{
    if (words != m_filter.words) {
        m_filter.words = words;
        Q_EMIT filterChanged();
        filter();
    }
}

bool Activity::isLive() const
{
    return m_filter.needsLive();
}

void Activity::setPaused(bool paused)
{
    if (paused != m_paused) {
        m_paused = paused;
        Q_EMIT pausedChanged();
        updateTimer();
    }
}

void Activity::setWatched(bool watched)
{
    if (watched == m_watched) {
        return;
    }
    m_watched = watched;
    Q_EMIT watchedChanged();
    if (watched && !m_paused) {
        refresh();
    }
    updateTimer();
}

QString Activity::open() const
{
    return m_open;
}

int Activity::count() const
{
    return int(m_shown.size());
}

int Activity::pending() const
{
    return int(std::ranges::count(m_events, true, &Event::pending));
}

bool Activity::isLoaded() const
{
    return m_loaded;
}

void Activity::setEvents(const QList<Event> &events)
{
    m_events = events;
    m_loaded = true;
    filter();
    if (!m_wanted.isEmpty()) {
        const QString id = std::exchange(m_wanted, {});
        if (const Event *wanted = find(id)) {
            setHistory(!wanted->pending);
        }
        if (id != m_open) {
            toggle(id);
        }
        const auto row = std::ranges::find(m_shown, id, &Event::id);
        if (row != m_shown.end()) {
            Q_EMIT found(int(row - m_shown.begin()));
        }
    }
}

void Activity::refresh()
{
    const int reading = ++m_reading;
    QtConcurrent::run([live = m_filter.needsLive()] {
        Answer answer = Engine::ask(u"timeline"_s, {{u"live"_s, live}});
        return std::pair(answer.error, timelineFrom(answer.value.toObject(), readMarks()));
    }).then(this, [this, reading](const std::pair<QString, QList<Event>> &read) {
        if (reading != m_reading) {
            return;
        }
        if (read.first.isEmpty()) {
            setEvents(read.second);
        } else {
            Q_EMIT message(read.first, true);
        }
    });
}

void Activity::toggle(const QString &id)
{
    setOpen(id == m_open ? QString() : id);
}

void Activity::showNotice(qint64 time)
{
    m_wanted = u"notice:%1"_s.arg(time);
    setWords({});
    if (m_filter.kind != "all"_L1) {
        setKind(u"relevant"_s);
    }
    refresh();
}

void Activity::dismiss(const QString &id)
{
    const auto event = std::ranges::find(m_events, id, &Event::id);
    if (event != m_events.end() && event->pending) {
        dismiss(QList<Event *>{&*event});
    }
}

void Activity::dismissAll()
{
    QList<Event *> events;
    for (Event &event : m_events) {
        if (event.pending) {
            events.append(&event);
        }
    }
    dismiss(events);
}

void Activity::clearHistory()
{
    Engine::request(u"clear-history"_s).then(this, [this](const Answer &answer) {
        const bool done = answer.error.isEmpty();
        Q_EMIT message(done ? i18nc("@info", "The history is empty") : answer.error, !done);
        setOpen({});
        refresh();
        Q_EMIT alertsChanged();
    });
}

void Activity::endProcess(const QString &id)
{
    const Event *event = find(id);
    if (!event || event->pid <= 0) {
        return;
    }
    // The number may be that of another process by now.
    if (event->started.isEmpty() || processStart(event->pid) != event->started) {
        Q_EMIT message(i18nc("@info", "That process has already ended"), false);
        refresh();
        return;
    }
    act(u"end-process"_s, {{u"pid"_s, event->pid}});
}

void Activity::allowProcess(const QString &id)
{
    if (const Event *event = find(id); event && !event->process.isEmpty()) {
        act(u"allow-process"_s, {{u"name"_s, event->process}});
    }
}

void Activity::copy(const QString &id)
{
    if (const Event *event = find(id)) {
        QGuiApplication::clipboard()->setText(event->details);
        Q_EMIT message(i18nc("@info", "Details copied"), false);
    }
}

void Activity::filter()
{
    QList<Event> next;
    std::ranges::copy_if(m_events, std::back_inserter(next), [this](const Event &event) {
        return m_filter.matches(event);
    });
    // Row by row, so that the list stays where it was.
    QSet<QString> ids;
    for (const Event &event : std::as_const(next)) {
        ids.insert(event.id);
    }
    for (int row = int(m_shown.size()) - 1; row >= 0; --row) {
        if (!ids.contains(m_shown[row].id)) {
            beginRemoveRows({}, row, row);
            m_shown.removeAt(row);
            endRemoveRows();
        }
    }
    for (int row = 0; row < next.size(); ++row) {
        const Event &event = next[row];
        int from = row;
        while (from < m_shown.size() && m_shown[from].id != event.id) {
            ++from;
        }
        if (from == m_shown.size()) {
            beginInsertRows({}, row, row);
            m_shown.insert(row, event);
            endInsertRows();
            continue;
        }
        if (from != row) {
            beginMoveRows({}, from, from, {}, row);
            m_shown.move(from, row);
            endMoveRows();
        }
        if (m_shown[row] != event) {
            m_shown[row] = event;
            Q_EMIT dataChanged(index(row), index(row));
        }
    }
    Q_EMIT changed();
}

void Activity::setOpen(const QString &id)
{
    if (id != m_open) {
        m_open = id;
        Q_EMIT openChanged();
    }
}

void Activity::dismiss(const QList<Event *> &events)
{
    if (events.isEmpty()) {
        return;
    }
    QJsonArray times;
    QJsonArray alerts;
    QStringList marks;
    for (Event *event : events) {
        event->pending = false;
        if (event->id == m_open) {
            setOpen({});
        }
        if (event->notice > 0) {
            times.append(event->notice);
        } else {
            alerts.append(QJsonObject{
                {u"title"_s, event->title},
                {u"body"_s, event->summary},
                {u"details"_s, event->details},
                {u"page"_s, event->page},
                {u"critical"_s, event->severity == Severity::Critical},
                {u"review"_s, true},
                {u"time"_s, event->time},
                {u"rules"_s, QJsonArray{event->rule}},
                {u"edr_ids"_s, QJsonArray{event->alert}},
            });
        }
        if (!event->mark.isEmpty()) {
            marks.append(event->mark);
        }
    }
    filter();
    ++m_reading; // one that began before would bring them back
    QtConcurrent::run([times, alerts, marks] {
        const bool marked = marks.isEmpty() || addReadMarks(marks);
        const Answer answer = Engine::ask(u"dismiss"_s, {{u"times"_s, times}, {u"alerts"_s, alerts}});
        return marked ? answer.error : i18nc("@info", "The alerts could not be dismissed");
    }).then(this, [this](const QString &error) {
        if (!error.isEmpty()) {
            Q_EMIT message(error, true);
        }
        refresh();
        Q_EMIT alertsChanged();
    });
}

void Activity::act(const QString &method, const QJsonObject &arguments)
{
    Engine::request(method, arguments).then(this, [this](const Answer &answer) {
        const bool done = answer.error.isEmpty() && answer.value["success"_L1].toBool();
        Q_EMIT message(answer.error.isEmpty() ? answer.value["message"_L1].toString() : answer.error, !done);
        refresh();
        Q_EMIT alertsChanged();
    });
}

void Activity::updateTimer()
{
    if (!m_watched || m_paused || !m_filter.needsLive()) {
        m_timer.stop();
    } else if (!m_timer.isActive()) {
        m_timer.start();
    }
}

const Event *Activity::find(const QString &id) const
{
    const auto event = std::ranges::find(m_events, id, &Event::id);
    return event == m_events.end() ? nullptr : &*event;
}
