#include "security.h"

#include "engine.h"

#include <KLocalizedString>
#include <QClipboard>
#include <QDateTime>
#include <QDir>
#include <QGuiApplication>
#include <QJsonArray>
#include <QJsonDocument>
#include <QSaveFile>
#include <QStandardPaths>
#include <QtConcurrentRun>

using namespace Qt::StringLiterals;

namespace
{
constexpr int s_alerts = 3;
constexpr int s_recent = 5;

QVariantMap row(const Check &check)
{
    return {
        {u"severity"_s, severityName(check.severity)},
        {u"title"_s, check.title},
        {u"detail"_s, check.detail},
        {u"suggestion"_s, check.suggestion},
        {u"page"_s, check.page},
        {u"place"_s, pageTitle(check.page)},
        {u"fix"_s, check.fix},
        {u"fixText"_s, check.fixText},
        {u"together"_s, fixesTogether(check.fix)},
    };
}

/** What a reading gives, or why it could not be done. */
struct Reading {
    Report report;
    QJsonObject audit;
    QStringList diagnostics;
    QString error;
};

Reading readAll()
{
    // The two that take long, at once.
    QFuture<Answer> sensors = Engine::request(u"sensors"_s);
    const Answer audit = Engine::ask(u"audit"_s);
    const Answer notices = Engine::ask(u"notices"_s);
    const Answer diagnostics = Engine::ask(u"diagnostics"_s);
    const Answer seen = sensors.result();
    for (const Answer &answer : {audit, seen, notices, diagnostics}) {
        if (!answer.error.isEmpty()) {
            return {.error = answer.error};
        }
    }
    return {.report = Report::from(audit.value.toObject(), seen.value.toObject(), notices.value.toArray(), readMarks()),
            .audit = audit.value.toObject(),
            .diagnostics = diagnostics.value.toVariant().toStringList()};
}

Answer save(const QString &format)
{
    const bool json = format == "json"_L1;
    const Answer answer = Engine::ask(json ? u"audit"_s : u"report"_s);
    if (!answer.error.isEmpty()) {
        return answer;
    }
    const QString folder = QStandardPaths::writableLocation(QStandardPaths::DownloadLocation);
    const QString name = u"security-report-%1.%2"_s.arg(QDateTime::currentDateTime().toString(u"yyyyMMdd-HHmmss"_s), json ? u"json"_s : u"md"_s);
    QSaveFile file(QDir(folder).filePath(name));
    QDir().mkpath(folder);
    const QByteArray content = json ? QJsonDocument(answer.value.toObject()).toJson() : answer.value.toString().toUtf8();
    if (!file.open(QFile::WriteOnly) || file.write(content) != content.size() || !file.commit()) {
        return {.error = i18nc("@info", "The report could not be saved: %1", file.errorString())};
    }
    return {.value = file.fileName()};
}
}

bool Security::isLoaded() const
{
    return m_loaded;
}

bool Security::isBusy() const
{
    return m_working > 0;
}

bool Security::isActing() const
{
    return m_acting > 0;
}

QString Security::severity() const
{
    return severityName(m_loaded ? m_report.severity() : Severity::None);
}

QString Security::title() const
{
    return m_loaded ? m_report.title() : i18nc("@info", "Checking your computer…");
}

QString Security::subtitle() const
{
    return m_loaded ? i18ncp("@info %2 is the computer and %3 its system",
                             "%2 · %3 · %1 check done",
                             "%2 · %3 · %1 checks done",
                             m_report.done,
                             m_report.computer,
                             m_report.system)
                    : i18nc("@info", "Looking at the settings and the sensors of the system");
}

QVariantList Security::pending() const
{
    QVariantList alerts;
    const QList<PendingAlert> shown = m_report.alerts.first(std::min<qsizetype>(s_alerts, m_report.alerts.size()));
    for (const PendingAlert &alert : shown) {
        alerts.append(QVariantMap{
            {u"severity"_s, severityName(alert.severity)},
            {u"title"_s, alert.title},
            {u"detail"_s, alert.body},
            {u"page"_s, alert.notice > 0 ? u"activity/%1"_s.arg(alert.notice) : u"activity/pending"_s},
            {u"place"_s, shortTime(alert.time)},
        });
    }
    if (const int more = int(m_report.alerts.size() - shown.size()); more > 0) {
        alerts.append(QVariantMap{
            {u"severity"_s, severityName(Severity::Warning)},
            {u"title"_s, i18ncp("@info", "%1 more pending alert", "%1 more pending alerts", more)},
            {u"page"_s, u"activity/pending"_s},
            {u"place"_s, ::pageTitle(u"activity"_s)},
        });
    }
    const QList<Check> checks = m_report.pending();
    for (const Check &check : checks) {
        alerts.append(row(check));
    }
    return alerts;
}

QVariantList Security::areas() const
{
    QVariantList result;
    for (const Area &area : m_report.areas) {
        QVariantList checks;
        for (const Check &check : area.checks) {
            checks.append(row(check));
        }
        result.append(QVariantMap{
            {u"id"_s, area.id},
            {u"name"_s, area.name},
            {u"glyph"_s, area.glyph},
            {u"severity"_s, severityName(area.severity())},
            {u"summary"_s, area.summary()},
            {u"checks"_s, checks},
            {u"pages"_s, area.pages},
            {u"flatpak"_s, area.flatpak},
        });
    }
    return result;
}

QVariantList Security::recent() const
{
    QVariantList result;
    for (const Notice &notice : m_report.notices.first(std::min<qsizetype>(s_recent, m_report.notices.size()))) {
        result.append(QVariantMap{
            {u"severity"_s, severityName(notice.severity())},
            {u"title"_s, notice.title},
            {u"detail"_s, notice.body == notice.title ? QString() : notice.body},
            {u"page"_s, u"activity/%1"_s.arg(notice.time)},
            {u"place"_s, shortTime(notice.time)},
        });
    }
    return result;
}

QVariantMap Security::badges() const
{
    QMap<QString, QList<Severity>> found;
    const QList<Check> checks = m_report.pending();
    for (const Check &check : checks) {
        found[check.page].append(check.severity);
    }
    for (const PendingAlert &alert : m_report.alerts) {
        found[u"activity"_s].append(alert.severity);
    }
    QVariantMap result;
    for (const auto &[page, severities] : found.asKeyValueRange()) {
        result[page] = QVariantMap{{u"count"_s, severities.size()}, {u"severity"_s, severityName(std::ranges::min(severities))}};
    }
    return result;
}

QStringList Security::diagnostics() const
{
    return m_diagnostics;
}

void Security::setReport(const Report &report)
{
    m_report = report;
    m_loaded = true;
    Q_EMIT changed();
}

void Security::refresh()
{
    if (m_reading) {
        m_again = true;
        return;
    }
    m_reading = true;
    m_again = false;
    work(+1);
    QtConcurrent::run(readAll).then(this, [this](const Reading &reading) {
        m_reading = false;
        if (m_again) {
            refresh(); // something has changed since it started
        } else if (reading.error.isEmpty()) {
            m_diagnostics = reading.diagnostics;
            m_audit = reading.audit;
            setReport(reading.report);
            if (const qint64 time = std::exchange(m_announced, 0); time > 0) {
                const auto notice = std::ranges::find(m_report.notices, time, &Notice::time);
                if (notice != m_report.notices.end()) {
                    const QString text = notice->body == notice->title ? notice->title : u"%1 · %2"_s.arg(notice->title, notice->body);
                    Q_EMIT noticed(text, severityName(notice->severity()), time);
                }
            }
        } else {
            Q_EMIT message(reading.error, true);
        }
        work(-1);
    });
}

void Security::refreshAlerts()
{
    if (m_reading || !m_loaded) {
        refresh();
        return;
    }
    QtConcurrent::run([audit = m_audit] {
        const Answer sensors = Engine::ask(u"sensors"_s);
        const Answer notices = Engine::ask(u"notices"_s);
        return Reading{.report = Report::from(audit, sensors.value.toObject(), notices.value.toArray(), readMarks()), .error = sensors.error + notices.error};
    }).then(this, [this](const Reading &reading) {
        if (!m_reading && reading.error.isEmpty()) { // otherwise a newer one is coming
            setReport(reading.report);
        }
    });
}

void Security::announce(qint64 notice)
{
    m_announced = notice;
    refresh();
}

void Security::run(const QString &action)
{
    act(u"action"_s, {{u"id"_s, action}});
}

void Security::fix(const QString &action)
{
    if (fixAsksFirst(action)) {
        Q_EMIT fixAsked(action);
    } else {
        run(action);
    }
}

void Security::fixAll(const QString &page)
{
    QStringList ids;
    const QList<Check> checks = m_report.pending();
    for (const Check &check : checks) {
        if (check.page == page && fixesTogether(check.fix)) {
            ids.append(check.id);
        }
    }
    act(u"repair"_s, {{u"checks"_s, ids}});
}

void Security::act(const QString &method, const QVariantMap &arguments)
{
    if (++m_acting == 1) {
        Q_EMIT actingChanged();
    }
    work(+1);
    Engine::request(method, QJsonObject::fromVariantMap(arguments)).then(this, [this, method](const Answer &answer) {
        // Not everything that is asked for gives an outcome: without one, it is enough that it did not fail.
        const bool done = answer.error.isEmpty() && answer.value["success"_L1].toBool(true);
        const QString text = answer.error.isEmpty() ? answer.value["message"_L1].toString() : answer.error;
        if (--m_acting == 0) {
            Q_EMIT actingChanged();
        }
        if (!text.isEmpty()) {
            tell(text, !done);
        }
        Q_EMIT acted(method, done, answer.value.toVariant());
        refresh(); // even a failed action can have changed something
        work(-1);
    });
}

void Security::tell(const QString &text, bool failed)
{
    Q_EMIT message(text, failed);
}

void Security::copy(const QString &text)
{
    QGuiApplication::clipboard()->setText(text);
    tell(i18nc("@info", "Copied"));
}

void Security::saveReport(const QString &format)
{
    work(+1);
    QtConcurrent::run(save, format).then(this, [this](const Answer &answer) {
        const bool done = answer.error.isEmpty();
        Q_EMIT message(done ? i18nc("@info", "Report saved in %1", answer.value.toString()) : answer.error, !done);
        work(-1);
    });
}

QString Security::pageTitle(const QString &page) const
{
    return ::pageTitle(page);
}

void Security::work(int change)
{
    const bool before = isBusy();
    m_working += change;
    if (before != isBusy()) {
        Q_EMIT busyChanged();
    }
}
