#include "timeline.h"

#include <QCoreApplication>
#include <QJsonArray>
#include <QJsonDocument>
#include <QStandardPaths>
#include <QTemporaryDir>
#include <QTest>

using namespace Qt::StringLiterals;

class TimelineTest : public QObject
{
    Q_OBJECT

    static QJsonObject notice(qint64 time, const QString &page, const QStringList &alerts = {})
    {
        return {{u"title"_s, u"Access to a vault"_s},
                {u"body"_s, u"helper opened data"_s},
                {u"page"_s, page},
                {u"critical"_s, true},
                {u"review"_s, true},
                {u"details"_s, u"raw"_s},
                {u"time"_s, time},
                {u"read"_s, false},
                {u"resolved_at"_s, QJsonValue::Null},
                {u"edr_ids"_s, QJsonArray::fromStringList(alerts)}};
    }
    static QJsonObject alert(const QString &id)
    {
        return {{u"id"_s, id},
                {u"timestamp"_s, u"12:00:00"_s},
                {u"source"_s, u"live-heuristic"_s},
                {u"severity"_s, u"critical"_s},
                {u"rule_id"_s, u"AEGIS-EDR-001"_s},
                {u"pid"_s, QCoreApplication::applicationPid()},
                {u"process_name"_s, u"helper"_s},
                {u"shown"_s, QJsonObject{{u"title"_s, u"Alert"_s}}}};
    }
    static QStringList ids(const QList<Event> &events, const EventFilter &filter)
    {
        QStringList found;
        for (const Event &event : events) {
            if (filter.matches(event)) {
                found.append(event.id);
            }
        }
        return found;
    }

private Q_SLOTS:
    void anAlertWithANoticeIsToldOnce()
    {
        const QList<Event> events =
            timelineFrom({{u"notices"_s, QJsonArray{notice(2'000'000, u"edr"_s, {u"1"_s})}}, {u"alerts"_s, QJsonArray{alert(u"1"_s), alert(u"2"_s)}}}, {});
        QCOMPARE(events.size(), 2);
        const Event &told = events.constLast();
        QCOMPARE(told.id, u"notice:2000000"_s);
        QCOMPARE(told.pid, QCoreApplication::applicationPid());
        QCOMPARE(told.started, processStart(QCoreApplication::applicationPid()));
        QVERIFY(!told.started.isEmpty());
        QVERIFY(told.pending);
        QCOMPARE(told.mark, alertKey(alert(u"1"_s)));
    }

    void whatWasSeenSeveralTimesSaysHowMany()
    {
        const qint64 last = QDateTime::currentMSecsSinceEpoch() * 1000;
        QJsonObject seen = notice(2'000'000, u"edr"_s);
        seen[u"repeated"_s] = QJsonObject{{u"times"_s, 491}, {u"last"_s, last}};
        const QList<Event> events = timelineFrom({{u"notices"_s, QJsonArray{seen, notice(1'000'000, u"edr"_s)}}}, {});
        QCOMPARE(events[0].summary, u"491 times, the last one: %1 · helper opened data"_s.arg(shortTime(last)));
        QCOMPARE(events[0].time, 2'000'000); // it is still the same notice
        QCOMPARE(events[1].summary, u"helper opened data"_s);
    }

    void whatServicesWriteIsOnlyShownWhenAskedFor()
    {
        const QJsonObject query{{u"source"_s, u"blocky"_s},
                                {u"severity"_s, u"ok"_s},
                                {u"summary"_s, u"Blocked"_s},
                                {u"detail"_s, u"ads.example.com"_s},
                                {u"sort_key"_s, 1'700'000'000}};
        QJsonObject fromSensor = query;
        fromSensor[u"source"_s] = u"edr"_s;
        const QList<Event> events =
            timelineFrom({{u"notices"_s, QJsonArray{notice(3'000'000, u"dns"_s)}},
                          {u"changes"_s, QJsonArray{QJsonObject{{u"time"_s, 4'000'000}, {u"label"_s, u"DNS"_s}, {u"success"_s, false}}}},
                          {u"events"_s, QJsonArray{query, query, fromSensor}}},
                         {});
        QCOMPARE(events.size(), 4); // the alerts of the sensors come apart
        QCOMPARE(ids(events, {}), QStringList{u"notice:3000000"_s});
        QCOMPARE(ids(events, {.history = true}), QStringList{u"change:4000000"_s});
        QCOMPARE(ids(events, {.history = true, .kind = u"dns"_s}).size(), 2);
        QCOMPARE(ids(events, {.history = true, .kind = u"changes"_s}).size(), 1);
        QCOMPARE(ids(events, {.history = true, .kind = u"alerts"_s}).size(), 1);
        QVERIFY(!EventFilter{.kind = u"all"_s}.needsLive()); // what is pending does not have them
        QCOMPARE(ids(events, {.history = true, .kind = u"all"_s, .words = u"ADS  blocked"_s}).size(), 2);
        QVERIFY(events[0].id != events[1].id); // the list tells them apart
    }

    void whatIsDismissedOrSolvedIsHistory()
    {
        QJsonObject read = notice(1'000'000, u"vaults"_s);
        read[u"read"_s] = true;
        QJsonObject solved = notice(2'000'000, u"dns"_s);
        solved[u"resolved_at"_s] = 2'500'000;
        const QList<Event> events =
            timelineFrom({{u"notices"_s, QJsonArray{read, solved, notice(3'000'000, u"vaults"_s)}}, {u"alerts"_s, QJsonArray{alert(u"1"_s), alert(u"2"_s)}}},
                         {alertKey(alert(u"1"_s))});
        QCOMPARE(events.size(), 5);
        const QStringList pending{u"alert:"_s + alertKey(alert(u"2"_s)), u"notice:3000000"_s};
        QCOMPARE(ids(events, {}), pending);
        QCOMPARE(ids(events, {.history = true}), (QStringList{u"alert:"_s + alertKey(alert(u"1"_s)), u"notice:2000000"_s, u"notice:1000000"_s}));
        QVERIFY(ids(events, {.words = u"nothing"_s}).isEmpty());
        QCOMPARE(events[3].resolved, 2'500'000);
    }

    void aSolvedProblemHasNothingPending()
    {
        QJsonObject json = notice(1'000'000, u"dns"_s);
        json[u"critical"_s] = false;
        json[u"review"_s] = false;
        json[u"resolved_at"_s] = 1'000'000;
        const Event event = timelineFrom({{u"notices"_s, QJsonArray{json}}}, {}).constFirst();
        QCOMPARE(event.severity, Severity::Ok);
        QCOMPARE(event.resolved, 0);
        QVERIFY(!event.pending);
    }

    void marks()
    {
        const QTemporaryDir state;
        qputenv("XDG_STATE_HOME", state.path().toUtf8());
        QVERIFY(readMarks().isEmpty());
        QVERIFY(addReadMarks({u"a"_s, u"b"_s}));
        QVERIFY(addReadMarks({u"b"_s, u"c"_s}));
        QCOMPARE(readMarks(), (QSet<QString>{u"a"_s, u"b"_s, u"c"_s}));

        const QString path = state.filePath(u"aegis/edr-read.json"_s);
        QCOMPARE(QFile::permissions(path) & (QFile::ReadGroup | QFile::ReadOther), QFile::Permissions());
        QFile file(path);
        QVERIFY(file.open(QFile::ReadWrite));
        QCOMPARE(QJsonDocument::fromJson(file.readAll()).array(), (QJsonArray{u"a"_s, u"b"_s, u"c"_s}));

        QStringList many;
        for (int i = 0; i < 1000; ++i) {
            many.append(QString::number(i));
        }
        QVERIFY(addReadMarks(many));
        QCOMPARE(readMarks().size(), 1000);

        // What is not understood is not written over.
        QFile broken(path);
        QVERIFY(broken.open(QFile::WriteOnly) && broken.write("{") == 1);
        broken.close();
        QVERIFY(!addReadMarks({u"d"_s}));
        QCOMPARE(QFileInfo(path).size(), 1);
    }
};

QTEST_GUILESS_MAIN(TimelineTest)

#include "timelinetest.moc"
