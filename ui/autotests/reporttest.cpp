#include "report.h"
#include "engine.h"

#include <QCryptographicHash>
#include <QJsonArray>
#include <QJsonDocument>
#include <QTest>

using namespace Qt::StringLiterals;

/** The rules that the GTK interface had, with its same cases. */
class ReportTest : public QObject
{
    Q_OBJECT

    static QJsonObject healthySensors()
    {
        return {{u"watchd_active"_s, true},
                {u"enabled_rules"_s, 7},
                {u"auditd_rules_verifiable"_s, true},
                {u"selinux_enforcing"_s, true},
                {u"lsm_boot"_s, QJsonObject{{u"state"_s, u"active"_s}}}};
    }
    static QJsonObject alert(const QString &id)
    {
        return {{u"id"_s, id},
                {u"timestamp"_s, u"12:00:00"_s},
                {u"source"_s, u"tetragon-ebpf"_s},
                {u"severity"_s, u"critical"_s},
                {u"rule_id"_s, u"TETRAGON:aegis-vault-edr"_s},
                {u"process_name"_s, u"cat"_s},
                {u"exe_path"_s, u"/usr/bin/cat"_s},
                {u"target_path"_s, u"/home/u/.ssh/id"_s},
                {u"shown"_s, QJsonObject{{u"title"_s, u"SSH files"_s}, {u"source"_s, u"Tetragon eBPF"_s}}}};
    }
    static QJsonObject check(const QString &id, const QString &status)
    {
        return {{u"id"_s, id}, {u"status"_s, status}, {u"page"_s, u"vpn"_s}, {u"shown"_s, QJsonObject{{u"title"_s, id}}}};
    }
    static QJsonObject audit(const QJsonArray &checks)
    {
        return {{u"shields"_s, QJsonArray{QJsonObject{{u"id"_s, u"network-dns"_s}, {u"checks"_s, checks}}}}};
    }
    static QStringList problems(const QJsonObject &sensors)
    {
        QStringList titles;
        const QList<Check> pending = Report::from({}, sensors, {}, {}).pending();
        for (const Check &check : pending) {
            titles.append(check.title);
        }
        return titles;
    }

private Q_SLOTS:
    void nothingWrong()
    {
        const Report report = Report::from({}, healthySensors(), {}, {});
        QCOMPARE(report.severity(), Severity::Ok);
        QCOMPARE(report.title(), u"Your computer is protected"_s);
        QVERIFY(report.pending().isEmpty()); // a sensor that is not installed is not a problem
    }

    void whatIsWrongIsNeverHidden()
    {
        QJsonObject sensors = healthySensors();
        sensors[u"tetragon_active"_s] = true;
        sensors[u"tetragon_policy_installed"_s] = true;
        sensors[u"tetragon_log"_s] = u"unreadable"_s;
        sensors[u"recent_alerts"_s] = QJsonArray{alert(u"1"_s)};
        const Report report = Report::from({}, sensors, {}, {});
        QCOMPARE(report.severity(), Severity::Critical);
        QCOMPARE(report.title(), u"1 pending alert · 1 item to review"_s);

        const Report read = Report::from({}, sensors, {}, {alertKey(alert(u"1"_s))});
        QVERIFY(read.alerts.isEmpty());
        QCOMPARE(read.severity(), Severity::Warning);
    }

    void aSensorOfAnotherAccountDoesNotProtectThisOne()
    {
        QJsonObject sensors = healthySensors();
        sensors[u"tetragon_active"_s] = true;
        sensors[u"tetragon_policy_installed"_s] = true;
        sensors[u"tetragon_watches_other"_s] = true;
        sensors[u"tetragon_log"_s] = u"unreadable"_s;
        const Check check = Report::from({}, sensors, {}, {}).pending().constFirst();
        QCOMPARE(check.title, u"Process monitoring of another account"_s);
        QCOMPARE(check.fix, u"apply-sensor"_s);
    }

    void whatCannotBeAppliedIsNotOffered()
    {
        QJsonObject sensors = healthySensors();
        sensors[u"tetragon_active"_s] = true;
        sensors[u"tetragon_policy_installed"_s] = true;
        sensors[u"tetragon_log"_s] = u"unreadable"_s;
        QCOMPARE(Report::from({}, sensors, {}, {}).pending().constFirst().fix, u"apply-sensor"_s);

        sensors[u"read_only"_s] = u"Restart the computer"_s;
        const Check check = Report::from({}, sensors, {}, {}).pending().constFirst();
        QCOMPARE(check.title, u"Process events are missing"_s);
        QCOMPARE(check.detail, u"Restart the computer"_s);
        QVERIFY(check.fix.isEmpty());
        QVERIFY(check.fixText.isEmpty());
    }

    void noticesAndAlerts()
    {
        const auto event = [](const QString &name, const QString &target) {
            return u"SSH files · PID 9\n%1 asked for access.\n/usr/bin/%1\n%2"_s.arg(name, target);
        };
        QJsonObject notice{{u"title"_s, u"SSH files"_s},
                           {u"page"_s, u"edr"_s},
                           {u"critical"_s, true},
                           {u"review"_s, true},
                           {u"read"_s, true},
                           {u"time"_s, 1000},
                           {u"rules"_s, QJsonArray{u"TETRAGON:aegis-vault-edr"_s}}};
        const auto pending = [&notice](const QString &details, const QString &id = u"other"_s) {
            notice[u"details"_s] = details;
            notice[u"edr_ids"_s] = QJsonArray{id};
            QJsonObject sensors = healthySensors();
            sensors[u"recent_alerts"_s] = QJsonArray{alert(u"1"_s)};
            return Report::from({}, sensors, {notice}, {}).alerts.size();
        };
        const QString ssh = u"/home/u/.ssh/id"_s;
        QCOMPARE(pending(event(u"cat"_s, ssh)), 0);
        QCOMPARE(pending(event(u"find"_s, ssh)), 1); // another process
        QCOMPARE(pending(event(u"find"_s, ssh), u"1"_s), 0); // it is said to be the same one
        // Both are there, but in different events.
        QCOMPARE(pending(event(u"find"_s, ssh) + "\n\n"_L1 + event(u"cat"_s, u"/home/u/.aws/key"_s)), 1);

        notice[u"read"_s] = false;
        QCOMPARE(pending(event(u"cat"_s, ssh)), 1); // the notice, once
        notice[u"resolved_at"_s] = 2000;
        QCOMPARE(pending(event(u"cat"_s, ssh)), 0);
    }

    void sensorsThatNeedSomething()
    {
        QJsonObject sensors = healthySensors();
        sensors[u"tetragon_policy_installed"_s] = true;
        sensors[u"auditd_active"_s] = true;
        sensors[u"auditd_rules_verifiable"_s] = false;
        QCOMPARE(problems(sensors), QStringList{u"Process monitoring stopped"_s});
        sensors[u"auditd_rules_verifiable"_s] = true;
        sensors[u"watchd_active"_s] = false;
        QCOMPARE(problems(sensors), (QStringList{u"Monitor stopped"_s, u"Process monitoring stopped"_s, u"Incomplete activity log"_s}));
    }

    void aMistakeInTheSettingsCanBeFixed()
    {
        QJsonObject sensors = healthySensors();
        sensors[u"config_error"_s] = u"Line 2: invalid"_s;
        const QList<Check> pending = Report::from({}, sensors, {}, {}).pending();
        QCOMPARE(pending.size(), 1);
        QCOMPARE(pending.constFirst().fix, u"restore-detections"_s);
        QVERIFY(pending.constFirst().detail.contains(u"Line 2"_s));
    }

    /** Every state of the optional sensors, with what the person has decided. */
    void sensorsThatAreNotWanted_data()
    {
        QTest::addColumn<bool>("active");
        QTest::addColumn<bool>("installed");
        QTest::addColumn<bool>("leftOut");
        QTest::addColumn<int>("rules");
        QTest::addColumn<bool>("sensor");
        QTest::addColumn<bool>("running");
        for (int state = 0; state < 64; ++state) {
            const auto bit = [state](int bit) {
                return (state >> bit & 1) != 0;
            };
            if (bit(1) && bit(2)) {
                continue; // the engine only says that it is left out if it is not there
            }
            QTest::addRow("audit %d%d%d, detections %d, sensor %d%d", bit(0), bit(1), bit(2), bit(3), bit(4), bit(5))
                << bit(0) << bit(1) << bit(2) << (bit(3) ? 7 : 0) << bit(4) << bit(5);
        }
    }

    void sensorsThatAreNotWanted()
    {
        QFETCH(bool, active);
        QFETCH(bool, installed);
        QFETCH(bool, leftOut);
        QFETCH(int, rules);
        QFETCH(bool, sensor);
        QFETCH(bool, running);
        QJsonObject sensors = healthySensors();
        sensors[u"auditd_active"_s] = active;
        sensors[u"auditd_rules_installed"_s] = installed;
        sensors[u"audit_left_out"_s] = leftOut;
        sensors[u"enabled_rules"_s] = rules;
        sensors[u"tetragon_policy_installed"_s] = sensor;
        sensors[u"tetragon_active"_s] = sensor && running;
        sensors[u"tetragon_log"_s] = u"readable"_s;

        QStringList expected;
        if (sensor && !running) {
            expected.append(u"Process monitoring stopped"_s); // it was installed, and it does not work
        }
        if (active && !installed && !leftOut) {
            expected.append(u"Incomplete activity log"_s);
        }
        QCOMPARE(problems(sensors), expected);
    }

    void areas()
    {
        const auto area = [](const QStringList &statuses) {
            QJsonArray checks;
            for (const QString &status : statuses) {
                checks.append(check(u"warp-tunnel"_s, status));
            }
            const QList<Area> areas = Report::from(audit(checks), healthySensors(), {}, {}).areas;
            return *std::ranges::find(areas, u"network-dns"_s, &Area::id);
        };
        QCOMPARE(area({u"ok"_s, u"notapplicable"_s}).summary(), u"No action needed"_s);
        QCOMPARE(area({u"notapplicable"_s}).summary(), u"Not applicable"_s);
        QCOMPARE(area({u"ok"_s, u"unknown"_s, u"error"_s}).summary(), u"2 items not verified"_s);

        const Area mixed = area({u"ok"_s, u"warn"_s, u"critical"_s});
        QCOMPARE(mixed.summary(), u"2 items to review"_s);
        QCOMPARE(mixed.checks.constFirst().severity, Severity::Critical);
        QCOMPARE(mixed.checks.constFirst().fix, u"warp-toggle"_s);
        QVERIFY(mixed.checks.constLast().fix.isEmpty()); // that one is fine
    }

    /** The engine says what fixes each check. What restarts the computer, or can bring trouble, asks first. */
    void fixes()
    {
        const auto fixed = [](const QString &status, const QString &fix) {
            QJsonObject json = check(u"x"_s, status);
            json[u"fix"_s] = fix;
            return Report::from(audit({json}), healthySensors(), {}, {}).areas.constFirst().checks.constFirst();
        };
        const Check dumps = fixed(u"warn"_s, u"repair-coredumps-disabled"_s);
        QCOMPARE(dumps.fix, u"repair-coredumps-disabled"_s);
        QCOMPARE(dumps.fixText, u"Fix"_s);
        QVERIFY(fixesTogether(dumps.fix));
        for (const QString &fix : {u"reboot-firmware"_s, u"restart"_s, u"repair-selinux"_s, u"repair-firmware-org.fwupd.hsi.Iommu"_s}) {
            QVERIFY(fixed(u"critical"_s, fix).fixText.endsWith(u'…'));
            QVERIFY(fixAsksFirst(fix));
            QVERIFY(!fixesTogether(fix));
        }
        QVERIFY(!fixesTogether(u"warp-toggle"_s) && !fixesTogether({}));
        QVERIFY(fixed(u"warn"_s, {}).fixText.isEmpty());
        QVERIFY(fixed(u"ok"_s, u"repair-selinux"_s).fix.isEmpty());
    }

    /** The one that the GTK interface wrote in edr-read.json for this alert. */
    void keyOfAnAlert()
    {
        QCryptographicHash hash(QCryptographicHash::Sha256);
        hash.addData(
            QByteArrayView("Tetragon eBPF\0TETRAGON:aegis-vault-edr\0"
                           "1\0\0\0"
                           "12:00:00\0",
                           52));
        QCOMPARE(alertKey(alert(u"1"_s)), QString::fromLatin1(hash.result().toHex()));
    }

    void engine()
    {
        QVERIFY(!Engine::ask(u"nothing"_s).error.isEmpty());
        QVERIFY(Engine::ask(u"notices"_s).value.isArray());
    }
};

QTEST_GUILESS_MAIN(ReportTest)

#include "reporttest.moc"
