#include "report.h"

#include <KLocalizedString>
#include <QCryptographicHash>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QLocale>
#include <QSaveFile>
#include <algorithm>

using namespace Qt::StringLiterals;

namespace
{
/** How many marks are kept. */
constexpr qsizetype s_marks = 1000;
/** Actions of the engine that restart the computer: in the settings of the board, or as usual. */
constexpr auto s_openFirmware = "reboot-firmware"_L1;
constexpr auto s_restart = "restart"_L1;
/** What those that repair a check start with, and then those that change the board. */
constexpr auto s_repair = "repair-"_L1;
constexpr auto s_repairFirmware = "repair-firmware-"_L1;

Severity severityFrom(const QString &status)
{
    if (status == "critical"_L1) {
        return Severity::Critical;
    } else if (status == "warn"_L1) {
        return Severity::Warning;
    } else if (status == "ok"_L1) {
        return Severity::Ok;
    } else if (status == "notapplicable"_L1) {
        return Severity::None;
    }
    return Severity::Unknown;
}

QStringList strings(const QJsonValue &array)
{
    return array.toVariant().toStringList();
}

QByteArray read(const QString &path)
{
    QFile file(path);
    return file.open(QFile::ReadOnly) ? file.readAll() : QByteArray();
}

QString marksFile()
{
    QString state = qEnvironmentVariable("XDG_STATE_HOME");
    if (!QDir::isAbsolutePath(state)) {
        state = QDir::homePath() + "/.local/state"_L1;
    }
    return state + "/aegis/edr-read.json"_L1;
}

template<typename Row>
void worstFirst(QList<Row> &rows)
{
    std::ranges::stable_sort(rows, {}, [](const Row &row) {
        if constexpr (requires { row.severity(); }) {
            return row.severity();
        } else {
            return row.severity;
        }
    });
}

struct About {
    QString name;
    QString glyph;
    QStringList pages;
};

About about(const QString &area, const QString &name)
{
    if (area == "network-dns"_L1) {
        return {i18nc("@title area", "Network, DNS and VPN"), u"preferences-system-network-vpn"_s, {u"dns"_s, u"vpn"_s}};
    } else if (area == "firewalls"_L1) {
        return {i18nc("@title area", "Firewall"), u"preferences-security-firewall"_s, {u"opensnitch"_s}};
    } else if (area == "hardware-firmware"_L1) {
        return {i18nc("@title area", "Hardware and firmware"), u"preferences-devices-cpu"_s, {u"firmware"_s}};
    } else if (area == "vaults"_L1) {
        return {i18nc("@title area", "Vaults and data"), u"preferences-desktop-cryptography"_s, {u"vaults"_s}};
    } else if (area == "isolation"_L1) {
        return {i18nc("@title area", "Application isolation"), u"preferences-desktop-default-applications"_s, {u"plan"_s}};
    } else if (area == "system-updates"_L1) {
        return {i18nc("@title area", "System and updates"), u"system-software-update"_s, {u"services"_s, u"firmware"_s}};
    }
    return {name, u"preferences-security"_s, {}};
}

Check checkFrom(const QJsonObject &json)
{
    const QJsonObject shown = json["shown"_L1].toObject();
    Check check{.id = json["id"_L1].toString(),
                .severity = severityFrom(json["status"_L1].toString()),
                .title = shown["title"_L1].toString(),
                .detail = shown["detail"_L1].toString(),
                .suggestion = shown["remediation"_L1].toString(),
                .page = json["page"_L1].toString()};
    if (!needsReview(check.severity)) {
        return check;
    }
    if (const QString fix = json["fix"_L1].toString(); !fix.isEmpty()) {
        check.fix = fix;
        check.fixText = fix == s_restart ? i18nc("@action:button", "Restart…")
            : fixAsksFirst(fix)          ? i18nc("@action:button", "Turn on…")
                                         : i18nc("@action:button", "Fix");
    } else if (check.id == "warp-tunnel"_L1) {
        check.fix = u"warp-toggle"_s;
        check.fixText = i18nc("@action:button", "Turn on WARP");
    } else if (check.id == "blocky-status"_L1 && json["detail"_L1].toString().contains("PAUSED"_L1)) {
        check.fix = u"blocky-resume"_s;
        check.fixText = i18nc("@action:button", "Resume Blocky");
    }
    return check;
}

/** A sensor that is not installed is not a problem: only those that are and do not work. */
Area sensorsFrom(const QJsonObject &json)
{
    Area area{.id = u"sensors"_s, .name = pageTitle(u"edr"_s), .glyph = u"preferences-security"_s, .pages = {u"edr"_s}};
    const auto add = [&area](Severity severity, const QString &title, const QString &detail, const QString &fix = {}, const QString &fixText = {}) {
        area.checks.append({.severity = severity, .title = title, .detail = detail, .page = u"edr"_s, .fix = fix, .fixText = fixText});
    };
    const auto is = [&json](QLatin1StringView name) {
        return json[name].toBool();
    };
    /** What needs the administration package: if it cannot be used now, it says why instead of offering it. */
    const auto addChange = [&add, reason = json["read_only"_L1].toString()](const QString &title, const QString &detail, const QString &fix, const QString &fixText) {
        if (reason.isEmpty()) {
            add(Severity::Warning, title, detail, fix, fixText);
        } else {
            add(Severity::Warning, title, reason);
        }
    };

    if (is("watchd_active"_L1)) {
        add(Severity::Ok, i18nc("@label sensor", "Background monitor"), i18nc("@info", "Watches the checks, the vaults and the programs all the time"));
    } else {
        add(Severity::Warning, i18nc("@label sensor", "Monitor stopped"), i18nc("@info", "Start the monitor to receive alerts in the background."), u"start-monitor"_s, i18nc("@action:button", "Start"));
    }
    if (const QString error = json["config_error"_L1].toString(); !error.isEmpty()) {
        add(Severity::Warning,
            i18nc("@label sensor", "Your detection settings are not being used"),
            i18nc("@info %1 is where the error is", "Its file has an error, and all the detections are on. %1", error),
            u"restore-detections"_s,
            i18nc("@action:button", "Reset"));
    }
    if (json["enabled_rules"_L1].toInt() == 0) { // all of them come on: somebody has turned them off
        add(Severity::None, i18nc("@label sensor", "Detections off"), i18nc("@info", "Select the activity that you want to watch."));
    }

    const bool policy = is("tetragon_policy_installed"_L1);
    if (is("tetragon_active"_L1)) {
        const QString log = json["tetragon_log"_L1].toString();
        if (!policy) {
            addChange(i18nc("@label sensor", "Monitoring not set up"), i18nc("@info", "Apply the configuration to detect suspicious accesses."), u"apply-sensor"_s, i18nc("@action:button", "Apply"));
        } else if (is("tetragon_watches_other"_L1)) {
            addChange(i18nc("@label sensor", "Process monitoring of another account"),
                      i18nc("@info", "The sensor watches the files of another account of this computer. It can only watch one: apply it here to watch yours."), u"apply-sensor"_s, i18nc("@action:button", "Apply"));
        } else if (log != "readable"_L1) {
            addChange(i18nc("@label sensor", "Process events are missing"),
                      log == "missing"_L1 ? i18nc("@info", "The sensor is active, but it has not created its log yet.")
                                          : i18nc("@info", "Security cannot read the events. Apply the sensor configuration again."), u"apply-sensor"_s, i18nc("@action:button", "Apply"));
        } else {
            add(Severity::Ok,
                i18nc("@label sensor", "Process monitoring (Tetragon)"),
                is("tetragon_enforce_sigkill"_L1) ? i18nc("@info", "Stops the programs that make a suspicious access")
                                                  : i18nc("@info", "Warns about suspicious accesses"));
        }
    } else if (policy) {
        add(Severity::Warning, i18nc("@label sensor", "Process monitoring stopped"), i18nc("@info", "Start the sensor to receive events again."), u"start-sensor"_s, i18nc("@action:button", "Start"));
    } else {
        add(Severity::None, i18nc("@label sensor", "Process monitoring (Tetragon)"), i18nc("@info", "Not installed (optional). Without it, a program that opens a file for a moment is not seen."));
    }

    const QString audit = i18nc("@label sensor", "Kernel audit (auditd)");
    if (!is("auditd_active"_L1)) {
        add(Severity::None, audit, i18nc("@info", "Not active (optional)"));
    } else if (is("auditd_rules_installed"_L1)) {
        add(Severity::Ok, audit, i18nc("@info", "With the rules of Security"));
    } else if (is("audit_left_out"_L1)) {
        add(Severity::None, audit, i18nc("@info", "Without the rules of Security, as you chose"));
    } else if (is("auditd_rules_verifiable"_L1)) {
        addChange(i18nc("@label sensor", "Incomplete activity log"), i18nc("@info", "Install the Security rules to record the accesses."), u"install-audit-rules"_s, i18nc("@action:button", "Install"));
    } else {
        add(Severity::Ok, audit, i18nc("@info", "Its rules can only be checked by an administrator"));
    }

    if (json["lsm_boot"_L1]["state"_L1].toString() == "pending-reboot"_L1) {
        add(Severity::Warning,
            i18nc("@label sensor", "Restart pending"),
            i18nc("@info", "Save your work and restart the computer to turn on the access controls."));
    } else {
        const auto state = [](bool on) {
            return on ? i18nc("@info state of a protection", "on") : i18nc("@info state of a protection", "off");
        };
        const QJsonValue yama = json["yama_ptrace_scope"_L1];
        add(Severity::Ok,
            i18nc("@label sensor", "Kernel security"),
            u"SELinux: %1 · Yama: %2 · BPF LSM: %3 · Landlock: %4"_s.arg(state(is("selinux_enforcing"_L1)),
                                                                         yama.isDouble() ? QString::number(yama.toInt()) : u"?"_s,
                                                                         state(is("bpf_lsm_available"_L1)),
                                                                         state(is("landlock_available"_L1))));
    }
    return area;
}

/** Those of the live sensor only say the time of today. */
qint64 microseconds(const QString &timestamp)
{
    QDateTime time = QDateTime::fromString(timestamp, Qt::ISODateWithMs);
    if (!time.isValid()) {
        const QTime today = QTime::fromString(timestamp.trimmed(), u"HH:mm:ss"_s);
        time = today.isValid() ? QDateTime(QDate::currentDate(), today) : QDateTime::currentDateTime();
    }
    return time.toMSecsSinceEpoch() * 1000;
}

QList<PendingAlert> pendingAlerts(const QList<Notice> &notices, const QList<Alert> &alerts, const QSet<QString> &marks)
{
    QList<PendingAlert> result;
    for (const Notice &notice : notices) {
        if (notice.pending()) {
            result.append({.severity = notice.severity(),
                           .title = notice.title,
                           .body = notice.body == notice.title ? QString() : notice.body,
                           .time = notice.time,
                           .notice = notice.time,
                           .fromSensor = notice.page == "edr"_L1});
        }
    }
    for (const Alert &alert : alerts) {
        const bool told = std::ranges::any_of(notices, [&alert](const Notice &notice) {
            return sameEvent(notice, alert);
        });
        if (!told && !marks.contains(alert.key)) {
            result.append({.severity = alert.severity, .title = alert.title, .body = alert.body, .time = alert.time, .fromSensor = true});
        }
    }
    std::ranges::stable_sort(result, std::greater(), &PendingAlert::time);
    worstFirst(result);
    return result;
}
}

QString severityName(Severity severity)
{
    switch (severity) {
    case Severity::Critical:
        return u"critical"_s;
    case Severity::Warning:
        return u"warning"_s;
    case Severity::Unknown:
        return u"unknown"_s;
    case Severity::Ok:
        return u"ok"_s;
    case Severity::None:
        break;
    }
    return u"none"_s;
}

bool needsReview(Severity severity)
{
    return severity <= Severity::Warning;
}

bool fixAsksFirst(const QString &fix)
{
    return fix == s_openFirmware || fix == s_restart || fix == "repair-selinux"_L1 || fix.startsWith(s_repairFirmware);
}

bool fixesTogether(const QString &fix)
{
    return fix.startsWith(s_repair) && !fixAsksFirst(fix);
}

Severity Area::severity() const
{
    return checks.isEmpty() ? Severity::None : std::ranges::min(checks, {}, &Check::severity).severity;
}

QString Area::summary() const
{
    const auto count = [this](auto matches) {
        return int(std::ranges::count_if(checks, matches, &Check::severity));
    };
    const int pending = count(needsReview);
    const int unverified = count([](Severity severity) {
        return severity == Severity::Unknown;
    });
    if (pending > 0) {
        return i18ncp("@info status of an area", "%1 item to review", "%1 items to review", pending);
    } else if (unverified > 0) {
        return i18ncp("@info status of an area", "%1 item not verified", "%1 items not verified", unverified);
    } else if (severity() == Severity::None) {
        return i18nc("@info status of an area", "Not applicable");
    }
    return i18nc("@info status of an area", "No action needed");
}

Notice Notice::from(const QJsonObject &json)
{
    return {.time = json["time"_L1].toInteger(),
            .title = json["title"_L1].toString(),
            .body = json["body"_L1].toString(),
            .page = json["page"_L1].toString(),
            .details = json["details"_L1].toString(),
            .critical = json["critical"_L1].toBool(),
            .review = json["review"_L1].toBool(),
            .read = json["read"_L1].toBool(),
            .resolved = json["resolved_at"_L1].toInteger(),
            .rules = strings(json["rules"_L1]),
            .alerts = strings(json["edr_ids"_L1]),
            .times = json["repeated"_L1]["times"_L1].toInt(),
            .last = json["repeated"_L1]["last"_L1].toInteger()};
}

Alert Alert::from(const QJsonObject &json)
{
    const QJsonObject shown = json["shown"_L1].toObject();
    return {.id = json["id"_L1].toString(),
            .rule = json["rule_id"_L1].toString(),
            .process = json["process_name"_L1].toString(),
            .program = json["exe_path"_L1].toString(),
            .target = json["target_path"_L1].toString(),
            .title = shown["title"_L1].toString(),
            .body = shown["body"_L1].toString(),
            .detail = json["detail"_L1].toString(),
            .sensor = shown["source"_L1].toString(),
            .time = microseconds(json["timestamp"_L1].toString()),
            .pid = json["pid"_L1].toInteger(),
            .running = json["source"_L1].toString() == "live-heuristic"_L1,
            .severity = severityFrom(json["severity"_L1].toString()) == Severity::Critical ? Severity::Critical : Severity::Warning,
            .key = alertKey(json)};
}

bool Notice::pending() const
{
    return review && !read && !resolved;
}

Severity Notice::severity() const
{
    return resolved ? Severity::Ok : critical ? Severity::Critical : review ? Severity::Warning : Severity::None;
}

bool sameEvent(const Notice &notice, const Alert &alert)
{
    if (notice.page != "edr"_L1) {
        return false;
    }
    if (notice.alerts.contains(alert.id)) {
        return true;
    }
    if (!notice.rules.contains(alert.rule)) {
        return false;
    }
    // Another process can touch the same file, so one event of the notice must have both.
    const QStringList events = notice.details.split("\n\n"_L1);
    return std::ranges::any_of(events, [&alert](const QString &event) {
        const auto has = [&event](const QString &value) {
            return !value.isEmpty() && event.contains(value);
        };
        return (alert.target.isEmpty() || has(alert.target)) && (has(alert.program) || has(alert.process));
    });
}

QString alertKey(const QJsonObject &alert)
{
    QCryptographicHash hash(QCryptographicHash::Sha256);
    const auto add = [&hash](const QByteArray &value) {
        hash.addData(value);
        hash.addData(QByteArrayView("\0", 1));
    };
    add(alert["shown"_L1]["source"_L1].toString().toUtf8());
    for (const QLatin1StringView field : {"rule_id"_L1, "id"_L1, "detail"_L1, "summary"_L1}) {
        add(alert[field].toString().toUtf8());
    }
    // A live scan gives the time of the reading, not that of the event.
    if (alert["source"_L1].toString() != "live-heuristic"_L1) {
        add(alert["timestamp"_L1].toString().toUtf8());
    } else if (const QJsonValue pid = alert["pid"_L1]; pid.isDouble()) {
        if (const QByteArray boot = read(u"/proc/sys/kernel/random/boot_id"_s); !boot.isEmpty()) {
            add(boot);
        }
        if (const QByteArray start = processStart(pid.toInteger()); !start.isEmpty()) {
            add(start);
        }
    }
    return QString::fromLatin1(hash.result().toHex());
}

QByteArray processStart(qint64 pid)
{
    // Field 22, after its name in parentheses.
    const QByteArray stat = read(u"/proc/%1/stat"_s.arg(pid));
    return stat.mid(stat.lastIndexOf(')') + 1).simplified().split(' ').value(19);
}

QSet<QString> readMarks()
{
    const QStringList marks = strings(QJsonDocument::fromJson(read(marksFile())).array());
    return {marks.begin(), marks.end()};
}

bool addReadMarks(const QStringList &keys)
{
    const QFileInfo path(marksFile());
    QStringList marks;
    if (path.exists()) {
        const QJsonDocument saved = QJsonDocument::fromJson(read(path.filePath()));
        if (!saved.isArray()) {
            return false; // better not to write over something that is not understood
        }
        marks = strings(saved.array());
    }
    marks.removeIf([&keys](const QString &mark) {
        return keys.contains(mark);
    });
    marks += keys;
    marks = marks.last(std::min(marks.size(), s_marks));

    constexpr auto mine = QFile::ReadOwner | QFile::WriteOwner;
    QDir().mkpath(path.dir().path() + "/.."_L1);
    QDir().mkdir(path.path(), mine | QFile::ExeOwner);
    QSaveFile file(path.filePath());
    return file.open(QFile::WriteOnly) && file.setPermissions(mine) && file.write(QJsonDocument(QJsonArray::fromStringList(marks)).toJson(QJsonDocument::Compact)) > 0
        && file.commit();
}

QString pageTitle(const QString &page)
{
    if (page == "activity"_L1) {
        return i18nc("@title page", "Activity and alerts");
    } else if (page == "edr"_L1) {
        return i18nc("@title page", "Real-time protection");
    } else if (page == "vaults"_L1) {
        return i18nc("@title page", "Vaults");
    } else if (page == "connections"_L1) {
        return i18nc("@title page", "Connections");
    } else if (page == "dns"_L1) {
        return i18nc("@title page", "DNS and filtering");
    } else if (page == "vpn"_L1) {
        return i18nc("@title page", "VPN");
    } else if (page == "opensnitch"_L1) {
        return i18nc("@title page", "Firewall");
    } else if (page == "system"_L1) {
        return i18nc("@title page", "System");
    } else if (page == "services"_L1) {
        return i18nc("@title page", "Services");
    } else if (page == "firmware"_L1) {
        return i18nc("@title page", "Firmware and BIOS");
    } else if (page == "plan"_L1) {
        return i18nc("@title page", "Hardening plan");
    }
    return i18nc("@title page", "Home");
}

QString shortTime(qint64 microseconds)
{
    const QDateTime time = QDateTime::fromMSecsSinceEpoch(microseconds / 1000);
    const QLocale locale;
    return time.date() == QDate::currentDate() ? locale.toString(time.time(), QLocale::ShortFormat) : locale.toString(time, QLocale::ShortFormat);
}

Report Report::from(const QJsonObject &audit, const QJsonObject &sensors, const QJsonArray &noticeList, const QSet<QString> &marks)
{
    const QJsonObject platform = audit["platform"_L1].toObject();
    const QJsonObject coverage = audit["coverage"_L1].toObject();
    Report report{.computer = platform["hostname"_L1].toString(),
                  .system = u"%1 · Linux %2"_s.arg(platform["os_pretty"_L1].toString(), platform["kernel"_L1].toString()),
                  .done = coverage["evaluated"_L1].toInt(),
                  .unverified = coverage["unknown"_L1].toInt() + coverage["errors"_L1].toInt()};

    const QJsonArray shields = audit["shields"_L1].toArray();
    for (const QJsonValue &shield : shields) {
        const QString id = shield["id"_L1].toString();
        const About known = about(id, shield["name"_L1].toString());
        Area area{.id = id, .name = known.name, .glyph = known.glyph, .pages = known.pages};
        const QJsonArray checks = shield["checks"_L1].toArray();
        for (const QJsonValue &check : checks) {
            area.checks.append(checkFrom(check.toObject()));
        }
        const QJsonArray actions = shield["actions"_L1].toArray();
        area.flatpak = std::ranges::any_of(actions, [](const QJsonValue &action) {
            return action["id"_L1].toString() == "open-flatseal"_L1;
        });
        report.areas.append(area);
    }
    report.areas.append(sensorsFrom(sensors));
    for (Area &area : report.areas) {
        worstFirst(area.checks);
    }
    worstFirst(report.areas);

    for (const QJsonValue &notice : noticeList) {
        report.notices.append(Notice::from(notice.toObject()));
    }
    QList<Alert> alerts;
    const QJsonArray seen = sensors["recent_alerts"_L1].toArray();
    for (const QJsonValue &alert : seen) {
        alerts.append(Alert::from(alert.toObject()));
    }
    report.alerts = pendingAlerts(report.notices, alerts, marks);
    return report;
}

QList<Check> Report::pending() const
{
    QList<Check> result;
    for (const Area &area : areas) {
        std::ranges::copy_if(area.checks, std::back_inserter(result), needsReview, &Check::severity);
    }
    worstFirst(result);
    return result;
}

Severity Report::severity() const
{
    Severity worst = unverified > 0 ? Severity::Unknown : Severity::Ok;
    for (const Area &area : areas) {
        worst = std::min(worst, area.severity());
    }
    return alerts.isEmpty() ? worst : std::min(worst, alerts.constFirst().severity);
}

QString Report::title() const
{
    QStringList parts;
    if (!alerts.isEmpty()) {
        parts.append(i18ncp("@info", "%1 pending alert", "%1 pending alerts", alerts.size()));
    }
    if (const auto count = pending().size(); count > 0) {
        parts.append(i18ncp("@info", "%1 item to review", "%1 items to review", count));
    }
    if (!parts.isEmpty()) {
        return parts.join(u" · "_s);
    }
    return severity() == Severity::Unknown ? i18nc("@info", "Some checks could not be done") : i18nc("@info", "Your computer is protected");
}
