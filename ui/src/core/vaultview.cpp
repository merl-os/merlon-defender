#include "vaultview.h"

#include "report.h"

#include <KLocalizedString>
#include <QJsonArray>
#include <QLocale>

using namespace Qt::StringLiterals;

namespace
{
/** In the order of the list: first what is being used, and what is wrong before what is closed. */
enum class Activity { AppOnly, InUse, Open, Review, Closed };
/** The same for the applications: problems and suggestions before the rest. */
enum class State { Interrupted, Review, Encrypting, Recommended, Encrypted, Plain };

QString size(const QJsonObject &app)
{
    const qint64 bytes = app["data_size_bytes"_L1].toInteger();
    return bytes > 0 ? i18nc("@info %1 is a size", "about %1", QLocale().formattedDataSize(bytes, 1, QLocale::DataSizeTraditionalFormat)) : i18nc("@info", "no data yet");
}

QString appOnly()
{
    return i18nc("@info", "It is not mounted in the desktop, but the application is open and can still have access to the data.");
}

Activity activityOf(const QJsonObject &vault, const QJsonObject &app)
{
    const bool busy = app["running"_L1].toBool() || !vault["apps"_L1].toArray().isEmpty();
    if (vault["open"_L1].toBool()) {
        return busy ? Activity::InUse : Activity::Open;
    } else if (busy) {
        return Activity::AppOnly;
    }
    return app["mount_occupied"_L1].toBool() ? Activity::Review : Activity::Closed;
}

/** Why other programs can read the vault now. As in the checks, only of those of applications: one for files is meant to be
 * opened from any program. */
QString exposureOf(const QJsonObject &vault, const QJsonObject &app)
{
    const QString folder = vault["mount_point"_L1].toString().section(u'/', 0, -2);
    // The monitor takes a few seconds to tell that a vault has been closed.
    const bool open = vault["open"_L1].toBool() && (app.isEmpty() || app["vault_open"_L1].toBool());
    if (!open || vault["access_mode"_L1] != "monitor"_L1 || !folder.endsWith("/.var/app"_L1)) {
        return {};
    }
    const QString chosen = app["access"_L1].toString();
    if (chosen == "interactive"_L1 || chosen == "strict"_L1) {
        return i18nc("@info", "It was opened without the limit that you chose. Close it and open it again from here.");
    }
    // Nobody could solve it here.
    if (!chosen.isEmpty() && app["access_modes"_L1].toArray().size() < 2) {
        return {};
    }
    return i18nc("@info", "Other programs can read its data while it is open.");
}

QString processes(int count)
{
    return i18ncp("@info", "%1 process", "%1 processes", count);
}

QString useOf(const QJsonObject &vault, const QJsonObject &app, Activity activity)
{
    QStringList parts;
    if (vault["access_mode"_L1] == "strict"_L1) {
        parts.append(i18nc("@info of a vault", "Strict access"));
    } else if (vault["access_mode"_L1] == "interactive"_L1) {
        parts.append(i18nc("@info of a vault", "It asks before giving access"));
    }
    const QJsonArray users = vault["apps"_L1].toArray();
    if (!users.isEmpty()) {
        const QString own = app["app_id"_L1].toString().section(u'.', -1);
        QStringList names;
        int count = 0;
        for (const QJsonValue &user : users) {
            QString name = user["name"_L1].toString();
            count += user["processes"_L1].toInt();
            const bool flatpak = name.endsWith(" (Flatpak)"_L1);
            if (flatpak) {
                name.chop(10);
            }
            if (!flatpak || own.isEmpty() || name != own) { // it goes without saying that the application itself uses it
                names.append(name);
            }
        }
        if (!names.isEmpty()) {
            parts.append(names.join(u", "_s));
        }
        parts.append(processes(count));
    } else if (activity == Activity::InUse) {
        parts.append(i18nc("@info", "The application is open"));
    } else if (!vault["closing_in"_L1].isNull() && !vault["closing_in"_L1].isUndefined()) {
        parts.append(i18nc("@info", "Nobody uses it: it is about to close"));
    } else {
        parts.append(i18nc("@info", "Nobody uses it"));
    }
    return parts.join(u" · "_s);
}

QJsonObject shownVault(const QJsonObject &vault, const QJsonObject &app)
{
    const Activity activity = activityOf(vault, app);
    const QString exposure = exposureOf(vault, app);
    const bool open = vault["open"_L1].toBool();
    const bool running = app["running"_L1].toBool();
    // An open vault is the normal thing. It is only to be reviewed when who reads it is not limited.
    Severity severity = Severity::Ok;
    QString status;
    QString detail;
    switch (activity) {
    case Activity::AppOnly:
        severity = Severity::Warning;
        status = i18nc("@info status of a vault", "Application open");
        detail = appOnly();
        break;
    case Activity::InUse:
    case Activity::Open:
        status = activity == Activity::InUse ? i18nc("@info status of a vault", "In use") : i18nc("@info status of a vault", "Open");
        detail = useOf(vault, app, activity);
        if (!exposure.isEmpty()) {
            severity = Severity::Warning;
            status = i18nc("@info status of a vault", "Access without a limit");
            detail += u'\n' + exposure;
        }
        break;
    case Activity::Review:
        severity = Severity::Warning;
        status = i18nc("@info status", "To review");
        detail = i18nc("@info", "There are files outside the vault.");
        break;
    case Activity::Closed:
        severity = Severity::None;
        status = i18nc("@info status of a vault", "Closed");
        detail = app.isEmpty() ? vault["mount_point"_L1].toString() : i18nc("@info %1 is a size", "Data of the application · %1", size(app));
        break;
    }
    QJsonArray users;
    const QJsonArray apps = vault["apps"_L1].toArray();
    for (const QJsonValue &user : apps) {
        users.append(QJsonObject{
            {u"title"_s, user["name"_L1]},
            {u"detail"_s, u"%1 · %2"_s.arg(processes(user["processes"_L1].toInt()), i18ncp("@info", "%1 open file", "%1 open files", user["handles"_L1].toInt()))},
        });
    }
    QString title = vault["name"_L1].toString();
    if (title.startsWith("Flatpak: "_L1)) {
        title.remove(0, 9);
    }
    return {
        {u"order"_s, int(activity)},
        {u"device"_s, vault["device"_L1]},
        {u"title"_s, title},
        {u"severity"_s, severityName(severity)},
        {u"status"_s, status},
        {u"detail"_s, detail},
        {u"place"_s, vault["mount_point"_L1]},
        {u"backend"_s, vault["backend"_L1]},
        {u"open"_s, open},
        // What its button does.
        {u"action"_s, running ? u"quit"_s : open ? u"close"_s : activity == Activity::Review ? u"review"_s : u"open"_s},
        {u"users"_s, users},
        {u"app"_s, app["app_id"_L1].toString()},
        {u"appName"_s, app["name"_L1].toString()},
        {u"running"_s, running},
        /** monitor, interactive, strict, damaged, or nothing if it cannot be chosen. */
        {u"access"_s, app["access"_L1].toString()},
        /** Those of them that this computer can use. */
        {u"accessModes"_s, app["access_modes"_L1].toArray()},
    };
}

State stateOf(const QJsonObject &app)
{
    const QString migration = app["migration"_L1].toString();
    if (migration == "interrupted"_L1) {
        return State::Interrupted;
    } else if (migration == "running"_L1) {
        return State::Encrypting;
    } else if (app["mode"_L1]["kind"_L1] == "direct_vault"_L1) {
        return app["mount_occupied"_L1].toBool() ? State::Review : State::Encrypted;
    }
    return app["recommended_to_encrypt"_L1].toBool() && !app["suggestion_dismissed"_L1].toBool() ? State::Recommended : State::Plain;
}

QJsonObject shownApp(const QJsonObject &app)
{
    const State state = stateOf(app);
    const bool running = app["running"_L1].toBool();
    const bool open = app["vault_open"_L1].toBool();
    const bool encrypted = state == State::Encrypted || state == State::Review;
    Severity severity = Severity::None;
    QString status;
    QString detail = u"%1 · %2"_s.arg(app["app_id"_L1].toString(), size(app));
    QString action = encrypted ? u"decrypt"_s : u"encrypt"_s;
    switch (state) {
    case State::Interrupted:
        severity = Severity::Warning;
        status = i18nc("@info status of an application", "Half encrypted");
        detail = running ? i18nc("@info", "Some data is still not encrypted. Close the application to finish.") : i18nc("@info", "Some data is still not encrypted.");
        action = u"resume"_s;
        break;
    case State::Review:
        severity = Severity::Warning;
        status = i18nc("@info status", "To review");
        detail = running ? i18nc("@info", "Close the application to review the files that are outside the vault.") : i18nc("@info", "There are files outside the vault.");
        action = u"review"_s;
        break;
    case State::Encrypting:
        status = i18nc("@info status of an application", "Encrypting…");
        action.clear();
        break;
    case State::Recommended:
        // It is optional: its place in the list and its button already draw attention to it.
        status = i18nc("@info status of an application", "Recommended");
        break;
    case State::Encrypted:
        severity = running && !open ? Severity::Warning : Severity::Ok;
        status = open ? i18nc("@info status of an application", "Encrypted, open now") : i18nc("@info status of an application", "Encrypted");
        if (running && !open) {
            status = i18nc("@info status of a vault", "Application open");
            detail = appOnly();
        }
        break;
    case State::Plain:
        status = i18nc("@info status of an application", "Not encrypted");
        break;
    }
    // Something in it has to be put right before anything else.
    const bool settled = state == State::Encrypted;
    const QString problem = app["private_problem"_L1].toString();
    QString note;
    if (!problem.isEmpty()) {
        note = problem;
    } else if (running || open) {
        note = i18nc("@info", "Close the application and its vault first.");
    } else if (app["app_id"_L1] == "com.valvesoftware.Steam"_L1) {
        note = i18nc("@info", "Steam uses a portal of its own. Some functions of the desktop may be missing.");
    } else {
        note = i18nc("@info", "Only this session sees the data. What it opens through the desktop can save files outside the vault.");
    }
    return {
        {u"order"_s, int(state)},
        {u"id"_s, app["app_id"_L1]},
        {u"title"_s, app["name"_L1]},
        {u"severity"_s, severityName(severity)},
        {u"status"_s, status},
        {u"detail"_s, detail},
        {u"place"_s, app["mount_point"_L1]},
        {u"encrypted"_s, encrypted},
        {u"recommended"_s, state == State::Recommended},
        {u"running"_s, running},
        /** encrypt, resume, review, decrypt, or nothing. */
        {u"action"_s, action},
        {u"private"_s, settled && app["managed_by_wallet"_L1].toBool()},
        {u"privateNow"_s, problem.isEmpty() && !running && !open},
        {u"privateNote"_s, note},
    };
}

QJsonArray sorted(QList<QJsonObject> rows)
{
    std::ranges::stable_sort(rows, [](const QJsonObject &a, const QJsonObject &b) {
        const int first = a["order"_L1].toInt();
        const int second = b["order"_L1].toInt();
        return first != second ? first < second : a["title"_L1].toString().localeAwareCompare(b["title"_L1].toString()) < 0;
    });
    QJsonArray result;
    for (const QJsonObject &row : std::as_const(rows)) {
        result.append(row);
    }
    return result;
}
}

QJsonObject VaultView::from(const QJsonObject &answer)
{
    const QJsonArray apps = answer["apps"_L1].toArray();
    QHash<QString, QJsonObject> places;
    QList<QJsonObject> applications;
    int encrypted = 0;
    int recommended = 0;
    bool dismissed = false;
    for (const QJsonValue &value : apps) {
        const QJsonObject app = value.toObject();
        places.insert(app["mount_point"_L1].toString(), app);
        applications.append(shownApp(app));
        encrypted += applications.constLast()["encrypted"_L1].toBool();
        recommended += applications.constLast()["recommended"_L1].toBool();
        dismissed |= app["suggestion_dismissed"_L1].toBool();
    }
    QList<QJsonObject> vaults;
    const QJsonArray watched = answer["monitor"_L1]["vaults"_L1].toArray();
    for (const QJsonValue &vault : watched) {
        vaults.append(shownVault(vault.toObject(), places.value(vault["mount_point"_L1].toString())));
    }
    QJsonObject result = answer;
    result[u"vaults"_s] = sorted(vaults);
    result[u"apps"_s] = sorted(applications);
    result[u"encrypted"_s] = encrypted;
    result[u"recommended"_s] = recommended;
    result[u"dismissed"_s] = dismissed;
    return result;
}
