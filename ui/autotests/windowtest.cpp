#include "application.h"

#include <QClipboard>
#include <QDir>
#include <QJsonArray>
#include <QIcon>
#include <QJsonDocument>
#include <QGuiApplication>
#include <QQuickItem>
#include <QQuickWindow>
#include <QSignalSpy>
#include <QTemporaryDir>
#include <QTest>
#include <QtEndian>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

using namespace Qt::StringLiterals;

class WindowTest : public QObject
{
    Q_OBJECT

    QTemporaryDir m_folder;

    static QList<QQuickItem *> everythingIn(QQuickItem *item)
    {
        QList<QQuickItem *> all{item};
        const QList<QQuickItem *> children = item->childItems();
        for (QQuickItem *child : children) {
            all += everythingIn(child);
        }
        return all;
    }
    /** To look at what is not seen when a page is opened, in the folder of WINDOWTEST_SHOTS. */
    static void shot(QQuickWindow *window, const QString &name)
    {
        if (const QString folder = qEnvironmentVariable("WINDOWTEST_SHOTS"); !folder.isEmpty()) {
            window->grabWindow().save(folder + u'/' + name + u".png"_s);
        }
    }

private Q_SLOTS:
    /** Nothing of what is done here gets to the files of whoever runs it. */
    void initTestCase()
    {
        for (const char *name : {"HOME", "XDG_STATE_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "XDG_RUNTIME_DIR"}) {
            qputenv(name, m_folder.path().toUtf8());
        }
    }

    void names()
    {
        QCOMPARE(pageFor(u"overview"_s), u"home"_s);
        QCOMPARE(pageFor(u"Alerts"_s), u"activity"_s);
        QCOMPARE(pageFor(u"firmware"_s), u"system/firmware"_s);
        QCOMPARE(pageFor(u"activity-unread"_s), u"activity/pending"_s);
        QCOMPARE(pageFor(u"nothing"_s), u"home"_s);
    }

    /** Every page opens, with data and without it, and QML has nothing to complain about. */
    void pages()
    {
        QTest::failOnWarning(QRegularExpression(u"qrc:.*"_s));
        // Breeze has all the names, so any other theme does: it is where KDE looks for what is missing.
        QIcon::setThemeSearchPaths({u"/usr/share/icons"_s}); // without a desktop, Qt does not know where they are
        QIcon::setThemeName(u"breeze"_s);
        QVERIFY(QIcon::hasThemeIcon(u"folder"_s));
        const auto missingIcons = [](Application &application) {
            QStringList missing;
            const QList<QQuickItem *> items = everythingIn(application.window()->contentItem());
            for (const QQuickItem *item : items) {
                if (!item->inherits("Icon") || item->property("name").toString().isEmpty()) {
                    continue;
                }
                const QString name = item->property("name").toString();
                if (!QIcon::hasThemeIcon(name) && !QIcon::hasThemeIcon(item->property("fallback").toString())) {
                    missing.append(name);
                }
            }
            return missing;
        };
        Application application;
        QVERIFY(application.load());
        for (const QString &page : {u"home"_s, u"activity"_s, u"edr"_s, u"vaults"_s, u"connections"_s, u"dns"_s, u"vpn"_s, u"opensnitch"_s, u"system"_s}) {
            application.show(page);
            QCOMPARE(application.window()->property("page").toString(), page);
            QTest::qWait(150); // what the engine answers in here has nothing in it, but it has its shape
            QCOMPARE(missingIcons(application), QStringList());
        }
        for (const QString &part : {u"system/services"_s, u"system/plan"_s, u"system/firmware"_s, u"vaults/apps"_s, u"vaults/wallet"_s, u"vaults/nothing"_s}) {
            application.show(part);
            QCOMPARE(application.window()->property("page").toString(), part.section(u'/', 0, 0));
            QTest::qWait(150);
        }

        Report report{.computer = u"test"_s};
        report.areas = {{.id = u"vpn"_s,
                         .name = u"VPN"_s,
                         .glyph = u"preferences-system-network-vpn"_s,
                         .pages = {u"vpn"_s},
                         .checks = {{.severity = Severity::Critical, .title = u"<b>Tunnel</b>"_s, .page = u"vpn"_s, .fix = u"x"_s, .fixText = u"Fix"_s}}}};
        report.alerts = QList<PendingAlert>(5, {.title = u"Alert"_s, .time = 1});
        application.security().setReport(report);
        QCOMPARE(application.security().pending().size(), 5); // three alerts, how many more, and the check
        QCOMPARE(application.security().badges()[u"activity"_s].toMap()[u"count"_s].toInt(), 5);
        application.show(u"home"_s);
        QTest::qWait(50);
        QCOMPARE(missingIcons(application), QStringList());
    }

    /** With made-up vaults, and a wallet that is made with the keyboard. */
    void vaults()
    {
        QTest::failOnWarning(QRegularExpression(u"qrc:.*"_s));
        QFile state(m_folder.filePath(u"vault-monitor.json"_s));
        QVERIFY(state.open(QFile::WriteOnly));
        state.write(R"({"autolock_enabled": true, "open_count": 1, "total_apps": 1, "vaults": [
            {"name": "Papers", "device": "papers.enc", "mount_point": "/home/test/Vaults/Papers", "backend": "gocryptfs", "open": false, "apps": [], "closing_in": null},
            {"name": "Flatpak: Mail", "device": "mail.enc", "mount_point": "/home/test/.var/app/org.example.mail", "backend": "gocryptfs", "open": true,
             "access_mode": "monitor", "apps": [{"name": "Editor", "processes": 2, "handles": 3}], "closing_in": null}]})");
        state.close();
        Application application;
        QVERIFY(application.load());
        application.show(u"vaults"_s);
        QQuickWindow *window = application.window();
        const auto find = [window](const QString &property, const QString &value) -> QQuickItem * {
            const QList<QQuickItem *> items = everythingIn(window->contentItem());
            const auto item = std::ranges::find_if(items, [&](QQuickItem *item) {
                return item->isVisible() && item->property(property.toLatin1().constData()).toString() == value;
            });
            return item == items.end() ? nullptr : *item;
        };
        const auto click = [&](const QString &text) {
            QQuickItem *button = find(u"text"_s, text);
            if (button) {
                QTest::mouseClick(window, Qt::LeftButton, {}, button->mapToScene(QPointF(button->width() / 2, button->height() / 2)).toPoint());
            }
            return button != nullptr;
        };
        QTRY_VERIFY(find(u"status"_s, u"Access without a limit"_s));
        QQuickItem *mail = find(u"title"_s, u"Mail"_s);
        QVERIFY(mail);
        QVERIFY(mail->mapToScene({}).y() < find(u"title"_s, u"Papers"_s)->mapToScene({}).y()); // the open one goes first
        QQuickItem *expander = mail;
        while (expander && !expander->property("expanded").isValid()) {
            expander = expander->parentItem();
        }
        QVERIFY(expander);
        expander->setProperty("expanded", true);
        QTest::qWait(100);
        shot(window, u"vaults"_s);

        application.show(u"vaults/wallet"_s);
        QTRY_VERIFY(find(u"text"_s, u"Set up…"_s));
        QTRY_VERIFY(find(u"text"_s, u"Set up…"_s)->isEnabled());
        QTest::qWait(100);
        QVERIFY(click(u"Set up…"_s));
        QTRY_VERIFY(find(u"text"_s, u"Set up"_s));
        QTest::qWait(300);
        const auto write = [window](const char *text) {
            for (const char *letter = text; *letter; ++letter) {
                QTest::keyClick(window, *letter);
            }
            QTest::keyClick(window, Qt::Key_Return);
        };
        const QString wallet = m_folder.filePath(u".local/share/aegis/keyrings/v1"_s);
        write("one");
        write("two");
        QVERIFY(find(u"text"_s, u"They are not the same."_s));
        shot(window, u"password"_s);
        for (int i = 0; i < 3; ++i) {
            QTest::keyClick(window, Qt::Key_Backspace);
        }
        QVERIFY(!QDir(wallet).exists());
        write("one");
        QTRY_VERIFY_WITH_TIMEOUT(!QDir(wallet).entryList(QDir::Files).isEmpty(), 10000);
        QTRY_VERIFY_WITH_TIMEOUT(find(u"text"_s, u"Change key…"_s), 10000);
        // Nothing of what was written is still there.
        QVERIFY(!find(u"text"_s, u"one"_s));
        shot(window, u"wallet"_s);
        QVERIFY(QFile::remove(state.fileName()));
    }

    void activity()
    {
        QTest::failOnWarning(QRegularExpression(u"qrc:.*"_s));
        Application application;
        QVERIFY(application.load());
        application.show(u"activity/dns"_s);
        Activity &activity = application.activity();
        QVERIFY(activity.isHistory());
        QCOMPARE(activity.kind(), u"dns"_s);
        application.show(u"activity/pending"_s);
        QVERIFY(!activity.isHistory());
        QTRY_VERIFY(activity.isLoaded());

        const Event pending{.id = u"notice:3"_s,
                            .time = 3,
                            .severity = Severity::Critical,
                            .source = u"edr"_s,
                            .title = u"<b>Three</b>"_s,
                            .details = u"All of it"_s,
                            .page = u"edr"_s,
                            .pending = true,
                            .notice = 3,
                            .process = u"helper"_s,
                            .pid = 1,
                            .started = "never"};
        const Event old{.id = u"notice:2"_s, .time = 2, .source = u"dns"_s, .title = u"Two"_s};
        const Event live{.id = u"live:1"_s, .time = 1, .source = u"dns"_s, .title = u"One"_s, .live = true};
        activity.setEvents({pending, old, live});
        QCOMPARE(activity.count(), 1);
        QCOMPARE(activity.pending(), 1);
        application.show(u"activity/relevant"_s);
        QVERIFY(activity.isHistory());
        QCOMPARE(activity.data(activity.index(0), Activity::IdRole), old.id);
        QCOMPARE(activity.count(), 1);

        // The rows that stay are not made again, so the list does not jump.
        QSignalSpy resets(&activity, &QAbstractItemModel::modelReset);
        Event later = old;
        later.id = u"notice:4"_s;
        later.time = 4;
        activity.setEvents({later, pending, old});
        QCOMPARE(activity.data(activity.index(0), Activity::IdRole), later.id);
        QCOMPARE(activity.count(), 2);
        activity.setEvents({pending, old, later});
        QCOMPARE(activity.data(activity.index(0), Activity::IdRole), old.id);
        QCOMPARE(activity.count(), 2);
        QVERIFY(resets.isEmpty());

        // The number of its process is that of another one by now: it is not touched.
        QSignalSpy messages(&activity, &Activity::message);
        activity.endProcess(pending.id);
        QCOMPARE(messages.size(), 1);
        activity.setEvents({pending, later});
        activity.copy(pending.id);
        QCOMPARE(QGuiApplication::clipboard()->text(), pending.details);

        // To look at it is not to dismiss it.
        application.show(u"activity/pending"_s);
        activity.toggle(pending.id);
        QCOMPARE(activity.open(), pending.id);
        QCOMPARE(activity.pending(), 1);
        // Its button leads to the page where it is managed.
        const QString text = u"Open "_s + application.security().pageTitle(pending.page);
        const auto button = [&application, &text]() -> QQuickItem * {
            const QList<QQuickItem *> items = everythingIn(application.window()->contentItem());
            const auto found = std::ranges::find_if(items, [&text](const QQuickItem *item) {
                return item->isVisible() && item->inherits("QQuickAbstractButton") && item->property("text").toString() == text;
            });
            return found == items.end() ? nullptr : *found;
        };
        QTRY_VERIFY(button());
        QVERIFY(QMetaObject::invokeMethod(button(), "click"));
        QCOMPARE(application.window()->property("page").toString(), pending.page);
        application.show(u"activity/pending"_s);
        activity.dismiss(pending.id);
        QVERIFY(activity.open().isEmpty());
        QCOMPARE(activity.pending(), 0);
        QCOMPARE(activity.count(), 0);
        activity.setHistory(true);
        QCOMPARE(activity.data(activity.index(0), Activity::IdRole), pending.id);
        QTest::qWait(100);
    }

    /** With the button of the page, and what the monitor saved. */
    void dismissing()
    {
        QTest::failOnWarning(QRegularExpression(u"qrc:.*"_s));
        const auto notice = [](qint64 time, const QString &title, const QString &body, const QJsonValue &solved) {
            return QJsonObject{{u"title"_s, title}, {u"body"_s, body}, {u"details"_s, body}, {u"page"_s, u"edr"_s}, {u"critical"_s, true},
                               {u"review"_s, true}, {u"time"_s, time}, {u"read"_s, false}, {u"resolved_at"_s, solved}};
        };
        const qint64 now = QDateTime::currentMSecsSinceEpoch() * 1000;
        QVERIFY(QDir(m_folder.path()).mkpath(u"aegis"_s));
        QFile state(m_folder.filePath(u"aegis/events.json"_s));
        QVERIFY(state.open(QFile::WriteOnly));
        state.write(QJsonDocument(QJsonArray{notice(now, u"SSH keys"_s, u"helper read a private key"_s, QJsonValue::Null),
                                             notice(now - 1, u"Hidden program"_s, u"updater ran from memory"_s, QJsonValue::Null),
                                             notice(now - 2, u"Solved"_s, u"It went away"_s, now)}).toJson());
        state.close();

        Application application;
        QVERIFY(application.load());
        application.show(u"activity"_s);
        Activity &activity = application.activity();
        // The sensors are the real ones, and may see something else in this computer.
        const auto notices = [&activity] {
            int count = 0;
            for (int row = 0; row < activity.count(); ++row) {
                count += activity.data(activity.index(row), Activity::IdRole).toString().startsWith("notice:"_L1);
            }
            return count;
        };
        QTRY_COMPARE(notices(), 2);
        const auto button = [&application]() -> QQuickItem * {
            const QList<QQuickItem *> items = everythingIn(application.window()->contentItem());
            const auto found = std::ranges::find_if(items, [](const QQuickItem *item) {
                if (!item->isVisible() || item->objectName() != "dismiss"_L1) {
                    return false;
                }
                const QQuickItem *row = item;
                while (row && !row->property("eventId").isValid()) {
                    row = row->parentItem();
                }
                return row && row->property("eventId").toString().startsWith("notice:"_L1);
            });
            return found == items.end() ? nullptr : *found;
        };
        QTRY_VERIFY(button());
        QTest::qWait(300);
        shot(application.window(), u"pending"_s);
        QSignalSpy done(&activity, &Activity::alertsChanged);
        QVERIFY(QMetaObject::invokeMethod(button(), "click"));
        QCOMPARE(notices(), 1);
        QTRY_COMPARE(done.size(), 1);

        QVERIFY(state.open(QFile::ReadOnly));
        int dismissed = 0;
        const QJsonArray saved = QJsonDocument::fromJson(state.readAll()).array();
        for (const QJsonValue &item : saved) {
            dismissed += item["read"_L1].toBool();
        }
        QCOMPARE(saved.size(), 3);
        QCOMPARE(dismissed, 1);
        application.show(u"activity/history"_s);
        QCOMPARE(notices(), 2);
        QTest::qWait(300);
        QVERIFY(QFile::remove(state.fileName()));
    }

    /** An alert that the monitor did not tell about is saved when it is dismissed, and clearing the history leaves the rest. */
    void dismissed()
    {
        const QString folder = m_folder.filePath(u"dismissed"_s);
        const QByteArray before = qgetenv("XDG_STATE_HOME");
        qputenv("XDG_STATE_HOME", folder.toUtf8());
        const auto restore = qScopeGuard([&before] {
            before.isNull() ? qunsetenv("XDG_STATE_HOME") : qputenv("XDG_STATE_HOME", before);
        });
        const auto saved = [&folder] {
            QFile file(folder + "/aegis/events.json"_L1);
            return file.open(QFile::ReadOnly) ? QJsonDocument::fromJson(file.readAll()).array() : QJsonArray();
        };
        Activity activity;
        QSignalSpy done(&activity, &Activity::alertsChanged);
        activity.setEvents({{.id = u"alert:x"_s,
                             .time = 5,
                             .severity = Severity::Critical,
                             .source = u"edr"_s,
                             .title = u"Seen"_s,
                             .page = u"edr"_s,
                             .pending = true,
                             .mark = u"x"_s,
                             .alert = u"7"_s,
                             .rule = u"R"_s}});
        activity.dismiss(u"alert:x"_s);
        QTRY_COMPARE(done.size(), 1);
        QCOMPARE(saved().size(), 1);
        QCOMPARE(saved()[0]["title"_L1].toString(), u"Seen"_s);
        QCOMPARE(saved()[0]["read"_L1].toBool(), true);
        QCOMPARE(saved()[0]["edr_ids"_L1].toArray(), QJsonArray{u"7"_s});
        QVERIFY(readMarks().contains(u"x"_s));
        activity.clearHistory();
        QTRY_COMPARE(done.size(), 2);
        QVERIFY(saved().isEmpty());
        QTest::qWait(100);
    }

    /** What the monitor does to tell it to the window instead of to the desktop. */
    void notices()
    {
        const auto send = [this](qint64 time) {
            sockaddr_un address{.sun_family = AF_UNIX, .sun_path = {}};
            qstrncpy(address.sun_path, m_folder.filePath(u"aegis-notices/foreground"_s).toUtf8().constData(), sizeof address.sun_path);
            const int socket = ::socket(AF_UNIX, SOCK_DGRAM, 0);
            const qint64 bytes = qToLittleEndian(time);
            const bool sent = ::sendto(socket, &bytes, sizeof bytes, 0, reinterpret_cast<const sockaddr *>(&address), sizeof address) == sizeof bytes;
            ::close(socket);
            return sent;
        };
        NoticeListener listener;
        QSignalSpy received(&listener, &NoticeListener::received);
        QVERIFY(!send(1));
        listener.setListening(true);
        QVERIFY(send(1'700'000'000'000'000));
        QVERIFY(received.wait());
        QCOMPARE(received[0][0].toLongLong(), 1'700'000'000'000'000);
        listener.setListening(false);
        QVERIFY(!send(1)); // so the monitor uses the notifications of the desktop
        listener.setListening(true);
        QVERIFY(send(2));
    }
};

QTEST_MAIN(WindowTest)

#include "windowtest.moc"
