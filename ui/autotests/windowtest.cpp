#include "application.h"
#include "connectionprompt.h"

#include <QClipboard>
#include <QDir>
#include <QJsonArray>
#include <QIcon>
#include <QJsonDocument>
#include <QGuiApplication>
#include <QProcess>
#include <QQuickItem>
#include <QQuickWindow>
#include <QSignalSpy>
#include <QStandardPaths>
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
        // Breeze has all the names, so any other theme does: it is where KDE looks for what is missing.
        QIcon::setThemeSearchPaths({u"/usr/share/icons"_s}); // without a desktop, Qt does not know where they are
        QIcon::setThemeName(u"breeze"_s);
        QVERIFY(QIcon::hasThemeIcon(u"folder"_s));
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
        for (const QString &page : {u"home"_s, u"activity"_s, u"edr"_s, u"vaults"_s, u"connections"_s, u"dns"_s, u"vpn"_s, u"opensnitch"_s, u"system"_s, u"setup"_s}) {
            application.show(page);
            QCOMPARE(application.window()->property("page").toString(), page);
            QTest::qWait(150); // what the engine answers in here has nothing in it, but it has its shape
            QCOMPARE(missingIcons(application), QStringList());
        }
        for (const QString &part : {u"system/services"_s, u"system/plan"_s, u"system/privacy"_s, u"system/firmware"_s, u"vaults/apps"_s, u"vaults/wallet"_s, u"vaults/nothing"_s, u"opensnitch/connections"_s, u"opensnitch/rules"_s}) {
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

    /** How long what is copied lasts, also with a time that is not in the list. */
    void clipboard()
    {
        QTest::failOnWarning(QRegularExpression(u"qrc:.*"_s));
        const auto settings = [this] {
            QFile file(m_folder.filePath(u".config/aegis/privacy.toml"_s));
            return file.open(QFile::ReadOnly) ? file.readAll() : QByteArray();
        };
        QVERIFY(QDir(m_folder.path()).mkpath(u".config/aegis"_s));
        QFile file(m_folder.filePath(u".config/aegis/privacy.toml"_s));
        QVERIFY(file.open(QFile::WriteOnly));
        file.write("clipboard_autoclear_secs = 45\nbluetooth_auto_off_mins = 7\n");
        file.close();

        Application application;
        QVERIFY(application.load());
        application.show(u"system/privacy"_s);
        QQuickItem *time = nullptr;
        QTRY_VERIFY((time = [&]() -> QQuickItem * {
            for (QQuickItem *item : everythingIn(application.window()->contentItem())) {
                if (item->objectName() == u"clipboardTime"_s) {
                    return item;
                }
            }
            return nullptr;
        }()));
        QTRY_COMPARE(time->property("displayText").toString(), u"45 seconds"_s);
        QCOMPARE(time->property("count").toInt(), 7);
        shot(application.window(), u"privacy"_s);
        QMetaObject::invokeMethod(time, "activated", Q_ARG(int, 6));
        QTRY_VERIFY(settings().contains("clipboard_autoclear_secs = 0"));
        QVERIFY(settings().contains("bluetooth_auto_off_mins = 7"));
        QTRY_COMPARE(time->property("displayText").toString(), u"Never"_s);
        QTRY_COMPARE(time->property("count").toInt(), 6); // the one that was written by hand is no longer in use
    }

    /** Each thing that was found has its button. What restarts the computer asks first, and the rest is done. */
    void fixes()
    {
        QTest::failOnWarning(QRegularExpression(u"qrc:.*"_s));
        QFile tool(m_folder.filePath(u"fwupdmgr"_s));
        QVERIFY(tool.open(QFile::WriteOnly));
        QVERIFY(tool.setPermissions(QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner));
        tool.write(R"(#!/bin/sh
echo '{"HostSecurityAttributes": [
  {"AppstreamId": "org.fwupd.hsi.Iommu", "Name": "IOMMU", "HsiLevel": 1, "HsiResult": "not-found", "Flags": ["can-fix"]},
  {"AppstreamId": "org.fwupd.hsi.Tpm", "Name": "TPM", "HsiLevel": 1, "HsiResult": "not-found", "Flags": ["action-contact-oem"]}]}'
)");
        tool.close();
        const QByteArray path = qgetenv("PATH");
        qputenv("PATH", QByteArray(m_folder.path().toUtf8() + ':' + path));

        Application application;
        QVERIFY(application.load());
        application.show(u"system/firmware"_s);
        QQuickWindow *window = application.window();
        window->resize(1000, 1300);
        const auto buttons = [window](const QString &text) {
            QList<QQuickItem *> found;
            const QList<QQuickItem *> items = everythingIn(window->contentItem());
            for (QQuickItem *item : items) {
                if (item->isVisible() && item->inherits("QQuickAbstractButton") && item->property("text").toString() == text) {
                    found.append(item);
                }
            }
            return found;
        };
        const auto click = [window](QQuickItem *button) {
            window->grabWindow(); // the rows get their place when they are drawn
            QTest::mouseClick(window, Qt::LeftButton, {}, button->mapToScene(QPointF(button->width() / 2, button->height() / 2)).toPoint());
        };
        QTRY_COMPARE(buttons(u"Fix…"_s).size(), 1); // the maker of the board has to fix the other one
        QTRY_VERIFY(application.security().isLoaded() && !application.security().isBusy());

        const auto check = [](const QString &id, const QString &title, const QString &fix, const QString &text) {
            return Check{.id = id, .severity = Severity::Warning, .title = title, .detail = u"What is wrong."_s, .suggestion = u"What the button does."_s, .page = u"system"_s, .fix = fix, .fixText = text};
        };
        Report report;
        report.areas = {{.id = u"isolation"_s,
                         .checks = {check(u"secure-boot"_s, u"Secure Boot"_s, {}, {}),
                                    check(u"selinux"_s, u"SELinux"_s, u"repair-selinux"_s, u"Turn on…"_s),
                                    check(u"sysctl-hardening"_s, u"Kernel protections"_s, u"repair-sysctl-hardening"_s, u"Fix"_s),
                                    check(u"game-sandbox"_s, u"Isolation of games"_s, u"repair-game-sandbox"_s, u"Fix"_s),
                                    check(u"nvidia-signing"_s, u"Signed NVIDIA driver"_s, {}, {})}}};
        application.security().setReport(report);
        QTRY_COMPARE(buttons(u"Fix"_s).size(), 2);
        QCOMPARE(buttons(u"Fix everything"_s).size(), 1);
        shot(window, u"fixes"_s);

        QSignalSpy acted(&application.security(), &Security::acted);
        for (const auto &[text, answer] : {std::pair(u"Restart…"_s, u"Restart"_s), std::pair(u"Turn on…"_s, u"Turn on"_s), std::pair(u"Fix…"_s, u"Change"_s)}) {
            click(buttons(text).constFirst());
            QTRY_COMPARE(buttons(answer).size(), 1);
            QTest::qWait(300);
            shot(window, u"fix-"_s + answer);
            // In the middle of the window, and not squeezed in a corner.
            QVERIFY(buttons(answer).constFirst()->mapToScene(QPointF()).y() > window->height() / 3);
            QTest::keyClick(window, Qt::Key_Escape);
            QTRY_VERIFY(buttons(answer).isEmpty());
        }
        QVERIFY(acted.isEmpty() && !application.security().isActing());

        if (geteuid() != 0) { // nothing is written in a home as root
            application.security().fix(u"repair-game-sandbox"_s);
            QVERIFY(application.security().isActing());
            QTRY_COMPARE_WITH_TIMEOUT(acted.size(), 1, 20000);
            QVERIFY(acted.constFirst()[1].toBool());
            QVERIFY(QFile::exists(m_folder.filePath(u".local/bin/juego-aislado"_s)));
        }
        QTRY_VERIFY_WITH_TIMEOUT(!application.security().isBusy(), 20000);
        qputenv("PATH", path);
        QVERIFY(tool.remove());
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

    /** What the firewall has done, and a rule that starts from it. It is not saved: what is wrong in it is told in its place. */
    void firewall()
    {
        QTest::failOnWarning(QRegularExpression(u"qrc:.*"_s));
        const auto write = [this](const QString &name, const QJsonObject &content) {
            QDir(m_folder.path()).mkpath(u"aegis"_s);
            QFile file(m_folder.filePath(u"aegis/"_s + name));
            return file.open(QFile::WriteOnly) && file.write(QJsonDocument(content).toJson()) > 0;
        };
        const qint64 now = QDateTime::currentSecsSinceEpoch();
        const auto seen = [now](const QString &program, const QString &host, const QString &outcome, int count) {
            return QJsonObject{{u"program"_s, QJsonObject{{u"kind"_s, u"program"_s}, {u"name"_s, program}, {u"icon"_s, QJsonValue()}, {u"from"_s, QJsonValue()}}},
                               {u"path"_s, QString(u"/usr/bin/"_s + program.toLower())}, {u"flatpak"_s, QJsonValue()}, {u"host"_s, host}, {u"address"_s, u"192.0.2.7"_s},
                               {u"port"_s, 443}, {u"protocol"_s, u"tcp"_s}, {u"user"_s, 1000}, {u"process"_s, 42}, {u"outcome"_s, outcome},
                               {u"rule"_s, QString(outcome + u"-rule"_s)}, {u"count"_s, count}, {u"first"_s, now - 600}, {u"last"_s, now - count}};
        };
        QVERIFY(write(u"firewall-log.json"_s,
                      {{u"since"_s, now - 3600},
                       {u"connections"_s, QJsonArray{seen(u"Mail"_s, u"mail.example.org"_s, u"allowed"_s, 1), seen(u"Game"_s, u"ads.example.com"_s, u"blocked"_s, 23),
                                                     seen(u"Editor"_s, QString(), u"held"_s, 30)}},
                       {u"messages"_s, QJsonArray{QJsonObject{{u"time"_s, now}, {u"text"_s, u"eBPF could not be loaded"_s}}}}}));
        // The rules are only believed while the monitor runs, which is known by its name.
        const QString monitor = m_folder.filePath(u"aegis-watchd"_s);
        QVERIFY(QFile::copy(QStandardPaths::findExecutable(u"sleep"_s), monitor));
        QProcess process;
        process.start(monitor, {u"60"_s});
        QVERIFY(process.waitForStarted());
        QVERIFY(write(u"firewall.json"_s,
                      {{u"monitor"_s, process.processId()},
                       {u"rules"_s, QJsonArray{QJsonObject{{u"name"_s, u"x"_s}, {u"enabled"_s, true}, {u"action"_s, u"allow"_s}, {u"duration"_s, u"until restart"_s},
                                                           {u"path"_s, u"/usr/bin/chat"_s}, {u"flatpak"_s, QJsonValue()}, {u"address"_s, QJsonValue()}, {u"more"_s, false}}}}}));

        QDir(m_folder.path()).mkpath(u"autostart"_s);
        QFile entry(m_folder.filePath(u"autostart/opensnitch_ui.desktop"_s));
        QVERIFY(entry.open(QFile::WriteOnly) && entry.write("[Desktop Entry]\nExec=opensnitch-ui\n") > 0);
        entry.close();

        Application application;
        QVERIFY(application.load());
        QQuickWindow *window = application.window();
        const auto find = [window](const char *property, const QString &value) -> QQuickItem * {
            const QList<QQuickItem *> items = everythingIn(window->contentItem());
            const auto item = std::ranges::find_if(items, [&](QQuickItem *item) {
                return item->isVisible() && item->property(property).toString() == value;
            });
            return item == items.end() ? nullptr : *item;
        };
        const auto click = [&](const QString &text) {
            window->grabWindow(); // the rows get their place when they are drawn
            QQuickItem *button = find("text", text);
            if (button) {
                QTest::mouseClick(window, Qt::LeftButton, {}, button->mapToScene(QPointF(button->width() / 2, button->height() / 2)).toPoint());
            }
            return button != nullptr;
        };
        application.show(u"opensnitch"_s);
        QTRY_VERIFY(find("title", u"eBPF could not be loaded"_s));
        QTRY_VERIFY(find("title", u"The window of OpenSnitch opens when you sign in"_s));
        QVERIFY(find("text", u"Ask from Security"_s));
        QVERIFY(!find("text", u"Open its window"_s)); // it is not open
        shot(window, u"firewall"_s);

        application.show(u"opensnitch/connections"_s);
        QTRY_VERIFY(find("title", u"Mail"_s) && find("title", u"Game"_s) && find("title", u"Editor"_s));
        QCOMPARE(find("title", u"Mail"_s)->property("status").toString(), u"Allowed"_s);
        QCOMPARE(find("title", u"Game"_s)->property("status").toString(), u"Blocked"_s);
        QCOMPARE(find("title", u"Editor"_s)->property("status").toString(), u"Stopped to ask you"_s);
        QVERIFY(click(u"Mail"_s));
        QTRY_VERIFY(find("text", u"192.0.2.7, port 443 (TCP)"_s));
        QTest::qWait(300);
        shot(window, u"firewall-connections"_s);
        QVERIFY(click(u"Block…"_s));
        QTRY_VERIFY(find("text", u"/usr/bin/mail"_s) && find("text", u"Save"_s));
        QTRY_VERIFY(find("text", u"mail.example.org"_s));
        QTest::qWait(300);
        shot(window, u"firewall-rule"_s);
        QList<QQuickItem *> fields = everythingIn(window->contentItem());
        fields.removeIf([](QQuickItem *item) {
            return !item->inherits("QQuickTextField") || item->property("text").toString() != u"mail.example.org"_s;
        });
        QCOMPARE(fields.size(), 1);
        fields[0]->setProperty("text", u"not a place"_s);
        QSignalSpy acted(&application.security(), &Security::acted);
        QVERIFY(click(u"Save"_s));
        QTRY_COMPARE(acted.size(), 1);
        QVERIFY(!acted[0][1].toBool());
        QTRY_VERIFY(find("text", u"Write a domain, an address or a network, such as example.org or 192.168.1.0/24"_s));
        QVERIFY(find("text", u"Save"_s)); // it is still open
        QTest::keyClick(window, Qt::Key_Escape);
        QTRY_VERIFY(!find("text", u"Save"_s));

        application.show(u"opensnitch/rules"_s);
        QTRY_VERIFY(find("title", u"chat"_s));
        QTRY_VERIFY(find("title", u"1 temporary answer"_s));
        QTest::qWait(300);
        shot(window, u"firewall-rules"_s);
        QTRY_VERIFY_WITH_TIMEOUT(!application.security().isBusy(), 20000);
        process.kill();
        process.waitForFinished();
        QVERIFY(entry.remove());
        QVERIFY(QDir(m_folder.filePath(u"aegis"_s)).removeRecursively());
    }

    /** What is recommended, what stops each step, and what is told at the end. Nothing is applied. */
    void setup()
    {
        QTest::failOnWarning(QRegularExpression(u"qrc:.*"_s));
        QFile tool(m_folder.filePath(u"wgcf"_s)); // to be offered WARP
        QFile firewall(m_folder.filePath(u"opensnitchd"_s));
        for (QFile *program : {&tool, &firewall}) {
            QVERIFY(program->open(QFile::WriteOnly));
            QVERIFY(program->setPermissions(QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner));
            program->write("exit 1\n");
            program->close();
        }
        const QByteArray path = qgetenv("PATH");
        qputenv("PATH", QByteArray(m_folder.path().toUtf8() + ':' + path));
        const QString key = QString(43, u'A') + u'=';
        QFile vpn(m_folder.filePath(u"my vpn.conf"_s));
        QVERIFY(vpn.open(QFile::WriteOnly));
        vpn.write(u"[Interface]\nPrivateKey = %1\nAddress = 10.2.0.2/32\nPostUp = id\n[Peer]\nPublicKey = %1\nAllowedIPs = 0.0.0.0/0\nEndpoint = 198.51.100.7:51820\n"_s
                      .arg(key).toUtf8());
        vpn.close();

        Application application;
        QVERIFY(application.load());
        application.show(u"setup"_s);
        QQuickWindow *window = application.window();
        const auto items = [window] {
            QList<QQuickItem *> shown = everythingIn(window->contentItem());
            shown.removeIf([](QQuickItem *item) {
                return !item->isVisible();
            });
            return shown;
        };
        const auto find = [&items](const char *property, const QString &value) -> QQuickItem * {
            const QList<QQuickItem *> shown = items();
            const auto item = std::ranges::find_if(shown, [&](QQuickItem *item) {
                return item->property(property).toString() == value;
            });
            return item == shown.end() ? nullptr : *item;
        };
        const auto click = [&](const QString &text) {
            QQuickItem *button = find("text", text);
            if (button) {
                QTest::mouseClick(window, Qt::LeftButton, {}, button->mapToScene(QPointF(button->width() / 2, button->height() / 2)).toPoint());
            }
            return button != nullptr;
        };
        const auto chosen = [&](const QString &title) {
            QQuickItem *card = find("title", title);
            return card && card->property("chosen").toBool();
        };
        QTRY_VERIFY(find("text", u"Step 1 of 5"_s));
        QQuickItem *page = find("steps", u"5"_s);
        QVERIFY(page);
        QTRY_VERIFY(chosen(u"Encrypted and with a filter"_s));
        shot(window, u"setup-dns"_s);
        QVERIFY(click(u"Only encrypted"_s)); // on its title, not only on its button
        QVERIFY(chosen(u"Only encrypted"_s));
        QCOMPARE(page->property("dns").toString(), u"encrypted"_s);

        QVERIFY(click(u"Next"_s));
        QVERIFY(chosen(u"Cloudflare WARP"_s));
        QVERIFY(!find("text", u"Next"_s)->isEnabled()); // the terms come first
        QTest::qWait(100);
        shot(window, u"setup-vpn"_s);
        QVERIFY(click(u"I accept the terms of Cloudflare"_s));
        QVERIFY(find("text", u"Next"_s)->isEnabled());
        QVERIFY(click(u"The one that I already have"_s));
        QVERIFY(chosen(u"The one that I already have"_s));
        QVERIFY(!find("text", u"Next"_s)->isEnabled());
        QMetaObject::invokeMethod(page, "read", Q_ARG(QUrl, QUrl::fromLocalFile(tool.fileName())));
        QTRY_VERIFY(find("text", u"This is not the configuration file of a WireGuard VPN"_s));
        QVERIFY(!find("text", u"Next"_s)->isEnabled());
        QMetaObject::invokeMethod(page, "read", Q_ARG(QUrl, QUrl::fromLocalFile(vpn.fileName())));
        QTRY_VERIFY(find("text", u"Server: 198.51.100.7:51820"_s));
        QVERIFY(find("text", u"my vpn.conf"_s));
        QTest::qWait(100);
        shot(window, u"setup-file"_s);

        QVERIFY(click(u"Next"_s));
        QVERIFY(chosen(u"Ask me about each program"_s));
        QCOMPARE(page->property("firewall").toString(), u"on"_s);
        QTest::qWait(100);
        shot(window, u"setup-firewall"_s);
        QVERIFY(click(u"Without this firewall"_s));
        QVERIFY(chosen(u"Without this firewall"_s) && !chosen(u"Ask me about each program"_s));
        QVERIFY(page->property("firewall").toString().isEmpty()); // there is nothing to turn off
        QCOMPARE(page->property("leftOut").toStringList(), QStringList{u"firewall"_s});
        QVERIFY(click(u"Ask me about each program"_s));
        QCOMPARE(page->property("firewall").toString(), u"on"_s);
        QVERIFY(page->property("leftOut").toStringList().isEmpty());

        QVERIFY(click(u"Next"_s));
        QVERIFY(page->property("audit").toBool() && page->property("sensor").toBool());
        QTest::qWait(100);
        shot(window, u"setup-watch"_s);
        QVERIFY(click(u"Next"_s));
        QTest::qWait(100);
        shot(window, u"setup-summary"_s);
        for (const QString &icon : {u"preferences-system-network-server-dns"_s, u"preferences-system-network-vpn"_s, u"preferences-security-firewall"_s, u"preferences-security"_s}) {
            QVERIFY(find("icon", icon));
            QVERIFY(QIcon::hasThemeIcon(icon));
        }

        const auto result = [](const QString &part, const QVariant &error) {
            return QVariantMap{{u"part"_s, part}, {u"error"_s, error}};
        };
        Q_EMIT application.security().acted(u"setup"_s, true, QVariantList{result(u"dns"_s, {}), result(u"vpn"_s, u"The server does not answer"_s), result(u"audit"_s, {}), result(u"firewall"_s, {})});
        QVERIFY(find("text", u"From now on it asks about each new program."_s));
        QVERIFY(find("text", u"Some protections could not be turned on"_s));
        QTest::qWait(100);
        shot(window, u"setup-results"_s);
        QVERIFY(click(u"Try again"_s));
        QVERIFY(page->property("dns").toString().isEmpty() && !page->property("audit").toBool());
        QCOMPARE(page->property("vpn").toString(), u"file"_s);
        QVERIFY(page->property("firewall").toString().isEmpty());

        // What has been turned off is not told as a protection that is on.
        page->setProperty("firewall", u"off"_s);
        Q_EMIT application.security().acted(u"setup"_s, true, QVariantList{result(u"firewall"_s, {})});
        QVERIFY(find("text", u"What you have chosen is ready"_s));
        QVERIFY(find("text", u"Off"_s) && !find("text", u"From now on it asks about each new program."_s));
        page->setProperty("results", QVariant());

        // It is said once, and it does not come back with the next session.
        QVERIFY(click(u"Not now"_s));
        QCOMPARE(window->property("page").toString(), u"home"_s);
        QTRY_VERIFY(QFile::exists(m_folder.filePath(u"aegis-setuprc"_s)));
        const QString declined = QDir::homePath() + u"/.config/aegis/declined.json"_s;
        QVERIFY(!QFile::exists(declined)); // it was left halfway: that decides nothing

        // Getting to the end without choosing anything does.
        application.show(u"setup"_s);
        QTRY_VERIFY(find("text", u"Step 1 of 5"_s)); // it is another page
        page = find("steps", u"5"_s);
        QVERIFY(page);
        for (const char *part : {"dns", "vpn", "firewall"}) {
            page->setProperty(part, QString());
        }
        page->setProperty("audit", false);
        page->setProperty("sensor", false);
        page->setProperty("step", 4);
        QVERIFY(click(u"Finish"_s));
        const auto leftOut = [&declined](const QString &part) {
            QFile saved(declined);
            return saved.open(QFile::ReadOnly) && QJsonDocument::fromJson(saved.readAll()).array().contains(part);
        };
        // They are written down one by one.
        QTRY_VERIFY(leftOut(u"vpn"_s) && leftOut(u"firewall"_s));

        // A WARP registration failure at first boot must not start all five steps again.
        QTRY_COMPARE(window->property("page").toString(), u"home"_s);
        QFile pending(m_folder.filePath(u"aegis-setuprc"_s));
        QVERIFY(pending.open(QFile::WriteOnly | QFile::Truncate));
        pending.write("[General]\nPending=true\nRetry="
                      R"({"dns":null,"warp_terms_accepted":true,"firewall":null,"audit":false,"sensor":false})"
                      "\n");
        pending.close();
        application.show(u"setup"_s);
        QTRY_VERIFY(find("text", u"Finish setting up protection"_s));
        page = find("steps", u"5"_s);
        QVERIFY(page && page->property("resuming").toBool());
        QCOMPARE(page->property("step").toInt(), 4);
        QCOMPARE(page->property("vpn").toString(), u"warp"_s);
        QVERIFY(page->property("accepted").toBool());
        QVERIFY(!page->property("working").toBool());
        QVERIFY(page->property("leftOut").toStringList().isEmpty());
        QVERIFY(find("icon", u"preferences-system-network-vpn"_s));
        QVERIFY(!find("icon", u"preferences-system-network-server-dns"_s));
        QVERIFY(!find("icon", u"preferences-security-firewall"_s));
        QVERIFY(!find("icon", u"preferences-security"_s));
        QVERIFY(find("text", u"Try again"_s));
        QVERIFY(!find("text", u"Back"_s));
        QVERIFY(click(u"Not now"_s));
        QTRY_VERIFY([&pending] {
            if (!pending.open(QFile::ReadOnly)) {
                return false;
            }
            const auto state = pending.readAll();
            pending.close();
            return state.contains("Pending=false") && !state.contains("Retry=");
        }());
        qputenv("PATH", path);
    }

    /** The firewall asks, and each answer goes back to the monitor once. */
    void connections()
    {
        QTest::failOnWarning(QRegularExpression(u"qrc:.*"_s));
        int input[2];
        int output[2];
        QVERIFY(::pipe(input) == 0 && ::pipe(output) == 0);
        ConnectionPrompt prompt(input[0], output[1]);
        QVERIFY(prompt.load());
        QQuickWindow *window = prompt.window();
        QVERIFY(!window->isVisible());
        const auto ask = [&input](const QByteArray &text) {
            return ::write(input[1], text.constData(), text.size()) == text.size();
        };
        const auto answered = [&output] {
            char bytes[512];
            return QJsonDocument::fromJson(QByteArray(bytes, qMax<ssize_t>(0, ::read(output[0], bytes, sizeof bytes)))).object();
        };
        const auto find = [window](const QString &text) -> QQuickItem * {
            const QList<QQuickItem *> items = everythingIn(window->contentItem());
            const auto item = std::ranges::find_if(items, [&](QQuickItem *item) {
                return item->isVisible() && item->property("text").toString() == text;
            });
            return item == items.end() ? nullptr : *item;
        };
        const auto click = [&](const QString &text) {
            QQuickItem *button = find(text);
            if (button) {
                QTest::mouseClick(window, Qt::LeftButton, {}, button->mapToScene(QPointF(button->width() / 2, button->height() / 2)).toPoint());
            }
            return button != nullptr;
        };

        const auto question = [](int id, int more, const QString &name, const QJsonObject &details) {
            QJsonObject question{{u"id"_s, id}, {u"own"_s, false}, {u"errands"_s, false}, {u"process"_s, 42}, {u"root"_s, false}, {u"protocol"_s, u"tcp"_s}};
            question[u"program"_s] = QJsonObject{{u"name"_s, name}, {u"icon"_s, QJsonValue()}, {u"from"_s, u"Files"_s}};
            for (auto it = details.begin(); it != details.end(); ++it) {
                question[it.key()] = it.value();
            }
            const QJsonObject message{{u"question"_s, question}, {u"more"_s, more}, {u"default"_s, u"deny"_s}};
            return QJsonDocument(message).toJson(QJsonDocument::Compact) + '\n';
        };

        // It can arrive in parts.
        const QByteArray mail = question(7, 2, u"<b>Mail</b>"_s,
                                         {{u"path"_s, u"/usr/bin/mail"_s}, {u"command"_s, u"mail --all"_s}, {u"root"_s, true},
                                          {u"host"_s, u"mail.example.org"_s}, {u"address"_s, u"192.0.2.7"_s}, {u"port"_s, 993}});
        QVERIFY(ask(mail.first(60)));
        QTest::qWait(50);
        QVERIFY(!window->isVisible());
        QVERIFY(ask(mail.sliced(60)));
        QTRY_VERIFY(window->isVisible());
        QVERIFY(find(u"<b>Mail</b> wants to connect to mail.example.org"_s));
        QVERIFY(find(u"Started from Files"_s));
        QVERIFY(find(u"2 more waiting"_s));
        QVERIFY(click(u"Allow"_s)); // too soon: it was for something else
        QVERIFY(window->isVisible());
        QVERIFY(click(u"Details"_s));
        QTRY_VERIFY(find(u"192.0.2.7, port 993 (TCP)"_s));
        QVERIFY(find(u"42, as administrator"_s));
        QTRY_VERIFY(find(u"Allow"_s)->isEnabled());
        shot(window, u"connection"_s);
        QVERIFY(click(u"Allow"_s));
        QCOMPARE(answered(), (QJsonObject{{u"id"_s, 7}, {u"answer"_s, u"allow"_s}, {u"scope"_s, u"program"_s}, {u"duration"_s, u"always"_s}}));
        QVERIFY(!window->isVisible());

        // Of what connects on behalf of others, only what it asks for.
        QVERIFY(ask(question(8, 0, u"curl"_s,
                             {{u"path"_s, u"/usr/bin/curl"_s}, {u"command"_s, u"curl -s https://example.org"_s}, {u"errands"_s, true},
                              {u"host"_s, u"example.org"_s}, {u"address"_s, u"192.0.2.8"_s}, {u"port"_s, 53}, {u"protocol"_s, u"udp"_s}})));
        QTRY_VERIFY(find(u"curl wants to connect to example.org"_s));
        QVERIFY(find(u"curl -s https://example.org"_s));
        QVERIFY(!find(u"192.0.2.7, port 993 (TCP)"_s));
        // The longest text does not push the rest out.
        QTRY_VERIFY([&] {
            const QQuickItem *button = find(u"Allow"_s);
            return button->mapToScene(QPointF(button->width(), 0)).x() < window->width() - 14;
        }());
        QTRY_VERIFY(find(u"Block"_s)->isEnabled());
        shot(window, u"connection-errand"_s);
        // It comes back when the screens change, without an answer.
        QSignalSpy visible(window, &QWindow::visibleChanged);
        Q_EMIT qGuiApp->screenAdded(window->screen());
        QTRY_COMPARE(visible.size(), 2);
        QVERIFY(window->isVisible());
        QVERIFY(!find(u"Block"_s)->isEnabled());
        QTRY_VERIFY(find(u"Block"_s)->isEnabled());
        QVERIFY(click(u"Block"_s));
        QCOMPARE(answered(), (QJsonObject{{u"id"_s, 8}, {u"answer"_s, u"block"_s}, {u"scope"_s, u"address"_s}, {u"duration"_s, u"always"_s}}));

        // Closing it is not an answer for ever.
        QVERIFY(ask(question(9, 0, {}, {{u"path"_s, QString()}, {u"host"_s, QString()}, {u"address"_s, u"192.0.2.9"_s}, {u"port"_s, 80}})));
        QTRY_VERIFY(find(u"An unknown program wants to connect to 192.0.2.9"_s));
        QVERIFY(ask(question(10, 0, u"KDE Connect"_s, {{u"path"_s, u"/usr/bin/kdeconnectd"_s}, {u"address"_s, u"224.0.0.251"_s}, {u"nearby"_s, true}})));
        QTRY_VERIFY(find(u"KDE Connect wants to find devices on your network"_s));
        window->close();
        QCOMPARE(answered(), (QJsonObject{{u"id"_s, 10}, {u"answer"_s, u"later"_s}}));

        QSignalSpy ended(&prompt, &ConnectionPrompt::ended);
        ::close(input[1]);
        QTRY_COMPARE(ended.size(), 1);
        ::close(input[0]);
        ::close(output[0]);
        ::close(output[1]);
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
