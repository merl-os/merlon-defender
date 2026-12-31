#include "vaultview.h"

#include <QJsonArray>
#include <QTest>

using namespace Qt::StringLiterals;

/** The rules that the GTK interface had, with its same cases. */
class VaultViewTest : public QObject
{
    Q_OBJECT

    static inline const QString s_place = u"/home/test/.var/app/org.example.desktop"_s;

    static QJsonObject app(const QJsonObject &changes = {})
    {
        QJsonObject app{
            {u"app_id"_s, u"org.example.desktop"_s},
            {u"name"_s, u"Example"_s},
            {u"mode"_s, QJsonObject{{u"kind"_s, u"direct_vault"_s}}},
            {u"mount_point"_s, s_place},
            {u"managed_by_wallet"_s, true},
            {u"migration"_s, u"none"_s},
        };
        for (auto it = changes.begin(); it != changes.end(); ++it) {
            app[it.key()] = it.value();
        }
        return app;
    }
    static QJsonObject vault(const QJsonObject &changes = {})
    {
        QJsonObject vault{
            {u"name"_s, u"Flatpak: Example"_s},
            {u"device"_s, u"example.enc"_s},
            {u"mount_point"_s, s_place},
            {u"backend"_s, u"gocryptfs"_s},
            {u"open"_s, false},
            {u"apps"_s, QJsonArray{}},
            {u"closing_in"_s, QJsonValue()},
        };
        for (auto it = changes.begin(); it != changes.end(); ++it) {
            vault[it.key()] = it.value();
        }
        return vault;
    }
    static QJsonObject shown(const QJsonArray &vaults, const QJsonArray &apps)
    {
        return VaultView::from({{u"monitor"_s, QJsonObject{{u"vaults"_s, vaults}}}, {u"apps"_s, apps}});
    }
    static QJsonObject shownVault(const QJsonObject &vault, const QJsonArray &apps = {})
    {
        return shown({vault}, apps)["vaults"_L1][0].toObject();
    }
    static QJsonObject shownApp(const QJsonObject &app)
    {
        return shown({}, {app})["apps"_L1][0].toObject();
    }
    static QJsonObject user(const QString &name, int processes)
    {
        return {{u"name"_s, name}, {u"processes"_s, processes}, {u"handles"_s, 2}};
    }

private Q_SLOTS:
    void anApplicationThatIsStillOpenComesBeforeTheReview()
    {
        QJsonObject row = shownVault(vault(), {app()});
        QCOMPARE(row["title"_L1].toString(), u"Example"_s);
        QCOMPARE(row["status"_L1].toString(), u"Closed"_s);
        QCOMPARE(row["action"_L1].toString(), u"open"_s);
        row = shownVault(vault(), {app({{u"mount_occupied"_s, true}})});
        QCOMPARE(row["status"_L1].toString(), u"To review"_s);
        QCOMPARE(row["action"_L1].toString(), u"review"_s);
        row = shownVault(vault(), {app({{u"mount_occupied"_s, true}, {u"running"_s, true}})});
        QCOMPARE(row["status"_L1].toString(), u"Application open"_s);
        QCOMPARE(row["severity"_L1].toString(), u"warning"_s);
        QCOMPARE(row["action"_L1].toString(), u"quit"_s);
    }

    void aVaultInUseIsToldFromAnIdleOne()
    {
        const QJsonObject idle = vault({{u"open"_s, true}, {u"mount_point"_s, u"/home/test/Vaults/docs"_s}});
        QCOMPARE(shownVault(idle)["status"_L1].toString(), u"Open"_s);
        QCOMPARE(shownVault(idle)["severity"_L1].toString(), u"ok"_s);
        QJsonObject busy = idle;
        busy[u"apps"_s] = QJsonArray{user(u"Editor"_s, 1)};
        QCOMPARE(shownVault(busy)["status"_L1].toString(), u"In use"_s);
        QCOMPARE(shownVault(busy)["detail"_L1].toString(), u"Editor · 1 process"_s);
        QCOMPARE(shownVault(busy)["action"_L1].toString(), u"close"_s);
    }

    void theApplicationOfTheVaultIsCountedButNotNamed()
    {
        const QJsonObject open = vault({{u"open"_s, true},
                                        {u"access_mode"_s, u"strict"_s},
                                        {u"apps"_s, QJsonArray{user(u"desktop (Flatpak)"_s, 2), user(u"Editor"_s, 1)}}});
        QCOMPARE(shownVault(open, {app()})["detail"_L1].toString(), u"Strict access · Editor · 3 processes"_s);
    }

    void onlyOpenVaultsOfApplicationsWithoutALimitAreExposed()
    {
        const auto status = [](const QString &place, const QString &mode, const QJsonArray &apps) {
            return shownVault(vault({{u"open"_s, true}, {u"mount_point"_s, place}, {u"access_mode"_s, mode}}), apps)["status"_L1].toString();
        };
        const QString exposed = u"Access without a limit"_s;
        QCOMPARE(status(s_place, u"monitor"_s, {}), exposed);
        QCOMPARE(status(s_place, u"strict"_s, {}), u"Open"_s);
        QCOMPARE(status(s_place, u"interactive"_s, {}), u"Open"_s);
        QCOMPARE(status(u"/home/test/Vaults/docs"_s, u"monitor"_s, {}), u"Open"_s);
        // It has just been closed, and the monitor does not know it yet.
        QCOMPARE(status(s_place, u"monitor"_s, {app({{u"vault_open"_s, false}})}), u"Open"_s);
        QCOMPARE(status(s_place, u"monitor"_s, {app({{u"vault_open"_s, true}})}), exposed);
    }

    void aVaultOpenedWithoutItsLimitIsNotToldToChooseOne()
    {
        const QJsonObject open = vault({{u"open"_s, true}, {u"access_mode"_s, u"monitor"_s}});
        const auto detail = [&open](const QString &access) {
            return shownVault(open, {app({{u"vault_open"_s, true}, {u"access"_s, access}})})["detail"_L1].toString();
        };
        QVERIFY(detail(u"strict"_s).contains(u"open it again"_s));
        QVERIFY(!detail(u"monitor"_s).contains(u"open it again"_s));
    }

    void whatCannotBeLimitedInThisComputerIsNotAWarning()
    {
        const QJsonObject open = vault({{u"open"_s, true}, {u"mount_point"_s, s_place}, {u"access_mode"_s, u"monitor"_s}});
        const auto status = [&open](const QJsonArray &modes) {
            const QJsonObject own = app({{u"vault_open"_s, true}, {u"access"_s, u"monitor"_s}, {u"access_modes"_s, modes}});
            return shownVault(open, {own})["status"_L1].toString();
        };
        QCOMPARE(status({u"monitor"_s}), u"Open"_s);
        QCOMPARE(status({u"monitor"_s, u"strict"_s}), u"Access without a limit"_s);
    }

    void theOnesInUseGoFirst()
    {
        const QJsonArray vaults = shown({vault({{u"name"_s, u"b"_s}}), vault({{u"name"_s, u"a"_s}}), vault({{u"name"_s, u"c"_s}, {u"open"_s, true}})}, {})["vaults"_L1].toArray();
        QStringList names;
        for (const QJsonValue &vault : vaults) {
            names.append(vault["title"_L1].toString());
        }
        QCOMPARE(names, (QStringList{u"c"_s, u"a"_s, u"b"_s}));
    }

    void reviewingComesBeforeRecommendingAndCountsAsEncrypted()
    {
        const QJsonObject review = app({{u"recommended_to_encrypt"_s, true}, {u"mount_occupied"_s, true}});
        const QJsonObject recommended = app({{u"mode"_s, QJsonObject{{u"kind"_s, u"unprotected"_s}}}, {u"recommended_to_encrypt"_s, true}});
        const QJsonObject all = shown({}, {recommended, review});
        QCOMPARE(all["encrypted"_L1].toInt(), 1);
        QCOMPARE(all["recommended"_L1].toInt(), 1);
        QCOMPARE(all["apps"_L1][0]["action"_L1].toString(), u"review"_s);
        QVERIFY(all["apps"_L1][0]["encrypted"_L1].toBool());
        QCOMPARE(all["apps"_L1][1]["action"_L1].toString(), u"encrypt"_s);
    }

    void aSuggestionThatIsDismissedLeavesTheApplicationInTheList()
    {
        const QJsonObject plain = app({{u"mode"_s, QJsonObject{{u"kind"_s, u"unprotected"_s}}}, {u"recommended_to_encrypt"_s, true}, {u"suggestion_dismissed"_s, true}});
        QVERIFY(!shownApp(plain)["recommended"_L1].toBool());
        QCOMPARE(shownApp(plain)["status"_L1].toString(), u"Not encrypted"_s);
        QVERIFY(shown({}, {plain})["dismissed"_L1].toBool());
    }

    void anInterruptedEncryptionNeverCountsAsEncrypted()
    {
        for (const QString &kind : {u"direct_vault"_s, u"unprotected"_s}) {
            const QJsonObject changes{{u"mode"_s, QJsonObject{{u"kind"_s, kind}}}, {u"mount_occupied"_s, true}, {u"migration"_s, u"interrupted"_s}};
            const QJsonObject row = shownApp(app(changes));
            QVERIFY(!row["encrypted"_L1].toBool());
            QVERIFY(!row["private"_L1].toBool());
            QCOMPARE(row["severity"_L1].toString(), u"warning"_s);
            QCOMPARE(row["action"_L1].toString(), u"resume"_s);
            QJsonObject running = changes;
            running[u"migration"_s] = u"running"_s;
            QCOMPARE(shownApp(app(running))["action"_L1].toString(), QString());
        }
    }

    /** What the engine cannot say is not an error either. */
    void withoutTheMonitor()
    {
        const QJsonObject all = VaultView::from({{u"monitor"_s, QJsonValue()}, {u"apps"_s, QJsonArray{}}});
        QVERIFY(all["monitor"_L1].isNull());
        QVERIFY(all["vaults"_L1].toArray().isEmpty());
    }
};

QTEST_GUILESS_MAIN(VaultViewTest)

#include "vaultviewtest.moc"
