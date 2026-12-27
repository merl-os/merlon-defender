import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.merlon.security.core

/** An application, with what can be done with its data. */
Expander {
    id: row

    /** As Vaults.shown() gives it. */
    required property var app
    readonly property bool inside: Vaults.sessions.includes(app.id)
    signal encrypting()
    signal decrypting()

    title: app.title ?? ""
    detail: app.detail ?? ""
    icon: app.id ?? ""
    severity: app.severity ?? ""
    status: app.status ?? ""
    controls: QQC2.Button {
        visible: text.length > 0
        enabled: !Security.acting && (row.app.action === "encrypt" || !row.app.running)
        // Removing it is inside, so that it is not pressed by mistake.
        text: ({
            encrypt: i18nc("@action:button", "Encrypt…"),
            resume: i18nc("@action:button", "Finish…"),
            review: i18nc("@action:button", "Review…"),
        })[row.app.action] ?? ""
        Accessible.description: row.title
        onClicked: {
            if (row.app.action === "review") {
                Security.act("review-vault", {app: row.app.id});
            } else {
                row.encrypting();
            }
        }
    }

    content: ColumnLayout {
        spacing: 0

        SettingRow {
            nested: true
            title: i18nc("@title", "Data of the application")
            detail: row.app.place ?? ""
        }
        SettingRow {
            nested: true
            visible: row.app.recommended ?? false
            title: i18nc("@title", "Encrypting it is recommended")
            detail: i18nc("@info", "Because of the kind of data that it keeps. You can dismiss this and bring it back later.")

            QQC2.Button {
                enabled: !Security.acting
                text: i18nc("@action:button", "Dismiss")
                onClicked: Security.act("dismiss-suggestion", {app: row.app.id})
            }
        }
        SettingRow {
            nested: true
            visible: row.app.private ?? false
            title: i18nc("@title", "Private session (experimental)")
            detail: row.inside ? i18nc("@info", "It is open now.") : row.app.privateNote ?? ""

            QQC2.Button {
                enabled: (row.app.privateNow ?? false) && !row.inside
                text: i18nc("@action:button", "Open in private")
                onClicked: Vaults.openPrivately(row.app.id)
            }
        }
        SettingRow {
            nested: true
            visible: row.app.action === "decrypt"
            title: i18nc("@title", "Encryption")
            detail: i18nc("@info", "Without it, any program can read the data.")

            QQC2.Button {
                enabled: !Security.acting
                text: i18nc("@action:button", "Remove encryption…")
                onClicked: row.decrypting()
            }
        }
    }
}
