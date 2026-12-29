import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.merlon.security.core

/** A vault, with what can be done with it. */
Expander {
    id: row

    /** As Vaults.shown() gives it. */
    required property var vault
    /** Its application is open, and has to be asked to quit. */
    signal quitting()
    /** Another mode of access has been chosen. */
    signal limited(string mode)

    readonly property var modes: [
        {value: "monitor", text: i18nc("@item:inlistbox access to a vault", "Any program")},
        {value: "interactive", text: i18nc("@item:inlistbox access to a vault", "Ask")},
        {value: "strict", text: i18nc("@item:inlistbox access to a vault", "Only its application")},
    ].filter(mode => (vault.accessModes ?? []).includes(mode.value) || mode.value === vault.access)

    title: vault.title ?? ""
    detail: vault.detail ?? ""
    icon: vault.app || (vault.open ? "folder-open" : "folder-locked")
    fallbackIcon: "folder"
    severity: vault.severity ?? ""
    status: vault.status ?? ""
    controls: QQC2.Button {
        enabled: !Security.acting && (row.vault.action !== "review" || !row.vault.running)
        text: ({
            open: i18nc("@action:button", "Open"),
            close: i18nc("@action:button", "Close"),
            quit: i18nc("@action:button", "Quit and close…"),
            review: i18nc("@action:button", "Review…"),
        })[row.vault.action] ?? ""
        Accessible.description: row.title
        onClicked: {
            if (row.vault.action === "open") {
                Security.act("open-vault", {device: row.vault.device});
            } else if (row.vault.action === "close") {
                Security.act("close-vault", {device: row.vault.device});
            } else if (row.vault.action === "review") {
                Security.act("review-vault", {app: row.vault.app});
            } else {
                row.quitting();
            }
        }
    }

    content: ColumnLayout {
        spacing: 0

        SettingRow {
            id: access
            nested: true
            title: i18nc("@label:listbox", "Who can read it while it is open")
            detail: ({
                monitor: i18nc("@info", "Any program can read the data. Security can warn you, but does not stop it."),
                interactive: i18nc("@info", "Security asks you when another program tries to open the data. The permission lasts 30 seconds."),
                strict: i18nc("@info", "Only the application can open its data."),
                damaged: i18nc("@info", "The setting is damaged. Choose one."),
            })[row.vault.access] ?? (row.vault.app ? i18nc("@info", "Any program. It can only be limited if the key of the vault is in the wallet.")
                : i18nc("@info", "Any program. It can only be limited in the vaults of applications."))

            SettingCombo {
                visible: Boolean(row.vault.access) && (row.modes.length > 1 || row.vault.access === "damaged")
                enabled: !Security.acting
                value: row.vault.access
                label: access.title
                choices: row.modes
                onChosen: mode => row.limited(mode)
            }
        }
        SettingRow {
            nested: true
            title: i18nc("@title", "Place")
            detail: row.vault.place ?? ""

            QQC2.Button {
                visible: row.vault.action === "review"
                enabled: !Security.acting
                text: i18nc("@action:button", "Open")
                onClicked: Security.act("open-vault", {device: row.vault.device})
            }
            QQC2.Button {
                visible: row.vault.open ?? false
                text: i18nc("@action:button", "Open folder")
                onClicked: Qt.openUrlExternally("file://" + encodeURI(row.vault.place))
            }
        }
        SettingRow {
            nested: true
            visible: Boolean(row.vault.backend)
            title: i18nc("@title", "Encryption")
            detail: row.vault.backend ?? ""
        }
        Repeater {
            model: row.vault.users ?? []
            SettingRow {
                required property var modelData
                nested: true
                title: modelData.title
                detail: modelData.detail
            }
        }
    }
}
