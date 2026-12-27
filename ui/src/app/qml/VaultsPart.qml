import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.merlon.security.core

ScrollColumn {
    id: part

    required property bool loaded
    required property var state
    readonly property bool watched: Boolean(state.monitor)
    readonly property bool autolock: state.monitor?.autolock_enabled ?? false
    readonly property var vaults: state.vaults ?? []
    readonly property int open: vaults.filter(vault => vault.open).length
    readonly property bool wallet: state.wallet?.initialized ?? false
    /** To another part of the page. */
    signal turned(string part)

    Problems {
        page: "vaults"
    }
    SettingRow {
        id: autolockRow
        title: i18nc("@option:check", "Close them on their own")
        detail: !part.loaded ? i18nc("@info", "Reading…")
            : !part.watched ? i18nc("@info", "The monitor of the vaults does not answer")
            : part.autolock ? i18nc("@info both are times in seconds", "%1 s after the last use, or %2 s if nobody gets to use them", part.state.idle_seconds, part.state.grace_seconds)
            : i18nc("@info", "The vaults stay open until you close them")
        severity: "unknown"
        status: part.loaded && !part.watched ? i18nc("@info status", "Not verified") : ""

        SettingSwitch {
            visible: part.watched
            enabled: !Security.acting
            on: part.autolock
            label: autolockRow.title
            onSwitched: on => Security.act("set-autolock", {on: on})
        }
    }

    RowLayout {
        Layout.fillWidth: true
        Layout.topMargin: 16
        Layout.bottomMargin: 6
        spacing: 8

        SectionTitle {
            Layout.topMargin: 0
            Layout.bottomMargin: 0
            text: part.vaults.length > 0 ? i18ncp("@title:group %2 is how many are open", "%1 vault · %2 open", "%1 vaults · %2 open", part.vaults.length, part.open)
                : i18nc("@title:group", "Vaults")
        }
        QQC2.Button {
            visible: part.open > 0
            enabled: !Security.acting
            text: i18nc("@action:button", "Close all")
            onClicked: Security.act("close-vaults")

            QQC2.ToolTip.text: i18nc("@info:tooltip", "Those of the applications that are open stay open")
            QQC2.ToolTip.visible: hovered
        }
        QQC2.Button {
            enabled: part.loaded && !Security.acting
            text: i18nc("@action:button", "New vault…")
            onClicked: creating.open()
        }
    }
    SettingRow {
        visible: part.loaded && !part.watched
        title: i18nc("@info", "How the vaults are is not known")
        detail: i18nc("@info", "The background monitor (aegis-watchd) is what looks at them. Check that it is running.")
    }
    SettingRow {
        visible: part.watched && part.vaults.length === 0
        title: i18nc("@info", "You have no vaults yet")
        detail: i18nc("@info", "Make one for your files, or encrypt the data of an application.")

        QQC2.Button {
            text: i18nc("@action:button", "See the applications")
            onClicked: part.turned("apps")
        }
    }
    Repeater {
        model: part.vaults.length
        VaultRow {
            required property int index
            vault: part.vaults[index] ?? {}
            onQuitting: {
                quitting.vault = vault;
                quitting.open();
            }
            onLimited: mode => {
                if (vault.open || vault.running) {
                    limiting.vault = vault;
                    limiting.mode = mode;
                    limiting.open();
                } else {
                    Security.act("set-vault-access", {device: vault.device, app: vault.app, mode: mode, close: false});
                }
            }
        }
    }

    Later {
        id: creating
        sourceComponent: AskPassword {
            title: i18nc("@title:window", "New vault")
            subtitle: part.wallet ? i18nc("@info", "Its folder is made in “Vaults”, in your personal folder. The master key of your wallet will open it.")
                : i18nc("@info", "Its folder is made in “Vaults”, in your personal folder. You do not have a wallet yet: choose the master key that will open it.")
            nameLabel: i18nc("@info:placeholder", "Name of the vault")
            passwordLabel: part.wallet ? i18nc("@info:placeholder", "Master key") : ""
            newLabel: part.wallet ? "" : i18nc("@info:placeholder", "New master key")
            action: i18nc("@action:button", "Create")
            onGiven: (name, password, renewed) => Security.act("create-vault", {name: name, password: password || renewed})
        }
    }
    Later {
        id: quitting
        property var vault: ({})
        sourceComponent: Confirm {
            title: i18nc("@title:window %1 is an application", "Quit %1 and close its vault?", quitting.vault.appName ?? "")
            subtitle: i18nc("@info", "Save first what you are doing in it. The vault is closed when the application has ended.")
            action: i18nc("@action:button", "Quit and close")
            onConfirmed: Security.act("close-vault", {device: quitting.vault.device, app: quitting.vault.app})
        }
    }
    Later {
        id: limiting
        property var vault: ({})
        property string mode
        sourceComponent: Confirm {
            title: limiting.vault.running ? i18nc("@title:window %1 is an application", "Quit %1 to change who can read it?", limiting.vault.appName ?? "")
                : i18nc("@title:window", "Close the vault to change who can read it?")
            subtitle: limiting.vault.running ? i18nc("@info", "Save first what you are doing in it. The application ends, the vault is closed, and the change is seen the next time that it is opened.")
                : i18nc("@info", "The change is seen the next time that it is opened.")
            action: limiting.vault.running ? i18nc("@action:button", "Quit and change") : i18nc("@action:button", "Close and change")
            onConfirmed: Security.act("set-vault-access", {device: limiting.vault.device, app: limiting.vault.app, mode: limiting.mode, close: true})
        }
    }
}
