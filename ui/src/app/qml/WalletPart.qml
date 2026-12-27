import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Dialogs
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.merlon.security.core

/** The wallet, which keeps the key of each vault under a single one. */
ScrollColumn {
    id: part

    required property bool loaded
    required property var state
    readonly property bool made: state.wallet?.initialized ?? false
    readonly property list<string> keys: state.wallet?.managed_vaults ?? []
    readonly property bool linked: state.linked === true
    readonly property var report: state.last_unlock ?? null

    function nameOf(id: string): string {
        return (state.apps ?? []).find(app => app.id === id)?.title ?? id;
    }

    SectionTitle {
        Layout.topMargin: 8
        text: i18nc("@title:group", "Master key")
    }
    SettingRow {
        icon: "preferences-desktop-cryptography"
        title: i18nc("@title", "Wallet")
        detail: !part.loaded ? i18nc("@info", "Reading…")
            : !part.made ? i18nc("@info", "It protects all your vaults with a single key.")
            : part.keys.length === 0 ? i18nc("@info", "It does not keep the key of any vault yet.")
            : i18ncp("@info", "It keeps the key of %1 vault.", "It keeps the keys of %1 vaults.", part.keys.length)
        severity: part.made ? "ok" : "none"
        status: !part.loaded ? "" : part.made ? i18nc("@info status of the wallet", "Ready") : i18nc("@info status of the wallet", "Not set up")

        QQC2.Button {
            enabled: part.loaded && !Security.acting
            text: part.made ? i18nc("@action:button", "Change key…") : i18nc("@action:button", "Set up…")
            onClicked: part.made ? changing.open() : making.open()
        }
    }
    SettingRow {
        visible: part.made
        title: i18nc("@title", "Unlock it with the desktop")
        detail: part.state.linked === true ? i18nc("@info", "The keyring of the desktop keeps the master key. If you change the key, link it again.")
            : part.state.linked === false ? i18nc("@info", "Opens your vaults without writing the master key while your session is unlocked.")
            : i18nc("@info", "The keyring of the desktop does not answer. Unlock it and refresh this page (F5).")

        QQC2.Button {
            enabled: typeof part.state.linked === "boolean" && !Security.acting
            text: part.linked ? i18nc("@action:button", "Unlink") : i18nc("@action:button", "Link…")
            onClicked: part.linked ? Security.act("unlink-wallet") : linking.open()
        }
    }

    SectionTitle {
        visible: part.made && part.keys.length > 0
        text: i18nc("@title:group", "When each vault is opened")
    }
    Label {
        Layout.fillWidth: true
        Layout.bottomMargin: 6
        visible: part.made && part.keys.length > 0
        text: [i18nc("@info", "With the application, when you start it; when the session is unlocked, if the keyring is linked; or only when you open it and write the key."),
               part.report ? i18nc("@info %1 is a time, and the others how many vaults", "Last time that the session was unlocked, at %1: %2 opened, %3 already open and %4 not opened.",
                   new Date(part.report.timestamp).toLocaleTimeString(Qt.locale(), Locale.ShortFormat), part.report.opened, part.report.already_open, part.report.skipped) : ""].filter(Boolean).join("\n")
        wrapMode: Text.Wrap
        small: true
        dim: true
    }
    Repeater {
        model: part.made ? [...part.keys].sort((a, b) => part.nameOf(a).localeCompare(part.nameOf(b))) : []
        SettingRow {
            id: vault
            required property string modelData
            readonly property string mode: part.state.opening?.[modelData] ?? ""
            icon: modelData
            fallbackIcon: "folder-locked"
            title: part.nameOf(modelData)

            SettingCombo {
                enabled: !Security.acting
                value: vault.mode
                label: vault.title
                choices: [
                    {value: "on-demand", text: i18nc("@item:inlistbox when a vault is opened", "With the application")},
                    {value: "manual", text: i18nc("@item:inlistbox when a vault is opened", "Only by hand")},
                    ...(part.linked ? [{value: "session", text: i18nc("@item:inlistbox when a vault is opened", "When the session is unlocked")}]
                        : vault.mode === "session" ? [{value: "session", text: i18nc("@item:inlistbox when a vault is opened", "Paused, without a keyring")}] : []),
                ]
                onChosen: mode => Security.act("set-vault-opening", {app: vault.modelData, mode: mode})
            }
        }
    }

    SectionTitle {
        text: i18nc("@title:group", "Copy of the keys")
    }
    Label {
        Layout.fillWidth: true
        Layout.bottomMargin: 6
        text: i18nc("@info", "The copy keeps the keys, not the files: copy the folders of the vaults too. Make another one when you add a vault or change its key.")
        wrapMode: Text.Wrap
        small: true
        dim: true
    }
    SettingRow {
        title: i18nc("@title", "Make a copy")
        detail: i18nc("@info", "Encrypted with another password. Keep it in another device.")

        QQC2.Button {
            enabled: part.made && !Security.acting
            text: i18nc("@action:button", "Make…")
            onClicked: saving.open()
        }
    }
    SettingRow {
        title: i18nc("@title", "Check a copy")
        detail: i18nc("@info", "Tries its password and its keys, without changing your wallet.")

        QQC2.Button {
            enabled: !Security.acting
            text: i18nc("@action:button", "Check…")
            onClicked: choosing.choose(checking)
        }
    }
    SettingRow {
        title: i18nc("@title", "Recover the keys")
        detail: i18nc("@info", "Makes the wallet again from a copy, with another master key.")

        QQC2.Button {
            enabled: part.loaded && !Security.acting
            text: i18nc("@action:button", "Recover…")
            onClicked: choosing.choose(restoring)
        }
    }

    Connections {
        target: Security
        function onActed(method, done, value) {
            const count = value?.count ?? 0;
            if (method === "link-wallet" || method === "unlink-wallet") {
                Security.tell(!done ? i18nc("@info", "It could not be done. Check the master key, and that the keyring of the desktop is unlocked.")
                    : method === "link-wallet" ? i18nc("@info", "The wallet is linked to the desktop") : i18nc("@info", "The master key is no longer in the keyring"), !done);
            } else if (!done) {
                return;
            } else if (method === "export-wallet") {
                told.show(i18nc("@title:window", "The copy is saved"),
                    i18ncp("@info", "It has %1 key, which has been checked. Keep its password away from the copy.", "It has %1 keys, which have been checked. Keep its password away from the copy.", count));
            } else if (method === "check-wallet-copy") {
                told.show(i18nc("@title:window", "The copy is right"),
                    i18ncp("@info", "It has %1 key. Your wallet has not been changed.", "It has %1 keys. Your wallet has not been changed.", count));
            } else if (method === "restore-wallet") {
                told.show(i18nc("@title:window", "The wallet is recovered"),
                    [i18ncp("@info", "It has %1 key. If you had it linked to the desktop, link it again.", "It has %1 keys. If you had it linked to the desktop, link it again.", count),
                     value.previous ? i18nc("@info %1 is a file", "The one that you had is still in %1", value.previous) : ""].filter(Boolean).join("\n\n"));
            }
        }
    }

    Later {
        id: making
        sourceComponent: AskPassword {
            title: i18nc("@title:window", "Set up the wallet")
            subtitle: i18nc("@info", "Choose a master key to protect those of your vaults. If you forget it, nobody can recover it.")
            newLabel: i18nc("@info:placeholder", "New master key")
            action: i18nc("@action:button", "Set up")
            onGiven: (name, password, renewed) => Security.act("create-wallet", {password: renewed})
        }
    }
    Later {
        id: changing
        sourceComponent: AskPassword {
            title: i18nc("@title:window", "Change the master key")
            subtitle: i18nc("@info", "The key of each vault stays the same.")
            passwordLabel: i18nc("@info:placeholder", "Current master key")
            newLabel: i18nc("@info:placeholder", "New master key")
            action: i18nc("@action:button", "Change")
            onGiven: (name, password, renewed) => Security.act("change-wallet-password", {password: password, "new": renewed})
        }
    }
    Later {
        id: linking
        sourceComponent: AskPassword {
            title: i18nc("@title:window", "Link the wallet to the desktop")
            subtitle: i18nc("@info", "The keyring of the desktop will keep the master key. Other applications that can read the keyring could read it. Then you can choose which vaults to open when the session is unlocked.")
            passwordLabel: i18nc("@info:placeholder", "Master key")
            action: i18nc("@action:button", "Link")
            onGiven: (name, password) => Security.act("link-wallet", {password: password})
        }
    }

    /** What is done with the file that is chosen, always after asking for its password. */
    component CopyDialog: Later {
        property string path

        function ask(chosen: url) {
            if (String(chosen).startsWith("file:///")) {
                path = decodeURIComponent(String(chosen).replace(/^file:\/\//, ""));
                open();
            } else {
                Security.tell(i18nc("@info", "Choose a file of this computer, or of a device that is connected to it."), true);
            }
        }
    }
    CopyDialog {
        id: exporting
        sourceComponent: AskPassword {
            title: i18nc("@title:window", "Make a copy of the keys")
            subtitle: i18nc("@info", "Choose a password for the copy, other than the master key. Without it, the keys cannot be recovered.")
            passwordLabel: i18nc("@info:placeholder", "Current master key")
            newLabel: i18nc("@info:placeholder", "Password of the copy")
            action: i18nc("@action:button", "Make the copy")
            onGiven: (name, password, renewed) => Security.act("export-wallet", {path: exporting.path, password: password, "new": renewed})
        }
    }
    CopyDialog {
        id: checking
        sourceComponent: AskPassword {
            title: i18nc("@title:window", "Check the copy")
            subtitle: i18nc("@info", "Every key in it is tried.")
            passwordLabel: i18nc("@info:placeholder", "Password of the copy")
            action: i18nc("@action:button", "Check")
            onGiven: (name, password) => Security.act("check-wallet-copy", {path: checking.path, password: password})
        }
    }
    CopyDialog {
        id: restoring
        sourceComponent: AskPassword {
            title: part.made ? i18nc("@title:window", "Replace the wallet?") : i18nc("@title:window", "Recover the wallet")
            subtitle: part.made ? i18nc("@info", "The wallet that you have is replaced, and its file is kept, encrypted. The data of the vaults is not touched. Choose a master key other than the password of the copy.")
                : i18nc("@info", "Choose a master key other than the password of the copy. The encrypted folders of the vaults are kept separately.")
            passwordLabel: i18nc("@info:placeholder", "Password of the copy")
            newLabel: i18nc("@info:placeholder", "New master key")
            action: part.made ? i18nc("@action:button", "Replace") : i18nc("@action:button", "Recover")
            onGiven: (name, password, renewed) => Security.act("restore-wallet", {path: restoring.path, password: password, "new": renewed, replace: part.made})
        }
    }
    Later {
        id: saving
        sourceComponent: FileDialog {
            title: i18nc("@title:window", "Make a copy of the keys")
            fileMode: FileDialog.SaveFile
            defaultSuffix: "keyring"
            nameFilters: [i18nc("@item:inlistbox kind of file", "Copies of the wallet (%1)", "*.keyring")]
            onAccepted: exporting.ask(selectedFile)
        }
    }
    Later {
        id: choosing
        property Later next
        function choose(dialog: Later) {
            next = dialog;
            open();
        }
        sourceComponent: FileDialog {
            title: i18nc("@title:window", "Choose the copy")
            nameFilters: [i18nc("@item:inlistbox kind of file", "Copies of the wallet (%1)", "*.keyring"), i18nc("@item:inlistbox kind of file", "All files (%1)", "*")]
            onAccepted: choosing.next.ask(selectedFile)
        }
    }
    Later {
        id: told
        property string heading
        property string text
        function show(heading: string, text: string) {
            told.heading = heading;
            told.text = text;
            open();
        }
        sourceComponent: Kirigami.PromptDialog {
            title: told.heading
            subtitle: told.text
            standardButtons: Kirigami.Dialog.Close
            showCloseButton: false
        }
    }
}
