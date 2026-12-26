import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.merlon.security.core

/** The Flatpak applications, whose data can be kept in a vault. */
ScrollColumn {
    id: part

    required property bool loaded
    required property var state
    readonly property bool wallet: state.wallet?.initialized ?? false
    readonly property string words: search.text.trim().toLowerCase()
    readonly property var apps: state.apps ?? []
    readonly property var shown: apps.filter(app =>
        ({encrypted: app.encrypted, plain: !app.encrypted, recommended: app.recommended}[kind.currentValue] ?? true)
        && `${app.title} ${app.id}`.toLowerCase().includes(words))
    /** Those that are unfolded, which stay that way although the list changes. */
    property var unfolded: ({})

    HeroCard {
        busy: !part.loaded
        severity: "ok"
        title: !part.loaded ? i18nc("@info", "Looking for the applications…")
            : i18ncp("@info %1 is how many there are", "%2 of %1 application encrypted", "%2 of %1 applications encrypted", part.apps.length, part.state.encrypted)
        detail: i18nc("@info", "Only the data that each application saves in its vault is encrypted. It opens with the application and closes after it.")

        QQC2.Button {
            visible: part.state.dismissed ?? false
            enabled: !Security.acting
            text: i18nc("@action:button", "Recommend again")
            onClicked: Security.act("restore-suggestions")

            QQC2.ToolTip.text: i18nc("@info:tooltip", "Brings back the recommendations that you dismissed")
            QQC2.ToolTip.visible: hovered
        }
    }
    RowLayout {
        Layout.fillWidth: true
        Layout.bottomMargin: 8
        spacing: 8

        Kirigami.SearchField {
            id: search
            Layout.fillWidth: true
            Layout.maximumWidth: 420
            placeholderText: i18nc("@info:placeholder", "Search for an application")
        }
        Item {
            Layout.fillWidth: true
        }
        QQC2.ComboBox {
            id: kind
            model: [
                {value: "all", text: i18nc("@item:inlistbox which applications", "All")},
                {value: "encrypted", text: i18nc("@item:inlistbox which applications", "Encrypted")},
                {value: "plain", text: i18nc("@item:inlistbox which applications", "Not encrypted")},
                {value: "recommended", text: i18nc("@item:inlistbox which applications", "Recommended")},
            ]
            textRole: "text"
            valueRole: "value"
            Accessible.name: i18nc("@label:listbox", "Applications to show")
        }
    }
    SettingRow {
        visible: part.loaded && part.shown.length === 0
        title: part.apps.length === 0 ? i18nc("@info", "There are no Flatpak applications")
            : kind.currentValue === "recommended" && !part.words ? i18nc("@info", "Nothing left to recommend") : i18nc("@info", "Nothing matches the search")
    }
    Repeater {
        model: part.shown.length
        VaultAppRow {
            required property int index
            app: part.shown[index] ?? {}
            controlled: true
            expanded: part.unfolded[app.id] ?? false
            onClicked: part.unfolded = Object.assign({}, part.unfolded, {[app.id]: !expanded})
            onEncrypting: {
                encrypting.app = app;
                encrypting.open();
            }
            onDecrypting: {
                decrypting.app = app;
                decrypting.open();
            }
        }
    }

    Later {
        id: encrypting
        property var app: ({})
        sourceComponent: AskPassword {
            title: i18nc("@title:window %1 is an application", "Encrypt %1", encrypting.app.title ?? "")
            subtitle: part.wallet ? i18nc("@info", "Close the application before going on. Its data is moved to a vault with a key of its own, which is kept in your wallet.")
                : i18nc("@info", "Close the application before going on. Its data is moved to a vault with a key of its own. You do not have a wallet to keep it yet: choose its master key.")
            passwordLabel: part.wallet ? i18nc("@info:placeholder", "Master key") : ""
            newLabel: part.wallet ? "" : i18nc("@info:placeholder", "New master key")
            action: i18nc("@action:button", "Encrypt")
            onGiven: (name, password, renewed) => Security.act("encrypt-app", {app: encrypting.app.id, password: password || renewed})
        }
    }
    Later {
        id: decrypting
        property var app: ({})
        sourceComponent: AskPassword {
            title: i18nc("@title:window %1 is an application", "Remove the encryption of %1?", decrypting.app.title ?? "")
            subtitle: i18nc("@info", "Close the application before going on. Its data goes back to its folder, where any program can read it.")
            passwordLabel: part.wallet ? i18nc("@info:placeholder", "Master key") : i18nc("@info:placeholder", "Password of the vault")
            action: i18nc("@action:button", "Remove encryption")
            onGiven: (name, password) => Security.act("decrypt-app", {app: decrypting.app.id, password: password})
        }
    }
}
