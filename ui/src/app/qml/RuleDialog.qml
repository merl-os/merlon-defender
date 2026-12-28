import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Dialogs
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.merlon.security.core

/** Writes a rule of the firewall. It stays open until it is saved, so that what is wrong can be put right. */
Kirigami.PromptDialog {
    id: dialog

    /** What it starts with, with the names of RuleDraft in the engine. */
    required property var rule
    /** The one that it replaces, or empty. */
    required property string file
    property bool saving: false
    property string problem

    readonly property bool complete: [path, address, port].some(field => field.text.trim().length > 0)

    function save() {
        if (!complete || saving) {
            return;
        }
        saving = true;
        problem = "";
        const program = path.text.trim();
        Security.act("change-firewall-rule", {save: {
            replaces: file || null,
            rule: {
                allow: action.currentValue,
                path: program || null,
                // Of another program, it would say nothing.
                flatpak: program && program === rule.path ? rule.flatpak ?? null : null,
                address: address.text.trim() || null,
                port: port.text ? Number(port.text) : null,
                protocol: protocol.currentValue || null,
                precedence: action.currentValue && first.checked,
            },
        }});
    }

    title: file ? i18nc("@title:window", "Edit the rule") : i18nc("@title:window", "New rule of the firewall")
    preferredWidth: 520
    showCloseButton: false
    standardButtons: Kirigami.Dialog.Cancel
    customFooterActions: Kirigami.Action {
        text: i18nc("@action:button", "Save")
        enabled: dialog.complete && !dialog.saving
        onTriggered: dialog.save()
    }

    Connections {
        target: Security
        enabled: dialog.saving
        function onMessage(text, failed) {
            dialog.problem = failed ? text : "";
        }
        function onActed(method, done) {
            if (method === "change-firewall-rule") {
                dialog.saving = false;
                if (done) {
                    dialog.close();
                }
            }
        }
    }

    ColumnLayout {
        spacing: 10

        GridLayout {
            Layout.fillWidth: true
            columns: 2
            columnSpacing: 12
            rowSpacing: 8

            Label {
                text: i18nc("@label:listbox what a rule does", "What to do")
            }
            QQC2.ComboBox {
                id: action
                Layout.fillWidth: true
                textRole: "text"
                valueRole: "value"
                model: [
                    {value: false, text: i18nc("@item:inlistbox what a rule does", "Block")},
                    {value: true, text: i18nc("@item:inlistbox what a rule does", "Allow")},
                ]
                currentIndex: dialog.rule.allow ? 1 : 0
                Accessible.name: i18nc("@label:listbox what a rule does", "What to do")
            }
            Label {
                text: i18nc("@label:textbox", "Program")
            }
            RowLayout {
                spacing: 8

                QQC2.TextField {
                    id: path
                    Layout.fillWidth: true
                    text: dialog.rule.path ?? ""
                    placeholderText: i18nc("@info:placeholder", "Any program")
                    Accessible.name: i18nc("@label:textbox", "Program")
                }
                QQC2.Button {
                    text: i18nc("@action:button", "Choose…")
                    onClicked: choosing.open()
                }
            }
            Label {
                text: i18nc("@label:textbox where a program connects", "Where")
            }
            QQC2.TextField {
                id: address
                Layout.fillWidth: true
                text: dialog.rule.address ?? ""
                placeholderText: i18nc("@info:placeholder where a program connects", "Anywhere")
                Accessible.name: i18nc("@label:textbox where a program connects", "Where")
            }
            Label {
                text: i18nc("@label:textbox", "Port")
            }
            RowLayout {
                spacing: 8

                QQC2.TextField {
                    id: port
                    Layout.fillWidth: true
                    text: dialog.rule.port ?? ""
                    placeholderText: i18nc("@info:placeholder", "Any port")
                    inputMethodHints: Qt.ImhDigitsOnly
                    validator: IntValidator {
                        bottom: 1
                        top: 65535
                    }
                    Accessible.name: i18nc("@label:textbox", "Port")
                }
                QQC2.ComboBox {
                    id: protocol
                    textRole: "text"
                    valueRole: "value"
                    model: [
                        {value: "", text: i18nc("@item:inlistbox", "TCP and UDP")},
                        {value: "tcp", text: "TCP"},
                        {value: "udp", text: "UDP"},
                    ]
                    currentIndex: ["", "tcp", "udp"].indexOf(dialog.rule.protocol ?? "")
                    Accessible.name: i18nc("@label:listbox", "Protocol")
                }
            }
        }
        Label {
            Layout.fillWidth: true
            text: i18nc("@info", "A domain, an address or a network. With *.example.org, also everything that is inside that domain.")
            small: true
            dim: true
            wrapMode: Text.Wrap
        }
        QQC2.CheckBox {
            id: first
            Layout.fillWidth: true
            visible: action.currentValue === true
            checked: dialog.rule.precedence ?? false
            text: i18nc("@option:check", "Also if another rule blocks it")
        }
        Label {
            Layout.fillWidth: true
            visible: text.length > 0
            text: dialog.problem
            color: Kirigami.Theme.negativeTextColor
            wrapMode: Text.Wrap
        }
    }

    Later {
        id: choosing
        sourceComponent: FileDialog {
            title: i18nc("@title:window", "Choose the program")
            currentFolder: "file:///usr/bin"
            onAccepted: path.text = decodeURIComponent(selectedFile.toString().replace("file://", ""))
        }
    }
}
