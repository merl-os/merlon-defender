import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami

/** Asks for a password, a new one, or both. What is written is forgotten as soon as it closes. */
Kirigami.PromptDialog {
    id: dialog

    property string action
    /** What each field asks for. Those without a text are not there. */
    property string nameLabel
    property string passwordLabel
    /** It is asked for twice. */
    property string newLabel
    signal given(string name, string password, string renewed)

    readonly property bool matching: renewed.text === repeated.text
    readonly property bool complete: (!nameLabel || name.text.trim().length > 0) && (!passwordLabel || password.text.length > 0)
        && (!newLabel || (renewed.text.length > 0 && matching))

    function accept() {
        if (complete) {
            const values = [name.text.trim(), password.text, renewed.text];
            clear(); // not when it has closed, which takes a moment
            close();
            given(...values);
        }
    }
    function clear() {
        for (const field of [name, password, renewed, repeated]) {
            field.clear();
        }
    }

    preferredWidth: 460
    showCloseButton: false
    standardButtons: Kirigami.Dialog.Cancel
    customFooterActions: Kirigami.Action {
        text: dialog.action
        enabled: dialog.complete
        onTriggered: dialog.accept()
    }
    onOpened: [name, password, renewed].find(field => field.visible)?.forceActiveFocus()
    onClosed: clear()

    ColumnLayout {
        spacing: 8

        QQC2.TextField {
            id: name
            Layout.fillWidth: true
            visible: dialog.nameLabel.length > 0
            placeholderText: dialog.nameLabel
            Accessible.name: dialog.nameLabel
            onAccepted: nextItemInFocusChain().forceActiveFocus()
        }
        Kirigami.PasswordField {
            id: password
            Layout.fillWidth: true
            visible: dialog.passwordLabel.length > 0
            placeholderText: dialog.passwordLabel
            Accessible.name: dialog.passwordLabel
            onAccepted: dialog.newLabel ? renewed.forceActiveFocus() : dialog.accept()
        }
        Kirigami.PasswordField {
            id: renewed
            Layout.fillWidth: true
            visible: dialog.newLabel.length > 0
            placeholderText: dialog.newLabel
            Accessible.name: dialog.newLabel
            onAccepted: repeated.forceActiveFocus()
        }
        Kirigami.PasswordField {
            id: repeated
            Layout.fillWidth: true
            visible: renewed.visible
            placeholderText: i18nc("@info:placeholder", "Repeat it")
            Accessible.name: i18nc("@label:textbox", "Repeat the new password")
            onAccepted: dialog.accept()
        }
        Label {
            Layout.fillWidth: true
            visible: repeated.visible && repeated.text.length > 0 && !dialog.matching
            text: i18nc("@info", "They are not the same.")
            small: true
            color: Kirigami.Theme.negativeTextColor
        }
    }
}
