import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami

/** Asks for one line of text, or two if there is something to say of the second one. */
Kirigami.PromptDialog {
    id: dialog

    property string action
    property alias placeholder: field.placeholderText
    property alias secondPlaceholder: second.placeholderText
    signal given(string text, string second)

    function accepting() {
        const text = field.text.trim();
        if (text) {
            close();
            given(text, second.text.trim());
        }
    }

    showCloseButton: false
    standardButtons: Kirigami.Dialog.Cancel
    customFooterActions: Kirigami.Action {
        text: dialog.action
        enabled: field.text.trim().length > 0
        onTriggered: dialog.accepting()
    }
    onOpened: {
        field.clear();
        second.clear();
        field.forceActiveFocus();
    }

    ColumnLayout {
        spacing: 8

        QQC2.TextField {
            id: field
            Layout.fillWidth: true
            Accessible.name: dialog.title
            onAccepted: dialog.accepting()
        }
        QQC2.TextField {
            id: second
            Layout.fillWidth: true
            visible: placeholderText.length > 0
            Accessible.name: placeholderText
            onAccepted: dialog.accepting()
        }
    }
}
