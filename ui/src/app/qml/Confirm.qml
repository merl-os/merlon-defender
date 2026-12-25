import QtQuick
import org.kde.kirigami as Kirigami

/** Asks before something that cannot be undone. */
Kirigami.PromptDialog {
    id: dialog

    /** What the button that goes ahead says. */
    property string action
    signal confirmed()

    showCloseButton: false
    standardButtons: Kirigami.Dialog.Cancel
    customFooterActions: Kirigami.Action {
        text: dialog.action
        onTriggered: {
            dialog.close();
            dialog.confirmed();
        }
    }
}
