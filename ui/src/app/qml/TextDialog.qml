import QtQuick
import QtQuick.Controls as QQC2
import org.kde.kirigami as Kirigami
import org.merlon.security.core

/** Shows a long text, to be read or copied. */
Kirigami.Dialog {
    id: dialog

    property alias text: area.text

    preferredWidth: 680
    preferredHeight: 460
    standardButtons: Kirigami.Dialog.NoButton
    customFooterActions: Kirigami.Action {
        text: i18nc("@action:button", "Copy")
        onTriggered: Security.copy(area.text)
    }

    QQC2.TextArea {
        id: area
        readOnly: true
        textFormat: TextEdit.PlainText
        wrapMode: TextEdit.WrapAtWordBoundaryOrAnywhere
        background: null
    }
}
