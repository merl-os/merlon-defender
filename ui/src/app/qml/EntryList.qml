import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.merlon.security.core

/** A list of texts, such as domains, to add to it and to remove from it. */
Expander {
    id: list

    /** Texts, or objects with a title and what it says below. */
    required property var entries
    property bool editable: true
    /** What the dialog says to add one. */
    property string question
    property string explanation
    property string placeholder
    property string secondPlaceholder
    signal added(string text, string second)
    signal removed(string text)

    controls: QQC2.Button {
        enabled: list.editable && !Security.acting
        text: i18nc("@action:button", "Add…")
        onClicked: asking.open()
    }

    Later {
        id: asking
        sourceComponent: AskText {
            title: list.question
            subtitle: list.explanation
            placeholder: list.placeholder
            secondPlaceholder: list.secondPlaceholder
            action: i18nc("@action:button", "Add")
            onGiven: (text, second) => {
                if (list.entries.some(entry => (entry.title ?? entry) === text.toLowerCase())) {
                    Security.tell(i18nc("@info", "It is already in the list"), true);
                } else {
                    list.added(text, second);
                }
            }
        }
    }

    content: ColumnLayout {
        spacing: 0

        Repeater {
            model: list.entries
            SettingRow {
                id: entry
                required property var modelData
                nested: true
                title: modelData.title ?? modelData
                detail: modelData.detail ?? ""

                QQC2.Button {
                    enabled: list.editable && !Security.acting
                    text: i18nc("@action:button", "Remove")
                    Accessible.description: entry.title
                    onClicked: list.removed(entry.title)
                }
            }
        }
        SettingRow {
            nested: true
            visible: list.entries.length === 0
            detail: i18nc("@info", "There is nothing in this list.")
        }
    }
}
