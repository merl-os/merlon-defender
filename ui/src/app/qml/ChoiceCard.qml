import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami

/** One of several options, of which only one is chosen. All of the card can be clicked. */
Item {
    id: choice

    property string title
    property string detail
    property bool recommended: false
    /** As the page has it: it does not change by itself. */
    property bool chosen: false
    /** What is asked only when it is the one chosen. */
    default property alias extra: more.data
    signal picked()

    Layout.fillWidth: true
    implicitHeight: column.implicitHeight + 28

    Card {
        anchors.fill: parent
        hovered: hover.hovered && choice.enabled
        focused: choice.chosen
    }
    HoverHandler {
        id: hover
    }
    TapHandler {
        onTapped: choice.picked()
    }
    ColumnLayout {
        id: column
        anchors { left: parent.left; right: parent.right; top: parent.top; topMargin: 14; leftMargin: 16; rightMargin: 16 }
        spacing: 2

        RowLayout {
            Layout.fillWidth: true
            spacing: 8

            QQC2.RadioButton {
                id: radio
                checked: choice.chosen
                Accessible.name: choice.title
                Accessible.description: choice.detail
                onClicked: {
                    checked = Qt.binding(() => choice.chosen);
                    choice.picked();
                }
            }
            Label {
                Layout.fillWidth: true
                text: choice.title
                strong: true
                opacity: choice.enabled ? 1 : 0.5
                wrapMode: Text.Wrap
                Accessible.ignored: true
            }
            Label {
                visible: choice.recommended
                text: i18nc("@info status of an option", "Recommended")
                small: true
                color: Kirigami.Theme.positiveTextColor
            }
        }
        Label {
            Layout.fillWidth: true
            Layout.leftMargin: radio.width + 8
            text: choice.detail
            small: true
            dim: true
            wrapMode: Text.Wrap
            Accessible.ignored: true
        }
        ColumnLayout {
            id: more
            Layout.fillWidth: true
            Layout.leftMargin: radio.width + 8
            Layout.topMargin: 8
            visible: choice.chosen && children.length > 0
            spacing: 6
        }
    }
}
