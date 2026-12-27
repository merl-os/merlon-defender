import QtQuick
import QtQuick.Layouts
import QtQuick.Templates as T
import org.kde.kirigami as Kirigami

/** An area at a glance, as in the first page of Windows Security. */
T.AbstractButton {
    id: tile

    required property var area

    implicitWidth: 210
    implicitHeight: 136
    hoverEnabled: true
    focusPolicy: Qt.StrongFocus
    text: area.name
    Accessible.description: area.summary
    Keys.onReturnPressed: click()
    Keys.onEnterPressed: click()

    background: Card {
        hovered: tile.hovered
        pressed: tile.down
        focused: tile.visualFocus
    }
    contentItem: ColumnLayout {
        spacing: 2

        Item {
            Layout.topMargin: 18
            Layout.leftMargin: 16
            Layout.bottomMargin: 8
            implicitWidth: 44
            implicitHeight: 40

            Glyph {
                width: 40
                height: 40
                color: Kirigami.Theme.focusColor
                name: tile.area.glyph
            }
            StatusBadge {
                anchors { right: parent.right; bottom: parent.bottom }
                width: 18
                height: 18
                severity: tile.area.severity
            }
        }
        Label {
            Layout.fillWidth: true
            Layout.leftMargin: 16
            Layout.rightMargin: 16
            text: tile.area.name
            strong: true
        }
        Label {
            Layout.fillWidth: true
            Layout.fillHeight: true
            Layout.leftMargin: 16
            Layout.rightMargin: 16
            text: tile.area.summary
            small: true
            dim: true
        }
    }
}
