import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import QtQuick.Templates as T
import org.kde.kirigami as Kirigami
import org.merlon.security.core

/** Something that was looked at, with its status. It opens the page where it is managed. */
T.AbstractButton {
    id: root

    /** As the lists of Security give them. */
    required property var entry
    /** Whether it says where it leads, for the lists that mix several pages. */
    property bool showPlace: false
    property bool leads: true
    signal opened(string page)

    implicitHeight: Math.max(60, row.implicitHeight + 22)
    enabled: true
    hoverEnabled: leads
    focusPolicy: leads ? Qt.StrongFocus : Qt.NoFocus
    text: entry.title
    Accessible.description: `${mark.meaning}. ${entry.detail ?? ""}`
    onClicked: if (leads) opened(entry.page)
    Keys.onReturnPressed: click()
    Keys.onEnterPressed: click()

    background: Card {
        hovered: root.hovered && root.leads
        pressed: root.down && root.leads
        focused: root.visualFocus
    }
    contentItem: RowLayout {
        id: row
        spacing: 14

        StatusBadge {
            id: mark
            Layout.leftMargin: 18
            severity: root.entry.severity
        }
        ColumnLayout {
            Layout.fillWidth: true
            spacing: 2

            Label {
                Layout.fillWidth: true
                text: root.entry.title
            }
            Label {
                Layout.fillWidth: true
                visible: text.length > 0
                text: root.entry.detail ?? ""
                small: true
                dim: true
                wrapMode: Text.Wrap
                maximumLineCount: root.showPlace ? 1 : 6
            }
            Label {
                Layout.fillWidth: true
                visible: !root.showPlace && text.length > 0
                text: root.entry.suggestion ?? ""
                small: true
                wrapMode: Text.Wrap
                maximumLineCount: 6
            }
        }
        QQC2.Button {
            visible: Boolean(root.entry.fix)
            enabled: !Security.acting
            text: root.entry.fixText ?? ""
            onClicked: Security.fix(root.entry.fix)
        }
        Item {
            visible: !root.leads
            implicitWidth: 2
        }
        Label {
            visible: root.showPlace
            text: root.entry.place ?? ""
            small: true
            dim: true
        }
        Glyph {
            Layout.rightMargin: 14
            implicitWidth: 20
            implicitHeight: 20
            visible: root.leads
            opacity: 0.8
            name: "go-next-symbolic"
        }
    }
}
