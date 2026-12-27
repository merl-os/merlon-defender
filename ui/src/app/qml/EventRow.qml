import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import QtQuick.Templates as T
import org.kde.kirigami as Kirigami
import org.merlon.security.core

/** Something that happened. It unfolds to tell everything about it, and what can be done. */
FocusScope {
    id: root

    required property string eventId
    required property string severity
    required property string title
    required property string summary
    required property string details
    required property string source
    required property string time
    required property string fullTime
    required property string resolved
    required property string page
    required property string process
    required property var pid
    required property bool pending

    readonly property bool unfolded: Activity.open === eventId
    signal opened(string page)
    signal ending()

    implicitHeight: head.height + (unfolded ? body.implicitHeight : 0)

    // A list puts its rows against its edge.
    Item {
        x: 32
        width: Math.min(1000, root.width - 64)
        height: root.height

        Card {
            anchors.fill: parent
            hovered: head.hovered && !root.unfolded
            focused: head.visualFocus
        }
        T.AbstractButton {
            id: head
            width: parent.width
            height: Math.max(60, row.implicitHeight + 20)
            hoverEnabled: true
            focus: true
            focusPolicy: Qt.StrongFocus
            text: root.title
            Accessible.description: [mark.meaning, root.summary, root.time].filter(Boolean).join(". ")
            Accessible.expandable: true
            Accessible.expanded: root.unfolded
            onClicked: Activity.toggle(root.eventId)
            Keys.onReturnPressed: click()
            Keys.onEnterPressed: click()
            Keys.onDeletePressed: Activity.dismiss(root.eventId)

            contentItem: RowLayout {
                id: row
                spacing: 14

                StatusBadge {
                    id: mark
                    Layout.leftMargin: 18
                    severity: root.severity
                }
                ColumnLayout {
                    Layout.fillWidth: true
                    spacing: 2

                    Label {
                        Layout.fillWidth: true
                        text: root.title
                        strong: root.pending
                    }
                    Label {
                        Layout.fillWidth: true
                        visible: text.length > 0
                        text: root.summary
                        small: true
                        dim: true
                    }
                }
                Label {
                    visible: root.resolved.length > 0 && row.width > 560
                    text: i18nc("@info %1 is a time", "Solved: %1", root.resolved)
                    small: true
                    dim: true
                }
                ColumnLayout {
                    spacing: 2

                    Label {
                        Layout.alignment: Qt.AlignRight
                        text: root.time
                        small: true
                        dim: true
                    }
                    Label {
                        Layout.alignment: Qt.AlignRight
                        text: root.source
                        small: true
                        dim: true
                    }
                }
                Glyph {
                    Layout.rightMargin: 14
                    implicitWidth: 20
                    implicitHeight: 20
                    opacity: 0.8
                    name: "go-down-symbolic"
                    rotation: root.unfolded ? 180 : 0

                    Behavior on rotation {
                        NumberAnimation { duration: Kirigami.Units.shortDuration }
                    }
                }
                QQC2.ToolButton {
                    id: dismissing
                    objectName: "dismiss"
                    Layout.leftMargin: -8
                    Layout.rightMargin: 10
                    visible: root.pending
                    implicitWidth: 36
                    implicitHeight: 36
                    Accessible.name: i18nc("@action:button %1 is an alert", "Dismiss %1", root.title)
                    onClicked: Activity.dismiss(root.eventId)

                    Glyph {
                        anchors.centerIn: parent
                        implicitWidth: 18
                        implicitHeight: 18
                        opacity: 0.8
                        name: "window-close-symbolic"
                    }
                    QQC2.ToolTip.text: i18nc("@info:tooltip", "Dismiss: it stays in the history")
                    QQC2.ToolTip.visible: dismissing.hovered
                    QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
                }
            }
        }
        Loader {
            id: body
            anchors { top: head.bottom; left: parent.left; right: parent.right }
            active: root.unfolded
            sourceComponent: ColumnLayout {
                spacing: 10

                Rectangle {
                    Layout.fillWidth: true
                    implicitHeight: 1
                    color: Qt.alpha(Kirigami.Theme.textColor, 0.08)
                }
                Label {
                    Layout.leftMargin: 48
                    Layout.topMargin: 4
                    text: root.fullTime
                    small: true
                    dim: true
                }
                QQC2.ScrollView {
                    Layout.fillWidth: true
                    Layout.leftMargin: 40
                    Layout.rightMargin: 18
                    Layout.maximumHeight: 260

                    QQC2.TextArea {
                        readOnly: true
                        text: root.details
                        textFormat: TextEdit.PlainText
                        wrapMode: TextEdit.WrapAtWordBoundaryOrAnywhere
                        background: null
                    }
                }
                Flow {
                    Layout.fillWidth: true
                    Layout.leftMargin: 48
                    Layout.rightMargin: 18
                    Layout.bottomMargin: 16
                    spacing: 8

                    QQC2.Button {
                        visible: root.pid > 0
                        text: i18nc("@action:button", "End process…")
                        onClicked: root.ending()
                    }
                    QQC2.Button {
                        visible: root.process.length > 0
                        text: i18nc("@action:button %1 is a program", "Always allow %1", root.process)
                        onClicked: Activity.allowProcess(root.eventId)
                    }
                    QQC2.Button {
                        visible: root.page.length > 0
                        text: i18nc("@action:button %1 is the title of a page", "Open %1", Security.pageTitle(root.page))
                        onClicked: root.opened(root.page)
                    }
                    QQC2.Button {
                        text: i18nc("@action:button", "Copy")
                        onClicked: Activity.copy(root.eventId)
                    }
                }
            }
        }
    }
}
