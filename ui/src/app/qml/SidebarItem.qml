import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import QtQuick.Templates as T
import org.kde.kirigami as Kirigami

/** Sidebar entry, with the accent-coloured pill Windows 11 uses for the current one. */
T.AbstractButton {
    id: root

    property bool current: false
    property bool compact: false
    property string glyph
    /** Things to review in that page. */
    property int count: 0
    property string severity

    implicitHeight: 40
    hoverEnabled: true
    focusPolicy: Qt.StrongFocus
    Accessible.role: Accessible.PageTab
    Accessible.selected: current
    Accessible.description: count > 0 ? i18ncp("@info", "%1 item to review", "%1 items to review", count) : ""
    Keys.onReturnPressed: click()
    Keys.onEnterPressed: click()

    QQC2.ToolTip.text: text
    QQC2.ToolTip.visible: compact && hovered
    QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay

    background: Rectangle {
        radius: 4
        color: Qt.alpha(Kirigami.Theme.textColor, root.down ? 0.04 : root.current ? 0.07 : root.hovered ? 0.05 : 0)
        border.width: root.visualFocus ? 1 : 0
        border.color: Kirigami.Theme.focusColor

        Rectangle {
            anchors.verticalCenter: parent.verticalCenter
            width: 3
            height: root.current ? 18 : 0
            radius: 1.5
            color: Kirigami.Theme.focusColor

            Behavior on height {
                NumberAnimation { duration: Kirigami.Units.longDuration; easing.type: Easing.OutCubic }
            }
        }
    }
    contentItem: RowLayout {
        spacing: 12

        Glyph {
            Layout.leftMargin: root.compact ? 10 : 12
            name: root.glyph
        }
        Label {
            Layout.fillWidth: true
            visible: !root.compact
            text: root.text
        }
        Rectangle {
            Layout.rightMargin: 10
            visible: root.count > 0 && !root.compact
            implicitWidth: Math.max(20, number.implicitWidth + 12)
            implicitHeight: 20
            radius: 10
            color: Qt.alpha(number.color, 0.14)

            Label {
                id: number
                anchors.centerIn: parent
                text: root.count
                small: true
                strong: true
                color: root.severity === "critical" ? Kirigami.Theme.negativeTextColor : Kirigami.Theme.neutralTextColor
            }
        }
    }
}
