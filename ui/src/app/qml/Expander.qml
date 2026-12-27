import QtQuick
import QtQuick.Layouts
import QtQuick.Templates as T
import org.kde.kirigami as Kirigami

/** A setting that unfolds to show others inside. */
FocusScope {
    id: expander

    property alias title: head.title
    property alias detail: head.detail
    property alias glyph: head.glyph
    property alias icon: head.icon
    property alias fallbackIcon: head.fallbackIcon
    property alias severity: head.severity
    property alias status: head.status
    /** On the right, before the arrow. */
    property alias controls: extra.data
    property bool nested: false
    property bool expanded: false
    /** Whoever uses it decides when it unfolds. */
    property bool controlled: false
    /** What it shows when it unfolds. It is made then, and stays. */
    property Component content
    signal clicked()

    function make() {
        if (expanded) {
            body.active = true;
        }
    }

    onExpandedChanged: make()
    Component.onCompleted: make()
    Layout.fillWidth: true
    implicitHeight: head.height + (expanded ? body.implicitHeight + 8 : 0)

    Card {
        anchors.fill: parent
        visible: !expander.nested
        hovered: button.hovered && !expander.expanded
        focused: button.visualFocus
    }
    T.AbstractButton {
        id: button
        width: parent.width
        height: head.height
        hoverEnabled: true
        focus: true
        focusPolicy: Qt.StrongFocus
        text: head.title
        Accessible.description: [head.status, head.detail].filter(Boolean).join(". ")
        Accessible.expandable: true
        Accessible.expanded: expander.expanded
        onClicked: {
            if (!expander.controlled) {
                expander.expanded = !expander.expanded;
            }
            expander.clicked();
        }
        Keys.onReturnPressed: click()
        Keys.onEnterPressed: click()
    }
    SettingRow {
        id: head
        width: parent.width
        height: implicitHeight
        nested: true
        minimumHeight: expander.nested ? 48 : 60

        RowLayout {
            id: extra
            visible: children.length > 0
            spacing: 8
        }
        Glyph {
            implicitWidth: 20
            implicitHeight: 20
            opacity: 0.8
            name: "chevron_down"
            rotation: expander.expanded ? 180 : 0

            Behavior on rotation {
                NumberAnimation { duration: Kirigami.Units.shortDuration }
            }
        }
    }
    Loader {
        id: body
        anchors { top: head.bottom; left: parent.left; right: parent.right; leftMargin: expander.nested || head.glyph ? 20 : 0 }
        active: false
        visible: expander.expanded
        sourceComponent: expander.content
    }
    Rectangle {
        anchors { top: head.bottom; left: parent.left; right: parent.right }
        visible: expander.expanded && !expander.nested
        height: 1
        color: Qt.alpha(Kirigami.Theme.textColor, 0.08)
    }
}
