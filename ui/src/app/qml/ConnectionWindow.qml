import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import QtQuick.Window
import org.kde.kirigami as Kirigami
import org.merlon.security.core

/** Asks whether a program can connect. What it shows comes from ConnectionPrompt, which opens it. */
Window {
    id: window

    readonly property var asked: Prompt.question
    /** What is shown. It stays while the window goes away. */
    property var question: ({program: {}})
    readonly property string name: question.program.name || i18nc("@info", "An unknown program")
    readonly property string place: question.host || question.address || ""
    /** Without a path there is nothing to recognize the program by the next time. */
    readonly property bool recognizable: (question.path ?? "").startsWith("/")
    /** A click that was meant for something else must not answer. */
    property bool ready: false
    readonly property int shadow: 14

    function ask() {
        if (asked.id === undefined || asked.id === question.id) {
            return;
        }
        question = asked;
        scope.currentIndex = question.errands || !recognizable ? 1 : 0;
        duration.currentIndex = 0;
        details.expanded = false;
        hold();
    }
    function hold() {
        ready = false;
        wait.restart();
    }
    function reply(answer: string) {
        Prompt.answer(answer, scope.currentValue, duration.currentValue);
    }

    onAskedChanged: ask()
    onVisibleChanged: hold()
    Component.onCompleted: ask()
    onClosing: close => {
        close.accepted = false;
        Prompt.answer("later");
    }
    width: 460 + 2 * shadow
    height: Math.ceil(content.implicitHeight) + 2 * (shadow + 18)
    color: "transparent"
    title: i18nc("@title:window", "New connection")

    Timer {
        id: wait
        interval: 700
        onTriggered: window.ready = true
    }
    Kirigami.ShadowedRectangle {
        anchors { fill: parent; margins: window.shadow }
        Kirigami.Theme.inherit: false
        Kirigami.Theme.colorSet: Kirigami.Theme.Window
        color: Kirigami.Theme.backgroundColor
        radius: 8
        border { width: 1; color: Qt.alpha(Kirigami.Theme.textColor, 0.15) }
        shadow { size: window.shadow; yOffset: 2; color: Qt.rgba(0, 0, 0, 0.4) }

        ColumnLayout {
            id: content
            anchors { left: parent.left; right: parent.right; top: parent.top; margins: 18 }
            spacing: 12

            RowLayout {
                spacing: 8

                Kirigami.Icon {
                    implicitWidth: 16
                    implicitHeight: 16
                    source: Qt.resolvedUrl("merlon-security.svg")
                }
                Label {
                    Layout.fillWidth: true
                    text: i18nc("@title who asks", "Security · Firewall")
                    small: true
                    dim: true
                }
                Label {
                    visible: Prompt.more > 0
                    text: i18ncp("@info questions", "%1 more waiting", "%1 more waiting", Prompt.more)
                    small: true
                    dim: true
                }
            }
            RowLayout {
                spacing: 14

                Kirigami.Icon {
                    Layout.alignment: Qt.AlignTop
                    implicitWidth: 48
                    implicitHeight: 48
                    source: window.question.program.icon || "application-x-executable"
                    fallback: "application-x-executable"
                }
                ColumnLayout {
                    Layout.fillWidth: true
                    spacing: 2

                    Label {
                        Layout.fillWidth: true
                        text: window.question.nearby ? i18nc("@title %1 is a program", "%1 wants to find devices on your network", window.name)
                            : i18nc("@title %1 is a program and %2 a name or an address", "%1 wants to connect to %2", window.name, window.place)
                        strong: true
                        font.pointSize: Kirigami.Theme.defaultFont.pointSize * 1.15
                        wrapMode: Text.Wrap
                        maximumLineCount: 4
                        Accessible.role: Accessible.AlertMessage
                        Accessible.name: text
                    }
                    Label {
                        Layout.fillWidth: true
                        visible: text.length > 0
                        // Of Python or curl, what matters is what they have been told to do.
                        text: (window.question.errands ? window.question.command : window.question.path) ?? ""
                        small: true
                        dim: true
                        elide: Text.ElideMiddle
                    }
                    Label {
                        Layout.fillWidth: true
                        visible: Boolean(window.question.program.from)
                        text: i18nc("@info %1 is an application or a service", "Started from %1", window.question.program.from ?? "")
                        small: true
                        dim: true
                    }
                }
            }
            RowLayout {
                visible: warning.text.length > 0
                spacing: 6

                StatusBadge {
                    Layout.alignment: Qt.AlignTop
                    severity: "warning"
                }
                Label {
                    id: warning
                    Layout.fillWidth: true
                    text: !window.recognizable ? i18nc("@info", "It is not known which program it is")
                        : window.question.errands ? i18nc("@info", "Other programs use it to connect: allow only what you know")
                        : window.question.own ? i18nc("@info", "The system did not install it: it is in a folder of yours") : ""
                    small: true
                    wrapMode: Text.Wrap
                }
            }
            GridLayout {
                Layout.fillWidth: true
                columns: 2
                columnSpacing: 12
                rowSpacing: 6

                Label {
                    text: i18nc("@label:listbox where a program can connect", "Where")
                }
                QQC2.ComboBox {
                    id: scope
                    Layout.fillWidth: true
                    enabled: window.recognizable
                    textRole: "text"
                    valueRole: "value"
                    model: [
                        {value: "program", text: i18nc("@item:inlistbox where a program can connect", "Anywhere it wants")},
                        {value: "address", text: i18nc("@item:inlistbox %1 is a name or an address", "Only %1", window.place)},
                    ]
                    Accessible.name: i18nc("@label:listbox where a program can connect", "Where")
                }
                Label {
                    text: i18nc("@label:listbox for how long", "Until when")
                }
                QQC2.ComboBox {
                    id: duration
                    Layout.fillWidth: true
                    textRole: "text"
                    valueRole: "value"
                    model: [
                        {value: "always", text: i18nc("@item:inlistbox until when", "Always")},
                        {value: "until-restart", text: i18nc("@item:inlistbox until when", "Until the firewall restarts")},
                        {value: "hour", text: i18nc("@item:inlistbox until when", "For an hour")},
                        {value: "once", text: i18nc("@item:inlistbox until when", "Only this time")},
                    ]
                    Accessible.name: i18nc("@label:listbox for how long", "Until when")
                }
            }
            ColumnLayout {
                id: details
                property bool expanded: false
                Layout.fillWidth: true
                visible: expanded
                spacing: 4

                Repeater {
                    model: details.expanded ? [
                        [i18nc("@label", "Address"), i18nc("@info %1 is an address, %2 a port and %3 a protocol", "%1, port %2 (%3)", window.question.address, String(window.question.port), window.question.protocol.toUpperCase())],
                        [i18nc("@label", "Program"), window.question.path],
                        [i18nc("@label", "Command"), window.question.command],
                        [i18nc("@label", "Process"), window.question.root ? i18nc("@info %1 is the number of a process", "%1, as administrator", String(window.question.process)) : String(window.question.process)],
                    ].filter(([, value]) => value.length > 0) : []

                    RowLayout {
                        required property var modelData
                        spacing: 8

                        Label {
                            Layout.preferredWidth: 80
                            Layout.alignment: Qt.AlignTop
                            text: modelData[0]
                            small: true
                            dim: true
                        }
                        Label {
                            Layout.fillWidth: true
                            text: modelData[1]
                            small: true
                            wrapMode: Text.WrapAnywhere
                            maximumLineCount: 4
                        }
                    }
                }
            }
            RowLayout {
                Layout.topMargin: 4
                spacing: 8

                QQC2.ToolButton {
                    text: i18nc("@action:button", "Details")
                    checkable: true
                    checked: details.expanded
                    onToggled: details.expanded = checked
                }
                Item {
                    Layout.fillWidth: true
                }
                QQC2.Button {
                    id: later
                    enabled: window.ready
                    text: i18nc("@action:button", "Not now")
                    onClicked: window.reply("later")
                    QQC2.ToolTip.visible: hovered
                    QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
                    QQC2.ToolTip.text: Prompt.byDefault === "allow" ? i18nc("@info:tooltip", "Allows it for five minutes and then asks again")
                        : i18nc("@info:tooltip", "Blocks it for five minutes and then asks again")
                }
                QQC2.Button {
                    enabled: window.ready
                    text: i18nc("@action:button", "Block")
                    onClicked: window.reply("block")
                }
                QQC2.Button {
                    enabled: window.ready
                    text: i18nc("@action:button", "Allow")
                    onClicked: window.reply("allow")
                }
            }
        }
    }
}
