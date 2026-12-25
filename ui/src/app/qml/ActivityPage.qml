import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.merlon.security.core

/** What has happened, by days, as the protection history of Windows Security. */
ColumnLayout {
    id: page

    signal opened(string page)

    readonly property list<var> kinds: [
        {value: "relevant", text: i18nc("@item:inlistbox which events", "Important")},
        {value: "unread", text: i18nc("@item:inlistbox which events", "Unread")},
        {value: "alerts", text: i18nc("@item:inlistbox which events", "Alerts")},
        {value: "changes", text: i18nc("@item:inlistbox which events", "Changes")},
        {value: "edr", text: Security.pageTitle("edr")},
        {value: "vaults", text: Security.pageTitle("vaults")},
        {value: "dns", text: i18nc("@item:inlistbox which events", "DNS")},
        {value: "firewall", text: Security.pageTitle("opensnitch")},
        {value: "all", text: i18nc("@item:inlistbox which events", "Everything")},
    ]
    readonly property bool watched: visible && Window.active

    /** @param part a filter, or the time of a notice */
    function show(part: string) {
        Number(part) > 0 ? Activity.showNotice(Number(part)) : Activity.kind = part;
    }

    spacing: 0
    onWatchedChanged: Activity.watched = watched
    Component.onCompleted: Activity.refresh()

    PageHeader {
        Layout.fillWidth: true
        Layout.maximumWidth: Math.min(1000, list.width - 64)
        Layout.leftMargin: 32
        Layout.rightMargin: 32
        title: Security.pageTitle("activity")
        actions: [
            QQC2.Button {
                enabled: Activity.unread > 0
                text: i18nc("@action:button", "Mark all as read")
                onClicked: Activity.markAllRead()
            },
            QQC2.Button {
                text: i18nc("@action:button", "Clear…")
                onClicked: clearing.open()
            }
        ]
    }
    RowLayout {
        Layout.fillWidth: true
        Layout.maximumWidth: Math.min(1000, list.width - 64)
        Layout.leftMargin: 32
        Layout.rightMargin: 32
        Layout.bottomMargin: 8
        spacing: 8

        Kirigami.SearchField {
            Layout.fillWidth: true
            Layout.maximumWidth: 420
            placeholderText: i18nc("@info:placeholder", "Search by text, domain or program")
            onTextChanged: Activity.words = text
        }
        Item {
            Layout.fillWidth: true
        }
        QQC2.Button {
            visible: Activity.live
            text: Activity.paused ? i18nc("@action:button", "Resume") : i18nc("@action:button", "Pause")
            onClicked: {
                Activity.paused = !Activity.paused;
                if (!Activity.paused) {
                    Activity.refresh();
                }
            }

            QQC2.ToolTip.text: i18nc("@info:tooltip", "This list is updated every few seconds")
            QQC2.ToolTip.visible: hovered
            QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
        }
        QQC2.ComboBox {
            Layout.preferredWidth: 210
            model: page.kinds
            textRole: "text"
            valueRole: "value"
            currentIndex: page.kinds.findIndex(kind => kind.value === Activity.kind)
            Accessible.name: i18nc("@label:listbox", "Events to show")
            onActivated: Activity.kind = currentValue
        }
    }
    QQC2.ScrollView {
        id: scroll
        Layout.fillWidth: true
        Layout.fillHeight: true
        QQC2.ScrollBar.horizontal.policy: QQC2.ScrollBar.AlwaysOff

        ListView {
            id: list
            clip: true
            model: Activity
            spacing: 4
            bottomMargin: 32
            reuseItems: true
            section.property: "day"
            section.delegate: Item {
                required property string section
                width: list.width
                implicitHeight: 44

                Label {
                    x: 32
                    width: parent.width - 64
                    anchors { bottom: parent.bottom; bottomMargin: 8 }
                    text: parent.section
                    strong: true
                    Accessible.role: Accessible.Heading
                }
            }
            delegate: EventRow {
                width: list.width
                onOpened: where => page.opened(where)
                onEnding: {
                    ending.eventId = eventId;
                    ending.process = process;
                    ending.open();
                }
            }

            Connections {
                target: Activity
                function onFound(row) {
                    list.positionViewAtIndex(row, ListView.Center);
                }
            }
        }
    }

    Label {
        parent: scroll
        anchors.centerIn: parent
        visible: Activity.count === 0
        dim: true
        text: !Activity.loaded ? i18nc("@info", "Reading the activity…")
            : Activity.words.length > 0 ? i18nc("@info", "Nothing matches the search")
            : Activity.kind === "unread" ? i18nc("@info", "Nothing left to read") : i18nc("@info", "Nothing has happened yet")
    }
    Confirm {
        id: clearing
        title: i18nc("@title:window", "Clear the activity log?")
        subtitle: i18nc("@info", "The alerts, notices and changes that are saved will be deleted. What the DNS filter and the firewall write is read from the system and stays.")
        action: i18nc("@action:button", "Clear")
        onConfirmed: Activity.clear()
    }
    Confirm {
        id: ending
        property string eventId
        property string process
        title: i18nc("@title:window %1 is a program", "End %1?", process)
        subtitle: i18nc("@info", "It closes at once, and what it had not saved is lost.")
        action: i18nc("@action:button", "End process")
        onConfirmed: Activity.endProcess(eventId)
    }
}
