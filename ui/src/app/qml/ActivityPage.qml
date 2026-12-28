import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.merlon.security.core

/** The alerts that nobody has dismissed yet and, apart, everything that has happened, by days. */
PartedPage {
    id: activityPage

    signal opened(string page)

    readonly property var kinds: [
        {value: "relevant", text: i18nc("@item:inlistbox which events", "Important")},
        {value: "alerts", text: i18nc("@item:inlistbox which events", "Alerts")},
        {value: "changes", text: i18nc("@item:inlistbox which events", "Changes")},
        {value: "edr", text: Security.pageTitle("edr")},
        {value: "vaults", text: Security.pageTitle("vaults")},
        {value: "dns", text: i18nc("@item:inlistbox which events", "DNS")},
        {value: "firewall", text: Security.pageTitle("opensnitch")},
        {value: "all", text: i18nc("@item:inlistbox which events", "Everything")},
    ]
    readonly property bool watched: visible && Window.active

    /** @param wanted "pending", "history", what to see of the history, or the time of a notice */
    function show(wanted: string) {
        if (Number(wanted) > 0) {
            Activity.showNotice(Number(wanted));
            return;
        }
        const known = kinds.some(kind => kind.value === wanted);
        if (known) {
            Activity.kind = wanted;
        }
        turnTo(known ? "history" : wanted);
    }

    title: Security.pageTitle("activity")
    contentWidth: list.width
    parts: [
        {id: "pending", text: i18nc("@title:tab alerts", "Pending")},
        {id: "history", text: i18nc("@title:tab", "History")},
    ]
    actions: [
        QQC2.Button {
            visible: !Activity.history
            enabled: Activity.pending > 0
            text: i18nc("@action:button", "Dismiss all")
            onClicked: Activity.dismissAll()
        },
        QQC2.Button {
            visible: Activity.history
            text: i18nc("@action:button", "Clear history…")
            onClicked: clearing.open()
        }
    ]
    onPartChanged: {
        search.clear();
        Activity.history = part === "history";
    }
    onWatchedChanged: Activity.watched = watched
    Component.onCompleted: Activity.refresh()

    Connections {
        target: Activity
        function onFilterChanged() {
            activityPage.turnTo(Activity.history ? "history" : "pending");
        }
    }
    ColumnLayout {
        anchors.fill: parent
        spacing: 0

        RowLayout {
            visible: Activity.history
            Layout.fillWidth: true
            Layout.maximumWidth: Math.min(1000, list.width - 64)
            Layout.leftMargin: 32
            Layout.rightMargin: 32
            Layout.bottomMargin: 8
            spacing: 8

            Kirigami.SearchField {
                id: search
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
                model: activityPage.kinds
                textRole: "text"
                valueRole: "value"
                currentIndex: activityPage.kinds.findIndex(kind => kind.value === Activity.kind)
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
                    onOpened: where => activityPage.opened(where)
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
    }

    Label {
        parent: scroll
        anchors.centerIn: parent
        visible: Activity.count === 0
        dim: true
        text: !Activity.loaded ? i18nc("@info", "Reading the activity…")
            : Activity.words.length > 0 ? i18nc("@info", "Nothing matches the search")
            : !Activity.history ? i18nc("@info", "Nothing pending. What you dismiss stays in the history.")
            : i18nc("@info", "Nothing has happened yet")
    }
    Later {
        id: clearing
        sourceComponent: Confirm {
            title: i18nc("@title:window", "Clear the history?")
            subtitle: i18nc("@info", "The alerts that you dismissed, the notices and the changes will be deleted. What is pending stays. What the DNS filter and the firewall write is read from the system and stays.")
            action: i18nc("@action:button", "Clear")
            onConfirmed: Activity.clear()
        }
    }
    Later {
        id: ending
        property string eventId
        property string process
        sourceComponent: Confirm {
            title: i18nc("@title:window %1 is a program", "End %1?", ending.process)
            subtitle: i18nc("@info", "It closes at once, and what it had not saved is lost.")
            action: i18nc("@action:button", "End process")
            onConfirmed: Activity.endProcess(ending.eventId)
        }
    }
}
