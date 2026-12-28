import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.merlon.security.core

QQC2.ApplicationWindow {
    id: window

    property string page: "home"
    /** Each page is made the first time it is opened, and stays. */
    property list<string> visited: ["home"]

    /** @param where a page, or a part of it after a slash, as pageFor() in application.cpp gives them */
    function open(where: string) {
        const [next, part] = where.split("/");
        if (!visited.includes(next)) {
            visited.push(next);
        }
        if (next === "home") {
            home.areaId = "";
        }
        page = next;
        if (part) {
            for (let i = 0; i < pages.count; ++i) {
                if (pages.model[i].id === next) {
                    pages.itemAt(i).item.show?.(part);
                }
            }
        }
    }

    width: 1100
    // The assistant opens with the session, before the taskbar, which would cover its buttons in a small screen.
    height: Math.min(760, Screen.height * 0.8)
    minimumWidth: 480
    minimumHeight: 420
    title: i18nc("@title:window", "Security")

    Shortcut {
        sequences: [StandardKey.Refresh]
        onActivated: {
            Security.refresh();
            Security.acted("refresh", true, undefined); // the pages read theirs again too
        }
    }
    Shortcut {
        sequences: [StandardKey.Back, "Escape"]
        enabled: window.page === "home" && home.areaId.length > 0
        onActivated: home.areaId = ""
    }

    RowLayout {
        anchors.fill: parent
        visible: window.page !== "setup"
        spacing: 0

        Sidebar {
            id: sidebar
            Layout.fillHeight: true
            Layout.preferredWidth: implicitWidth
            compact: window.width < 820
            page: window.page
            onOpened: page => window.open(page)
        }
        Item {
            Layout.fillWidth: true
            Layout.fillHeight: true

            HomePage {
                id: home
                anchors.fill: parent
                visible: window.page === "home"
                onOpened: page => window.open(page)
            }
            Repeater {
                id: pages
                model: sidebar.pages.filter(page => page.id !== "home")
                Loader {
                    id: place
                    required property var modelData
                    anchors.fill: parent
                    visible: window.page === modelData.id
                    // By its file, so that what only a page needs is not read when the window opens.
                    source: window.visited.includes(modelData.id) ? `${modelData.file}.qml` : ""

                    Connections {
                        target: place.item
                        function onOpened(page) {
                            window.open(page);
                        }
                    }
                }
            }
        }
    }

    Loader {
        id: setup
        anchors.fill: parent
        // It starts again each time that it is opened.
        active: window.page === "setup"
        source: "SetupPage.qml"

        Connections {
            target: setup.item
            function onOpened(page) {
                window.open(page);
            }
        }
    }

    // Here and not beside each button: the rows are made again with every reading.
    Later {
        id: asking
        property string fix
        readonly property var question: fix === "reboot-firmware" ? {
            title: i18nc("@title:window", "Restart in the settings of the board?"),
            text: i18nc("@info", "The computer restarts now. Save your work before going on."),
            action: i18nc("@action:button", "Restart"),
        } : fix === "restart" ? {
            title: i18nc("@title:window", "Restart the computer?"),
            text: i18nc("@info", "Save your work before going on."),
            action: i18nc("@action:button", "Restart"),
        } : fix === "repair-selinux" ? {
            title: i18nc("@title:window", "Turn on SELinux?"),
            text: i18nc("@info", "From now on it stops what programs should not do, also after restarting. If any of them needs it, it can stop working."),
            action: i18nc("@action:button", "Turn on"),
        } : {
            title: i18nc("@title:window", "Change this setting of the board?"),
            text: i18nc("@info", "It is changed with fwupd, and needs a restart. If anything goes wrong, it can be changed back in the settings of the board."),
            action: i18nc("@action:button", "Change"),
        }

        sourceComponent: Confirm {
            title: asking.question.title
            subtitle: asking.question.text
            action: asking.question.action
            onConfirmed: Security.run(asking.fix)
        }
    }
    Connections {
        target: Security
        function onFixAsked(action) {
            asking.fix = action;
            asking.open();
        }
    }

    Kirigami.InlineMessage {
        id: notice
        anchors { horizontalCenter: parent.horizontalCenter; bottom: parent.bottom; bottomMargin: 24 }
        width: Math.min(560, parent.width - 48)
        showCloseButton: true
        property real time: 0
        actions: Kirigami.Action {
            visible: notice.time > 0
            text: i18nc("@action:button of a notice", "See details")
            onTriggered: {
                window.open(`activity/${notice.time}`);
                notice.visible = false;
            }
        }

        function show(text, type, time) {
            notice.text = text;
            notice.type = type;
            notice.time = time;
            notice.visible = true;
            timer.restart();
        }

        Timer {
            id: timer
            interval: 7000
            onTriggered: notice.visible = false
        }
        Connections {
            target: Security
            enabled: window.page !== "setup" // it tells them in its place
            function onMessage(text, failed) {
                notice.show(text, failed ? Kirigami.MessageType.Error : Kirigami.MessageType.Positive, 0);
            }
            function onNoticed(text, severity, time) {
                const types = {critical: Kirigami.MessageType.Error, warning: Kirigami.MessageType.Warning, ok: Kirigami.MessageType.Positive};
                notice.show(text, types[severity] ?? Kirigami.MessageType.Information, time);
            }
        }
    }
}
