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
    height: 760
    minimumWidth: 480
    minimumHeight: 420
    title: i18nc("@title:window", "Security")

    Component.onCompleted: Security.refresh()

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
                    active: window.visited.includes(modelData.id)
                    visible: window.page === modelData.id
                    sourceComponent: ({
                        activity: activityPage,
                        edr: protectionPage,
                        connections: connectionsPage,
                        dns: dnsPage,
                        vpn: vpnPage,
                        opensnitch: firewallPage,
                        system: systemPage,
                        vaults: vaultsPage,
                    })[modelData.id]

                    Component {
                        id: activityPage
                        ActivityPage {
                            onOpened: page => window.open(page)
                        }
                    }
                    Component {
                        id: protectionPage
                        ProtectionPage {
                            onOpened: page => window.open(page)
                        }
                    }
                    Component {
                        id: connectionsPage
                        ConnectionsPage {
                            onOpened: page => window.open(page)
                        }
                    }
                    Component {
                        id: dnsPage
                        DnsPage {
                            onOpened: page => window.open(page)
                        }
                    }
                    Component {
                        id: vpnPage
                        VpnPage {
                            onOpened: page => window.open(page)
                        }
                    }
                    Component {
                        id: firewallPage
                        FirewallPage {
                            onOpened: page => window.open(page)
                        }
                    }
                    Component {
                        id: systemPage
                        SystemPage {
                            onOpened: page => window.open(page)
                        }
                    }
                    Component {
                        id: vaultsPage
                        VaultsPage {
                            onOpened: page => window.open(page)
                        }
                    }
                }
            }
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
