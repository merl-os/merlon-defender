import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.merlon.security.core

/** The connections of a program to a place, which unfold to tell more and to decide about the next ones. */
FocusScope {
    id: root

    /** As the engine gives it, or null while its row waits. */
    required property var seen
    /** The rule that decided it is one of the saved ones. */
    property bool saved: false
    property bool unfolded: false
    readonly property bool allowed: seen?.outcome === "allowed"
    readonly property string place: seen?.host || seen?.address || ""
    signal toggled()
    signal written(rule: var)
    signal ruleWanted()

    function clock(seconds: real): string {
        return new Date(seconds * 1000).toLocaleString(Qt.locale(), Locale.ShortFormat);
    }

    implicitHeight: card.implicitHeight

    Expander {
        id: card
        x: 32
        width: Math.min(1000, root.width - 64)
        height: implicitHeight
        focus: true
        icon: root.seen?.program.icon || fallbackIcon
        title: root.seen?.program.name || i18nc("@info", "Unknown program")
        detail: !root.seen ? "" : [root.place, i18ncp("@info", "%1 time", "%1 times", root.seen.count),
            i18nc("@info %1 is a time", "last one at %1", new Date(root.seen.last * 1000).toLocaleTimeString(Qt.locale(), Locale.ShortFormat))].join(" · ")
        severity: root.seen?.outcome === "blocked" ? "critical" : root.allowed ? "ok" : "none"
        status: ({
            allowed: i18nc("@info status of a connection", "Allowed"),
            blocked: i18nc("@info status of a connection", "Blocked"),
            held: i18nc("@info status of a connection", "Stopped to ask you"),
        })[root.seen?.outcome] ?? ""
        controlled: true
        expanded: root.unfolded
        onClicked: root.toggled()

        content: Loader {
            active: root.unfolded && root.seen !== null
            sourceComponent: ColumnLayout {
                spacing: 4

                Repeater {
                    model: [
                        [i18nc("@label", "Address"), i18nc("@info %1 is an address, %2 a port and %3 a protocol", "%1, port %2 (%3)", root.seen?.address ?? "", String(root.seen?.port), (root.seen?.protocol ?? "").toUpperCase())],
                        [i18nc("@label", "Program"), root.seen?.path ?? ""],
                        [i18nc("@label", "Flatpak"), root.seen?.flatpak ?? ""],
                        [i18nc("@label who has started a program", "Started from"), root.seen?.program.from ?? ""],
                        [i18nc("@label", "Process"), root.seen?.user === 0 ? i18nc("@info %1 is the number of a process", "%1, as administrator", String(root.seen?.process)) : String(root.seen?.process)],
                        [i18nc("@label", "First time"), root.clock(root.seen?.first ?? 0)],
                        [i18nc("@label", "Rule"), root.seen?.outcome === "held" ? "" : root.seen?.rule ?? ""],
                    ].filter(([, value]) => value.length > 0)

                    RowLayout {
                        required property var modelData
                        required property int index
                        Layout.topMargin: index === 0 ? 10 : 0
                        Layout.leftMargin: 18
                        Layout.rightMargin: 18
                        spacing: 8

                        Label {
                            Layout.preferredWidth: 110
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
                Flow {
                    Layout.fillWidth: true
                    Layout.margins: 18
                    Layout.topMargin: 6
                    Layout.bottomMargin: 8
                    spacing: 8

                    QQC2.Button {
                        enabled: !Security.acting
                        text: root.allowed ? i18nc("@action:button", "Block…") : i18nc("@action:button", "Allow…")
                        onClicked: root.written({
                            allow: !root.allowed,
                            path: root.seen.path || null,
                            flatpak: root.seen.path ? root.seen.flatpak : null,
                            address: root.place,
                            // Otherwise the rule that has blocked it would do it again.
                            precedence: root.seen.outcome === "blocked" && root.saved,
                        })
                    }
                    QQC2.Button {
                        visible: root.saved
                        text: i18nc("@action:button", "See the rule")
                        onClicked: root.ruleWanted()
                    }
                    QQC2.Button {
                        text: i18nc("@action:button", "Copy address")
                        onClicked: Security.copy(root.place)
                    }
                }
            }
        }
    }
}
