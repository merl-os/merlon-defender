import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.merlon.security.core

/** What the firewall has done with each connection, with the most recent first. */
ColumnLayout {
    id: part

    /** How the firewall is, as the engine gives it. */
    required property var state
    required property Source log
    readonly property string words: search.text.trim().toLowerCase()
    readonly property var all: log.value?.connections ?? []
    readonly property var shown: all.filter(seen => (!kind.currentValue || (kind.currentValue === "allowed") === (seen.outcome === "allowed"))
        && [seen.program.name, seen.path, seen.host, seen.address].some(text => text.toLowerCase().includes(words)))
    /** The one that is unfolded. */
    property string unfolded
    /** What to start writing a rule with. */
    signal written(rule: var)
    signal ruleWanted(name: string)

    function keyOf(seen: var): string {
        return [seen.path, seen.flatpak, seen.host || seen.address, seen.port, seen.protocol, seen.user, seen.rule, seen.outcome].join(" ");
    }
    function clock(seconds: real): string {
        const time = new Date(seconds * 1000);
        return time.toDateString() === new Date().toDateString() ? time.toLocaleTimeString(Qt.locale(), Locale.ShortFormat)
            : time.toLocaleString(Qt.locale(), Locale.ShortFormat);
    }

    spacing: 0

    RowLayout {
        Layout.fillWidth: true
        Layout.maximumWidth: Math.min(1000, part.width - 64)
        Layout.leftMargin: 32
        Layout.rightMargin: 32
        spacing: 8

        Kirigami.SearchField {
            id: search
            Layout.fillWidth: true
            Layout.maximumWidth: 420
            placeholderText: i18nc("@info:placeholder", "Search for a program or an address")
        }
        Item {
            Layout.fillWidth: true
        }
        QQC2.ComboBox {
            id: kind
            model: [
                {value: "", text: i18nc("@item:inlistbox which connections", "All")},
                {value: "blocked", text: i18nc("@item:inlistbox which connections", "Blocked")},
                {value: "allowed", text: i18nc("@item:inlistbox which connections", "Allowed")},
            ]
            textRole: "text"
            valueRole: "value"
            Accessible.name: i18nc("@label:listbox", "Connections to show")
        }
    }
    Label {
        Layout.fillWidth: true
        Layout.margins: 8
        Layout.leftMargin: 32
        Layout.rightMargin: 32
        text: !part.log.loaded ? i18nc("@info", "Looking at the connections…")
            : part.state.asked_by === "opensnitch" ? i18nc("@info", "The window of OpenSnitch is open, and new connections are only told to it")
            : part.state.daemon_active === false ? i18nc("@info", "The firewall is off, so nothing new is written down")
            : part.all.length === 0 ? i18nc("@info", "Nothing has connected yet")
            : part.shown.length === 0 ? i18nc("@info", "Nothing matches the search")
            : i18nc("@info %1 is a time", "Since %1. It is deleted when the computer is turned off.", part.clock(part.log.value.since))
        small: true
        dim: true
        wrapMode: Text.Wrap
    }
    QQC2.ScrollView {
        Layout.fillWidth: true
        Layout.fillHeight: true
        QQC2.ScrollBar.horizontal.policy: QQC2.ScrollBar.AlwaysOff

        ListView {
            id: list
            clip: true
            // Only how many: what changes in one does not move the others.
            model: part.shown.length
            spacing: 4
            bottomMargin: 32
            delegate: SeenRow {
                required property int index
                width: list.width
                seen: part.shown[index] ?? null
                saved: (part.state.rules ?? []).some(rule => rule.filename === `${seen?.rule}.json`)
                unfolded: seen !== null && part.unfolded === part.keyOf(seen)
                onToggled: part.unfolded = unfolded ? "" : part.keyOf(seen)
                onWritten: rule => part.written(rule)
                onRuleWanted: part.ruleWanted(seen.rule)
            }
        }
    }
}
