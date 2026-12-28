import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.merlon.security.core

/** What the firewall already knows how to answer. */
ScrollColumn {
    id: part

    required property Source firewall
    readonly property var state: firewall.value ?? {}
    readonly property string words: search.text.trim().toLowerCase()
    readonly property var rules: (state.rules ?? []).filter(matches)
    /** Those that nobody has to look at: what the system needs, and its services. */
    readonly property var own: rules.filter(rule => !isOfSystem(rule))
    readonly property var system: rules.filter(isOfSystem)
    readonly property var temporary: (state.temporary ?? []).filter(rule => matches({rule: rule, filename: rule.name, display_name: ""}))
    /** The files can only be read by the administrator: Security knows what they say because the firewall tells it. */
    readonly property bool untold: (state.rules ?? []).length > 0 && state.asked_by !== "security"
    signal written(rule: var, file: string)

    function find(name: string) {
        search.text = name;
    }
    function isOfSystem(entry: var): bool {
        return entry.kind === "system" || Boolean(entry.rule?.service);
    }
    function matches(entry: var): bool {
        const rule = entry.rule ?? {};
        return [entry.filename, entry.display_name, rule.path, rule.address, rule.flatpak].some(text => text?.toLowerCase().includes(words));
    }
    function nameOf(rule: var): string {
        return rule.path?.split("/").pop() || i18nc("@title of a rule", "Any program");
    }
    function describe(rule: var): string {
        const where = rule.address ? i18nc("@info %1 is a name, an address or a network", "Only to %1", rule.address) : i18nc("@info where a program can connect", "Anywhere");
        return [rule.service ? i18nc("@info of a rule", "Service of the system") : where,
            rule.port ? i18nc("@info of a rule", "port %1", rule.port) : "", rule.protocol?.toUpperCase(), rule.path, rule.flatpak,
            rule.precedence ? i18nc("@info of a rule", "goes before the others") : "",
            rule.more ? i18nc("@info of a rule", "with other conditions") : ""].filter(Boolean).join(" · ");
    }

    component Rule: SettingRow {
        id: row
        /** As the engine gives it. */
        required property var entry
        /** What it says, if it is known. */
        readonly property var known: entry?.rule ?? null
        readonly property bool ofSystem: entry?.kind === "system"

        title: known ? part.nameOf(known) : entry?.display_name ?? ""
        detail: known ? part.describe(known) : entry?.filename ?? ""
        severity: "none"
        status: known && !known.enabled ? i18nc("@info status of a rule", "Not in use") : ({
            allow: i18nc("@info status of a rule", "Allows"),
            deny: i18nc("@info status of a rule", "Blocks"),
            system: i18nc("@info status of a rule", "Of the system"),
        })[entry?.kind] ?? ""

        SettingSwitch {
            visible: row.known !== null && !row.ofSystem
            enabled: !Security.acting
            on: row.known?.enabled ?? false
            label: i18nc("@option:check %1 is a program", "Use the rule of %1", row.title)
            onSwitched: on => Security.act("change-firewall-rule", {"switch": {filename: row.entry.filename, on: on}})
        }
        QQC2.Button {
            visible: Boolean(row.known?.whole) && !row.ofSystem
            enabled: !Security.acting
            text: i18nc("@action:button", "Edit…")
            Accessible.description: row.title
            onClicked: part.written(Object.assign({}, row.known, {allow: row.known.action === "allow"}), row.entry.filename)
        }
        QQC2.Button {
            visible: !row.ofSystem
            enabled: !Security.acting
            text: i18nc("@action:button", "Remove")
            Accessible.description: row.title
            onClicked: Security.act("remove-firewall-rule", {file: row.entry.filename})
        }
    }

    Kirigami.SearchField {
        id: search
        Layout.fillWidth: true
        Layout.maximumWidth: 420
        placeholderText: i18nc("@info:placeholder", "Search for a program or an address")
    }
    Label {
        Layout.fillWidth: true
        Layout.topMargin: 4
        Layout.bottomMargin: 4
        text: !part.firewall.loaded ? i18nc("@info", "Looking at the firewall…")
            : part.own.length === 0 && part.words ? i18nc("@info", "No rule of yours matches the search")
            : part.own.length === 0 ? i18nc("@info", "There are none yet. What you answer when it asks is saved here.")
            : part.untold ? i18nc("@info", "What each one says is only known while the firewall is on and Security is the one that asks.")
            : i18nc("@info", "If two of them are about the same connection, the one that blocks wins. Each change restarts the firewall.")
        small: true
        dim: true
        wrapMode: Text.Wrap
    }
    Repeater {
        model: part.own.length // only how many, so that what changes in one does not make all of them again
        Rule {
            required property int index
            entry: part.own[index] ?? null
        }
    }

    SectionTitle {
        visible: part.temporary.length > 0
        text: i18nc("@title:group", "Until the firewall restarts")
    }
    SettingRow {
        visible: part.temporary.length > 0
        title: i18ncp("@title", "%1 temporary answer", "%1 temporary answers", part.temporary.length)
        detail: i18nc("@info", "They are also forgotten when a saved rule changes")

        QQC2.Button {
            enabled: !Security.acting
            text: i18nc("@action:button", "Forget them")
            onClicked: Security.act("control-firewall", {verb: "restart"})
        }
    }
    Repeater {
        model: part.temporary.length
        SettingRow {
            required property int index
            readonly property var rule: part.temporary[index] ?? {}
            title: part.nameOf(rule)
            detail: part.describe(rule)
            severity: "none"
            status: rule.action === "allow" ? i18nc("@info status of a rule", "Allows") : i18nc("@info status of a rule", "Blocks")
        }
    }

    SectionTitle {
        visible: part.system.length > 0
        text: i18nc("@title:group", "Of the system")
    }
    Expander {
        visible: part.system.length > 0
        title: i18nc("@title", "What the system needs")
        detail: i18ncp("@info", "%1 rule", "%1 rules", part.system.length)

        content: ColumnLayout {
            spacing: 0

            Repeater {
                model: part.system.length
                Rule {
                    required property int index
                    nested: true
                    entry: part.system[index] ?? null
                }
            }
        }
    }
}
