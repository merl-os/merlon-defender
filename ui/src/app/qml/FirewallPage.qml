import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.merlon.security.core

/** The firewall that asks about each application that connects (OpenSnitch). */
Page {
    id: page

    signal opened(string page)

    readonly property var state: firewall.value ?? {}
    readonly property var settings: state.settings ?? {}
    readonly property var rules: state.rules ?? []
    readonly property bool ready: firewall.loaded && !Security.acting
    /** With nobody to ask, only the default action decides about new connections. */
    readonly property bool unattended: Boolean(state.daemon_active) && !state.asked_by
    /** It has not started asking: the assistant of the first session tells about it first. */
    readonly property bool waiting: unattended && Boolean(state.waits_for_setup)
    /** The program of OpenSnitch asks in our place while it is open. */
    readonly property bool otherAsks: state.asked_by === "opensnitch"

    function describe(rule: var): string {
        const where = rule.address ? i18nc("@info %1 is a name, an address or a network", "Only to %1", rule.address) : i18nc("@info where a program can connect", "Anywhere");
        return [rule.service ? i18nc("@info of a rule", "Service of the system") : where, rule.path, rule.flatpak, rule.more ? i18nc("@info of a rule", "with other conditions") : "",
            rule.enabled ? "" : i18nc("@info of a rule", "not in use")].filter(Boolean).join(" · ");
    }

    function set(name: string, value: var) {
        Security.act("set-firewall", {[name]: value});
    }

    title: Security.pageTitle("opensnitch")

    EngineSource {
        id: firewall
        method: "firewall"
        active: page.visible
    }

    component Choice: SettingRow {
        id: choice
        required property string name
        property alias choices: combo.choices

        SettingCombo {
            id: combo
            enabled: page.ready
            value: page.settings[choice.name]
            label: choice.title
            onChosen: value => page.set(choice.name, value)
        }
    }
    component Option: SettingRow {
        id: option
        required property string name

        SettingSwitch {
            enabled: page.ready
            on: page.settings[option.name] ?? false
            label: option.title
            onSwitched: on => page.set(option.name, on)
        }
    }

    HeroCard {
        busy: !firewall.loaded
        severity: !firewall.loaded || (page.state.daemon_active && !page.unattended) ? "ok" : page.state.daemon_active ? "warning" : page.state.left_out ? "none" : "critical"
        title: !firewall.loaded ? i18nc("@info", "Looking at the firewall…")
            : page.state.daemon_active ? i18nc("@info", "The firewall is on") : i18nc("@info", "The firewall is off")
        detail: !firewall.loaded ? ""
            : !page.state.daemon_active ? i18nc("@info", "Any application can connect to anything")
            : page.waiting ? i18nc("@info", "It lets everything through until you choose how to protect this computer")
            : page.unattended ? i18nc("@info", "The monitor of Security is not answering, so nobody asks: new connections get the default answer")
            : page.otherAsks ? i18nc("@info", "It asks you about each application that connects to something new")
            : i18nc("@info", "It asks you about each application that connects to something new, but not about the services of the system")

        QQC2.Button {
            enabled: page.ready
            text: page.state.daemon_active ? i18nc("@action:button", "Turn off") : i18nc("@action:button", "Turn on")
            onClicked: Security.act("control-firewall", {verb: page.state.daemon_active ? "stop" : "start"})
        }
        QQC2.Button {
            visible: page.waiting
            highlighted: true
            text: i18nc("@action:button", "Choose")
            onClicked: page.opened("setup")
        }
    }
    Problems {
        page: "opensnitch"
    }
    SettingRow {
        visible: page.otherAsks
        title: i18nc("@title", "OpenSnitch asks with its own window")
        detail: i18nc("@info", "It is open. If you quit it, Security asks from then on")

        QQC2.Button {
            enabled: page.ready
            text: i18nc("@action:button", "Open its window")
            onClicked: Security.act("open-firewall")
        }
    }
    SettingRow {
        id: boot
        title: i18nc("@option:check", "Turn on when the computer starts")
        detail: i18nc("@info", "If you turn it on, the firewall also starts now")

        SettingSwitch {
            enabled: page.ready
            on: page.state.enabled_at_boot ?? false
            label: boot.title
            onSwitched: on => Security.act("control-firewall", {verb: on ? "enable" : "disable"})
        }
    }

    SectionTitle {
        text: i18nc("@title:group", "New connections")
    }
    Choice {
        name: "default_action"
        title: i18nc("@label:listbox", "If you do not answer")
        detail: i18nc("@info", "What is done with a connection that has no rule when nobody answers")
        choices: [
            {value: "deny", text: i18nc("@item:inlistbox", "Block it")},
            {value: "reject", text: i18nc("@item:inlistbox", "Block it and tell the program")},
            {value: "allow", text: i18nc("@item:inlistbox", "Allow it")},
        ]
    }
    Option {
        name: "intercept_unknown"
        title: i18nc("@option:check", "Unknown programs too")
        detail: i18nc("@info", "Asks also when it is not known which program is connecting")
    }

    SectionTitle {
        text: i18nc("@title:group", "Saved rules")
    }
    Expander {
        title: i18nc("@title", "Rules")
        detail: page.rules.length > 0 ? i18ncp("@info", "%1 rule", "%1 rules", page.rules.length) : i18nc("@info", "There are none yet")

        content: ColumnLayout {
            spacing: 0

            Repeater {
                model: page.rules
                SettingRow {
                    id: rule
                    required property var modelData
                    nested: true
                    /** What it says, if it is Security that asks. */
                    readonly property var known: modelData.rule
                    title: known ? known.path?.split("/").pop() || i18nc("@title of a rule", "Any program") : modelData.display_name
                    detail: known ? page.describe(known) : modelData.filename
                    severity: "none"
                    status: ({
                        allow: i18nc("@info status of a rule", "Allows"),
                        deny: i18nc("@info status of a rule", "Blocks"),
                        system: i18nc("@info status of a rule", "Of the system"),
                    })[modelData.kind] ?? ""

                    QQC2.Button {
                        visible: rule.modelData.kind !== "system"
                        enabled: page.ready
                        text: i18nc("@action:button", "Remove")
                        Accessible.description: rule.title
                        onClicked: Security.act("remove-firewall-rule", {file: rule.modelData.filename})
                    }
                }
            }
        }
    }

    SectionTitle {
        text: i18nc("@title:group", "Advanced")
    }
    Expander {
        title: i18nc("@title", "How it works")
        detail: i18nc("@info", "Each change restarts the firewall")

        content: ColumnLayout {
            spacing: 0

            Option {
                nested: true
                name: "queue_bypass"
                title: i18nc("@option:check", "Let through what it has no time to look at")
                detail: i18nc("@info", "So that the internet does not stop when there are too many connections. It is best left on")
            }
            Option {
                nested: true
                name: "enable_checksums"
                title: i18nc("@option:check", "Check that programs have not changed")
                detail: i18nc("@info", "After an update, you will have to allow its programs again")
            }
            Option {
                nested: true
                name: "flush_conns_on_start"
                title: i18nc("@option:check", "Look at the open connections when it starts")
            }
            Choice {
                nested: true
                name: "proc_monitor_method"
                title: i18nc("@label:listbox", "How it finds out which program connects")
                choices: [
                    {value: "ebpf", text: i18nc("@item:inlistbox", "eBPF (recommended)")},
                    {value: "proc", text: i18nc("@item:inlistbox", "Reading /proc")},
                    {value: "audit", text: i18nc("@item:inlistbox", "Audit of Linux")},
                ]
            }
            Choice {
                nested: true
                name: "firewall_backend"
                title: i18nc("@label:listbox", "Packet filter")
                choices: [
                    {value: "nftables", text: i18nc("@item:inlistbox", "nftables (recommended)")},
                    {value: "iptables", text: i18nc("@item:inlistbox", "iptables")},
                ]
            }
            Choice {
                nested: true
                name: "log_level"
                title: i18nc("@label:listbox", "What it writes in the log")
                choices: [
                    {value: "error", text: i18nc("@item:inlistbox", "Only errors")},
                    {value: "warning", text: i18nc("@item:inlistbox", "Warnings")},
                    {value: "important", text: i18nc("@item:inlistbox", "What is important")},
                    {value: "info", text: i18nc("@item:inlistbox", "Information")},
                    {value: "debug", text: i18nc("@item:inlistbox", "Everything")},
                ]
            }
        }
    }
}
