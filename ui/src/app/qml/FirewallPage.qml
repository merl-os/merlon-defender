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
    /** Without its window, only the default action decides about new connections. */
    readonly property bool unattended: Boolean(state.daemon_active) && !state.ui_running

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
        severity: !firewall.loaded || (page.state.daemon_active && !page.unattended) ? "ok" : page.state.daemon_active ? "warning" : "critical"
        title: !firewall.loaded ? i18nc("@info", "Looking at the firewall…")
            : page.state.daemon_active ? i18nc("@info", "The firewall is on") : i18nc("@info", "The firewall is off")
        detail: !firewall.loaded ? ""
            : !page.state.daemon_active ? i18nc("@info", "Any application can connect to anything")
            : page.unattended ? i18nc("@info", "Its window is closed, so it does not ask: new connections get the default answer")
            : i18nc("@info", "It asks you about each application that connects to something new")

        QQC2.Button {
            visible: page.unattended
            enabled: page.ready
            text: i18nc("@action:button", "Open its window")
            onClicked: Security.act("open-firewall")
        }
        QQC2.Button {
            enabled: page.ready
            text: page.state.daemon_active ? i18nc("@action:button", "Turn off") : i18nc("@action:button", "Turn on")
            onClicked: Security.act("control-firewall", {verb: page.state.daemon_active ? "stop" : "start"})
        }
    }
    Problems {
        page: "opensnitch"
    }
    SettingRow {
        visible: firewall.loaded && !page.state.warp_exclusion_ok && page.settings.default_action !== "allow"
        severity: "critical"
        status: i18nc("@info status", "To review")
        title: i18nc("@title", "The VPN can be blocked")
        detail: i18nc("@info", "The rules of the system (/etc/opensnitchd/system-fw.json) do not seem to let the VPN out. If the firewall denies by default, the VPN may not connect.")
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
        detail: i18nc("@info", "What is done with a connection that has no rule when the window is closed or nobody answers")
        choices: [
            {value: "deny", text: i18nc("@item:inlistbox", "Block it")},
            {value: "reject", text: i18nc("@item:inlistbox", "Block it and tell the program")},
            {value: "allow", text: i18nc("@item:inlistbox", "Allow it")},
        ]
    }
    Choice {
        name: "default_duration"
        title: i18nc("@label:listbox", "Remember that answer")
        choices: [
            {value: "once", text: i18nc("@item:inlistbox", "Only that time")},
            {value: "until-restart", text: i18nc("@item:inlistbox", "Until it restarts")},
            {value: "always", text: i18nc("@item:inlistbox", "Always")},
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
        detail: page.rules.length > 0 ? i18ncp("@info", "%1 rule. Its conditions are changed in the window of the firewall", "%1 rules. Their conditions are changed in the window of the firewall", page.rules.length)
            : i18nc("@info", "There are none yet")
        controls: QQC2.Button {
            enabled: page.ready
            text: i18nc("@action:button", "Open its window")
            visible: !page.unattended
            onClicked: Security.act("open-firewall")
        }

        content: ColumnLayout {
            spacing: 0

            Repeater {
                model: page.rules
                SettingRow {
                    id: rule
                    required property var modelData
                    nested: true
                    title: modelData.display_name
                    detail: modelData.filename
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
