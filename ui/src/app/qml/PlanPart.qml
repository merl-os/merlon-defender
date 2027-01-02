import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.merlon.security.core

/** What makes this computer harder to attack, and what is missing. */
ScrollColumn {
    id: part

    readonly property var steps: plan.value ?? []
    readonly property int pending: steps.filter(step => step.status === "pending").length
    signal opened(string page)

    EngineSource {
        id: plan
        method: "plan"
        active: part.visible
    }
    EngineSource {
        id: toggles
        method: "toggles"
        active: part.visible
    }

    component ToggleRow: SettingRow {
        id: row
        required property string feature
        readonly property var state: toggles.value?.[feature] ?? ({})
        visible: !toggles.loaded || Boolean(state.available)
        severity: state.staged ? "warning" : ""
        status: state.staged ? i18nc("@info status", "At restart") : ""

        SettingSwitch {
            enabled: toggles.loaded && !Security.acting
            on: Boolean(row.state.enabled)
            label: row.title
            onSwitched: on => Security.act("set-toggle", {id: row.feature, on: on})
        }
    }

    HeroCard {
        busy: !plan.loaded
        severity: part.pending > 0 ? "warning" : "ok"
        title: !plan.loaded ? i18nc("@info", "Looking at the settings…")
            : part.pending > 0 ? i18ncp("@info", "%1 step is missing", "%1 steps are missing", part.pending) : i18nc("@info", "No steps are missing")
        detail: i18nc("@info", "The settings that Security recommends for this computer, and for any other that you want to protect in the same way")

        QQC2.Button {
            text: i18nc("@action:button", "Choose step by step…")
            onClicked: part.opened("setup")
        }
    }

    SectionTitle {
        text: i18nc("@title:group", "System protections")
    }
    ToggleRow {
        feature: "sysctl-hardening"
        title: i18nc("@option:check", "Kernel protections (sysctl)")
        detail: i18nc("@info", "Prevents programs from reading the memory of others and restricts unprivileged eBPF and io_uring.")
    }
    ToggleRow {
        feature: "kernel-kargs"
        title: i18nc("@option:check", "Boot memory protections")
        detail: i18nc("@info", "Clears kernel memory on allocation and separates slab caches (takes effect after restarting).")
    }
    ToggleRow {
        feature: "chrony-nts"
        title: i18nc("@option:check", "Authenticated clock (Chrony NTS)")
        detail: i18nc("@info", "Synchronizes time using TLS-authenticated NTS servers instead of plain NTP.")
    }
    ToggleRow {
        feature: "auto-updates"
        title: i18nc("@option:check", "Automatic security updates")
        detail: i18nc("@info", "Downloads system and Flatpak updates automatically in the background.")
    }
    ToggleRow {
        feature: "inbound-firewall"
        title: i18nc("@option:check", "Strict incoming firewall (drop zone)")
        detail: i18nc("@info", "Ignores unsolicited incoming connections from other devices on the network.")
    }

    SectionTitle {
        text: i18nc("@title:group", "Recommended steps")
    }
    Repeater {
        model: part.steps.length
        SettingRow {
            required property int index
            readonly property var step: part.steps[index] ?? {}
            title: step.title ?? ""
            detail: [step.summary, step.lesson_note].filter(Boolean).join("\n")
            severity: ({applied: "ok", pending: "warning"})[step.status] ?? "none"
            status: ({applied: i18nc("@info status of a step", "Done"), pending: i18nc("@info status of a step", "Missing")})[step.status] ?? i18nc("@info status of a step", "By hand")
        }
    }
}
