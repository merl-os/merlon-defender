import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.merlon.security.core

/** The sensors that Security uses, and the protections of the kernel. */
ColumnLayout {
    id: section

    required property var state
    required property bool loaded

    readonly property var lsm: state.lsm_boot ?? {}
    /** Why the system cannot be changed now. Empty if it can. */
    readonly property string readOnly: state.read_only ?? ""
    readonly property string missing: [lsm.bpf_active ? "" : "BPF LSM", lsm.landlock_active ? "" : "Landlock"].filter(Boolean).join(", ")
    readonly property bool appArmor: (lsm.active_lsms ?? []).includes("apparmor")
    /** The switch to block has been changed, but the sensor still works as before. */
    readonly property bool enforceChanged: Boolean(state.tetragon_policy_installed) && state.config?.tetragon_enforce_sigkill !== state.tetragon_enforce_sigkill

    Layout.fillWidth: true
    spacing: 4

    Expander {
        title: i18nc("@title", "Process monitoring")
        detail: !section.loaded ? i18nc("@info", "Reading…")
            : !section.state.tetragon_policy_installed ? i18nc("@info", "Install it to know what the programs open while they run (Tetragon)")
            : !section.state.tetragon_active ? i18nc("@info", "Start the sensor to receive events again.")
            : section.state.tetragon_watches_other ? i18nc("@info", "The sensor watches the files of another account of this computer. It can only watch one: apply it here to watch yours.")
            : section.state.tetragon_log !== "readable" && section.readOnly ? section.readOnly
            : section.state.tetragon_log === "missing" ? i18nc("@info", "The sensor is active, but it has not created its log yet.")
            : section.state.tetragon_log !== "readable" ? i18nc("@info", "Security cannot read the events. Apply the sensor configuration again.")
            : section.state.tetragon_enforce_sigkill ? i18nc("@info", "Stops the programs that make a suspicious access") : i18nc("@info", "Warns about suspicious accesses")
        severity: section.state.tetragon_active ? section.state.tetragon_policy_installed && section.state.tetragon_log === "readable" && !section.state.tetragon_watches_other ? "ok" : "warning" : section.state.tetragon_policy_installed ? "warning" : ""
        status: !section.loaded ? "" : section.state.tetragon_active ? i18nc("@info status of a sensor", "Active")
            : section.state.tetragon_policy_installed ? i18nc("@info status of a sensor", "Stopped") : i18nc("@info status of a sensor", "Not installed")

        content: ColumnLayout {
            spacing: 0

            SettingRow {
                nested: true
                title: i18nc("@label", "Service")
                visible: Boolean(section.state.tetragon_active || section.state.tetragon_policy_installed)

                QQC2.Button {
                    enabled: !Security.acting
                    text: section.state.tetragon_active ? i18nc("@action:button", "Stop") : i18nc("@action:button", "Start")
                    onClicked: Security.run(section.state.tetragon_active ? "stop-sensor" : "start-sensor")
                }
            }
            SettingRow {
                nested: true
                title: i18nc("@option:check", "Block the accesses to the keyring, SSH and AWS")
                detail: i18nc("@info", "It can close applications without saving their changes.")

                SettingSwitch {
                    enabled: section.loaded && !Security.acting
                    on: section.state.config?.tetragon_enforce_sigkill ?? false
                    label: i18nc("@option:check", "Block the accesses to the keyring, SSH and AWS")
                    onSwitched: on => Security.act("set-detection", {name: "tetragon_enforce_sigkill", on: on})
                }
            }
            SettingRow {
                nested: true
                title: i18nc("@label", "Configuration of the sensor")
                detail: section.readOnly ? section.readOnly : section.enforceChanged ? i18nc("@info", "Apply it for the change to have an effect.") : ""

                QQC2.Button {
                    enabled: section.loaded && !section.readOnly && !Security.acting
                    highlighted: section.enforceChanged
                    text: section.state.tetragon_policy_installed ? i18nc("@action:button", "Apply") : i18nc("@action:button", "Install")
                    onClicked: Security.run("apply-sensor")
                }
            }
        }
    }
    SettingRow {
        title: i18nc("@title", "Activity log (auditd)")
        detail: !section.loaded ? i18nc("@info", "Reading…")
            : !section.state.auditd_active ? i18nc("@info", "The service of the system that writes it is stopped (optional)")
            : section.readOnly ? section.readOnly
            : !section.state.auditd_rules_verifiable ? i18nc("@info", "Its rules can only be checked by an administrator")
            : section.state.auditd_rules_installed ? i18nc("@info", "With the rules of Security")
            : section.state.audit_left_out ? i18nc("@info", "Without the rules of Security, as you chose") : i18nc("@info", "Install the Security rules to record the accesses.")
        severity: !section.state.auditd_active || section.state.audit_left_out ? "" : section.state.auditd_rules_verifiable && !section.state.auditd_rules_installed ? "warning" : "ok"
        status: !section.loaded ? "" : section.state.auditd_active ? i18nc("@info status of a sensor", "Active") : i18nc("@info status of a sensor", "Stopped")

        QQC2.Button {
            visible: Boolean(section.state.auditd_rules_verifiable && section.state.auditd_rules_installed)
            enabled: !section.readOnly && !Security.acting
            text: i18nc("@action:button", "Remove")
            onClicked: Security.run("remove-audit-rules")
        }
        QQC2.Button {
            enabled: section.loaded && !section.readOnly && !Security.acting
            text: section.state.auditd_rules_installed ? i18nc("@action:button", "Update") : i18nc("@action:button", "Install")
            onClicked: Security.run("install-audit-rules")
        }
    }
    SettingRow {
        title: section.appArmor && !section.state.selinux_enforcing ? "AppArmor" : "SELinux"
        detail: i18nc("@info", "Limits the files and services that each process can use.")
        severity: section.state.selinux_enforcing || section.appArmor ? "ok" : "warning"
        status: !section.loaded ? "" : section.state.selinux_enforcing || section.appArmor ? i18nc("@info status of a sensor", "Active") : i18nc("@info status of a sensor", "Not enforced")
    }
    SettingRow {
        readonly property var level: section.state.yama_ptrace_scope
        title: "Yama"
        detail: i18nc("@info", "Limits which programs can read the memory of others.")
        severity: level > 0 ? "ok" : level === 0 ? "warning" : ""
        status: !section.loaded ? "" : level > 0 ? i18nc("@info status of a sensor", "Level %1", level) : level === 0 ? i18nc("@info status of a sensor", "Off") : i18nc("@info status of a sensor", "Not verified")
    }
    SettingRow {
        title: "BPF LSM, Landlock"
        detail: ({
            "active": i18nc("@info", "Both modules are loaded."),
            "pending-reboot": i18nc("@info %1 are modules of the kernel", "%1 will be loaded when the computer restarts.", section.missing),
            "not-configured": i18nc("@info %1 are modules of the kernel", "%1 is missing. Security can add it to the start options, which keep what they already have.", section.missing),
        })[section.lsm.state] ?? i18nc("@info", "The modules of the kernel could not be read.")
        severity: ({"active": "ok", "pending-reboot": "warning"})[section.lsm.state] ?? ""
        status: !section.loaded ? "" : ({
            "active": i18nc("@info status of a sensor", "Active"),
            "pending-reboot": i18nc("@info status of a sensor", "Restart pending"),
            "not-configured": i18nc("@info status of a sensor", "Off"),
        })[section.lsm.state] ?? i18nc("@info status of a sensor", "Not verified")

        QQC2.Button {
            visible: section.lsm.state === "not-configured" && Boolean(section.lsm.method)
            enabled: !section.readOnly && !Security.acting
            text: i18nc("@action:button", "Turn on")
            onClicked: Security.run("enable-lsm")
        }
        QQC2.Button {
            visible: section.lsm.state === "pending-reboot"
            enabled: !Security.acting
            text: i18nc("@action:button", "Restart…")
            onClicked: restarting.open()
        }
    }
    Later {
        id: restarting
        sourceComponent: Confirm {
            title: i18nc("@title:window", "Restart the computer?")
            subtitle: i18nc("@info", "Save your work before going on.")
            action: i18nc("@action:button", "Restart")
            onConfirmed: Security.run("restart")
        }
    }
}
