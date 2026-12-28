import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.merlon.security.core

ScrollColumn {
    id: part

    readonly property var report: firmware.value ?? {}
    readonly property var checks: report.hsi_items ?? []
    readonly property var open: checks.filter(check => ["critical", "error", "warn", "unknown"].includes(check.status))
        .sort((a, b) => order(a.status) - order(b.status))
    readonly property var settled: checks.filter(check => !open.includes(check))
    /** Those that can be fixed at once. The rest ask something first, or have to be done by hand. */
    readonly property int together: Security.pending.filter(entry => entry.page === "system" && entry.together).length
    readonly property var secureBoot: !report.secure_boot_enabled
        ? ["critical", i18nc("@info status", "Off"), i18nc("@info", "Turn it on in the settings of the board (UEFI).")]
        : report.setup_mode ? ["warning", i18nc("@info status", "Setup mode"), i18nc("@info", "The board lets anybody change the keys that it trusts.")]
        : ["ok", i18nc("@info status", "On"), i18nc("@info", "The board checks what can start the computer.")]

    function order(status: string): int {
        return ["critical", "warn", "error", "unknown"].indexOf(status);
    }
    /** The board always writes it as in the United States. */
    function dateOf(text: string): string {
        const [, month, day, year] = /^(\d\d)\/(\d\d)\/(\d{4})$/.exec(text) ?? [];
        return year ? new Date(year, month - 1, day).toLocaleDateString(Qt.locale(), Locale.ShortFormat) : text;
    }
    function severityOf(status: string): string {
        return ({critical: "critical", warn: "warning", ok: "ok", notapplicable: "none"})[status] ?? "unknown";
    }

    EngineSource {
        id: firmware
        method: "firmware"
        active: part.visible
    }

    SettingRow {
        visible: part.together > 1
        title: i18ncp("@title", "%1 thing can be fixed from here", "%1 things can be fixed from here", part.together)
        detail: i18nc("@info", "All at once, and it asks for the password only one time. It can take a few minutes.")

        QQC2.BusyIndicator {
            implicitWidth: 24
            implicitHeight: 24
            visible: Security.acting
        }
        QQC2.Button {
            enabled: !Security.acting
            highlighted: true
            text: i18nc("@action:button", "Fix everything")
            onClicked: Security.fixAll("system")
        }
    }
    Problems {
        page: "system"
    }

    SectionTitle {
        Layout.topMargin: Security.pending.some(entry => entry.page === "system") ? 20 : 8
        text: i18nc("@title:group", "Board")
    }
    SettingRow {
        title: i18nc("@title", "Secure Boot")
        detail: firmware.loaded ? part.secureBoot[2] : i18nc("@info", "Reading…")
        severity: firmware.loaded ? part.secureBoot[0] : ""
        status: firmware.loaded ? part.secureBoot[1] : ""
    }
    SettingRow {
        visible: firmware.loaded
        title: [part.report.board_vendor, part.report.board_name].filter(Boolean).join(" ")
        detail: i18nc("@info %1 is a version and %2 a date", "Firmware %1, of %2", part.report.bios_version ?? "", part.dateOf(part.report.bios_date ?? ""))
    }
    SettingRow {
        id: updates
        title: i18nc("@title", "Firmware updates")
        detail: i18nc("@info", "Asks whether there is a new version for the board or the disks. It does not install anything.")

        QQC2.Button {
            enabled: !Security.acting
            text: i18nc("@action:button", "Check now")
            Accessible.description: updates.title
            onClicked: Security.run("check-fwupd")
        }
    }
    SettingRow {
        title: i18nc("@title", "Settings of the board")
        detail: i18nc("@info", "Restarts the computer and opens them (UEFI).")

        QQC2.Button {
            enabled: !Security.acting
            text: i18nc("@action:button", "Restart…")
            onClicked: Security.fix("reboot-firmware")
        }
    }

    SectionTitle {
        text: i18nc("@title:group", "Security of the hardware")
    }
    SettingRow {
        visible: firmware.loaded
        title: i18nc("@title", "Level of security (HSI)")
        detail: part.checks.length > 0 ? i18nc("@info", "What the board and the processor do to protect themselves, as fwupd measures it.")
            : i18nc("@info", "There is no data. fwupd is not installed, or it does not know this computer.")
        severity: "none"
        status: part.report.hsi_summary ?? ""
    }
    Repeater {
        model: part.open.length
        SettingRow {
            id: item
            required property int index
            readonly property var check: part.open[index] ?? {}
            title: check.title ?? ""
            detail: check.detail ?? ""
            severity: part.severityOf(check.status ?? "")
            status: severity === "unknown" ? i18nc("@info status", "Not verified") : i18nc("@info status", "To review")

            QQC2.Button {
                visible: Boolean(item.check.fix)
                enabled: !Security.acting
                text: item.check.fix === "reboot-firmware" ? i18nc("@action:button", "Open settings…") : i18nc("@action:button", "Fix…")
                Accessible.description: item.title
                onClicked: Security.fix(item.check.fix)
            }
        }
    }
    Expander {
        visible: part.settled.length > 0
        title: i18nc("@title", "What is right")
        detail: i18ncp("@info", "%1 check", "%1 checks", part.settled.length)

        content: ColumnLayout {
            spacing: 0

            Repeater {
                model: part.settled.length
                SettingRow {
                    required property int index
                    readonly property var check: part.settled[index] ?? {}
                    nested: true
                    title: check.title ?? ""
                    detail: check.detail ?? ""
                    severity: part.severityOf(check.status ?? "")
                    status: severity === "ok" ? i18nc("@info status", "Right") : i18nc("@info status", "Not applicable")
                }
            }
        }
    }
}
