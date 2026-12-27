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
