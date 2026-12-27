import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.merlon.security.core

/** Tests the detections with made-up data. It goes on although the dialog is closed. */
Kirigami.Dialog {
    id: dialog

    readonly property var value: test.value ?? ({steps: []})
    readonly property int finished: value.steps.filter(step => !["waiting", "running"].includes(step.state)).length

    title: i18nc("@title:window", "Test the detection")
    preferredWidth: 640
    standardButtons: Kirigami.Dialog.NoButton
    customFooterActions: Kirigami.Action {
        enabled: test.loaded && !dialog.value.running && !starting.asked
        text: dialog.value.outcome ? i18nc("@action:button", "Test again") : i18nc("@action:button", "Start")
        onTriggered: {
            starting.asked = true;
            starting.refresh();
        }
    }

    Source {
        id: test
        method: "self-test"
        active: dialog.visible
        interval: dialog.value.running ? 250 : 0
        onChanged: {
            if (value.running) {
                starting.asked = false;
            }
        }
    }
    Source {
        id: starting
        property bool asked: false
        method: "start-self-test"
        onChanged: {
            asked = false;
            test.refresh();
        }
    }

    ColumnLayout {
        spacing: 4

        Label {
            Layout.fillWidth: true
            Layout.margins: 16
            Layout.bottomMargin: 4
            text: dialog.value.outcome?.message ?? i18nc("@info", "Security tries its detections with your rules and made-up data, looks whether the alerts arrive, and cleans everything. Your real keys are not used.")
            wrapMode: Text.Wrap
        }
        QQC2.ProgressBar {
            Layout.fillWidth: true
            Layout.leftMargin: 16
            Layout.rightMargin: 16
            opacity: dialog.value.running ? 1 : 0
            to: Math.max(1, dialog.value.steps.length)
            value: dialog.finished
        }
        Repeater {
            model: dialog.value.steps
            SettingRow {
                required property var modelData
                nested: true
                title: modelData.title
                detail: modelData.reason || modelData.description
                severity: ({passed: "ok", failed: "critical"})[modelData.state] ?? ""
                status: ({
                    running: i18nc("@info status of a test", "In progress"),
                    passed: i18nc("@info status of a test", "Passed"),
                    failed: i18nc("@info status of a test", "Failed"),
                    skipped: i18nc("@info status of a test", "Skipped"),
                })[modelData.state] ?? ""
            }
        }
    }
}
