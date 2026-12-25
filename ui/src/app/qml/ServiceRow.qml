import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.merlon.security.core

/** A service, which unfolds to tell how it is and to manage it. */
FocusScope {
    id: root

    /** As the engine gives it, or null while its row waits. */
    required property var service
    property bool unfolded: false
    readonly property string key: service ? `${service.scope}:${service.unit}` : ""
    readonly property bool running: service?.active_state === "active"
    signal toggled()

    function act(action: string) {
        Security.act("control-service", {unit: service.unit, scope: service.scope, action: action});
    }

    implicitHeight: card.implicitHeight

    Expander {
        id: card
        x: 32
        width: Math.min(1000, root.width - 64)
        height: implicitHeight
        focus: true
        title: root.service?.unit ?? ""
        detail: [root.service?.description, root.service?.scope === "user" ? i18nc("@info of a service", "Yours") : "",
                 root.service?.starts_on_boot ? i18nc("@info of a service", "Starts on its own") : ""].filter(Boolean).join(" · ")
        severity: ({active: root.service?.is_security_service ? "ok" : "none", failed: "critical"})[root.service?.active_state] ?? "none"
        status: ({
            active: i18nc("@info status of a service", "Running"),
            failed: i18nc("@info status of a service", "Failed"),
            activating: i18nc("@info status of a service", "Starting…"),
            deactivating: i18nc("@info status of a service", "Stopping…"),
        })[root.service?.active_state] ?? i18nc("@info status of a service", "Stopped")
        controlled: true
        expanded: root.unfolded
        onClicked: root.toggled()

        Loader {
            Layout.fillWidth: true
            active: root.unfolded && root.service !== null
            sourceComponent: ColumnLayout {
                spacing: 8

                EngineSource {
                    id: details
                    method: "service-status"
                    parameters: ({unit: root.service?.unit ?? "", scope: root.service?.scope ?? ""})
                    active: root.unfolded
                }
                QQC2.ScrollView {
                    Layout.fillWidth: true
                    Layout.topMargin: 8
                    Layout.leftMargin: 10
                    Layout.rightMargin: 10
                    Layout.maximumHeight: 260

                    QQC2.TextArea {
                        readOnly: true
                        text: details.value ?? i18nc("@info", "Reading…")
                        textFormat: TextEdit.PlainText
                        wrapMode: TextEdit.WrapAtWordBoundaryOrAnywhere
                        font.family: Kirigami.Theme.fixedWidthFont.family
                        background: null
                        Accessible.name: card.title
                    }
                }
                Flow {
                    Layout.fillWidth: true
                    Layout.leftMargin: 18
                    Layout.rightMargin: 18
                    Layout.bottomMargin: 8
                    spacing: 8

                    QQC2.Button {
                        enabled: !Security.acting
                        text: root.running ? i18nc("@action:button", "Stop") : i18nc("@action:button", "Start")
                        onClicked: root.act(root.running ? "stop" : "start")
                    }
                    QQC2.Button {
                        enabled: !Security.acting
                        text: i18nc("@action:button of a service", "Restart")
                        onClicked: root.act("restart")
                    }
                    QQC2.Button {
                        readonly property bool on: String(root.service?.unit_file_state).startsWith("enabled")
                        // The others are started by something else, or cannot be changed.
                        visible: ["enabled", "enabled-runtime", "disabled"].includes(root.service?.unit_file_state)
                        enabled: !Security.acting
                        text: on ? i18nc("@action:button", "Do not start on its own") : i18nc("@action:button", "Start on its own")
                        onClicked: root.act(on ? "disable" : "enable")
                    }
                    QQC2.Button {
                        text: i18nc("@action:button", "Copy name")
                        onClicked: Security.copy(root.service.unit)
                    }
                }
            }
        }
    }
}
