import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.merlon.security.core

/** The services of systemd, of the system and of the user. */
ColumnLayout {
    id: part

    /** The one with everything takes seconds. What is running is known at once. */
    readonly property Source answer: report.loaded || !["active", "failed"].includes(kind.currentValue) ? report : loaded
    readonly property var services: answer.value?.services ?? []
    readonly property var summary: answer.value?.summary ?? {}
    readonly property string words: search.text.trim().toLowerCase()
    readonly property var kinds: [
        {value: "active", text: i18nc("@item:inlistbox which services", "Running")},
        {value: "boot", text: i18nc("@item:inlistbox which services", "Start on their own")},
        {value: "security", text: i18nc("@item:inlistbox which services", "Of security")},
        {value: "failed", text: i18nc("@item:inlistbox which services", "Failed")},
        {value: "all", text: i18nc("@item:inlistbox which services", "All")},
    ]
    readonly property var shown: services.filter(service => (scope.currentValue === "" || service.scope === scope.currentValue)
        && ({active: service.active_state === "active", boot: service.starts_on_boot, security: service.is_security_service, failed: service.active_state === "failed"}[kind.currentValue] ?? true)
        && (service.unit.toLowerCase().includes(words) || service.description.toLowerCase().includes(words)))
    /** The one that is unfolded. */
    property string unfolded

    spacing: 0

    Source {
        id: loaded
        method: "services"
        parameters: ({loaded: true})
        active: part.visible && !report.loaded
    }
    EngineSource {
        id: report
        method: "services"
        // systemd answers one question at a time, and the short one goes first.
        active: part.visible && (report.loaded || loaded.loaded || loaded.error.length > 0)
    }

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
            placeholderText: i18nc("@info:placeholder", "Search for a service")
        }
        Item {
            Layout.fillWidth: true
        }
        QQC2.ComboBox {
            id: scope
            model: [
                {value: "", text: i18nc("@item:inlistbox whose services", "Of everybody")},
                {value: "system", text: i18nc("@item:inlistbox whose services", "Of the system")},
                {value: "user", text: i18nc("@item:inlistbox whose services", "Yours")},
            ]
            textRole: "text"
            valueRole: "value"
            Accessible.name: i18nc("@label:listbox", "Whose services to show")
        }
        QQC2.ComboBox {
            id: kind
            model: part.kinds
            textRole: "text"
            valueRole: "value"
            Accessible.name: i18nc("@label:listbox", "Services to show")
        }
    }
    Label {
        Layout.fillWidth: true
        Layout.margins: 8
        Layout.leftMargin: 32
        Layout.rightMargin: 32
        text: !part.answer.loaded ? i18nc("@info", "Reading the services…")
            : part.shown.length === 0 ? i18nc("@info", "No service matches")
            : [i18ncp("@info", "%1 service", "%1 services", part.shown.length),
               i18ncp("@info services", "%1 running", "%1 running", part.summary.active_count),
               i18ncp("@info services", "%1 failed", "%1 failed", part.summary.failed_count)].join(" · ")
        small: true
        dim: true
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
            delegate: ServiceRow {
                required property int index
                width: list.width
                service: part.shown[index] ?? null
                unfolded: key.length > 0 && part.unfolded === key
                onToggled: part.unfolded = unfolded ? "" : key
            }
        }
    }
}
