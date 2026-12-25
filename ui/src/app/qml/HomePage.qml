import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.merlon.security.core

Item {
    id: home

    /** Area whose checks are being looked at, or empty. */
    property string areaId
    readonly property var area: Security.areas.find(area => area.id === areaId)
    signal opened(string page)

    Page {
        anchors.fill: parent
        visible: !home.area
        title: Security.pageTitle("home")

        actions: [
            QQC2.Button {
                enabled: Security.loaded && !Security.busy
                text: i18nc("@action:button", "Save report")
                onClicked: formats.popup(this, 0, height + 4)

                QQC2.Menu {
                    id: formats
                    QQC2.MenuItem {
                        text: i18nc("@action:inmenu", "To read (Markdown)")
                        onTriggered: Security.saveReport("md")
                    }
                    QQC2.MenuItem {
                        text: i18nc("@action:inmenu", "For other programs (JSON)")
                        onTriggered: Security.saveReport("json")
                    }
                }
            },
            QQC2.Button {
                enabled: !Security.busy
                text: i18nc("@action:button", "Check again")
                onClicked: Security.refresh()
            }
        ]

        Kirigami.InlineMessage {
            Layout.fillWidth: true
            Layout.bottomMargin: 8
            visible: Security.diagnostics.length > 0
            type: Kirigami.MessageType.Warning
            text: [i18nc("@info", "Some settings of Security could not be applied:"), ...Security.diagnostics].join("\n")
        }
        HeroCard {
            severity: Security.severity
            title: Security.title
            detail: Security.subtitle
            busy: Security.busy
        }
        GridLayout {
            Layout.fillWidth: true
            visible: Security.loaded
            columns: Math.max(1, Math.floor((width + columnSpacing) / 218))
            columnSpacing: 8
            rowSpacing: 8
            uniformCellWidths: true

            Repeater {
                model: Security.areas
                AreaTile {
                    required property var modelData
                    Layout.fillWidth: true
                    area: modelData
                    onClicked: home.areaId = area.id
                }
            }
        }

        SectionTitle {
            visible: attention.count > 0
            text: i18nc("@title:group", "Needs your attention")
        }
        Repeater {
            id: attention
            readonly property int few: 5
            property bool all: false

            model: all ? Security.pending : Security.pending.slice(0, few)
            EntryRow {
                required property var modelData
                Layout.fillWidth: true
                entry: modelData
                showPlace: true
                onOpened: page => home.opened(page)
            }
        }
        QQC2.Button {
            visible: Security.pending.length > attention.few
            flat: true
            text: attention.all ? i18nc("@action:button", "Show fewer") : i18nc("@action:button", "Show all (%1)", Security.pending.length)
            onClicked: attention.all = !attention.all
        }

        SectionTitle {
            visible: Security.recent.length > 0
            text: i18nc("@title:group", "Recent activity")
        }
        Repeater {
            model: Security.recent
            EntryRow {
                required property var modelData
                Layout.fillWidth: true
                entry: modelData
                showPlace: true
                onOpened: page => home.opened(page)
            }
        }
    }

    Page {
        anchors.fill: parent
        visible: Boolean(home.area)
        parentTitle: Security.pageTitle("home")
        title: home.area?.name ?? ""
        onBack: home.areaId = ""

        Repeater {
            model: home.area?.checks ?? []
            EntryRow {
                required property var modelData
                Layout.fillWidth: true
                entry: modelData
                leads: false
            }
        }
        RowLayout {
            Layout.topMargin: 12
            spacing: 8

            Repeater {
                model: home.area?.pages ?? []
                QQC2.Button {
                    required property string modelData
                    text: i18nc("@action:button %1 is the title of a page", "Open %1", Security.pageTitle(modelData))
                    onClicked: home.opened(modelData)
                }
            }
            QQC2.Button {
                visible: home.area?.flatpak ?? false
                text: i18nc("@action:button %1 is the title of a page", "Open %1", "Flatseal")
                onClicked: Security.run("open-flatseal")
            }
        }
    }
}
