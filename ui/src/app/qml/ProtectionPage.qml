import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Dialogs
import QtQuick.Layouts
import org.merlon.security.core

/** Detections, sensors, browser shield and what starts the computer. */
Item {
    id: page

    signal opened(string page)

    readonly property var state: sensors.value ?? {}
    readonly property var config: state.config ?? {}
    readonly property list<string> allowed: config.ignored_processes ?? []
    readonly property list<string> projects: config.project_folders ?? []
    readonly property var problems: Security.pending.filter(entry => entry.page === "edr")
    readonly property var detections: [
        {id: "rule_cross_vault", title: i18nc("@option:check detection", "Data of other applications"), detail: i18nc("@info detection", "An application tries to read the vault of another one.")},
        {id: "rule_wallet_access", title: i18nc("@option:check detection", "Password wallet"), detail: i18nc("@info detection", "A program without permission reads the wallet of Security.")},
        {id: "rule_fileless_exec", title: i18nc("@option:check detection", "Hidden programs"), detail: i18nc("@info detection", "A program runs from memory or from a file that has been deleted.")},
        {id: "rule_shell_hijack", title: i18nc("@option:check detection", "Changes in the terminal"), detail: i18nc("@info detection", "A command tries to get your administrator password.")},
        {id: "rule_persistence", title: i18nc("@option:check detection", "Automatic start"), detail: i18nc("@info detection", "A program adds suspicious commands to the start of the session.")},
        {id: "rule_credentials", title: i18nc("@option:check detection", "Keys and credentials"), detail: i18nc("@info detection", "An unexpected process reads your keys for servers or cloud services.")},
        {id: "rule_dns_exfil", title: i18nc("@option:check detection", "Hidden sending of data"), detail: i18nc("@info detection", "The names that are looked up follow unusual patterns.")},
    ]
    readonly property int watching: detections.filter(detection => config[detection.id]).length
    /** Open instead of the rest of the page. */
    property bool keys: false

    function show(part: string) {
        keys = part === "keys";
    }

    EngineSource {
        id: sensors
        method: "sensors"
        active: page.visible
    }
    EngineSource {
        id: boot
        method: "boot"
        active: page.visible
    }

    Page {
        anchors.fill: parent
        visible: !page.keys
        title: Security.pageTitle("edr")
        actions: QQC2.Button {
            text: i18nc("@action:button", "Test the detection…")
            onClicked: test.open()
        }

        HeroCard {
            busy: !sensors.loaded
            severity: !sensors.loaded ? "none" : page.problems.length > 0 ? "warning" : "ok"
            title: !sensors.loaded ? i18nc("@info", "Looking at the sensors…")
                : page.watching === 0 ? i18nc("@info", "The detection is off")
                : page.problems.length > 0 ? i18nc("@info", "Protection with warnings") : i18nc("@info", "The protection is on")
            detail: !sensors.loaded ? ""
                : !page.state.tetragon_active || !page.state.tetragon_policy_installed
                ? i18nc("@info", "Security looks once a minute at what the programs have open")
                : page.state.tetragon_enforce_sigkill
                ? i18nc("@info", "Security warns you, and blocks the most dangerous accesses") : i18nc("@info", "Security warns you when it sees something suspicious")

            QQC2.Button {
                text: i18nc("@action:button", "See alerts")
                onClicked: page.opened("activity/edr")
            }
        }

        Repeater {
            model: page.problems
            EntryRow {
                required property var modelData
                Layout.fillWidth: true
                entry: modelData
                leads: false
            }
        }

        SectionTitle {
            text: i18nc("@title:group", "What Security watches")
        }
        Repeater {
            model: page.detections
            SettingRow {
                id: detection
                required property var modelData
                title: modelData.title
                detail: modelData.detail

                SettingSwitch {
                    enabled: sensors.loaded && !Security.acting
                    on: page.config[detection.modelData.id] ?? false
                    label: detection.title
                    onSwitched: on => Security.act("set-detection", {name: detection.modelData.id, on: on})
                }
            }
        }
        Expander {
            title: i18nc("@title", "Allowed programs")
            detail: page.allowed.length > 0 ? i18ncp("@info", "%1 program does not give alerts", "%1 programs do not give alerts", page.allowed.length)
                : i18nc("@info", "Add a program only if it gives alerts by mistake")
            controls: QQC2.Button {
                enabled: sensors.loaded && !Security.acting
                text: i18nc("@action:button", "Add…")
                onClicked: allowing.open()
            }

            content: ColumnLayout {
                spacing: 0

                Repeater {
                    model: page.allowed
                    SettingRow {
                        id: program
                        required property string modelData
                        nested: true
                        title: modelData

                        QQC2.Button {
                            enabled: !Security.acting
                            text: i18nc("@action:button", "Remove")
                            onClicked: Security.act("forbid-process", {name: program.modelData})
                        }
                    }
                }
                SettingRow {
                    nested: true
                    detail: i18nc("@info", "This only silences the alerts. What can read the browser data is chosen below, in its shield.")
                }
            }
        }

        Expander {
            title: i18nc("@title", "Your projects")
            detail: page.projects.length > 0 ? i18ncp("@info", "Installing what you build in %1 folder gives no alert", "Installing what you build in %1 folders gives no alert", page.projects.length)
                : i18nc("@info", "If you write programs, add the folder where you build them")
            controls: QQC2.Button {
                enabled: sensors.loaded && !Security.acting
                text: i18nc("@action:button", "Add folder…")
                onClicked: choosing.open()
            }

            content: ColumnLayout {
                spacing: 0

                Repeater {
                    model: page.projects
                    SettingRow {
                        id: project
                        required property string modelData
                        nested: true
                        title: modelData

                        QQC2.Button {
                            enabled: !Security.acting
                            text: i18nc("@action:button", "Remove")
                            onClicked: Security.act("remove-project", {folder: project.modelData})
                        }
                    }
                }
                SettingRow {
                    nested: true
                    detail: i18nc("@info", "Only what is identical to the program that you have just built, and only in ~/.local/bin. It is still written down in the history. Any program that can write in these folders could use them to go unnoticed.")
                }
            }
        }

        SectionTitle {
            text: i18nc("@title:group", "Browser data")
        }
        BrowserShield {
            state: page.state
            loaded: sensors.loaded
        }

        SectionTitle {
            text: i18nc("@title:group", "Startup integrity")
        }
        BootSection {
            boot: boot.value ?? ({})
            loaded: boot.loaded
            onKeysOpened: page.keys = true
            onChanged: boot.refresh()
        }

        SectionTitle {
            text: i18nc("@title:group", "Sensors of the system")
        }
        SensorSection {
            state: page.state
            loaded: sensors.loaded
        }
    }
    BootKeysPage {
        anchors.fill: parent
        visible: page.keys
        boot: boot.value ?? ({})
        onBack: page.keys = false
    }
    Shortcut {
        sequences: [StandardKey.Back, "Escape"]
        enabled: page.visible && page.keys
        onActivated: page.keys = false
    }

    Later {
        id: allowing
        sourceComponent: AskText {
            title: i18nc("@title:window", "Allow a program")
            subtitle: i18nc("@info", "Write the name of its process. Security will no longer give alerts about it.")
            placeholder: i18nc("@info:placeholder", "For example, backup-tool")
            action: i18nc("@action:button", "Allow")
            onGiven: text => Security.act("allow-process", {name: text})
        }
    }
    Later {
        id: choosing
        sourceComponent: FolderDialog {
            title: i18nc("@title:window", "Choose the folder of your projects")
            onAccepted: Security.act("add-project", {folder: decodeURIComponent(selectedFolder.toString().replace(/^file:\/\//, ""))})
        }
    }
    Later {
        id: test
        sourceComponent: SelfTest {}
    }
}
