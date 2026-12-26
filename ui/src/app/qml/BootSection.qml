import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.merlon.security.core

/** What the firmware checks when the computer starts, and whether it has changed since it was trusted. */
ColumnLayout {
    id: section

    required property var boot
    required property bool loaded
    signal keysOpened()
    signal changed()

    readonly property var databases: boot.databases ?? []
    readonly property var secure: ({
        "enabled": {severity: "ok", status: i18nc("@info status of Secure Boot", "On"), detail: i18nc("@info", "The firmware checks what software can start.")},
        "disabled": {severity: "warning", status: i18nc("@info status of Secure Boot", "Off"), detail: i18nc("@info", "The firmware does not check what starts. Look at the UEFI settings.")},
        "setup": {severity: "warning", status: i18nc("@info status of Secure Boot", "In setup mode"), detail: i18nc("@info", "UEFI lets anybody change the keys. Look at the platform key.")},
        "audit": {severity: "warning", status: i18nc("@info status of Secure Boot", "In audit mode"), detail: i18nc("@info", "The firmware writes down what is not valid, but lets it start.")},
        "shim-disabled": {severity: "warning", status: i18nc("@info status of Secure Boot", "To review"), detail: i18nc("@info", "It is on in UEFI, but the loader of Linux (shim) does not check anything.")},
    })[boot.state] ?? {severity: "", status: i18nc("@info status of Secure Boot", "Not verified"), detail: i18nc("@info", "The UEFI variables could not be read.")}
    readonly property list<string> changedNames: databases.filter(database => database.comparison === "changed").map(database => database.id)
    readonly property list<string> unknownNames: databases.filter(database => database.comparison === "unknown").map(database => database.id)

    function count(part) {
        return databases.reduce((total, database) => total + (database.id === "dbx" ? 0 : database.entries?.[part]?.length ?? 0), 0);
    }

    Layout.fillWidth: true
    spacing: 4

    SettingRow {
        title: "Secure Boot"
        detail: section.loaded ? section.secure.detail : i18nc("@info", "Reading…")
        severity: section.loaded ? section.secure.severity : ""
        status: section.loaded ? section.secure.status : ""
    }
    SettingRow {
        title: i18nc("@title", "Keys and revocations")
        detail: section.loaded ? [
            i18ncp("@info", "%1 certificate", "%1 certificates", section.count("certificates")),
            i18ncp("@info", "%1 revocation", "%1 revocations", section.databases.find(database => database.id === "dbx")?.entries?.count ?? 0),
            section.databases.some(database => !database.entries || database.entries.unrecognized > 0) ? i18nc("@info", "incomplete information") : "",
        ].filter(Boolean).join(" · ") : ""

        QQC2.Button {
            enabled: section.loaded
            text: i18nc("@action:button", "See keys")
            onClicked: section.keysOpened()
        }
    }
    SettingRow {
        title: i18nc("@title", "Reference of this computer")
        detail: !section.loaded ? ""
            : section.boot.reference === "missing" ? i18nc("@info", "Save one, if you trust the computer as it is now, to know later what has changed.")
            : section.boot.reference !== "saved" ? i18nc("@info", "The reference could not be read. Look at its file and its permissions.")
            : section.changedNames.length > 0 ? i18nc("@info %1 are lists of keys", "There are changes in %1. Check whether you expected them.", section.changedNames.join(", "))
            : section.unknownNames.length > 0 ? i18nc("@info %1 are lists of keys", "%1 could not be compared.", section.unknownNames.join(", "))
            : i18nc("@info", "The five lists of keys are the same as in the reference.")
        severity: section.changedNames.length > 0 ? "warning" : ""
        status: section.changedNames.length > 0 ? i18nc("@info status", "To review") : ""

        QQC2.Button {
            enabled: !inventory.reading
            text: i18nc("@action:button", "See the inventory")
            onClicked: inventory.ask("show")
        }
        QQC2.Button {
            visible: section.boot.reference === "missing"
            enabled: !inventory.reading
            text: i18nc("@action:button", "Save")
            onClicked: inventory.ask("save")
        }
        QQC2.Button {
            visible: section.boot.reference === "saved"
            enabled: !inventory.reading
            text: i18nc("@action:button", "Compare")
            onClicked: inventory.ask("compare")
        }
    }
    Source {
        id: inventory
        property bool reading: false

        function ask(mode) {
            parameters = {mode: mode};
            reading = true;
            refresh();
        }
        function text() {
            if (parameters.mode === "show") {
                return Object.entries(value.fields).concat(Object.entries(value.modules)).map(([name, what]) => `${name} · ${what}`).join("\n");
            }
            const parts = [[i18nc("@title in a report", "To review"), value.pending], [i18nc("@title in a report", "Because of the update of the system"), value.update]];
            return parts.filter(([, lines]) => lines.length > 0).map(([title, lines]) => [title, ...lines].join("\n")).join("\n\n")
                || i18nc("@info", "Nothing has changed");
        }

        method: "inventory"
        onChanged: {
            reading = false;
            if (error) {
                Security.tell(error, true);
            } else if (parameters.mode === "save") {
                Security.tell(i18nc("@info %1 is a file", "Reference saved in %1", value));
                section.changed();
            } else {
                result.title = parameters.mode === "show" ? i18nc("@title:window", "Startup, keys, modules and services") : i18nc("@title:window", "Changes since the reference");
                result.text = text();
                result.open();
            }
        }
    }
    Later {
        id: result
        property string title
        property string text
        sourceComponent: TextDialog {
            title: result.title
            text: result.text
        }
    }
}
