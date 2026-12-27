import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.merlon.security.core

/** Who can read the cookies and passwords of the browsers. Nothing changes until it is applied. */
Expander {
    id: shield

    required property var state
    required property bool loaded

    readonly property var saved: state.browser_shield ?? null
    readonly property var modes: [
        {id: "monitor", name: i18nc("@item:inlistbox shield", "Watch"), detail: i18nc("@info shield", "Writes down who opens them, without closing anything.")},
        {id: "protect", name: i18nc("@item:inlistbox shield", "Protect"), detail: i18nc("@info shield", "Closes the programs without permission that read them. Those of the administrator are left alone.")},
        {id: "strict", name: i18nc("@item:inlistbox shield", "Strict"), detail: i18nc("@info shield", "Closes the programs without permission that read them, also those of the administrator.")},
    ]
    /** What is being prepared: mode, and the programs of each browser that is on. */
    property string mode: "monitor"
    property var readers: ({})
    property string shown

    readonly property var draft: ({mode: mode, readers: mode === "monitor" ? {} : readers})
    readonly property bool changed: saved !== null && JSON.stringify(draft) !== JSON.stringify({mode: saved.mode, readers: saved.readers})

    // What is half written stays, unless what is saved has changed.
    onSavedChanged: {
        const text = JSON.stringify(saved);
        if (saved && text !== shown) {
            shown = text;
            mode = saved.mode;
            readers = JSON.parse(JSON.stringify(saved.readers));
        }
    }

    function setReaders(id, paths) {
        const next = {};
        for (const browser of browsers.value ?? []) { // always in the same order as the engine
            const value = browser.id === id ? paths : readers[browser.id];
            if (value) {
                next[browser.id] = value;
            }
        }
        readers = Object.fromEntries(Object.entries(next).sort((a, b) => a[0] < b[0] ? -1 : 1));
    }

    title: i18nc("@title", "Cookies, passwords and sessions")
    detail: !loaded ? i18nc("@info", "Reading…")
        : !saved ? i18nc("@info", "The policy could not be checked. Somebody has changed its file.")
        : state.tetragon_active ? modes.find(mode => mode.id === saved.mode)?.detail ?? "" : i18nc("@info", "It needs the process monitoring, which is stopped")
    status: saved ? modes.find(mode => mode.id === saved.mode)?.name ?? "" : ""
    severity: saved && saved.mode !== "monitor" && state.tetragon_active ? "ok" : ""

    Source {
        id: browsers
        method: "browsers"
        active: shield.expanded
    }
    Source {
        id: check
        method: "apply-shield"
        parameters: ({shield: shield.draft, check: true})
        onChanged: error ? Security.tell(error, true) : confirming.open()
    }
    Later {
        id: confirming
        sourceComponent: Confirm {
            title: i18nc("@title:window %1 is a mode of the shield", "Apply “%1”?", shield.modes.find(mode => mode.id === shield.mode)?.name ?? "")
            subtitle: shield.mode === "monitor" ? i18nc("@info", "The shield will not close any program.")
                : i18nc("@info", "Check the paths before going on. With a wrong one, the browser itself can be closed, and what you were doing in it is lost.")
                  + "\n\n" + Object.entries(shield.readers).map(([id, paths]) => [(browsers.value ?? []).find(browser => browser.id === id)?.name ?? id, ...paths].join("\n")).join("\n\n")
            action: i18nc("@action:button", "Apply")
            onConfirmed: Security.act("apply-shield", {shield: shield.draft, before: shield.saved})
        }
    }

    content: ColumnLayout {
        spacing: 0

        SettingRow {
            nested: true
            title: i18nc("@label:listbox", "Mode")
            detail: shield.modes.find(mode => mode.id === shield.mode)?.detail ?? ""

            QQC2.ComboBox {
                enabled: shield.saved !== null
                model: shield.modes
                textRole: "name"
                valueRole: "id"
                currentIndex: shield.modes.findIndex(mode => mode.id === shield.mode)
                Accessible.name: i18nc("@label:listbox", "Mode")
                onActivated: shield.mode = currentValue
            }
        }
        Repeater {
            model: shield.mode === "monitor" ? [] : browsers.value ?? []
            SettingRow {
                id: browser
                required property var modelData
                readonly property var paths: shield.readers[modelData.id]
                nested: true
                title: modelData.name

                QQC2.TextField {
                    Layout.preferredWidth: 320
                    enabled: Boolean(browser.paths)
                    text: (browser.paths ?? [browser.modelData.example]).join(", ")
                    Accessible.name: i18nc("@label:textbox %1 is a browser", "Programs that can read the data of %1", browser.modelData.name)
                    onTextEdited: shield.setReaders(browser.modelData.id, text.split(",").map(path => path.trim()))
                }
                SettingSwitch {
                    on: Boolean(browser.paths)
                    label: browser.modelData.name
                    onSwitched: on => shield.setReaders(browser.modelData.id, on ? [browser.modelData.example] : null)
                }
            }
        }
        SettingRow {
            nested: true
            detail: shield.state.read_only ? shield.state.read_only
                : shield.mode === "monitor" ? i18nc("@info", "Applying it restarts the sensor. It is kept after restarting the computer.")
                : i18nc("@info", "Write the exact paths of the programs, as they appear in the activity, separated by commas. The other browsers are only watched.")

            QQC2.Button {
                enabled: shield.changed && !shield.state.read_only && !Security.acting
                text: i18nc("@action:button", "Apply…")
                // First, whether it makes sense: the engine knows the rules.
                onClicked: check.refresh()
            }
        }
    }
}
