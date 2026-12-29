import QtQuick
import QtQuick.Controls as QQC2
import org.merlon.security.core

/** What this computer keeps of what the user does: for now, what is copied. */
ScrollColumn {
    id: part

    readonly property var timer: clipboard.value ?? {}
    readonly property int seconds: timer.seconds ?? 0
    /** Without the monitor, nobody clears it. */
    readonly property bool stopped: clipboard.loaded && seconds > 0 && !timer.watched
    /** Also the one that somebody has written by hand. */
    readonly property var times: [...new Set([30, 60, 300, 900, 3600, seconds])].filter(time => time > 0).sort((a, b) => a - b).concat(0)

    function timeText(time: int): string {
        return time === 0 ? i18nc("@item:inlistbox when the clipboard is cleared", "Never")
            : time % 3600 === 0 ? i18ncp("@item:inlistbox time until the clipboard is cleared", "%1 hour", "%1 hours", time / 3600)
            : time % 60 === 0 ? i18ncp("@item:inlistbox time until the clipboard is cleared", "%1 minute", "%1 minutes", time / 60)
            : i18ncp("@item:inlistbox time until the clipboard is cleared", "%1 second", "%1 seconds", time);
    }

    EngineSource {
        id: clipboard
        method: "clipboard"
        active: part.visible
    }

    SettingRow {
        id: clearing
        title: i18nc("@label:listbox", "Clear the clipboard on its own")
        detail: !clipboard.loaded ? i18nc("@info", "Reading…")
            : part.stopped ? i18nc("@info", "The background monitor (aegis-watchd) is what clears it, and it is not running.")
            : part.seconds > 0 ? i18nc("@info", "What you copy is erased after this time, also from the history, so that no password is left there.")
            : i18nc("@info", "What you copy stays there until you copy something else or clear it.")
        severity: "warning"
        status: part.stopped ? i18nc("@info status", "Stopped") : ""

        SettingCombo {
            objectName: "clipboardTime"
            enabled: clipboard.loaded && !Security.acting
            label: clearing.title
            value: part.seconds
            choices: part.times.map(time => ({value: time, text: part.timeText(time)}))
            onChosen: time => Security.act("set-clipboard-timer", {seconds: time})
        }
    }
    SettingRow {
        title: i18nc("@info", "What is in the clipboard now")
        detail: i18nc("@info", "It is erased together with its history.")

        QQC2.Button {
            enabled: !Security.acting
            text: i18nc("@action:button", "Clear now")
            onClicked: Security.act("clear-clipboard")
        }
    }
}
