import QtQuick
import QtQuick.Layouts
import org.merlon.security.core

/** What the checks have found in a page, at the top of it. */
Repeater {
    id: problems

    required property string page

    model: Security.pending.filter(entry => entry.page === page)

    EntryRow {
        required property var modelData
        Layout.fillWidth: true
        entry: modelData
        leads: false
    }
}
