import QtQuick
import QtQuick.Layouts

/** A status with its mark. Without a severity it is only the text. */
RowLayout {
    id: status

    property string severity
    property string text

    spacing: 6

    StatusBadge {
        visible: ["critical", "warning", "ok"].includes(status.severity)
        severity: status.severity
    }
    Label {
        text: status.text
        small: true
        dim: true
    }
}
