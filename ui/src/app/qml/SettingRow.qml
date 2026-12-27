import QtQuick
import QtQuick.Layouts
import org.kde.kirigami as Kirigami

/** A setting: what it is on the left, and what changes it on the right. */
Item {
    id: setting

    property string title
    property string detail
    /** Name of a file in src/app/icons, or empty. */
    property string glyph
    /** Icon of an application, by its name or its file, and the one to show without it. */
    property string icon
    property string fallbackIcon: "application-x-executable"
    /** Status to show beside the controls: a severity (severityName in report.h) and its text. */
    property string severity
    property string status
    /** Inside a card that is already there. */
    property bool nested: false
    property int minimumHeight: nested ? 48 : 60
    default property alias controls: extra.data

    Layout.fillWidth: true
    implicitHeight: Math.max(minimumHeight, row.implicitHeight + 20)

    Card {
        anchors.fill: parent
        visible: !setting.nested
    }
    RowLayout {
        id: row
        anchors { fill: parent; leftMargin: 18; rightMargin: 16 }
        spacing: 14

        Glyph {
            visible: setting.glyph.length > 0
            name: setting.glyph
        }
        Kirigami.Icon {
            implicitWidth: 24
            implicitHeight: 24
            visible: setting.icon.length > 0
            source: setting.icon
            fallback: setting.fallbackIcon
        }
        ColumnLayout {
            Layout.fillWidth: true
            spacing: 2

            Label {
                Layout.fillWidth: true
                visible: text.length > 0
                text: setting.title
                wrapMode: Text.Wrap
                maximumLineCount: 2
            }
            Label {
                Layout.fillWidth: true
                visible: text.length > 0
                text: setting.detail
                small: true
                dim: true
                wrapMode: Text.Wrap
                maximumLineCount: 6
            }
        }
        StatusText {
            Layout.fillWidth: false // a layout would take part of what is left over
            visible: setting.status.length > 0
            severity: setting.severity
            text: setting.status
        }
        RowLayout {
            id: extra
            // With nothing in it, it does not leave a gap.
            Layout.fillWidth: implicitWidth > 0
            Layout.leftMargin: implicitWidth > 0 ? 0 : -row.spacing
            spacing: 8
        }
    }
}
