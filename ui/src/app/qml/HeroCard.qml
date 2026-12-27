import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami

/** How everything is, at the top of a page: a shield and two lines. */
Card {
    id: hero

    /** The shield is green, amber or red. */
    property string severity
    property string title
    property string detail
    property bool busy: false
    default property alias content: extra.data

    Layout.fillWidth: true
    Layout.bottomMargin: 8
    implicitHeight: Math.max(92, row.implicitHeight + 32)

    RowLayout {
        id: row
        anchors { fill: parent; leftMargin: 20; rightMargin: 20 }
        spacing: 18

        Kirigami.Icon {
            implicitWidth: 48
            implicitHeight: 48
            source: Qt.resolvedUrl(({
                critical: "merlon-security-alert.svg",
                warning: "merlon-security-warning.svg",
            })[hero.severity] ?? "merlon-security.svg")
        }
        ColumnLayout {
            Layout.fillWidth: true
            spacing: 2

            Label {
                Layout.fillWidth: true
                text: hero.title
                strong: true
                wrapMode: Text.Wrap
                maximumLineCount: 2
                font.pointSize: Kirigami.Theme.defaultFont.pointSize * 1.3
            }
            Label {
                Layout.fillWidth: true
                text: hero.detail
                small: true
                dim: true
                wrapMode: Text.Wrap
                maximumLineCount: 3
            }
        }
        QQC2.BusyIndicator {
            visible: hero.busy
            running: visible
        }
        RowLayout {
            id: extra
            spacing: 8
        }
    }
}
