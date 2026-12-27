import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts

/** The column of cards of a page. */
QQC2.ScrollView {
    id: scroll

    readonly property alias columnWidth: column.width
    default property alias content: column.data

    contentWidth: availableWidth
    QQC2.ScrollBar.horizontal.policy: QQC2.ScrollBar.AlwaysOff

    Item {
        width: scroll.availableWidth
        implicitHeight: column.implicitHeight + 32

        ColumnLayout {
            id: column
            x: 32
            // Longer lines are hard to read; Settings also stops there.
            width: Math.min(1000, parent.width - 64)
            spacing: 4
        }
    }
}
