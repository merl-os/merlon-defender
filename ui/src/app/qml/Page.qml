import QtQuick
import QtQuick.Layouts

/** A page: its title, buttons beside it, and a column that scrolls. */
ColumnLayout {
    id: page

    property string title
    /** Page where it is, to go back to it. */
    property string parentTitle
    property alias actions: header.actions
    default property alias content: column.content
    signal back()

    spacing: 0

    PageHeader {
        id: header
        Layout.fillWidth: true
        Layout.maximumWidth: column.columnWidth
        Layout.leftMargin: 32
        Layout.rightMargin: 32
        title: page.title
        parentTitle: page.parentTitle
        onBack: page.back()
    }
    ScrollColumn {
        id: column
        Layout.fillWidth: true
        Layout.fillHeight: true
    }
}
