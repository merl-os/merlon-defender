import QtQuick
import QtQuick.Layouts
import org.kde.kirigami as Kirigami

/** Title of a page, after that of the one where it is, and its buttons. */
RowLayout {
    id: header

    property string title
    property string parentTitle
    property alias actions: actionRow.data
    signal back()

    Layout.topMargin: 20
    Layout.bottomMargin: 16
    spacing: 10

    Label {
        visible: header.parentTitle.length > 0
        text: header.parentTitle
        font.pointSize: Kirigami.Theme.defaultFont.pointSize * 2
        strong: true
        opacity: hover.hovered ? 1 : 0.65

        HoverHandler {
            id: hover
            cursorShape: Qt.PointingHandCursor
        }
        TapHandler {
            onTapped: header.back()
        }
    }
    Glyph {
        Layout.topMargin: 4
        visible: header.parentTitle.length > 0
        opacity: 0.65
        name: "go-next-symbolic"
    }
    Label {
        Layout.fillWidth: true
        text: header.title
        font.pointSize: Kirigami.Theme.defaultFont.pointSize * 2
        strong: true
        Accessible.role: Accessible.Heading
    }
    RowLayout {
        id: actionRow
    }
}
