import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts

/** A page with several parts, one at a time. Each one inside fills it, and is visible when it is its turn. */
ColumnLayout {
    id: page

    property string title
    /** Each one with its id and its text. */
    required property list<var> parts
    property string part: parts[0].id
    /** That of the parts, without their scroll bar. */
    property real contentWidth: width
    property alias actions: header.actions
    default property alias content: body.data

    function show(wanted: string) {
        turnTo(wanted);
    }
    function turnTo(wanted: string) {
        const index = parts.findIndex(part => part.id === wanted);
        if (index >= 0) {
            bar.setCurrentIndex(index);
        }
    }

    spacing: 0

    PageHeader {
        id: header
        Layout.fillWidth: true
        Layout.maximumWidth: Math.min(1000, page.contentWidth - 64)
        Layout.leftMargin: 32
        Layout.rightMargin: 32
        Layout.bottomMargin: 8
        title: page.title
    }
    QQC2.TabBar {
        id: bar
        Layout.leftMargin: 32
        Layout.rightMargin: 32
        Layout.bottomMargin: 12
        Layout.maximumWidth: page.width - 64
        onCurrentIndexChanged: page.part = page.parts[currentIndex].id

        Repeater {
            model: page.parts
            QQC2.TabButton {
                required property var modelData
                width: Math.max(100, implicitWidth + 16)
                text: modelData.text
            }
        }
    }
    Item {
        id: body
        Layout.fillWidth: true
        Layout.fillHeight: true
    }
}
