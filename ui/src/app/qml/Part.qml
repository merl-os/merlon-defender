import QtQuick

/** One of the parts of a PartedPage. It is made the first time that it is its turn, and stays. */
Loader {
    property bool current: false

    function make() {
        if (current) {
            active = true;
        }
    }

    anchors.fill: parent
    active: false
    visible: current
    onCurrentChanged: make()
    Component.onCompleted: make()
}
