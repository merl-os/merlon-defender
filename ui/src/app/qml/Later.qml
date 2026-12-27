import QtQuick

/** A dialog that is only made when it is opened, and goes away once it has closed. */
Loader {
    id: later

    function open() {
        active = true;
        item.open();
    }
    function leave() {
        if (!item?.visible) { // it may have been opened again
            active = false;
        }
    }

    active: false
    // Dialogs are seen over the window, not in here: this way it leaves no gap in a column.
    visible: false

    Connections {
        target: later.item
        ignoreUnknownSignals: true // those for files are of the system, and stay
        function onClosed() {
            Qt.callLater(later.leave);
        }
    }
}
