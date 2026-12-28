import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Templates as T

/** A dialog that is only made when it is opened, and goes away once it has closed. */
Loader {
    id: later

    function open() {
        active = true;
        if (item instanceof T.Popup) { // Kirigami only finds the window by itself when it is one of its own
            item.parent = QQC2.Overlay.overlay;
        }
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
