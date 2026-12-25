import QtQuick
import org.merlon.security.core

/** A Source that is also read again after every change that is made in the window. */
Source {
    id: source

    readonly property Connections changes: Connections {
        target: Security
        enabled: source.active
        function onActed() {
            source.refresh();
        }
    }
}
