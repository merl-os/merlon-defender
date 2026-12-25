import QtQuick
import QtQuick.Controls as QQC2

/** A switch that shows how the setting is, not how it was left: if the change fails, it goes back. */
QQC2.Switch {
    id: control

    property bool on: false
    /** Name of the setting, for screen readers. */
    property string label
    signal switched(bool on)

    checked: on
    Accessible.name: label
    onToggled: {
        const wanted = checked;
        checked = Qt.binding(() => on);
        if (wanted !== on) {
            switched(wanted);
        }
    }
}
