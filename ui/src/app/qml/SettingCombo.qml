import QtQuick
import QtQuick.Controls as QQC2

/** A list that shows how the setting is, not what was chosen: if the change fails, it goes back. */
QQC2.ComboBox {
    id: control

    /** Each one with its value and its text. */
    property list<var> choices
    property var value
    /** Name of the setting, for screen readers. */
    property string label
    signal chosen(var value)

    function place() {
        return choices.findIndex(choice => choice.value === value);
    }

    model: choices
    textRole: "text"
    valueRole: "value"
    implicitContentWidthPolicy: QQC2.ComboBox.WidestTextWhenCompleted
    currentIndex: place()
    Accessible.name: label
    onActivated: index => {
        const wanted = choices[index].value;
        currentIndex = Qt.binding(place);
        if (wanted !== value) {
            chosen(wanted);
        }
    }
}
