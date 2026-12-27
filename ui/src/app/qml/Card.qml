import QtQuick
import org.kde.kirigami as Kirigami

/** Windows 11 style surface: slightly raised from the page, with a hairline border. */
Rectangle {
    property bool hovered: false
    property bool pressed: false
    property bool focused: false

    readonly property color ink: Kirigami.Theme.textColor
    readonly property bool dark: ink.hslLightness > 0.5

    radius: 4
    // Lighter than the page in both themes.
    color: dark ? Qt.alpha(ink, pressed ? 0.03 : hovered ? 0.09 : 0.055) : Qt.alpha("white", pressed ? 0.35 : hovered ? 0.5 : 0.7)
    border.width: 1
    border.color: focused ? Kirigami.Theme.focusColor : Qt.alpha(ink, 0.08)

    Behavior on color {
        ColorAnimation { duration: Kirigami.Units.shortDuration }
    }
}
