import QtQuick
import org.kde.kirigami as Kirigami

/** One of our own icons, in the colour of the text. The drawing takes four fifths of its place. */
Kirigami.Icon {
    /** Name of a file in src/app/icons. */
    property string name

    implicitWidth: 24
    implicitHeight: 24
    // Otherwise it goes down to the next size of an icon theme: 20 would be 16.
    roundToIconSize: false
    source: name ? Qt.resolvedUrl(`icons/${name}.svg`) : ""
    isMask: true
    color: Kirigami.Theme.textColor
}
