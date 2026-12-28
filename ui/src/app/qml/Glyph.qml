import QtQuick
import org.kde.kirigami as Kirigami

/**
 * An icon of the icon theme. The symbolic ones go in the colour of the text, and the others in their own.
 *
 * The Merlon theme draws those of the side menu in colour. The names are those of KDE, so that any other theme has them.
 */
Kirigami.Icon {
    /** Such as "preferences-security" or "go-next-symbolic". */
    property string name

    implicitWidth: 20
    implicitHeight: 20
    // Otherwise it goes down to the next size of an icon theme: 20 would be 16.
    roundToIconSize: false
    source: name
    // KDE has no name for these two.
    fallback: ({"merlon-home": "go-home", "merlon-computer": "computer-laptop"})[name] ?? "unknown"
    isMask: name.endsWith("-symbolic")
    color: Kirigami.Theme.textColor
}
