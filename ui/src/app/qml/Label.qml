import QtQuick
import org.kde.kirigami as Kirigami

/** Text with the font and the colour of the theme. */
Text {
    property bool small: false
    property bool strong: false
    property bool dim: false

    font.family: Kirigami.Theme.defaultFont.family
    font.pointSize: small ? Kirigami.Theme.smallFont.pointSize : Kirigami.Theme.defaultFont.pointSize
    font.weight: strong ? Font.DemiBold : Font.Normal
    color: Kirigami.Theme.textColor
    opacity: dim ? 0.7 : 1
    elide: Text.ElideRight
    // What the system says is not ours: it is never read as HTML.
    textFormat: Text.PlainText
}
