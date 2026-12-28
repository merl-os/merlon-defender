import QtQuick
import org.kde.kirigami as Kirigami

/** Round mark with the colour of a severity (severityName in report.h). */
Rectangle {
    id: badge

    property string severity
    readonly property string meaning: ({
        critical: i18nc("@info:tooltip severity", "Critical"),
        warning: i18nc("@info:tooltip severity", "To review"),
        unknown: i18nc("@info:tooltip severity", "Not verified"),
        ok: i18nc("@info:tooltip severity", "Correct"),
        none: i18nc("@info:tooltip severity", "Not applicable"),
        info: i18nc("@info:tooltip severity", "Information"),
    })[severity] ?? ""

    implicitWidth: 16
    implicitHeight: 16
    radius: width / 2
    color: ({
        critical: Kirigami.Theme.negativeTextColor,
        warning: Kirigami.Theme.neutralTextColor,
        ok: Kirigami.Theme.positiveTextColor,
        info: Kirigami.Theme.focusColor,
    })[severity] ?? Qt.alpha(Kirigami.Theme.textColor, 0.45)
    Accessible.role: Accessible.Graphic
    Accessible.name: meaning

    Glyph {
        anchors.centerIn: parent
        width: Math.round(badge.width * 0.8)
        height: width
        visible: badge.severity === "ok" || badge.severity === "critical"
        name: badge.severity === "ok" ? "dialog-ok-apply-symbolic" : "window-close-symbolic"
        color: Kirigami.Theme.backgroundColor
    }
    Text {
        anchors.centerIn: parent
        visible: badge.severity !== "ok" && badge.severity !== "critical"
        text: ({warning: "!", unknown: "?", info: "i"})[badge.severity] ?? "–"
        color: Kirigami.Theme.backgroundColor
        font.family: Kirigami.Theme.defaultFont.family
        font.pixelSize: Math.round(badge.height * 0.72)
        font.weight: Font.Bold
    }
}
