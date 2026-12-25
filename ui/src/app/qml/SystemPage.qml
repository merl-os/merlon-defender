import QtQuick
import QtQuick.Controls as QQC2
import org.merlon.security.core

/** The computer itself: its firmware, the services that run in it and what is left to harden. */
PartedPage {
    id: page

    signal opened(string page)

    title: Security.pageTitle("system")
    parts: [
        {id: "firmware", text: i18nc("@title:tab", "Computer")},
        {id: "services", text: i18nc("@title:tab", "Services")},
        {id: "plan", text: i18nc("@title:tab", "Hardening")},
    ]

    FirmwarePart {
        anchors.fill: parent
        visible: page.part === "firmware"
    }
    ServicesPart {
        anchors.fill: parent
        visible: page.part === "services"
    }
    PlanPart {
        anchors.fill: parent
        visible: page.part === "plan"
    }
}
