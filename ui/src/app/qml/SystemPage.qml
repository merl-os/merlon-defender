import QtQuick
import QtQuick.Controls as QQC2
import org.merlon.security.core

/** The computer itself: its firmware, the services that run in it, what it keeps of the user and what is left to harden. */
PartedPage {
    id: page

    signal opened(string page)

    title: Security.pageTitle("system")
    parts: [
        {id: "firmware", text: i18nc("@title:tab", "Computer")},
        {id: "services", text: i18nc("@title:tab", "Services")},
        {id: "privacy", text: i18nc("@title:tab", "Privacy")},
        {id: "plan", text: i18nc("@title:tab", "Hardening")},
    ]

    Part {
        current: page.part === "firmware"
        sourceComponent: FirmwarePart {}
    }
    Part {
        current: page.part === "services"
        sourceComponent: ServicesPart {}
    }
    Part {
        current: page.part === "privacy"
        sourceComponent: PrivacyPart {}
    }
    Part {
        current: page.part === "plan"
        sourceComponent: PlanPart {
            onOpened: where => page.opened(where)
        }
    }
}
