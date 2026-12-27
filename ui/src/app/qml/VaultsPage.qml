import QtQuick
import org.merlon.security.core

/** The encrypted vaults, the applications that keep their data in one, and the wallet with the keys. */
PartedPage {
    id: page

    signal opened(string page)

    readonly property var state: Vaults.shown(reading.value)

    title: Security.pageTitle("vaults")
    parts: [
        {id: "vaults", text: i18nc("@title:tab", "My vaults")},
        {id: "apps", text: i18nc("@title:tab", "Applications")},
        {id: "wallet", text: i18nc("@title:tab", "Wallet and access")},
    ]

    EngineSource {
        id: reading
        method: "vaults"
        active: page.visible
    }
    // The monitor only looks every few seconds: what has changed is not seen until then.
    Timer {
        id: later
        interval: 6000
        onTriggered: reading.refresh()
    }
    Connections {
        target: Security
        enabled: page.visible
        function onActed(method, done) {
            if (done && method !== "refresh") {
                later.restart();
            }
        }
    }
    Connections {
        target: Vaults
        enabled: page.visible
        function onUnlocked() {
            later.restart();
        }
        function onSessionsChanged() {
            later.restart();
        }
    }

    Part {
        current: page.part === "vaults"
        sourceComponent: VaultsPart {
            loaded: reading.loaded
            state: page.state
            onTurned: part => page.show(part)
        }
    }
    Part {
        current: page.part === "apps"
        sourceComponent: VaultAppsPart {
            loaded: reading.loaded
            state: page.state
        }
    }
    Part {
        current: page.part === "wallet"
        sourceComponent: WalletPart {
            loaded: reading.loaded
            state: page.state
        }
    }
}
