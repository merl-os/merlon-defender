import QtQuick
import org.merlon.security.core

/** The encrypted vaults, the applications that keep their data in one, and the wallet with the keys. */
PartedPage {
    id: page

    signal opened(string page)

    readonly property var state: Vaults.shown(source.value)

    title: Security.pageTitle("vaults")
    parts: [
        {id: "vaults", text: i18nc("@title:tab", "My vaults")},
        {id: "apps", text: i18nc("@title:tab", "Applications")},
        {id: "wallet", text: i18nc("@title:tab", "Wallet and access")},
    ]

    EngineSource {
        id: source
        method: "vaults"
        active: page.visible
    }
    // The monitor only looks every few seconds: what has changed is not seen until then.
    Timer {
        id: later
        interval: 6000
        onTriggered: source.refresh()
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

    VaultsPart {
        anchors.fill: parent
        visible: page.part === "vaults"
        loaded: source.loaded
        state: page.state
        onTurned: part => page.show(part)
    }
    VaultAppsPart {
        anchors.fill: parent
        visible: page.part === "apps"
        loaded: source.loaded
        state: page.state
    }
    WalletPart {
        anchors.fill: parent
        visible: page.part === "wallet"
        loaded: source.loaded
        state: page.state
    }
}
