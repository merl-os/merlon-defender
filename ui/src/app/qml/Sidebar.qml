import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.merlon.security.core

QQC2.ScrollView {
    id: bar

    property string page
    /** Only the icons, for narrow windows. */
    property bool compact: false
    signal opened(string page)

    readonly property var pages: [
        {id: "home", file: "HomePage", glyph: "merlon-home"},
        {id: "activity", file: "ActivityPage", glyph: "preferences-desktop-notification"},
        {id: "edr", file: "ProtectionPage", glyph: "preferences-security"},
        {id: "vaults", file: "VaultsPage", glyph: "preferences-desktop-cryptography"},
        {id: "connections", file: "ConnectionsPage", glyph: "preferences-system-network-sharing"},
        {id: "dns", file: "DnsPage", glyph: "preferences-system-network-server-dns"},
        {id: "vpn", file: "VpnPage", glyph: "preferences-system-network-vpn"},
        {id: "opensnitch", file: "FirewallPage", glyph: "preferences-security-firewall"},
        {id: "system", file: "SystemPage", glyph: "merlon-computer"},
    ]

    implicitWidth: compact ? 64 : 292
    contentWidth: availableWidth
    QQC2.ScrollBar.horizontal.policy: QQC2.ScrollBar.AlwaysOff

    ColumnLayout {
        width: bar.availableWidth
        spacing: 4

        Repeater {
            model: bar.pages
            SidebarItem {
                required property var modelData
                readonly property var badge: Security.badges[modelData.id]

                Layout.fillWidth: true
                Layout.leftMargin: 10
                Layout.rightMargin: 10
                Layout.topMargin: modelData.id === "home" ? 14 : 0
                text: Security.pageTitle(modelData.id)
                glyph: modelData.glyph
                compact: bar.compact
                current: bar.page === modelData.id
                count: badge?.count ?? 0
                severity: badge?.severity ?? "none"
                onClicked: bar.opened(modelData.id)
            }
        }
    }
}
