import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.merlon.security.core

/** The VPN of the whole computer, and what goes out without it. */
Page {
    id: page

    signal opened(string page)

    readonly property var state: vpn.value ?? {}
    readonly property var flatpaks: state.flatpak_apps ?? []
    readonly property var launchers: state.desktop_apps ?? []
    readonly property var addresses: state.cidr_exceptions ?? []
    readonly property bool ready: vpn.loaded && !Security.acting

    function exclude(kind: string, id: string, on: bool, label: string) {
        Security.act("leave-out-of-vpn", {kind: kind, id: id, on: on, label: label});
    }
    function counted(apps: var): string {
        const out = apps.filter(app => app.bypassed).length;
        return out > 0 ? i18ncp("@info", "%1 application goes out without the VPN", "%1 applications go out without the VPN", out)
            : i18nc("@info", "All of them use the VPN");
    }
    /** Names of the units of systemd that run outside, each application only once. */
    function running(units: var): string {
        const names = Array.from(units).map(unit => /^app-flatpak-(.+)-[^-]+$/.exec(unit)?.[1] ?? unit);
        return [...new Set(names)].sort().join(", ");
    }

    title: Security.pageTitle("vpn")

    EngineSource {
        id: vpn
        method: "vpn"
        active: page.visible
    }

    HeroCard {
        readonly property bool up: Boolean(page.state.active) && Boolean(page.state.interface_up)

        busy: !vpn.loaded
        severity: !vpn.loaded || up ? "ok" : page.state.left_out ? "none" : "warning"
        title: !vpn.loaded ? i18nc("@info", "Looking at the VPN…")
            : up ? i18nc("@info", "The VPN is on")
            : page.state.active ? i18nc("@info", "The VPN is starting") : i18nc("@info", "The VPN is off")
        detail: !vpn.loaded ? ""
            : up ? i18nc("@info", "What you do on the internet goes through it, except for what you leave out below")
            : page.state.active ? i18nc("@info", "Its network interface, %1, is not there yet", page.state.interface)
            : i18nc("@info", "Your connections go out directly through your network")

        QQC2.Button {
            enabled: page.ready
            text: page.state.active ? i18nc("@action:button", "Disconnect") : i18nc("@action:button", "Connect")
            onClicked: Security.act("connect-vpn", {on: !page.state.active})
        }
    }
    Problems {
        page: "vpn"
    }
    SettingRow {
        id: boot
        title: i18nc("@option:check", "Connect when the computer starts")
        detail: i18nc("@info", "If you turn it on, it also connects now")

        SettingSwitch {
            enabled: page.ready
            on: page.state.enabled_at_boot ?? false
            label: boot.title
            onSwitched: on => Security.act("start-vpn-at-boot", {on: on})
        }
    }

    SectionTitle {
        text: i18nc("@title:group", "Outside the VPN")
    }
    Label {
        Layout.fillWidth: true
        Layout.bottomMargin: 6
        text: i18nc("@info", "What is left out connects directly, for example because it does not work with a VPN. The local network is always out. An application that is open has to be opened again.")
        wrapMode: Text.Wrap
        small: true
        dim: true
    }
    Expander {
        title: i18nc("@title", "Flatpak applications")
        detail: page.flatpaks.length > 0 || !vpn.loaded ? page.counted(page.flatpaks) : i18nc("@info", "There are none installed")

        content: ColumnLayout {
            spacing: 0

            Repeater {
                model: page.flatpaks.length
                SettingRow {
                    id: flatpak
                    required property int index
                    readonly property var app: page.flatpaks[index] ?? {}
                    nested: true
                    icon: app.app_id ?? ""
                    title: app.name ?? ""
                    detail: app.running_in_bypass ? i18nc("@info", "Open now outside the VPN") : ""

                    SettingSwitch {
                        enabled: page.ready
                        on: flatpak.app.bypassed ?? false
                        label: flatpak.title
                        onSwitched: on => page.exclude("flatpak", flatpak.app.app_id, on, "")
                    }
                }
            }
        }
    }
    Expander {
        title: i18nc("@title", "Other applications")
        detail: page.launchers.length > 0 ? page.counted(page.launchers) : i18nc("@info", "Add one by the name of its launcher")
        controls: QQC2.Button {
            enabled: page.ready
            text: i18nc("@action:button", "Add…")
            onClicked: launcher.open()
        }

        content: ColumnLayout {
            spacing: 0

            Repeater {
                model: page.launchers.length
                SettingRow {
                    id: native
                    required property int index
                    readonly property var app: page.launchers[index] ?? {}
                    nested: true
                    title: app.name ?? ""
                    detail: app.desktop_file ?? ""

                    SettingSwitch {
                        enabled: page.ready
                        on: native.app.bypassed ?? false
                        label: native.title
                        onSwitched: on => page.exclude("launcher", native.app.desktop_file, on, "")
                    }
                }
            }
        }
    }
    EntryList {
        title: i18nc("@title", "Addresses")
        detail: entries.length > 0 ? i18ncp("@info", "%1 address or network", "%1 addresses or networks", entries.length)
            : i18nc("@info", "For example, that of your bank or of a game server")
        editable: vpn.loaded
        entries: page.addresses.map(address => ({title: address.cidr, detail: address.label}))
        question: i18nc("@title:window", "Leave an address out of the VPN")
        explanation: i18nc("@info", "Write an IPv4 address, or a network such as 198.51.100.0/24.")
        placeholder: i18nc("@info:placeholder", "Address or network")
        secondPlaceholder: i18nc("@info:placeholder", "What it is (optional)")
        onAdded: (address, label) => page.exclude("address", address, true, label)
        onRemoved: address => page.exclude("address", address, false, "")
    }
    SettingRow {
        visible: (page.state.running_bypass_units?.length ?? 0) > 0
        title: i18nc("@title", "Open now outside the VPN")
        detail: page.running(page.state.running_bypass_units ?? [])
    }

    Later {
        id: launcher
        sourceComponent: AskText {
            title: i18nc("@title:window", "Leave an application out of the VPN")
            subtitle: i18nc("@info", "Write the name of its launcher, the file that the menu uses to open it.")
            placeholder: i18nc("@info:placeholder", "For example, org.kde.falkon.desktop")
            action: i18nc("@action:button", "Leave out")
            onGiven: file => page.exclude("launcher", file, true, "")
        }
    }
}
