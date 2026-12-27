import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.merlon.security.core

/** The server that answers: one or two that are known, or another one. */
Expander {
    id: root

    required property bool ready
    required property var servers
    required property var resolution
    /** @param upstream as the engine keeps it */
    signal changed(var upstream)

    readonly property var upstream: resolution.upstream ?? {}
    /** Chosen in the list, but without data yet. */
    property bool writing: false
    readonly property bool custom: writing || upstream.kind === "custom"

    function find(value: var): var {
        return servers.find(server => server.value === value) ?? {};
    }
    function put(primary: string, secondary: var) {
        writing = false;
        if (upstream.kind !== "curated" || primary !== upstream.primary || secondary !== upstream.secondary) {
            changed({kind: "curated", primary: primary, secondary: secondary === primary ? null : secondary});
        }
    }

    title: i18nc("@title", "Server")
    detail: custom ? i18nc("@info", "Your own") : [upstream.primary, upstream.secondary].filter(Boolean).map(value => find(value).text).join(", ")
    onUpstreamChanged: writing = false

    content: ColumnLayout {
        spacing: 0

        SettingRow {
            id: first
            nested: true
            title: i18nc("@label:listbox", "Main server")
            detail: root.custom ? "" : root.find(root.upstream.primary).detail ?? ""

            SettingCombo {
                enabled: root.ready
                value: root.custom ? "custom" : root.upstream.primary
                label: first.title
                choices: [...root.servers, {value: "custom", text: i18nc("@item:inlistbox", "Another one…")}]
                onChosen: value => {
                    if (value === "custom") {
                        root.writing = true;
                    } else {
                        root.put(value, root.upstream.secondary ?? null);
                    }
                }
            }
        }
        SettingRow {
            id: second
            nested: true
            visible: !root.custom
            title: i18nc("@label:listbox", "Second server")
            detail: root.upstream.secondary ? root.find(root.upstream.secondary).detail ?? "" : i18nc("@info", "Used when the main one fails or is slow")

            SettingCombo {
                enabled: root.ready
                value: root.upstream.secondary ?? null
                label: second.title
                choices: [{value: null, text: i18nc("@item:inlistbox a server", "None")}, ...root.servers.filter(server => server.value !== root.upstream.primary)]
                onChosen: value => root.put(root.upstream.primary, value)
            }
        }
        GridLayout {
            id: form

            function fill() {
                url.text = root.upstream.doh_url ?? "";
                host.text = root.upstream.dot_hostname ?? "";
                addresses.text = (root.upstream.ipv4_addrs ?? []).join(", ");
            }

            Layout.leftMargin: 18
            Layout.rightMargin: 16
            Layout.topMargin: 4
            Layout.bottomMargin: 8
            visible: root.custom
            columns: 2
            columnSpacing: 14
            rowSpacing: 8
            Component.onCompleted: fill()

            Connections {
                target: root
                function onUpstreamChanged() {
                    form.fill();
                }
            }
            Label {
                text: i18nc("@label:textbox", "Web address (DoH)")
            }
            QQC2.TextField {
                id: url
                Layout.fillWidth: true
                placeholderText: "https://dns.example.com/dns-query"
            }
            Label {
                text: i18nc("@label:textbox", "Name of the server (DoT)")
            }
            QQC2.TextField {
                id: host
                Layout.fillWidth: true
                placeholderText: "dns.example.com"
            }
            Label {
                text: i18nc("@label:textbox", "Its IPv4 addresses, one or two")
            }
            QQC2.TextField {
                id: addresses
                Layout.fillWidth: true
                placeholderText: "9.9.9.9, 149.112.112.112"
            }
            QQC2.Button {
                Layout.columnSpan: 2
                Layout.alignment: Qt.AlignRight
                enabled: root.ready && (url.text + host.text).trim().length > 0
                text: i18nc("@action:button", "Apply")
                onClicked: root.changed({
                    kind: "custom",
                    doh_url: url.text.trim() || null,
                    dot_hostname: host.text.trim() || null,
                    ipv4_addrs: addresses.text.split(/[\s,]+/).filter(Boolean),
                })
            }
        }
    }
}
