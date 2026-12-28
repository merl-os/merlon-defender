import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.merlon.security.core

/** How the names of the internet are looked up, and which ones are blocked. */
Page {
    id: page

    signal opened(string page)

    readonly property var state: dns.value ?? {}
    readonly property var resolution: state.settings?.resolution ?? {}
    readonly property var filter: state.settings?.filtering ?? {}
    readonly property string mode: resolution.mode ?? "blocky"
    readonly property bool blocky: mode === "blocky"
    readonly property bool paused: Boolean(state.blocky_service_active) && Boolean(state.has_lists) && state.blocky_blocking_enabled === false
    readonly property bool ready: dns.loaded && !state.read_only && !Security.acting

    readonly property var servers: choices.value?.servers ?? []
    readonly property var providers: choices.value?.providers ?? []
    readonly property var provider: providers.find(provider => provider.value === state.provider) ?? {}
    readonly property var levels: provider.levels ?? []

    /** What it says at the top: severity, title and detail. */
    readonly property var summary: {
        if (!dns.loaded) {
            return ["ok", i18nc("@info", "Looking at the DNS…"), ""];
        } else if (mode === "system-dhcp") {
            return [state.left_out ? "none" : "warning", i18nc("@info", "The DNS is that of your network"), i18nc("@info", "The router or the provider can see every name that you look up, and nothing is filtered")];
        } else if (mode === "direct-dot") {
            return state.resolved_active ? ["ok", i18nc("@info", "The DNS is encrypted"), i18nc("@info %1 is a DNS server", "%1 · Nothing is filtered", state.server)]
                : ["critical", i18nc("@info", "The DNS is stopped"), i18nc("@info", "The service that looks up the names (systemd-resolved) is not running")];
        } else if (!state.blocky_service_active) {
            return ["critical", i18nc("@info", "The DNS filter is stopped"), i18nc("@info", "It is chosen in the settings, but its service (blocky) is not running")];
        } else if (!state.has_lists) {
            return ["ok", i18nc("@info", "The DNS is encrypted"), i18nc("@info %1 is a DNS server", "%1 · Nothing is filtered", state.server)];
        } else if (paused) {
            const seconds = state.blocky_runtime?.auto_enable_in_secs;
            return ["warning", i18nc("@info", "The filter is paused"), seconds ? i18ncp("@info", "It goes on in %1 minute. The DNS is still encrypted", "It goes on in %1 minutes. The DNS is still encrypted", Math.ceil(seconds / 60))
                : i18nc("@info", "The DNS is still encrypted")];
        } else if (state.blocky_blocking_enabled !== true) {
            return ["warning", i18nc("@info", "The filter does not answer"), i18nc("@info", "Its service is running, but it does not say whether it is filtering")];
        }
        return ["ok", i18nc("@info", "The DNS is encrypted and filtered"), `${state.server} · ${state.lists}`];
    }
    readonly property var leaks: {
        const runtime = state.resolved_runtime ?? {};
        if (!dns.loaded) {
            return ["", "", ""];
        } else if (mode === "system-dhcp") {
            return [state.left_out ? "none" : "warning", i18nc("@info status", "Not encrypted"), i18nc("@info", "The names are looked up in the server that the router gives.")];
        } else if (runtime.leaked_links?.length > 0) {
            return ["critical", i18nc("@info status", "It leaks"), i18nc("@info %1 is a list of network interfaces", "Some networks still use their own server: %1", runtime.leaked_links.join(", "))];
        } else if (!runtime.nm_leak_protection) {
            return ["warning", i18nc("@info status", "To review"), i18nc("@info", "NetworkManager can still use the server of each network.")];
        } else if (!runtime.query_ok) {
            return ["none", i18nc("@info status", "Not verified"), i18nc("@info", "The networks are set not to use their own server, but it could not be checked.")];
        }
        return ["ok", i18nc("@info status", "Protected"), i18nc("@info", "No network uses its own server.")];
    }

    function set(name: string, value: var) {
        Security.act("set-dns", {[name]: value});
    }
    function setFilter(name: string, value: var) {
        Security.act("set-dns-filter", {[name]: value});
    }
    function change(list: string, entry: string, on: bool) {
        Security.act("change-dns-list", {list: list, entry: entry, on: on});
    }
    function detailOf(list: var, value: var): string {
        return list.find(choice => choice.value === value)?.detail ?? "";
    }

    title: Security.pageTitle("dns")

    EngineSource {
        id: dns
        method: "dns"
        active: page.visible
    }
    Source {
        id: choices
        method: "dns-choices"
        active: true
    }

    HeroCard {
        busy: !dns.loaded
        severity: page.summary[0]
        title: page.summary[1]
        detail: page.summary[2]

        QQC2.Button {
            visible: page.blocky && Boolean(page.state.blocky_service_active) && Boolean(page.state.has_lists)
            enabled: dns.loaded && !Security.acting
            text: page.paused ? i18nc("@action:button", "Resume") : i18nc("@action:button", "Pause for 5 minutes")
            onClicked: Security.run(page.paused ? "blocky-resume" : "blocky-pause-5m")
        }
    }
    Problems {
        page: "dns"
    }
    SettingRow {
        visible: Boolean(page.state.read_only)
        title: i18nc("@title", "Here you can only look")
        detail: page.state.read_only ?? ""
        severity: "warning"
        status: i18nc("@info status", "To review")
    }

    SectionTitle {
        text: i18nc("@title:group", "Looking up names")
    }
    SettingRow {
        id: modeRow
        title: i18nc("@label:listbox", "Who looks them up")
        detail: ({
            blocky: i18nc("@info", "The filter of this computer (Blocky) encrypts them, remembers them and can block the ones that you want"),
            "direct-dot": i18nc("@info", "The system encrypts them and sends them to the server that you choose. Nothing is blocked"),
            "system-dhcp": i18nc("@info", "The server of your network, without encryption. Useful for the sign-in pages of hotels and airports"),
        })[page.mode] ?? ""

        SettingCombo {
            enabled: page.ready
            value: page.mode
            label: modeRow.title
            choices: [
                {value: "blocky", text: i18nc("@item:inlistbox", "The filter of this computer")},
                {value: "direct-dot", text: i18nc("@item:inlistbox", "The system, encrypted")},
                {value: "system-dhcp", text: i18nc("@item:inlistbox", "Your network")},
            ]
            onChosen: value => page.set("mode", value)
        }
    }
    DnsServer {
        visible: page.mode !== "system-dhcp"
        ready: page.ready
        servers: page.servers
        resolution: page.resolution
        onChanged: upstream => page.set("upstream", upstream)
    }
    SettingRow {
        id: protocolRow
        visible: page.blocky
        title: i18nc("@label:listbox", "Encryption")
        detail: i18nc("@info", "Some networks only let the web one through")

        SettingCombo {
            enabled: page.ready
            value: page.resolution.protocol
            label: protocolRow.title
            choices: [
                {value: "doh-and-dot", text: i18nc("@item:inlistbox", "The fastest of both")},
                {value: "doh-only", text: i18nc("@item:inlistbox", "Only web (DoH, port 443)")},
                {value: "dot-only", text: i18nc("@item:inlistbox", "Only TLS (DoT, port 853)")},
            ]
            onChosen: value => page.set("protocol", value)
        }
    }
    SettingRow {
        title: i18nc("@title", "Leaks")
        detail: page.leaks[2]
        severity: page.leaks[0]
        status: page.leaks[1]
    }

    SectionTitle {
        text: i18nc("@title:group", "Filter")
    }
    SettingRow {
        visible: dns.loaded && !page.blocky
        title: i18nc("@title", "The filter of this computer is not in use")
        detail: i18nc("@info", "You can leave it ready here. It starts to block when it is the one that looks up the names.")

        QQC2.Button {
            enabled: page.ready
            text: i18nc("@action:button", "Use it")
            onClicked: page.set("mode", "blocky")
        }
    }
    SettingRow {
        id: enabledRow
        title: i18nc("@option:check", "Block domains")
        detail: page.filter.enabled && !page.state.has_lists ? i18nc("@info", "Nothing is blocked yet: choose a list or add your own")
            : i18nc("@info", "Advertisements, trackers and dangerous sites. Your lists are kept if you turn it off")

        SettingSwitch {
            enabled: page.ready
            on: page.filter.enabled ?? false
            label: enabledRow.title
            onSwitched: on => page.setFilter("enabled", on)
        }
    }
    SettingRow {
        id: listRow
        enabled: page.filter.enabled ?? false
        title: i18nc("@label:listbox", "List")
        detail: page.provider.detail ?? ""

        SettingCombo {
            enabled: page.ready
            value: page.state.provider
            label: listRow.title
            choices: page.providers
            onChosen: value => page.setFilter("curated", page.providers.find(provider => provider.value === value).standard ?? null)
        }
    }
    SettingRow {
        id: levelRow
        enabled: page.filter.enabled ?? false
        visible: page.levels.length > 1
        title: i18nc("@label:listbox", "How much it blocks")
        detail: page.detailOf(page.levels, page.filter.curated)

        SettingCombo {
            enabled: page.ready
            value: page.filter.curated
            label: levelRow.title
            choices: page.levels
            onChosen: value => page.setFilter("curated", value)
        }
    }
    SettingRow {
        id: threatsRow
        enabled: page.filter.enabled ?? false
        title: i18nc("@option:check", "Malware and fraud")
        detail: i18nc("@info", "Another list, against dangerous sites (HaGeZi TIF). It works with any of the others, or alone")

        SettingSwitch {
            enabled: page.ready
            on: page.filter.threat_intel ?? false
            label: threatsRow.title
            onSwitched: on => page.setFilter("threat_intel", on)
        }
    }
    EntryList {
        title: i18nc("@title", "Allowed domains")
        detail: entries.length > 0 ? i18ncp("@info", "%1 domain", "%1 domains", entries.length) : i18nc("@info", "Never blocked, even if they are in a list")
        editable: page.ready
        entries: page.filter.allowlist ?? []
        question: i18nc("@title:window", "Allow a domain")
        explanation: i18nc("@info", "It will never be blocked, nor what is inside it.")
        placeholder: i18nc("@info:placeholder", "For example, example.com")
        onAdded: text => page.change("allowlist", text, true)
        onRemoved: text => page.change("allowlist", text, false)
    }
    EntryList {
        title: i18nc("@title", "Blocked domains")
        detail: entries.length > 0 ? i18ncp("@info", "%1 domain", "%1 domains", entries.length) : i18nc("@info", "Those that you want to block, besides those of the lists")
        editable: page.ready
        entries: page.filter.manual_denylist ?? []
        question: i18nc("@title:window", "Block a domain")
        explanation: i18nc("@info", "It will be blocked, and what is inside it too.")
        placeholder: i18nc("@info:placeholder", "For example, example.com")
        onAdded: text => page.change("manual_denylist", text, true)
        onRemoved: text => page.change("manual_denylist", text, false)
    }
    EntryList {
        title: i18nc("@title", "Your own lists")
        detail: entries.length > 0 ? i18ncp("@info", "%1 list", "%1 lists", entries.length) : i18nc("@info", "Up to ten, from the web")
        editable: page.ready
        entries: page.filter.custom_lists ?? []
        question: i18nc("@title:window", "Add a list")
        explanation: i18nc("@info", "Write the address of a public list of domains, hosts or Adblock. It has to start with https.")
        placeholder: "https://example.com/domains.txt"
        onAdded: text => page.change("custom_lists", text, true)
        onRemoved: text => page.change("custom_lists", text, false)
    }
    SettingRow {
        visible: Boolean(page.state.blocky_service_active) && Boolean(page.state.has_lists)
        title: i18nc("@title", "Update the lists")
        detail: i18nc("@info", "The filter already does it on its own from time to time")

        QQC2.Button {
            enabled: !Security.acting
            text: i18nc("@action:button", "Update now")
            onClicked: Security.run("blocky-refresh")
        }
    }

    SectionTitle {
        text: i18nc("@title:group", "Last blocked")
    }
    SettingRow {
        visible: dns.loaded && blocked.count === 0
        detail: !page.state.blocky_service_active ? i18nc("@info", "The filter is not running.")
            : page.resolution.log_privacy ? i18nc("@info", "They are not seen because the names are hidden in the log.")
            : !page.state.has_lists ? i18nc("@info", "The filter is off.") : i18nc("@info", "Nothing has been blocked lately.")
    }
    Repeater {
        id: blocked
        model: page.state.blocky_service_active && !page.resolution.log_privacy && page.state.has_lists ? page.state.recent_blocked : []
        SettingRow {
            id: domain
            required property var modelData
            readonly property bool allowed: (page.filter.allowlist ?? []).includes(modelData.domain.toLowerCase())
            title: modelData.domain
            detail: `${modelData.timestamp} · ${({
                curated: page.provider.text,
                strict: page.provider.text,
                security: i18nc("@option:check", "Malware and fraud"),
                custom: i18nc("@title", "Your own lists"),
                manual: i18nc("@title", "Blocked domains"),
            })[modelData.group] ?? modelData.group ?? modelData.reason}`
            severity: "none"
            status: allowed ? i18nc("@info status", "Allowed now") : ""

            QQC2.Button {
                visible: !domain.allowed
                enabled: page.ready
                text: i18nc("@action:button", "Allow")
                Accessible.description: domain.title
                onClicked: Security.act("allow-domain", {name: domain.modelData.domain})
            }
        }
    }

    SectionTitle {
        visible: page.blocky
        text: i18nc("@title:group", "Log")
    }
    SettingRow {
        id: hiddenRow
        visible: page.blocky
        title: i18nc("@option:check", "Hide the names in the log")
        detail: i18nc("@info", "Then neither the last blocked ones nor the domains of each application are seen here")

        SettingSwitch {
            enabled: page.ready
            on: page.resolution.log_privacy ?? false
            label: hiddenRow.title
            onSwitched: on => page.set("log_privacy", on)
        }
    }
    SettingRow {
        id: errorsRow
        visible: page.blocky
        title: i18nc("@option:check", "Explain the errors")
        detail: i18nc("@info", "Tells the programs why a name could not be looked up (RFC 8914)")

        SettingSwitch {
            enabled: page.ready
            on: page.resolution.ede_enabled ?? false
            label: errorsRow.title
            onSwitched: on => page.set("ede_enabled", on)
        }
    }
}
