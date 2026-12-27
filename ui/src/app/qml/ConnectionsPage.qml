import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.merlon.security.core

/** What each application connects to. */
Page {
    id: page

    signal opened(string page)

    readonly property var report: connections.value ?? {}
    readonly property string words: search.text.trim().toLowerCase()
    /** What the user has unfolded, which stays that way when it is read again. */
    property list<string> unfolded
    /** What the user has folded of what the search unfolds. */
    property list<string> folded

    readonly property var apps: (report.apps ?? []).map(app => {
        const name = app.name || i18nc("@info", "Unknown program");
        const named = name.toLowerCase().includes(words);
        return {id: `${app.key.kind}:${app.key.id}`, name: name, app: app, named: named,
            domains: named ? app.domains : app.domains.filter(domain => domain.name.includes(words))};
    }).filter(entry => entry.named || entry.domains.length > 0)

    readonly property var others: {
        const found = (report.unmatched ?? []).filter(domain => domain.name.includes(words));
        return [
            {id: "blocked", title: i18nc("@title queries", "Blocked"), detail: i18nc("@info", "The filter did not give their address, so nobody could connect."), domains: found.filter(domain => domain.blocked)},
            {id: "unresolved", title: i18nc("@title queries", "Without an address"), detail: i18nc("@info", "Names that do not exist, or that have no address to connect to."), domains: found.filter(domain => !domain.blocked && domain.unresolved)},
            {id: "unmatched", title: i18nc("@title queries", "Without a known connection"), detail: i18nc("@info", "Queries from before the log, or connections too short to be seen."), domains: found.filter(domain => !domain.blocked && !domain.unresolved)},
        ].filter(group => group.domains.length > 0);
    }

    /** @param found whether it is unfolded because of the search */
    function isUnfolded(id: string, found: bool): bool {
        return found ? !folded.includes(id) : unfolded.includes(id);
    }
    function toggle(id: string, found: bool) {
        const list = found ? folded : unfolded;
        const at = list.indexOf(id);
        if (at >= 0) {
            list.splice(at, 1);
        } else {
            list.push(id);
        }
    }
    function clock(seconds: real): string {
        const time = new Date(seconds * 1000);
        return time.toDateString() === new Date().toDateString() ? time.toLocaleTimeString(Qt.locale(), Locale.ShortFormat)
            : time.toLocaleString(Qt.locale(), Locale.ShortFormat);
    }
    function describe(app: var): string {
        const kinds = {
            flatpak: i18nc("@info kind of program", "Flatpak"),
            desktop: i18nc("@info kind of program", "Application"),
            user_service: i18nc("@info kind of program", "Service of the user"),
            system_service: i18nc("@info kind of program", "Service of the system"),
            program: i18nc("@info kind of program", "From the terminal"),
        };
        const parts = [kinds[app.key.kind]];
        if (app.domains.length > 0) {
            parts.push(i18ncp("@info", "%1 domain", "%1 domains", app.domains.length));
            parts.push(i18nc("@info %1 is a time", "last query at %1", clock(Math.max(...app.domains.map(domain => domain.last)))));
        } else if (app.unnamed > 0) {
            parts.push(i18ncp("@info", "%1 address without a name", "%1 addresses without a name", app.unnamed));
        }
        return parts.join(" · ");
    }
    function route(app: var): var {
        if (app.route === "outside") {
            return ["warning", i18nc("@info status", "Outside the VPN")];
        } else if (app.domains.some(domain => domain.review)) {
            return ["warning", i18nc("@info status", "To review")];
        } else if (app.route === "vpn") {
            return ["", i18nc("@info status", "Through the VPN")];
        }
        return ["", app.route === "excluded" ? i18nc("@info status", "Left out of the VPN") : ""];
    }

    onWordsChanged: folded = []
    title: Security.pageTitle("connections")
    actions: QQC2.Button {
        text: i18nc("@action:button", "Refresh")
        onClicked: connections.refresh()
    }

    EngineSource {
        id: connections
        method: "connections"
        active: page.visible
    }

    component Note: SettingRow {
        id: note
        property string action
        property string where
        severity: "warning"

        QQC2.Button {
            text: note.action
            onClicked: page.opened(note.where)
        }
    }
    component Domains: Repeater {
        id: domains
        required property var entries
        property int limit: 100

        // A browser can have hundreds of them.
        model: Math.min(entries.length, limit) + (entries.length > limit ? 1 : 0)
        SettingRow {
            id: row
            required property int index
            readonly property var domain: index < domains.limit ? domains.entries[index] ?? null : null
            nested: true
            title: domain?.name ?? i18ncp("@info", "%1 more domain", "%1 more domains", domains.entries.length - domains.limit)
            detail: !domain ? "" : [
                i18ncp("@info", "%1 query", "%1 queries", domain.lookups),
                i18nc("@info %1 is a time", "last one at %1", page.clock(domain.last)),
                domain.review ? i18nc("@info", "The name seems to carry encoded data")
                    : domain.probable ? i18nc("@info", "Probable: it shares its address with another domain") : "",
            ].filter(Boolean).join(" · ")
            severity: domain?.review ? "warning" : ""
            status: domain?.review ? i18nc("@info status", "To review") : domain?.blocked ? i18nc("@info status", "Blocked") : ""

            QQC2.Button {
                visible: !row.domain
                text: i18nc("@action:button", "See more")
                onClicked: domains.limit += 200
            }
        }
    }

    Note {
        visible: connections.loaded && !page.report.watching
        title: i18nc("@title", "Only the connections that are open now are seen")
        detail: i18nc("@info", "The background monitor also writes down those that have closed, and it is stopped.")
        action: i18nc("@action:button", "See the monitor")
        where: "edr"
    }
    Note {
        visible: connections.loaded && (page.report.names_hidden || !page.report.has_queries)
        title: page.report.names_hidden ? i18nc("@title", "The names of the domains are hidden") : i18nc("@title", "There are no DNS queries in the log")
        detail: page.report.names_hidden ? i18nc("@info", "This is chosen in the settings of DNS, in the privacy of the log.")
            : i18nc("@info", "The names come from the log of the DNS filter. Without it, only the addresses are known.")
        action: i18nc("@action:button", "See DNS")
        where: "dns"
    }
    Kirigami.SearchField {
        id: search
        Layout.fillWidth: true
        Layout.maximumWidth: 420
        Layout.topMargin: 6
        placeholderText: i18nc("@info:placeholder", "Search for an application or a domain")
    }

    SectionTitle {
        text: i18nc("@title:group", "Applications")
        Layout.bottomMargin: 0
    }
    Label {
        Layout.fillWidth: true
        Layout.bottomMargin: 6
        text: !connections.loaded ? i18nc("@info", "Looking at the connections…")
            : page.apps.length === 0 && page.words ? i18nc("@info", "Nothing matches the search")
            : page.apps.length === 0 ? i18nc("@info", "No application has connected to the internet")
            : page.report.watching ? i18nc("@info %1 is a time", "Since %1. It is deleted when the computer is turned off.", page.clock(page.report.since))
            : i18nc("@info", "Those that are open now")
        small: true
        dim: true
        wrapMode: Text.Wrap
    }
    Repeater {
        model: page.apps.length // only how many, so that what changes in one does not make all of them again
        Expander {
            id: row
            required property int index
            readonly property var entry: page.apps[index] ?? {id: "", name: "", named: true, domains: [], app: {key: {}, domains: []}}
            readonly property var app: entry.app

            icon: app.icon || fallbackIcon
            fallbackIcon: ({flatpak: "application-x-executable", desktop: "application-x-executable", program: "utilities-terminal"})[app.key.kind] ?? "system-run"
            title: entry.name
            detail: page.describe(app)
            severity: page.route(app)[0]
            status: page.route(app)[1]
            controlled: true
            expanded: page.isUnfolded(entry.id, !entry.named)
            onClicked: page.toggle(entry.id, !entry.named)

            content: ColumnLayout {
                spacing: 0

                Note {
                    visible: Boolean(row.app.outside)
                    nested: true
                    title: i18nc("@title", "It has connected outside the VPN")
                    detail: i18nc("@info %1 is a time", "The last time, at %1. You have not left it out: look at its network settings, or leave it out if you want it that way.", page.clock(row.app.outside ?? 0))
                    action: i18nc("@action:button", "See the VPN")
                    where: "vpn"
                }
                Domains {
                    entries: row.expanded ? row.entry.domains : []
                }
                SettingRow {
                    nested: true
                    visible: row.app.unnamed > 0
                    title: i18ncp("@info", "%1 address without a name", "%1 addresses without a name", row.app.unnamed)
                    detail: i18nc("@info", "It connected without asking for a domain, as P2P programs do.")
                }
            }
        }
    }

    SectionTitle {
        visible: page.others.length > 0
        text: i18nc("@title:group", "Queries without an application")
    }
    Repeater {
        model: page.others.length
        Expander {
            id: group
            required property int index
            readonly property var entry: page.others[index] ?? {id: "", title: "", detail: "", domains: []}
            readonly property bool review: entry.domains.some(domain => domain.review)

            title: entry.title
            detail: entry.detail
            severity: review ? "warning" : ""
            status: review ? i18nc("@info status", "To review") : i18ncp("@info", "%1 domain", "%1 domains", entry.domains.length)
            controlled: true
            expanded: page.isUnfolded(entry.id, page.words.length > 0)
            onClicked: page.toggle(entry.id, page.words.length > 0)

            content: ColumnLayout {
                spacing: 0

                Domains {
                    entries: group.expanded ? group.entry.domains : []
                }
            }
        }
    }
}
