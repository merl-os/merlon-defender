import QtCore
import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Dialogs
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.merlon.security.core

/** What is chosen the first time that somebody uses the computer. Each thing can be changed later in its page. */
Item {
    id: setup

    /** 0 is the DNS, 1 the VPN, 2 the firewall, 3 the sensors and 4 what is going to be done. */
    property int step: 0
    readonly property int steps: 5

    /** "filtered", "encrypted" or, to leave it as it is, nothing. */
    property string dns
    /** "warp", "file" or nothing. */
    property string vpn
    property bool accepted: false
    property string file
    /** "on", "off" or nothing. */
    property string firewall
    property bool audit: false
    property bool sensor: false
    property bool resuming: false

    /** What the engine said of each part, once it has ended. */
    property var results: null
    property bool working: false
    property string problem

    readonly property var now: choices.value ?? {}
    readonly property bool nothing: !dns && !vpn && !firewall && !audit && !sensor
    /** Whether the firewall will ask in the end. */
    readonly property bool asks: firewall === "on" || (!firewall && now.firewall === "on")
    /** What has not been chosen. The engine only takes it as a decision if it is not on already. */
    readonly property var leftOut: resuming ? [] : [dns ? "" : "dns", vpn ? "" : "vpn", asks ? "" : "firewall", audit ? "" : "audit"].filter(Boolean)
    readonly property bool fileRead: file.length > 0 && reading.value?.path === file && !reading.error
    readonly property bool ready: step !== 1 || !vpn || (vpn === "warp" ? accepted : fileRead)
    readonly property bool failed: (results ?? []).some(result => result.error)
    signal opened(string page)

    onStepChanged: scroll.contentItem.contentY = 0

    /** What is best for a computer that has nothing yet, without touching what it already has. */
    function recommend(found: var) {
        if (found.retry) {
            // First boot already collected the choices. Nothing is submitted until the user clicks.
            const retry = found.retry;
            resuming = true;
            dns = retry.dns ?? "";
            accepted = retry.warp_terms_accepted === true;
            vpn = accepted ? "warp" : "";
            firewall = retry.firewall === true ? "on" : retry.firewall === false ? "off" : "";
            audit = retry.audit;
            sensor = retry.sensor;
            step = steps - 1;
            return;
        }
        dns = found.dns === "system-dhcp" ? "filtered" : "";
        vpn = !found.vpn && found.warp ? "warp" : "";
        firewall = found.firewall && found.firewall !== "on" ? "on" : "";
        audit = !found.audit;
        sensor = !found.sensor;
    }
    function read(chosen: url) {
        if (String(chosen).startsWith("file:///")) {
            file = decodeURIComponent(String(chosen).replace(/^file:\/\//, ""));
            reading.refresh();
        }
    }
    function apply() {
        problem = "";
        working = true;
        Security.act("setup", {
            dns: dns || null,
            vpn: vpn || null,
            path: file,
            accepted_terms: accepted,
            firewall: firewall ? firewall === "on" : null,
            audit: audit,
            sensor: sensor,
        });
    }
    /** Only what failed is still chosen. */
    function again() {
        const failed = results.filter(result => result.error).map(result => result.part);
        dns = failed.includes("dns") ? dns : "";
        vpn = failed.includes("vpn") ? vpn : "";
        firewall = failed.includes("firewall") ? firewall : "";
        audit = failed.includes("audit");
        sensor = failed.includes("sensor");
        results = null;
    }
    /** Closing the assistant halfway decides nothing: what is missing is still recommended. */
    function leave(ended: bool) {
        Security.act("setup-seen", ended ? {left_out: leftOut} : {});
        opened("home");
    }

    Source {
        id: choices
        method: "setup-choices"
        active: true
        onChanged: setup.recommend(value) // "now" may not have it yet
    }
    Source {
        id: reading
        method: "read-vpn-file"
        parameters: ({path: setup.file})
    }
    Connections {
        target: Security
        function onMessage(text, failed) {
            if (failed) {
                setup.problem = text;
            }
        }
        function onActed(method, done, value) {
            if (method === "setup") {
                setup.working = false;
                setup.results = done ? value : null;
            }
        }
    }

    component Heading: ColumnLayout {
        property alias title: heading.text
        property alias detail: explanation.text

        Layout.fillWidth: true
        Layout.bottomMargin: 14
        spacing: 4

        Label {
            id: heading
            Layout.fillWidth: true
            font.pointSize: Kirigami.Theme.defaultFont.pointSize * 1.7
            strong: true
            wrapMode: Text.Wrap
            Accessible.role: Accessible.Heading
        }
        Label {
            id: explanation
            Layout.fillWidth: true
            dim: true
            wrapMode: Text.Wrap
        }
    }
    component Note: Label {
        Layout.fillWidth: true
        small: true
        dim: true
        wrapMode: Text.Wrap
    }

    ColumnLayout {
        anchors.fill: parent
        spacing: 0

        QQC2.ScrollView {
            id: scroll
            Layout.fillWidth: true
            Layout.fillHeight: true
            contentWidth: availableWidth
            QQC2.ScrollBar.horizontal.policy: QQC2.ScrollBar.AlwaysOff

            Item {
                width: scroll.availableWidth
                implicitHeight: column.implicitHeight + 64

                ColumnLayout {
                    id: column
                    anchors.horizontalCenter: parent.horizontalCenter
                    y: 32
                    width: Math.min(720, parent.width - 48)
                    spacing: 6

                    RowLayout {
                        Layout.fillWidth: true
                        Layout.bottomMargin: 18
                        spacing: 12

                        Kirigami.Icon {
                            implicitWidth: 32
                            implicitHeight: 32
                            source: Qt.resolvedUrl("merlon-security.svg")
                        }
                        Label {
                            Layout.fillWidth: true
                            text: i18nc("@title", "Protect this computer")
                            strong: true
                        }
                        Label {
                            visible: !setup.resuming && !setup.results && !setup.working && choices.loaded
                            text: i18nc("@info", "Step %1 of %2", setup.step + 1, setup.steps)
                            small: true
                            dim: true
                        }
                    }
                    SettingRow {
                        visible: Boolean(setup.now.read_only)
                        Layout.bottomMargin: 10
                        title: i18nc("@title", "Nothing can be changed yet")
                        detail: setup.now.read_only ?? ""
                        severity: "warning"
                        status: i18nc("@info status", "To review")
                    }
                    QQC2.BusyIndicator {
                        Layout.alignment: Qt.AlignHCenter
                        visible: !choices.loaded
                        running: visible
                    }

                    ColumnLayout {
                        Layout.fillWidth: true
                        visible: choices.loaded && setup.step === 0
                        spacing: 6

                        Heading {
                            title: i18nc("@title", "Which DNS do you want to use?")
                            detail: i18nc("@info", "The DNS turns the name of each website into its address. Without encryption, your internet provider gets too much information about you: it sees which websites you visit and can build a profile of you with them.")
                        }
                        ChoiceCard {
                            title: i18nc("@option:radio", "Encrypted and with a filter")
                            detail: i18nc("@info", "This computer blocks advertisements, trackers and dangerous sites before they load, in all the applications. It downloads about 40 MB.")
                            recommended: true
                            chosen: setup.dns === "filtered"
                            onPicked: setup.dns = "filtered"
                        }
                        ChoiceCard {
                            title: i18nc("@option:radio", "Only encrypted")
                            detail: i18nc("@info", "The names are looked up in Quad9, which refuses the dangerous sites. Advertisements are not blocked, and nothing is downloaded.")
                            chosen: setup.dns === "encrypted"
                            onPicked: setup.dns = "encrypted"
                        }
                        ChoiceCard {
                            title: i18nc("@option:radio", "Leave it as it is")
                            detail: ({
                                blocky: i18nc("@info", "The filter of this computer is already in use."),
                                "direct-dot": i18nc("@info", "The DNS is already encrypted, without a filter."),
                            })[setup.now.dns] ?? i18nc("@info", "That of your network, without encryption.")
                            chosen: !setup.dns
                            onPicked: setup.dns = ""
                        }
                    }

                    ColumnLayout {
                        Layout.fillWidth: true
                        visible: choices.loaded && setup.step === 1
                        spacing: 6

                        Heading {
                            title: i18nc("@title", "Do you want to use a VPN?")
                            detail: i18nc("@info", "It encrypts everything that leaves your computer, so that your network and your provider do not see it. Whoever gives you the VPN takes their place: choose one that you trust.")
                        }
                        ChoiceCard {
                            title: i18nc("@option:radio", "Cloudflare WARP")
                            detail: setup.now.warp ? i18nc("@info", "Free and without giving your data, with WireGuard. It does not let you choose the country.")
                                : i18nc("@info", "It is not available: the program that registers this computer in it, wgcf, is not installed.")
                            enabled: setup.now.warp ?? false
                            recommended: enabled
                            chosen: setup.vpn === "warp"
                            onPicked: setup.vpn = "warp"

                            RowLayout {
                                Layout.fillWidth: true
                                spacing: 8

                                QQC2.CheckBox {
                                    Layout.fillWidth: true
                                    checked: setup.accepted
                                    text: i18nc("@option:check", "I accept the terms of Cloudflare")
                                    onToggled: setup.accepted = checked
                                }
                                QQC2.Button {
                                    text: i18nc("@action:button", "Read them")
                                    Accessible.description: setup.now.warp_terms ?? ""
                                    onClicked: Qt.openUrlExternally(setup.now.warp_terms)
                                }
                            }
                            Note {
                                text: i18nc("@info", "The computer is registered with wgcf, an independent program that Cloudflare does not support.")
                            }
                        }
                        ChoiceCard {
                            title: i18nc("@option:radio", "The one that I already have")
                            detail: i18nc("@info", "With the WireGuard file (.conf) that your provider or your own server gives you.")
                            chosen: setup.vpn === "file"
                            onPicked: setup.vpn = "file"

                            RowLayout {
                                Layout.fillWidth: true
                                spacing: 10

                                QQC2.Button {
                                    text: i18nc("@action:button", "Choose the file…")
                                    onClicked: chooser.open()
                                }
                                Label {
                                    Layout.fillWidth: true
                                    text: setup.file.split("/").pop()
                                    elide: Text.ElideMiddle
                                }
                            }
                            RowLayout {
                                Layout.fillWidth: true
                                visible: setup.fileRead
                                spacing: 6

                                StatusBadge {
                                    severity: "ok"
                                }
                                Note {
                                    text: i18nc("@info %1 is the address of a server", "Server: %1", reading.value?.server ?? "")
                                }
                            }
                            Note {
                                visible: setup.file.length > 0 && reading.error.length > 0
                                color: Kirigami.Theme.negativeTextColor
                                opacity: 1
                                text: reading.error
                            }
                            Note {
                                visible: setup.fileRead && !reading.value.covers_ipv6
                                text: i18nc("@info", "This file leaves IPv6 out: if your network has it, part of your connections will go outside the VPN.")
                            }
                            Note {
                                visible: setup.fileRead && reading.value.had_commands
                                text: i18nc("@info", "The file has commands, such as those of a kill switch. They are not used, because they would run as administrator.")
                            }
                        }
                        ChoiceCard {
                            title: setup.now.vpn ? i18nc("@option:radio", "Leave it as it is") : i18nc("@option:radio", "Without a VPN")
                            detail: setup.now.vpn ? i18nc("@info", "The VPN is already on.") : i18nc("@info", "Your connections go out directly through your network.")
                            chosen: !setup.vpn
                            onPicked: setup.vpn = ""
                        }
                    }

                    ColumnLayout {
                        Layout.fillWidth: true
                        visible: choices.loaded && setup.step === 2
                        spacing: 6

                        Heading {
                            title: i18nc("@title", "Do you want to decide which programs connect?")
                            detail: i18nc("@info", "The firewall sees each program that connects to the internet, also those that do it without telling you.")
                        }
                        ChoiceCard {
                            title: i18nc("@option:radio", "Ask me about each program")
                            detail: setup.now.firewall ? i18nc("@info", "The first time that one connects, a small window asks you whether to allow it. Without an answer, it is blocked. The first days it asks more, and never about the services of the system.")
                                : i18nc("@info", "It is not available: OpenSnitch, the program that does it, is not installed.")
                            enabled: Boolean(setup.now.firewall)
                            recommended: enabled
                            chosen: setup.asks
                            onPicked: setup.firewall = setup.now.firewall === "on" ? "" : "on"
                        }
                        ChoiceCard {
                            title: i18nc("@option:radio", "Without this firewall")
                            detail: i18nc("@info", "Any program can connect to anything. The firewall for what comes from outside is another one, and stays as it is.")
                            chosen: !setup.asks
                            onPicked: setup.firewall = ["on", "open"].includes(setup.now.firewall) ? "off" : ""
                        }
                    }

                    ColumnLayout {
                        Layout.fillWidth: true
                        visible: choices.loaded && setup.step === 3
                        spacing: 6

                        Heading {
                            title: i18nc("@title", "What do you want to watch?")
                            detail: i18nc("@info", "Both only watch: they do not block or close anything. What they see does not leave this computer.")
                        }
                        SettingRow {
                            id: sensorRow
                            title: i18nc("@option:check", "Suspicious accesses, with Tetragon")
                            detail: i18nc("@info", "Warns you when a program reads your keys or the data of your browser and it should not. It downloads about 100 MB.")
                            severity: "ok"
                            status: setup.now.sensor ? i18nc("@info status", "Already on") : ""

                            SettingSwitch {
                                visible: !setup.now.sensor
                                on: setup.sensor
                                label: sensorRow.title
                                onSwitched: on => setup.sensor = on
                            }
                        }
                        SettingRow {
                            id: auditRow
                            title: i18nc("@option:check", "Log of the system, with auditd")
                            detail: i18nc("@info", "Writes down who touches your keys and what opens with your session. It does not warn: an administrator looks at it after a problem.")
                            severity: "ok"
                            status: setup.now.audit ? i18nc("@info status", "Already on") : ""

                            SettingSwitch {
                                visible: !setup.now.audit
                                on: setup.audit
                                label: auditRow.title
                                onSwitched: on => setup.audit = on
                            }
                        }
                    }

                    ColumnLayout {
                        Layout.fillWidth: true
                        visible: choices.loaded && setup.step === 4 && !setup.results
                        spacing: 6

                        Heading {
                            title: setup.working ? i18nc("@title", "Setting up the protections…")
                                : setup.resuming ? i18nc("@title", "Finish setting up protection")
                                : setup.nothing ? i18nc("@title", "Nothing is going to change") : i18nc("@title", "This is what you have chosen")
                            detail: setup.working ? i18nc("@info", "Write the password in the window that has opened. After that it can take a few minutes, because some parts have to be downloaded, and the internet may be cut for a moment.")
                                : setup.resuming ? i18nc("@info", "These choices could not be applied during installation. Check your connection and try again. Your other settings will stay as they are.")
                                : setup.nothing ? i18nc("@info", "Everything is left as it is. You can choose something at any time in Security.")
                                : i18nc("@info", "The password of an administrator is asked for only once. You can change each thing later in Security.")
                        }
                        SettingRow {
                            visible: setup.problem.length > 0 && !setup.working
                            title: i18nc("@title", "Nothing has been changed")
                            detail: setup.problem
                            severity: "critical"
                            status: i18nc("@info status", "It failed")
                        }
                        SettingRow {
                            visible: !setup.resuming || Boolean(setup.dns)
                            icon: "preferences-system-network-server-dns"
                            title: Security.pageTitle("dns")
                            detail: ({
                                filtered: i18nc("@option:radio", "Encrypted and with a filter"),
                                encrypted: i18nc("@option:radio", "Only encrypted"),
                            })[setup.dns] ?? i18nc("@option:radio", "Leave it as it is")
                        }
                        SettingRow {
                            visible: !setup.resuming || Boolean(setup.vpn)
                            icon: "preferences-system-network-vpn"
                            title: Security.pageTitle("vpn")
                            detail: ({
                                warp: i18nc("@option:radio", "Cloudflare WARP"),
                                file: reading.value?.server ?? "",
                            })[setup.vpn] ?? (setup.now.vpn ? i18nc("@option:radio", "Leave it as it is") : i18nc("@option:radio", "Without a VPN"))
                        }
                        SettingRow {
                            visible: !setup.resuming || Boolean(setup.firewall)
                            icon: "preferences-security-firewall"
                            title: Security.pageTitle("opensnitch")
                            detail: setup.asks ? i18nc("@option:radio", "Ask me about each program") : i18nc("@option:radio", "Without this firewall")
                        }
                        SettingRow {
                            visible: !setup.resuming || setup.sensor || setup.audit
                            icon: "preferences-security"
                            title: Security.pageTitle("edr")
                            detail: [setup.sensor || (!setup.resuming && setup.now.sensor) ? "Tetragon" : "", setup.audit || (!setup.resuming && setup.now.audit) ? "auditd" : ""].filter(Boolean).join(", ")
                                || i18nc("@info", "Without Tetragon or auditd")
                        }
                        QQC2.ProgressBar {
                            Layout.fillWidth: true
                            Layout.topMargin: 12
                            visible: setup.working
                            indeterminate: true
                        }
                    }

                    ColumnLayout {
                        Layout.fillWidth: true
                        visible: Boolean(setup.results)
                        spacing: 6

                        HeroCard {
                            severity: setup.failed ? "warning" : "ok"
                            title: setup.failed ? i18nc("@info", "Some protections could not be turned on") : i18nc("@info", "What you have chosen is ready")
                            detail: setup.failed ? i18nc("@info", "Those that failed are as before. The others are already working.") : i18nc("@info", "You can change each of them in Security, in its page.")
                        }
                        Repeater {
                            model: setup.results ?? []
                            SettingRow {
                                required property var modelData
                                readonly property bool turnedOff: modelData.part === "firewall" && setup.firewall === "off"
                                title: ({dns: Security.pageTitle("dns"), vpn: Security.pageTitle("vpn"), firewall: Security.pageTitle("opensnitch"), audit: "auditd", sensor: "Tetragon"})[modelData.part]
                                detail: modelData.error ?? ({
                                    audit: i18nc("@info", "The programs that are already open are watched after you sign in again."),
                                    firewall: turnedOff ? "" : i18nc("@info", "From now on it asks about each new program."),
                                })[modelData.part] ?? ""
                                severity: modelData.error ? "critical" : "ok"
                                status: modelData.error ? i18nc("@info status", "It failed") : turnedOff ? i18nc("@info status of a protection", "Off") : i18nc("@info status of a protection", "On")
                            }
                        }
                    }
                }
            }
        }

        Kirigami.Separator {
            Layout.fillWidth: true
        }
        RowLayout {
            Layout.fillWidth: true
            Layout.margins: 14
            spacing: 8

            QQC2.Button {
                visible: !setup.results
                enabled: !setup.working
                flat: true
                text: i18nc("@action:button", "Not now")
                onClicked: setup.leave(false)
            }
            Item {
                Layout.fillWidth: true
            }
            QQC2.Button {
                visible: !setup.resuming && !setup.results && setup.step > 0
                enabled: !setup.working
                text: i18nc("@action:button", "Back")
                onClicked: --setup.step
            }
            QQC2.Button {
                visible: setup.failed
                text: i18nc("@action:button", "Try again")
                onClicked: {
                    setup.again();
                    if (setup.resuming) {
                        setup.apply();
                    }
                }
            }
            QQC2.Button {
                id: next
                readonly property bool last: setup.step === setup.steps - 1
                readonly property bool ending: Boolean(setup.results) || (last && setup.nothing)

                enabled: ending || (choices.loaded && setup.ready && !setup.working && !(last && setup.now.read_only))
                highlighted: true
                text: ending ? i18nc("@action:button", "Finish") : setup.resuming ? i18nc("@action:button", "Try again") : last ? i18nc("@action:button", "Turn on") : i18nc("@action:button", "Next")
                onClicked: {
                    if (ending) {
                        setup.leave(true);
                    } else if (last) {
                        setup.apply();
                    } else {
                        ++setup.step;
                    }
                }
            }
        }
    }

    Later {
        id: chooser
        sourceComponent: FileDialog {
            title: i18nc("@title:window", "Choose the file of your VPN")
            currentFolder: StandardPaths.writableLocation(StandardPaths.DownloadLocation)
            nameFilters: [i18nc("@item:inlistbox kind of file", "WireGuard files (%1)", "*.conf"), i18nc("@item:inlistbox kind of file", "All files (%1)", "*")]
            onAccepted: setup.read(selectedFile)
        }
    }
}
