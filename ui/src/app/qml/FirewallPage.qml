import QtQuick
import QtQuick.Controls as QQC2
import org.merlon.security.core

/** The firewall that asks about each application that connects (OpenSnitch). */
PartedPage {
    id: page

    signal opened(string page)

    /** @param rule what the dialog starts with, and @param file the one that it replaces, if any */
    function write(rule: var, file: string) {
        writing.rule = rule;
        writing.file = file;
        writing.open();
    }

    title: Security.pageTitle("opensnitch")
    parts: [
        {id: "general", text: i18nc("@title:tab", "General")},
        {id: "connections", text: i18nc("@title:tab", "Recent connections")},
        {id: "rules", text: i18nc("@title:tab", "Rules")},
    ]
    actions: QQC2.Button {
        visible: page.part === "rules"
        enabled: answer.loaded && answer.value.config_present && !Security.acting
        text: i18nc("@action:button", "New rule…")
        onClicked: page.write({allow: false}, "")
    }

    EngineSource {
        id: answer
        method: "firewall"
        active: page.visible
        interval: 5000 // after each change it takes a while to connect with the monitor again
    }
    EngineSource {
        id: record
        method: "firewall-log"
        active: page.visible && page.part !== "rules"
        interval: 3000
    }
    Part {
        current: page.part === "general"
        sourceComponent: FirewallPart {
            firewall: answer
            log: record
            onOpened: where => page.opened(where)
        }
    }
    Part {
        current: page.part === "connections"
        sourceComponent: FirewallLogPart {
            state: answer.value ?? {}
            log: record
            onWritten: rule => page.write(rule, "")
            onRuleWanted: name => {
                page.turnTo("rules");
                rules.item.find(name);
            }
        }
    }
    Part {
        id: rules
        current: page.part === "rules"
        sourceComponent: FirewallRulesPart {
            firewall: answer
            onWritten: (rule, file) => page.write(rule, file)
        }
    }
    Later {
        id: writing
        property var rule: ({})
        property string file
        sourceComponent: RuleDialog {
            rule: writing.rule
            file: writing.file
        }
    }
}
