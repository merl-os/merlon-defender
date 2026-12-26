import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.merlon.security.core

/** The five lists of keys of the firmware, and what is in them. */
Page {
    id: page

    required property var boot

    readonly property var names: ({
        PK: [i18nc("@title list of keys", "Platform key (PK)"), i18nc("@info list of keys", "Controls who can change the update keys.")],
        KEK: [i18nc("@title list of keys", "Update keys (KEK)"), i18nc("@info list of keys", "They can update the lists of allowed and revoked signatures.")],
        db: [i18nc("@title list of keys", "Allowed signatures (db)"), i18nc("@info list of keys", "The software that the firmware can let start.")],
        MokListRT: [i18nc("@title list of keys", "Keys of Linux (MOK)"), i18nc("@info list of keys", "They can allow software of Linux, such as modules of the kernel.")],
        dbx: [i18nc("@title list of keys", "Revocations (dbx)"), i18nc("@info list of keys", "The firmware blocks what is in this list.")],
    })

    function date(text) {
        const date = new Date(text.replace(" ", "T"));
        return isNaN(date) ? text : date.toLocaleDateString(Qt.locale(), Locale.ShortFormat);
    }

    parentTitle: Security.pageTitle("edr")
    title: i18nc("@title", "Keys and revocations")

    Repeater {
        model: page.boot.databases ?? []
        Expander {
            id: list
            required property var modelData
            readonly property var entries: modelData.entries
            title: page.names[modelData.id]?.[0] ?? modelData.id
            detail: entries ? page.names[modelData.id]?.[1] ?? "" : i18nc("@info", "This list could not be read.")
            severity: modelData.comparison === "changed" || entries?.count === 0 ? "warning" : ""
            status: !entries ? i18nc("@info status", "Not verified")
                : modelData.comparison === "changed" ? i18nc("@info status", "Changed")
                : entries.count === 0 ? i18nc("@info status", "Empty") : entries.count

            content: ColumnLayout {
                spacing: 0

                Repeater {
                    model: list.entries?.certificates ?? []
                    SettingRow {
                        id: certificate
                        required property var modelData
                        readonly property bool past: new Date(modelData.expires.replace(" ", "T")) < new Date()
                        nested: true
                        title: /(?:^|,)\s*CN=([^,]+)/.exec(modelData.subject)?.[1] ?? modelData.subject
                        // The firmware does not look at this date, so it is not a problem.
                        detail: past ? i18nc("@info %1 is a date", "Expired on %1", page.date(modelData.expires)) : i18nc("@info %1 is a date", "Valid until %1", page.date(modelData.expires))

                        QQC2.Button {
                            text: i18nc("@action:button", "Details")
                            onClicked: {
                                const data = certificate.modelData;
                                details.title = certificate.title;
                                details.text = [i18nc("@info of a certificate", "Holder: %1", data.subject), i18nc("@info of a certificate", "Issuer: %1", data.issuer),
                                    i18nc("@info of a certificate", "Valid until: %1", data.expires), i18nc("@info of a certificate", "SHA-256: %1", data.fingerprint)].join("\n\n");
                                details.open();
                            }
                        }
                    }
                }
                SettingRow {
                    nested: true
                    visible: (list.entries?.hashes?.length ?? 0) > 0
                    title: i18ncp("@info", "%1 file by its SHA-256", "%1 files by their SHA-256", list.entries?.hashes?.length ?? 0)

                    QQC2.Button {
                        text: i18nc("@action:button", "See")
                        onClicked: {
                            details.title = list.title;
                            details.text = list.entries.hashes.join("\n");
                            details.open();
                        }
                    }
                }
                SettingRow {
                    nested: true
                    visible: (list.entries?.unrecognized ?? 0) > 0
                    detail: i18ncp("@info", "%1 entry was not recognized", "%1 entries were not recognized", list.entries?.unrecognized ?? 0)
                }
            }
        }
    }
    Later {
        id: details
        property string title
        property string text
        sourceComponent: TextDialog {
            title: details.title
            text: details.text
        }
    }
}
