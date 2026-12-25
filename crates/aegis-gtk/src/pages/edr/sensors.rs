//! "Advanced configuration": state and controls of the system sensors.
//!
//! The collapsed row gives the only summary, so a problem inside is visible without opening it.
//! Sensors get a color only for the issues that "Needs your attention" also lists.
use super::lsm::LsmControls;
use crate::diagnostics::{area_summary, row_status, status_text, worst};
use crate::posture::{SensorAction, SensorIssue};
use crate::ui_helpers::{clear_box, set_css_class};
use adw::prelude::*;
use aegis_core::edr::{EdrStatus, EventLogStatus};
use aegis_core::l10n::tr;
use aegis_core::model::Severity;
use gtk4 as gtk;
use libadwaita as adw;

#[derive(Clone)]
pub(super) struct Sensors {
    pub advanced: adw::ExpanderRow,
    summary: gtk::Box,
    audit: adw::ExpanderRow,
    audit_status: gtk::Box,
    processes: adw::ExpanderRow,
    processes_status: gtk::Box,
    details: adw::ExpanderRow,
    details_status: gtk::Box,
    pub lsm: LsmControls,
    pub enforce: adw::SwitchRow,
    pub install: gtk::Button,
    pub remove: gtk::Button,
    pub deploy: gtk::Button,
    pub service: gtk::Button,
}

fn sensor_row(title: &str, subtitle: &str) -> (adw::ExpanderRow, gtk::Box) {
    let row = adw::ExpanderRow::builder().use_markup(false).build();
    row.set_title(title);
    row.set_subtitle(subtitle);
    let status = gtk::Box::new(gtk::Orientation::Horizontal, 6);
    row.add_suffix(&status);
    (row, status)
}

fn button(label: &str) -> gtk::Button {
    let button = gtk::Button::with_label(label);
    button.set_valign(gtk::Align::Center);
    button
}

/// An uninstalled or stopped optional sensor is not a problem unless it has an issue.
fn sensor_status(
    issues: &[SensorIssue],
    action: SensorAction,
    active: bool,
    inactive: &'static str,
) -> (&'static str, Severity) {
    match (issues.iter().find(|issue| issue.action == action), active) {
        (Some(issue), true) => (tr("To review"), issue.severity),
        (Some(issue), false) => (inactive, issue.severity),
        (None, true) => (tr("Active"), Severity::Ok),
        (None, false) => (inactive, Severity::NotApplicable),
    }
}

fn audit_text(st: &EdrStatus) -> &'static str {
    if !st.auditd_active {
        tr("The audit service is stopped.")
    } else if !st.auditd_rules_verifiable {
        tr("Verifying the rules requires administrator permissions")
    } else if st.auditd_rules_installed {
        tr("Security rules file installed")
    } else {
        tr("The Security rules file is missing")
    }
}

fn processes_text(st: &EdrStatus) -> &'static str {
    if !st.tetragon_active {
        if st.tetragon_policy_installed {
            tr("Start the sensor to receive events.")
        } else {
            tr("Apply the configuration to install the sensor.")
        }
    } else if !st.tetragon_policy_installed {
        tr("The detection has to be set up")
    } else if st.tetragon_log == EventLogStatus::Missing {
        tr("There is no event file yet.")
    } else if st.tetragon_log != EventLogStatus::Readable {
        tr("The events cannot be read. Press “Apply configuration” to recover the access.")
    } else if st.tetragon_enforce_sigkill {
        tr("Automatic blocking set up")
    } else {
        tr("Only detection and alerts")
    }
}

/// Whether "Apply configuration" would fix something or apply a change made here.
fn needs_deploy(st: &EdrStatus) -> bool {
    !st.tetragon_policy_installed
        || st.tetragon_active
            && !matches!(
                st.tetragon_log,
                EventLogStatus::Readable | EventLogStatus::Missing
            )
        || st.config.tetragon_enforce_sigkill != st.tetragon_enforce_sigkill
}

impl Sensors {
    pub fn new() -> Self {
        let (advanced, summary) = sensor_row(
            tr("Advanced configuration"),
            tr("System sensors and technical details"),
        );

        let (audit, audit_status) =
            sensor_row(tr("Activity log"), tr("Checking the configuration…"));
        let install = button(tr("Install rules"));
        let remove = button(tr("Remove"));
        let rules = adw::ActionRow::builder().title(tr("Audit rules")).build();
        rules.add_suffix(&remove);
        rules.add_suffix(&install);
        audit.add_row(&rules);

        let (processes, processes_status) =
            sensor_row(tr("Process monitoring"), tr("Checking the sensor…"));
        let service = button(tr("Start sensor"));
        let service_row = adw::ActionRow::builder()
            .title(tr("Monitoring service"))
            .build();
        service_row.add_suffix(&service);
        let enforce = adw::SwitchRow::builder().use_markup(false).build();
        enforce.set_title(tr("Block access to the keyring, SSH and AWS"));
        enforce.set_subtitle(
            tr("It can close applications without saving the changes. Press “Apply configuration” to confirm."),
        );
        let deploy = button(tr("Apply configuration"));
        let policy = adw::ActionRow::builder()
            .title(tr("Changes in the detection"))
            .build();
        policy.add_suffix(&deploy);
        processes.add_row(&service_row);
        processes.add_row(&enforce);
        processes.add_row(&policy);

        let (details, details_status) = sensor_row(tr("Technical details"), "");
        details.add_row(
            &adw::ActionRow::builder()
                .title(tr("System sensors"))
                .subtitle(tr(
                    "Activity log · auditd\nProcess monitoring · Tetragon (eBPF)",
                ))
                .build(),
        );
        let lsm = LsmControls::new(&details);

        for row in [&audit, &processes, &details] {
            advanced.add_row(row);
        }
        Self {
            advanced,
            summary,
            audit,
            audit_status,
            processes,
            processes_status,
            details,
            details_status,
            lsm,
            enforce,
            install,
            remove,
            deploy,
            service,
        }
    }

    pub fn update(&self, st: &EdrStatus, issues: &[SensorIssue]) {
        let (text, audit) =
            sensor_status(issues, SensorAction::Audit, st.auditd_active, tr("Stopped"));
        row_status(&self.audit_status, text, audit);
        self.audit.set_subtitle(audit_text(st));
        self.install.set_label(if !st.auditd_rules_verifiable {
            tr("Install or update")
        } else if st.auditd_rules_installed {
            tr("Update rules")
        } else {
            tr("Install rules")
        });
        set_css_class(
            &self.install,
            "suggested-action",
            st.auditd_rules_verifiable && !st.auditd_rules_installed,
        );
        self.remove
            .set_visible(st.auditd_rules_verifiable && st.auditd_rules_installed);

        let inactive = if st.tetragon_policy_installed {
            tr("Stopped")
        } else {
            tr("Not installed")
        };
        let (text, processes) = sensor_status(
            issues,
            SensorAction::Processes,
            st.tetragon_active,
            inactive,
        );
        row_status(&self.processes_status, text, processes);
        self.processes.set_subtitle(processes_text(st));
        self.service.set_label(if st.tetragon_active {
            tr("Stop sensor")
        } else {
            tr("Start sensor")
        });
        self.service
            .set_visible(st.tetragon_active || st.tetragon_policy_installed);
        set_css_class(
            &self.service,
            "suggested-action",
            !st.tetragon_active && st.tetragon_policy_installed,
        );
        self.enforce.set_active(st.config.tetragon_enforce_sigkill);
        set_css_class(&self.deploy, "suggested-action", needs_deploy(st));

        let kernel = self.lsm.update(st);
        clear_box(&self.details_status);
        if worst(&kernel) == Severity::Warn {
            self.details_status
                .append(&status_text(&area_summary(&kernel), Severity::Warn));
        }

        let all = [&[audit, processes], kernel.as_slice()].concat();
        clear_box(&self.summary);
        self.summary
            .append(&status_text(&area_summary(&all), worst(&all)));
    }

    /// Opens the row where an issue is solved.
    pub fn reveal(&self, action: &SensorAction) {
        let target = match action {
            SensorAction::Processes => self.processes.clone(),
            SensorAction::Audit => self.audit.clone(),
            _ => self.details.clone(),
        };
        self.advanced.set_expanded(true);
        target.set_expanded(true);
        gtk::glib::idle_add_local_once(move || {
            target.grab_focus();
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sensors_get_a_color_only_when_they_have_an_issue() {
        let issue = SensorIssue {
            action: SensorAction::Processes,
            title: String::new(),
            detail: String::new(),
            severity: Severity::Warn,
        };
        let issues = [issue];
        let processes = |active| sensor_status(&issues, SensorAction::Processes, active, "Stopped");
        assert_eq!(processes(true), ("To review", Severity::Warn));
        assert_eq!(processes(false), ("Stopped", Severity::Warn));
        let audit = |active| sensor_status(&issues, SensorAction::Audit, active, "Stopped");
        assert_eq!(audit(true), ("Active", Severity::Ok));
        assert_eq!(audit(false), ("Stopped", Severity::NotApplicable));
    }
}
