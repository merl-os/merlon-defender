//! "Configuración avanzada": state and controls of the system sensors.
//!
//! The collapsed row gives the only summary, so a problem inside is visible without opening it.
//! Sensors get a color only for the issues that "Requiere tu atención" also lists.
use super::lsm::LsmControls;
use crate::diagnostics::{area_summary, row_status, status_text, worst};
use crate::posture::{SensorAction, SensorIssue};
use crate::ui_helpers::{clear_box, set_css_class};
use adw::prelude::*;
use aegis_core::edr::{EdrStatus, EventLogStatus};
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
        (Some(issue), true) => ("Por revisar", issue.severity),
        (Some(issue), false) => (inactive, issue.severity),
        (None, true) => ("Activo", Severity::Ok),
        (None, false) => (inactive, Severity::NotApplicable),
    }
}

fn audit_text(st: &EdrStatus) -> &'static str {
    if !st.auditd_active {
        "El servicio de auditoría está detenido."
    } else if !st.auditd_rules_verifiable {
        "Verificar las reglas requiere permisos de administrador"
    } else if st.auditd_rules_installed {
        "Archivo de reglas de Aegis instalado"
    } else {
        "Falta el archivo de reglas de Aegis"
    }
}

fn processes_text(st: &EdrStatus) -> &'static str {
    if !st.tetragon_active {
        if st.tetragon_policy_installed {
            "Inicia el sensor para recibir eventos."
        } else {
            "Aplica la configuración para instalar el sensor."
        }
    } else if !st.tetragon_policy_installed {
        "Falta configurar la detección"
    } else if st.tetragon_log == EventLogStatus::Missing {
        "Aún no hay un archivo de eventos."
    } else if st.tetragon_log != EventLogStatus::Readable {
        "No se pueden leer los eventos. Pulsa «Aplicar configuración» para recuperar el acceso."
    } else if st.tetragon_enforce_sigkill {
        "Bloqueo automático configurado"
    } else {
        "Solo detección y avisos"
    }
}

/// Whether "Aplicar configuración" would fix something or apply a change made here.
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
            "Configuración avanzada",
            "Sensores del sistema y detalles técnicos",
        );

        let (audit, audit_status) =
            sensor_row("Registro de actividad", "Comprobando la configuración…");
        let install = button("Instalar reglas");
        let remove = button("Quitar");
        let rules = adw::ActionRow::builder()
            .title("Reglas de auditoría")
            .build();
        rules.add_suffix(&remove);
        rules.add_suffix(&install);
        audit.add_row(&rules);

        let (processes, processes_status) =
            sensor_row("Vigilancia de procesos", "Comprobando el sensor…");
        let service = button("Iniciar sensor");
        let service_row = adw::ActionRow::builder()
            .title("Servicio de vigilancia")
            .build();
        service_row.add_suffix(&service);
        let enforce = adw::SwitchRow::builder().use_markup(false).build();
        enforce.set_title("Bloquear accesos al llavero, SSH y AWS");
        enforce.set_subtitle(
            "Puede cerrar aplicaciones sin guardar los cambios. Pulsa «Aplicar configuración» para confirmar.",
        );
        let deploy = button("Aplicar configuración");
        let policy = adw::ActionRow::builder()
            .title("Cambios en la detección")
            .build();
        policy.add_suffix(&deploy);
        processes.add_row(&service_row);
        processes.add_row(&enforce);
        processes.add_row(&policy);

        let (details, details_status) = sensor_row("Detalles técnicos", "");
        details.add_row(
            &adw::ActionRow::builder()
                .title("Sensores del sistema")
                .subtitle(
                    "Registro de actividad · auditd\nVigilancia de procesos · Tetragon (eBPF)",
                )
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
            sensor_status(issues, SensorAction::Audit, st.auditd_active, "Detenido");
        row_status(&self.audit_status, text, audit);
        self.audit.set_subtitle(audit_text(st));
        self.install.set_label(if !st.auditd_rules_verifiable {
            "Instalar o actualizar"
        } else if st.auditd_rules_installed {
            "Actualizar reglas"
        } else {
            "Instalar reglas"
        });
        set_css_class(
            &self.install,
            "suggested-action",
            st.auditd_rules_verifiable && !st.auditd_rules_installed,
        );
        self.remove
            .set_visible(st.auditd_rules_verifiable && st.auditd_rules_installed);

        let inactive = if st.tetragon_policy_installed {
            "Detenido"
        } else {
            "Sin instalar"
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
            "Detener sensor"
        } else {
            "Iniciar sensor"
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
        let processes =
            |active| sensor_status(&issues, SensorAction::Processes, active, "Detenido");
        assert_eq!(processes(true), ("Por revisar", Severity::Warn));
        assert_eq!(processes(false), ("Detenido", Severity::Warn));
        let audit = |active| sensor_status(&issues, SensorAction::Audit, active, "Detenido");
        assert_eq!(audit(true), ("Activo", Severity::Ok));
        assert_eq!(audit(false), ("Detenido", Severity::NotApplicable));
    }
}
