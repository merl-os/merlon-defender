use aegis_core::model::Severity;

#[derive(Debug, Clone)]
pub struct TraySnapshot {
    pub reviews: aegis_core::model::ReviewCounts,
    pub status: Severity,
    pub edr_alert_count: usize,
    pub last_alert_summary: Option<String>,
    pub open_vault_names: Vec<String>,
    pub vault_autolock_enabled: bool,
    pub transient_status: Option<String>,
    pub bluetooth_available: bool,
    pub bluetooth_powered: bool,
    pub clipboard_autoclear_secs: u64,
}

impl Default for TraySnapshot {
    fn default() -> Self {
        Self {
            reviews: Default::default(),
            status: Severity::Unknown,
            edr_alert_count: 0,
            last_alert_summary: None,
            open_vault_names: Vec::new(),
            vault_autolock_enabled: true,
            transient_status: None,
            bluetooth_available: false,
            bluetooth_powered: false,
            clipboard_autoclear_secs: 0,
        }
    }
}

impl TraySnapshot {
    pub fn icon_name(&self) -> &'static str {
        if self.edr_alert_count > 0 {
            "security-low"
        } else if self.transient_status.is_some() {
            "security-high"
        } else if self.status == Severity::Critical {
            "security-low"
        } else if self.status != Severity::Ok {
            "security-medium"
        } else {
            "security-high"
        }
    }

    pub fn sni_status(&self) -> &'static str {
        if self.edr_alert_count > 0
            || (self.transient_status.is_none() && self.status == Severity::Critical)
        {
            "NeedsAttention"
        } else {
            "Active"
        }
    }

    pub fn tooltip_title(&self) -> String {
        let label = if self.status == Severity::NotApplicable
            || (self.status == Severity::Unknown && self.reviews.pending() == 0)
        {
            "Sin evaluación completa".to_string()
        } else {
            self.reviews.label()
        };
        if self.reviews.incomplete > 0 {
            format!(
                "Aegis · {label} · Sin verificar: {}",
                self.reviews.incomplete
            )
        } else {
            format!("Aegis · {label}")
        }
    }

    pub fn tooltip_subtitle(&self) -> String {
        let vault_note = if self.open_vault_names.is_empty() {
            "Bóvedas cerradas".to_string()
        } else {
            format!(
                "{} bóveda(s) abierta(s): {}",
                self.open_vault_names.len(),
                self.open_vault_names.join(", ")
            )
        };
        if self.edr_alert_count > 0 {
            if let Some(ref last) = self.last_alert_summary {
                format!(
                    "⚠ {} alerta(s) EDR activa(s): {} · {vault_note}",
                    self.edr_alert_count, last
                )
            } else {
                format!(
                    "⚠ {} alerta(s) EDR activa(s) · {vault_note}",
                    self.edr_alert_count
                )
            }
        } else if let Some(ref trans) = self.transient_status {
            format!("{trans} · {vault_note}")
        } else {
            match self.status {
                Severity::Critical => format!("Atención crítica requerida · {vault_note}"),
                Severity::Warn => format!("Avisos pendientes · {vault_note}"),
                Severity::Unknown | Severity::Error | Severity::NotApplicable => {
                    format!("Auditoría incompleta · {vault_note}")
                }
                Severity::Ok => {
                    format!("Sistema protegido · {vault_note}")
                }
            }
        }
    }

    pub fn header_label(&self) -> String {
        if self.edr_alert_count > 0 {
            format!(
                "{} · Alertas EDR: {}",
                self.tooltip_title(),
                self.edr_alert_count
            )
        } else if let Some(ref trans) = self.transient_status {
            format!("Aegis · {trans}")
        } else {
            self.tooltip_title()
        }
    }
}
