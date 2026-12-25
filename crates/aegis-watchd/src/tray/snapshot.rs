use aegis_core::icons;
use aegis_core::model::Severity;
use aegis_core::{l10n::tr, trf, trn};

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
            icons::ALERT
        } else if self.transient_status.is_some() {
            icons::OK
        } else if self.status == Severity::Critical {
            icons::ALERT
        } else if self.status != Severity::Ok {
            icons::WARNING
        } else {
            icons::OK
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
            tr("Not fully checked").to_string()
        } else {
            self.reviews.label()
        };
        if self.reviews.incomplete > 0 {
            trf!(
                "Security · {label} · Not verified: {incomplete}",
                incomplete = self.reviews.incomplete,
                label
            )
        } else {
            trf!("Security · {label}", label)
        }
    }

    pub fn tooltip_subtitle(&self) -> String {
        let vault_note = if self.open_vault_names.is_empty() {
            tr("Vaults closed").to_string()
        } else {
            trn!(
                self.open_vault_names.len(),
                "1 open vault: {names}",
                "{n} open vaults: {names}",
                names = self.open_vault_names.join(", ")
            )
        };
        if self.edr_alert_count > 0 {
            let alerts = trn!(
                self.edr_alert_count,
                "⚠ 1 active EDR alert",
                "⚠ {n} active EDR alerts"
            );
            match &self.last_alert_summary {
                Some(last) => format!("{alerts}: {last} · {vault_note}"),
                None => format!("{alerts} · {vault_note}"),
            }
        } else if let Some(ref trans) = self.transient_status {
            format!("{trans} · {vault_note}")
        } else {
            match self.status {
                Severity::Critical => trf!(
                    "Critical attention required · {vaults}",
                    vaults = vault_note
                ),
                Severity::Warn => trf!("Pending warnings · {vaults}", vaults = vault_note),
                Severity::Unknown | Severity::Error | Severity::NotApplicable => {
                    trf!("Incomplete audit · {vaults}", vaults = vault_note)
                }
                Severity::Ok => {
                    trf!("System protected · {vaults}", vaults = vault_note)
                }
            }
        }
    }

    pub fn header_label(&self) -> String {
        if self.edr_alert_count > 0 {
            trf!(
                "{title} · EDR alerts: {alerts}",
                title = self.tooltip_title(),
                alerts = self.edr_alert_count
            )
        } else if let Some(ref trans) = self.transient_status {
            trf!("Security · {status}", status = trans)
        } else {
            self.tooltip_title()
        }
    }
}
