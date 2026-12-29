mod actions;
mod asking;
mod config_json;
mod inspect;
mod log;
mod rules;
mod settings;
mod window;

pub use actions::{
    apply_opensnitch_settings, apply_opensnitch_settings_with_env, change_opensnitch_rule,
    change_opensnitch_rule_with_env, control_opensnitch_service,
    control_opensnitch_service_with_env, delete_opensnitch_rule, delete_opensnitch_rule_with_env,
    launch_opensnitch_ui,
};
pub(crate) use asking::is_waiting;
pub use asking::{Asker, Attended, KnownRule, desktop_of_session, waits_for_setup, who_asks};
pub use config_json::{merge_opensnitch_config, parse_opensnitch_settings};
pub(crate) use inspect::vpn_server;
pub use inspect::{
    detect_opensnitch_unit, inspect_opensnitch_state, inspect_opensnitch_state_with_env,
};
pub use log::{FirewallLog, Outcome, Seen};
pub use rules::{
    Condition, Protocol, RuleChange, RuleDraft, address_of, name_of, of_program, protocol_of,
};
pub(crate) use rules::{own_rule, switched};
use serde::{Deserialize, Serialize};
pub use settings::{
    OpenSnitchAction, OpenSnitchDuration, OpenSnitchFirewallBackend, OpenSnitchLogLevel,
    OpenSnitchSettings, ProcMonitorMethod,
};
pub use window::ask_in_security;

pub const OPENSNITCH_CONFIG_PATH: &str = "/etc/opensnitchd/default-config.json";
pub const OPENSNITCH_SYSTEM_FW_PATH: &str = "/etc/opensnitchd/system-fw.json";
pub const OPENSNITCH_RULES_DIR: &str = "/etc/opensnitchd/rules";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RuleKind {
    Allow,
    Deny,
    System,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenSnitchRuleSummary {
    pub filename: String,
    pub display_name: String,
    pub kind: RuleKind,
    /// What it says, if Security is the one that asks.
    pub rule: Option<KnownRule>,
}

/// Complete live snapshot of OpenSnitch daemon, who asks, settings, and saved rules.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenSnitchLiveState {
    pub service_unit: String,
    pub daemon_active: bool,
    pub enabled_at_boot: bool,
    /// Without anybody, new connections get the default action.
    pub asked_by: Option<Asker>,
    /// It will ask when the assistant of the first session ends.
    pub waits_for_setup: bool,
    /// The window of OpenSnitch opens by itself and takes the place of Security.
    pub window_at_login: bool,
    pub config_present: bool,
    /// The rules of the system let the VPN out, or there is none.
    pub warp_exclusion_ok: bool,
    pub settings: OpenSnitchSettings,
    pub rules: Vec<OpenSnitchRuleSummary>,
    /// Those without a file, which end when the daemon does. Only known if Security asks.
    pub temporary: Vec<KnownRule>,
}

impl OpenSnitchLiveState {
    pub fn allow_rule_count(&self) -> usize {
        self.rules
            .iter()
            .filter(|r| matches!(r.kind, RuleKind::Allow | RuleKind::System))
            .count()
    }

    pub fn deny_rule_count(&self) -> usize {
        self.rules
            .iter()
            .filter(|r| matches!(r.kind, RuleKind::Deny))
            .count()
    }
}

/// Validates a rule filename inside `/etc/opensnitchd/rules/` (no path traversal).
pub fn validate_rule_filename(name: &str) -> Result<String, String> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains("..")
        || !trimmed.ends_with(".json")
    {
        return Err(format!(
            "Invalid OpenSnitch rule filename `{name}` (expected `<rule>.json`)"
        ));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        return Err(format!(
            "OpenSnitch rule filename contains invalid characters: `{name}`"
        ));
    }
    Ok(trimmed.to_string())
}
