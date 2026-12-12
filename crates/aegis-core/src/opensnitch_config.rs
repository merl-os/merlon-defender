use crate::config::AegisConfig;
use crate::env::{RealEnv, SystemEnv};
use crate::model::ActionOutcome;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::Path;

pub const OPENSNITCH_CONFIG_PATH: &str = "/etc/opensnitchd/default-config.json";
pub const OPENSNITCH_SYSTEM_FW_PATH: &str = "/etc/opensnitchd/system-fw.json";
pub const OPENSNITCH_RULES_DIR: &str = "/etc/opensnitchd/rules";

/// Default action applied when no rule matches (or UI prompt times out / UI is closed).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OpenSnitchAction {
    Deny,
    Allow,
    Reject,
}

impl OpenSnitchAction {
    pub const ALL: &'static [OpenSnitchAction] = &[
        OpenSnitchAction::Deny,
        OpenSnitchAction::Allow,
        OpenSnitchAction::Reject,
    ];

    pub fn config_value(self) -> &'static str {
        match self {
            OpenSnitchAction::Deny => "deny",
            OpenSnitchAction::Allow => "allow",
            OpenSnitchAction::Reject => "reject",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            OpenSnitchAction::Deny => "Deny (Zero-Trust)",
            OpenSnitchAction::Allow => "Allow (Permissive)",
            OpenSnitchAction::Reject => "Reject (Immediate RST)",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            OpenSnitchAction::Deny => {
                "Silently drops unknown outbound connections unless explicitly allowed (Recommended)"
            }
            OpenSnitchAction::Allow => {
                "Permits unknown outbound connections by default (useful for initial learning or troubleshooting)"
            }
            OpenSnitchAction::Reject => {
                "Blocks unknown connections immediately with TCP RST / ICMP unreachable instead of timing out"
            }
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_lowercase().as_str() {
            "deny" | "drop" | "block" => Some(OpenSnitchAction::Deny),
            "allow" | "accept" | "permit" => Some(OpenSnitchAction::Allow),
            "reject" => Some(OpenSnitchAction::Reject),
            _ => None,
        }
    }
}

/// Default rule duration for automatic / fallback decisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OpenSnitchDuration {
    Once,
    UntilRestart,
    Always,
}

impl OpenSnitchDuration {
    pub const ALL: &'static [OpenSnitchDuration] = &[
        OpenSnitchDuration::Once,
        OpenSnitchDuration::UntilRestart,
        OpenSnitchDuration::Always,
    ];

    pub fn config_value(self) -> &'static str {
        match self {
            OpenSnitchDuration::Once => "once",
            OpenSnitchDuration::UntilRestart => "until restart",
            OpenSnitchDuration::Always => "always",
        }
    }

    pub fn id(self) -> &'static str {
        match self {
            OpenSnitchDuration::Once => "once",
            OpenSnitchDuration::UntilRestart => "until-restart",
            OpenSnitchDuration::Always => "always",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            OpenSnitchDuration::Once => "Once (Per Connection)",
            OpenSnitchDuration::UntilRestart => "Until Restart",
            OpenSnitchDuration::Always => "Always (Permanent)",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_lowercase().as_str() {
            "once" => Some(OpenSnitchDuration::Once),
            "until restart" | "until-restart" | "restart" | "session" => {
                Some(OpenSnitchDuration::UntilRestart)
            }
            "always" | "forever" | "permanent" => Some(OpenSnitchDuration::Always),
            _ => None,
        }
    }
}

/// Kernel process inspection method used by OpenSnitch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProcMonitorMethod {
    Ebpf,
    Proc,
    Audit,
}

impl ProcMonitorMethod {
    pub const ALL: &'static [ProcMonitorMethod] = &[
        ProcMonitorMethod::Ebpf,
        ProcMonitorMethod::Proc,
        ProcMonitorMethod::Audit,
    ];

    pub fn config_value(self) -> &'static str {
        match self {
            ProcMonitorMethod::Ebpf => "ebpf",
            ProcMonitorMethod::Proc => "proc",
            ProcMonitorMethod::Audit => "audit",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            ProcMonitorMethod::Ebpf => "eBPF (Recommended)",
            ProcMonitorMethod::Proc => "/proc Polling",
            ProcMonitorMethod::Audit => "Linux Audit",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_lowercase().as_str() {
            "ebpf" => Some(ProcMonitorMethod::Ebpf),
            "proc" => Some(ProcMonitorMethod::Proc),
            "audit" => Some(ProcMonitorMethod::Audit),
            _ => None,
        }
    }
}

/// Packet interception backend used by OpenSnitch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OpenSnitchFirewallBackend {
    Nftables,
    Iptables,
}

impl OpenSnitchFirewallBackend {
    pub const ALL: &'static [OpenSnitchFirewallBackend] = &[
        OpenSnitchFirewallBackend::Nftables,
        OpenSnitchFirewallBackend::Iptables,
    ];

    pub fn config_value(self) -> &'static str {
        match self {
            OpenSnitchFirewallBackend::Nftables => "nftables",
            OpenSnitchFirewallBackend::Iptables => "iptables",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            OpenSnitchFirewallBackend::Nftables => "nftables (Modern)",
            OpenSnitchFirewallBackend::Iptables => "iptables (Legacy)",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_lowercase().as_str() {
            "nftables" | "nft" => Some(OpenSnitchFirewallBackend::Nftables),
            "iptables" => Some(OpenSnitchFirewallBackend::Iptables),
            _ => None,
        }
    }
}

/// Daemon log verbosity level (`0` = Debug .. `4` = Error).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OpenSnitchLogLevel {
    Debug,
    Info,
    Important,
    Warning,
    Error,
}

impl OpenSnitchLogLevel {
    pub const ALL: &'static [OpenSnitchLogLevel] = &[
        OpenSnitchLogLevel::Debug,
        OpenSnitchLogLevel::Info,
        OpenSnitchLogLevel::Important,
        OpenSnitchLogLevel::Warning,
        OpenSnitchLogLevel::Error,
    ];

    pub fn numeric(self) -> u64 {
        match self {
            OpenSnitchLogLevel::Debug => 0,
            OpenSnitchLogLevel::Info => 1,
            OpenSnitchLogLevel::Important => 2,
            OpenSnitchLogLevel::Warning => 3,
            OpenSnitchLogLevel::Error => 4,
        }
    }

    pub fn from_numeric(n: u64) -> Self {
        match n {
            0 => OpenSnitchLogLevel::Debug,
            1 => OpenSnitchLogLevel::Info,
            2 => OpenSnitchLogLevel::Important,
            3 => OpenSnitchLogLevel::Warning,
            _ => OpenSnitchLogLevel::Error,
        }
    }

    pub fn id(self) -> &'static str {
        match self {
            OpenSnitchLogLevel::Debug => "debug",
            OpenSnitchLogLevel::Info => "info",
            OpenSnitchLogLevel::Important => "important",
            OpenSnitchLogLevel::Warning => "warning",
            OpenSnitchLogLevel::Error => "error",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            OpenSnitchLogLevel::Debug => "Debug (0)",
            OpenSnitchLogLevel::Info => "Info (1)",
            OpenSnitchLogLevel::Important => "Important (2)",
            OpenSnitchLogLevel::Warning => "Warning (3)",
            OpenSnitchLogLevel::Error => "Error (4)",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_lowercase().as_str() {
            "0" | "debug" => Some(OpenSnitchLogLevel::Debug),
            "1" | "info" => Some(OpenSnitchLogLevel::Info),
            "2" | "important" => Some(OpenSnitchLogLevel::Important),
            "3" | "warn" | "warning" => Some(OpenSnitchLogLevel::Warning),
            "4" | "err" | "error" => Some(OpenSnitchLogLevel::Error),
            _ => None,
        }
    }
}

/// Editable OpenSnitch daemon settings (stored in `/etc/opensnitchd/default-config.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenSnitchSettings {
    pub default_action: OpenSnitchAction,
    pub default_duration: OpenSnitchDuration,
    pub intercept_unknown: bool,
    pub proc_monitor_method: ProcMonitorMethod,
    pub firewall_backend: OpenSnitchFirewallBackend,
    pub queue_bypass: bool,
    pub enable_checksums: bool,
    pub flush_conns_on_start: bool,
    pub log_level: OpenSnitchLogLevel,
}

impl Default for OpenSnitchSettings {
    fn default() -> Self {
        Self {
            default_action: OpenSnitchAction::Deny,
            default_duration: OpenSnitchDuration::Once,
            intercept_unknown: false,
            proc_monitor_method: ProcMonitorMethod::Ebpf,
            firewall_backend: OpenSnitchFirewallBackend::Nftables,
            queue_bypass: true,
            enable_checksums: false,
            flush_conns_on_start: true,
            log_level: OpenSnitchLogLevel::Important,
        }
    }
}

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
}

/// Complete live snapshot of OpenSnitch daemon, UI, settings, and saved rules.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenSnitchLiveState {
    pub service_unit: String,
    pub daemon_active: bool,
    pub enabled_at_boot: bool,
    pub ui_running: bool,
    pub config_present: bool,
    pub warp_exclusion_ok: bool,
    pub settings: OpenSnitchSettings,
    pub rules: Vec<OpenSnitchRuleSummary>,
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

/// Detects whether this distro uses `opensnitch.service` (Fedora/Arch) or `opensnitchd.service` (Debian/Ubuntu).
pub fn detect_opensnitch_unit(env: &dyn SystemEnv) -> String {
    if env.service_is_active("opensnitch.service", false) {
        return "opensnitch.service".into();
    }
    if env.service_is_active("opensnitchd.service", false) {
        return "opensnitchd.service".into();
    }
    if env.path_exists(Path::new("/usr/lib/systemd/system/opensnitch.service"))
        || env.path_exists(Path::new("/etc/systemd/system/opensnitch.service"))
    {
        return "opensnitch.service".into();
    }
    if env.path_exists(Path::new("/usr/lib/systemd/system/opensnitchd.service"))
        || env.path_exists(Path::new("/lib/systemd/system/opensnitchd.service"))
    {
        return "opensnitchd.service".into();
    }
    "opensnitch.service".into()
}

/// Parses `OpenSnitchSettings` from `/etc/opensnitchd/default-config.json`.
pub fn parse_opensnitch_settings(json_text: &str) -> OpenSnitchSettings {
    let Ok(val) = serde_json::from_str::<Value>(json_text) else {
        return OpenSnitchSettings::default();
    };
    let mut s = OpenSnitchSettings::default();

    if let Some(a) = val
        .get("DefaultAction")
        .and_then(|v| v.as_str())
        .and_then(OpenSnitchAction::parse)
    {
        s.default_action = a;
    }
    if let Some(d) = val
        .get("DefaultDuration")
        .and_then(|v| v.as_str())
        .and_then(OpenSnitchDuration::parse)
    {
        s.default_duration = d;
    }
    if let Some(b) = val.get("InterceptUnknown").and_then(|v| v.as_bool()) {
        s.intercept_unknown = b;
    }
    if let Some(m) = val
        .get("ProcMonitorMethod")
        .and_then(|v| v.as_str())
        .and_then(ProcMonitorMethod::parse)
    {
        s.proc_monitor_method = m;
    }
    if let Some(fw) = val
        .get("Firewall")
        .and_then(|v| v.as_str())
        .and_then(OpenSnitchFirewallBackend::parse)
    {
        s.firewall_backend = fw;
    }
    if let Some(qb) = val
        .get("FwOptions")
        .and_then(|o| o.get("QueueBypass"))
        .and_then(|v| v.as_bool())
    {
        s.queue_bypass = qb;
    }
    if let Some(chk) = val
        .get("Rules")
        .and_then(|o| o.get("EnableChecksums"))
        .and_then(|v| v.as_bool())
    {
        s.enable_checksums = chk;
    }
    if let Some(fl) = val
        .get("Internal")
        .and_then(|o| o.get("FlushConnsOnStart"))
        .and_then(|v| v.as_bool())
    {
        s.flush_conns_on_start = fl;
    }
    if let Some(lvl) = val.get("LogLevel").and_then(|v| v.as_u64()) {
        s.log_level = OpenSnitchLogLevel::from_numeric(lvl);
    }

    s
}

/// Non-destructively merges `OpenSnitchSettings` into existing `default-config.json` content,
/// preserving all Server/TLS/Ebpf/Stats/Internal fields intact!
pub fn merge_opensnitch_config(
    existing_json: Option<&str>,
    settings: &OpenSnitchSettings,
) -> Result<String, String> {
    let mut root = match existing_json.filter(|s| !s.trim().is_empty()) {
        Some(raw) => serde_json::from_str::<Value>(raw)
            .map_err(|e| format!("Failed parsing existing {OPENSNITCH_CONFIG_PATH}: {e}"))?,
        None => json!({
            "Server": {
                "Address": "unix:///tmp/osui.sock",
                "LogFile": "/var/log/opensnitchd.log"
            },
            "LogUTC": true,
            "LogMicro": false,
            "FwOptions": {
                "ConfigPath": "/etc/opensnitchd/system-fw.json",
                "MonitorInterval": "15s",
                "QueueBypass": true
            },
            "Rules": {
                "Path": "/etc/opensnitchd/rules/",
                "EnableChecksums": false
            },
            "Internal": {
                "GCPercent": 100,
                "FlushConnsOnStart": true
            }
        }),
    };

    let Some(obj) = root.as_object_mut() else {
        return Err("OpenSnitch config root is not a JSON object".into());
    };

    obj.insert(
        "DefaultAction".into(),
        Value::String(settings.default_action.config_value().into()),
    );
    obj.insert(
        "DefaultDuration".into(),
        Value::String(settings.default_duration.config_value().into()),
    );
    obj.insert(
        "InterceptUnknown".into(),
        Value::Bool(settings.intercept_unknown),
    );
    obj.insert(
        "ProcMonitorMethod".into(),
        Value::String(settings.proc_monitor_method.config_value().into()),
    );
    obj.insert(
        "Firewall".into(),
        Value::String(settings.firewall_backend.config_value().into()),
    );
    obj.insert(
        "LogLevel".into(),
        Value::Number(settings.log_level.numeric().into()),
    );

    // Ensure nested objects exist before inserting nested flags
    if !obj.get("FwOptions").map(|v| v.is_object()).unwrap_or(false) {
        obj.insert("FwOptions".into(), json!({}));
    }
    if let Some(fw_opts) = obj.get_mut("FwOptions").and_then(|v| v.as_object_mut()) {
        fw_opts.insert("QueueBypass".into(), Value::Bool(settings.queue_bypass));
    }

    if !obj.get("Rules").map(|v| v.is_object()).unwrap_or(false) {
        obj.insert("Rules".into(), json!({}));
    }
    if let Some(rules_opts) = obj.get_mut("Rules").and_then(|v| v.as_object_mut()) {
        rules_opts.insert(
            "EnableChecksums".into(),
            Value::Bool(settings.enable_checksums),
        );
    }

    if !obj.get("Internal").map(|v| v.is_object()).unwrap_or(false) {
        obj.insert("Internal".into(), json!({}));
    }
    if let Some(internal_opts) = obj.get_mut("Internal").and_then(|v| v.as_object_mut()) {
        internal_opts.insert(
            "FlushConnsOnStart".into(),
            Value::Bool(settings.flush_conns_on_start),
        );
    }

    serde_json::to_string_pretty(&root)
        .map(|mut s| {
            s.push('\n');
            s
        })
        .map_err(|e| format!("Failed serializing OpenSnitch config JSON: {e}"))
}

fn summarize_rule_filename(fname: &str) -> OpenSnitchRuleSummary {
    let lower = fname.to_lowercase();
    let kind = if lower.starts_with("000-") || lower.starts_with("010-") {
        RuleKind::System
    } else if lower.starts_with("deny-") || lower.starts_with("reject-") {
        RuleKind::Deny
    } else {
        RuleKind::Allow
    };

    let stem = fname.trim_end_matches(".json");
    let display_name = stem
        .trim_start_matches("allow-always-simple-")
        .trim_start_matches("deny-always-simple-")
        .trim_start_matches("reject-always-simple-")
        .trim_start_matches("allow-once-simple-")
        .trim_start_matches("deny-once-simple-")
        .replace('-', " ");

    OpenSnitchRuleSummary {
        filename: fname.to_string(),
        display_name,
        kind,
    }
}

/// Inspects live OpenSnitch daemon, UI, settings, WARP exclusion safety, and saved rules.
pub fn inspect_opensnitch_state(cfg: &AegisConfig) -> OpenSnitchLiveState {
    inspect_opensnitch_state_with_env(cfg, &RealEnv)
}

pub fn inspect_opensnitch_state_with_env(
    cfg: &AegisConfig,
    env: &dyn SystemEnv,
) -> OpenSnitchLiveState {
    let service_unit = detect_opensnitch_unit(env);
    let daemon_active = env.service_is_active(&service_unit, false);
    let enabled_at_boot = env
        .run_cmd("systemctl", &["is-enabled", &service_unit])
        .map(|o| {
            let s = o.stdout.trim();
            s == "enabled" || s == "enabled-runtime" || s == "static"
        })
        .unwrap_or(false);

    let ui_running = env
        .run_cmd("pgrep", &["-f", "opensnitch-ui"])
        .map(|o| o.success)
        .unwrap_or(false);

    let config_raw = env.read_file(Path::new(OPENSNITCH_CONFIG_PATH)).ok();
    let config_present = config_raw
        .as_deref()
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);
    let settings = config_raw
        .as_deref()
        .map(parse_opensnitch_settings)
        .unwrap_or_default();

    let system_fw = env
        .read_file(Path::new(OPENSNITCH_SYSTEM_FW_PATH))
        .unwrap_or_default();
    let warp_exclusion_ok = system_fw.contains(&cfg.warp_endpoint_ip)
        && system_fw.contains(&cfg.warp_endpoint_port.to_string());

    let mut rules = Vec::new();
    if let Ok(entries) = env.list_dir(Path::new(OPENSNITCH_RULES_DIR)) {
        for p in entries {
            if let Some(fname) = p.file_name().and_then(|s| s.to_str()) {
                if fname.ends_with(".json") {
                    rules.push(summarize_rule_filename(fname));
                }
            }
        }
    }
    rules.sort_by(|a, b| a.filename.cmp(&b.filename));

    OpenSnitchLiveState {
        service_unit,
        daemon_active,
        enabled_at_boot,
        ui_running,
        config_present,
        warp_exclusion_ok,
        settings,
        rules,
    }
}

/// Immediately starts, stops, or restarts the OpenSnitch daemon.
pub fn control_opensnitch_service(
    verb: &str,
    prefer_pkexec: bool,
) -> ActionOutcome {
    control_opensnitch_service_with_env(verb, prefer_pkexec, &RealEnv)
}

pub fn control_opensnitch_service_with_env(
    verb: &str,
    prefer_pkexec: bool,
    env: &dyn SystemEnv,
) -> ActionOutcome {
    crate::watch_guard::begin_maintenance_window_with_env(
        25,
        &format!("Control de OpenSnitch ({verb})"),
        env,
    );
    let unit = detect_opensnitch_unit(env);
    let action_id = format!("opensnitch-{verb}");
    let args: Vec<&str> = match verb {
        "start" => vec!["start", &unit],
        "stop" => vec!["stop", &unit],
        "restart" => vec!["restart", &unit],
        "enable" => vec!["enable", "--now", &unit],
        "disable" => vec!["disable", &unit],
        "disable-now" => vec!["disable", "--now", &unit],
        other => {
            return ActionOutcome {
                action_id,
                success: false,
                message: format!("Unknown OpenSnitch service action `{other}`"),
            };
        }
    };

    match env.run_privileged("systemctl", &args, prefer_pkexec) {
        Ok(o) if o.success => ActionOutcome {
            action_id,
            success: true,
            message: format!("OpenSnitch ({unit}): `{}` succeeded.", args.join(" ")),
        },
        Ok(o) => ActionOutcome {
            action_id,
            success: false,
            message: format!(
                "Failed OpenSnitch `{verb}` on {unit}: {}",
                if o.stderr.trim().is_empty() {
                    format!("exit code {}", o.code)
                } else {
                    o.stderr.trim().to_string()
                }
            ),
        },
        Err(e) => ActionOutcome {
            action_id,
            success: false,
            message: format!("Privilege elevation failed: {e}"),
        },
    }
}

/// Applies updated `OpenSnitchSettings` to `/etc/opensnitchd/default-config.json` and restarts
/// the daemon if active — all in a SINGLE atomic Polkit/`sudo` call!
pub fn apply_opensnitch_settings(
    settings: &OpenSnitchSettings,
    prefer_pkexec: bool,
) -> ActionOutcome {
    apply_opensnitch_settings_with_env(settings, prefer_pkexec, &RealEnv)
}

pub fn apply_opensnitch_settings_with_env(
    settings: &OpenSnitchSettings,
    prefer_pkexec: bool,
    env: &dyn SystemEnv,
) -> ActionOutcome {
    crate::watch_guard::begin_maintenance_window_with_env(
        25,
        "Aplicando configuración de OpenSnitch",
        env,
    );
    let action_id = "opensnitch-apply-settings".to_string();
    let existing = env.read_file(Path::new(OPENSNITCH_CONFIG_PATH)).ok();
    let merged = match merge_opensnitch_config(existing.as_deref(), settings) {
        Ok(json) => json,
        Err(msg) => {
            return ActionOutcome {
                action_id,
                success: false,
                message: msg,
            };
        }
    };

    if env.root() != Path::new("/") {
        if let Err(e) = env.write_file(Path::new(OPENSNITCH_CONFIG_PATH), &merged, 0o644) {
            return ActionOutcome {
                action_id,
                success: false,
                message: format!("Failed writing {OPENSNITCH_CONFIG_PATH}: {e}"),
            };
        }
        return ActionOutcome {
            action_id,
            success: true,
            message: format!(
                "OpenSnitch settings updated (default={}, duration={}, monitor={}, backend={}).",
                settings.default_action.config_value(),
                settings.default_duration.config_value(),
                settings.proc_monitor_method.config_value(),
                settings.firewall_backend.config_value(),
            ),
        };
    }

    let unit = detect_opensnitch_unit(env);
    let mut script = String::from("set -euo pipefail\n");
    script.push_str("mkdir -p /etc/opensnitchd\n");
    script.push_str(&format!(
        "cat <<'AEGIS_OS_EOF' > {OPENSNITCH_CONFIG_PATH}\n"
    ));
    script.push_str(&merged);
    if !merged.ends_with('\n') {
        script.push('\n');
    }
    script.push_str("AEGIS_OS_EOF\n");
    script.push_str(&format!("chmod 0644 {OPENSNITCH_CONFIG_PATH}\n"));
    script.push_str(&format!(
        "if systemctl is-active --quiet {unit}; then systemctl restart {unit}; fi\n"
    ));

    match env.run_privileged("bash", &["-c", &script], prefer_pkexec) {
        Ok(o) if o.success => ActionOutcome {
            action_id,
            success: true,
            message: format!(
                "OpenSnitch updated: default={}, duration={}, monitor={}, backend={}.",
                settings.default_action.config_value(),
                settings.default_duration.config_value(),
                settings.proc_monitor_method.config_value(),
                settings.firewall_backend.config_value(),
            ),
        },
        Ok(o) => ActionOutcome {
            action_id,
            success: false,
            message: format!(
                "Failed updating OpenSnitch config: {}",
                if o.stderr.trim().is_empty() {
                    format!("exit code {}", o.code)
                } else {
                    o.stderr.trim().to_string()
                }
            ),
        },
        Err(e) => ActionOutcome {
            action_id,
            success: false,
            message: format!("Privilege elevation failed: {e}"),
        },
    }
}

/// Deletes a saved OpenSnitch rule JSON file inside `/etc/opensnitchd/rules/`.
pub fn delete_opensnitch_rule(filename: &str, prefer_pkexec: bool) -> ActionOutcome {
    delete_opensnitch_rule_with_env(filename, prefer_pkexec, &RealEnv)
}

pub fn delete_opensnitch_rule_with_env(
    filename: &str,
    prefer_pkexec: bool,
    env: &dyn SystemEnv,
) -> ActionOutcome {
    let action_id = format!("opensnitch-delete-rule-{filename}");
    let clean = match validate_rule_filename(filename) {
        Ok(n) => n,
        Err(msg) => {
            return ActionOutcome {
                action_id,
                success: false,
                message: msg,
            };
        }
    };

    let full_path = format!("{OPENSNITCH_RULES_DIR}/{clean}");
    if env.root() != Path::new("/") {
        if let Err(e) = env.remove_path(Path::new(&full_path)) {
            return ActionOutcome {
                action_id,
                success: false,
                message: format!("Failed deleting rule `{clean}`: {e}"),
            };
        }
        return ActionOutcome {
            action_id,
            success: true,
            message: format!("Deleted OpenSnitch rule `{clean}`."),
        };
    }

    let unit = detect_opensnitch_unit(env);
    let script = format!(
        "set -euo pipefail\nrm -f '{full_path}'\nif systemctl is-active --quiet {unit}; then systemctl reload-or-restart {unit}; fi\n"
    );

    match env.run_privileged("bash", &["-c", &script], prefer_pkexec) {
        Ok(o) if o.success => ActionOutcome {
            action_id,
            success: true,
            message: format!("Deleted OpenSnitch rule `{clean}`."),
        },
        Ok(o) => ActionOutcome {
            action_id,
            success: false,
            message: format!(
                "Failed deleting rule `{clean}`: {}",
                if o.stderr.trim().is_empty() {
                    format!("exit code {}", o.code)
                } else {
                    o.stderr.trim().to_string()
                }
            ),
        },
        Err(e) => ActionOutcome {
            action_id,
            success: false,
            message: format!("Privilege elevation failed: {e}"),
        },
    }
}

/// Launches the desktop `opensnitch-ui` application detached in the user session.
pub fn launch_opensnitch_ui() -> ActionOutcome {
    let action_id = "opensnitch-launch-ui".to_string();
    match std::process::Command::new("opensnitch-ui")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
    {
        Ok(_) => ActionOutcome {
            action_id,
            success: true,
            message: "Launched OpenSnitch UI in background.".into(),
        },
        Err(e) => ActionOutcome {
            action_id,
            success: false,
            message: format!("Failed to launch `opensnitch-ui`: {e}"),
        },
    }
}
