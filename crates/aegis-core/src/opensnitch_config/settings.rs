use serde::{Deserialize, Serialize};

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
