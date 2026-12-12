use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Ok,
    Warn,
    Critical,
    NotApplicable,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Ok => "OK",
            Severity::Warn => "WARN",
            Severity::Critical => "CRITICAL",
            Severity::NotApplicable => "N/A",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckResult {
    pub id: String,
    pub title: String,
    pub status: Severity,
    pub detail: String,
    pub remediation: Option<String>,
    pub weight: u8,
}

impl CheckResult {
    pub fn ok(id: impl Into<String>, title: impl Into<String>, detail: impl Into<String>, weight: u8) -> Self {
        Self {
            id: id.into(),
            title: title.into(),
            status: Severity::Ok,
            detail: detail.into(),
            remediation: None,
            weight,
        }
    }

    pub fn warn(
        id: impl Into<String>,
        title: impl Into<String>,
        detail: impl Into<String>,
        remediation: impl Into<String>,
        weight: u8,
    ) -> Self {
        Self {
            id: id.into(),
            title: title.into(),
            status: Severity::Warn,
            detail: detail.into(),
            remediation: Some(remediation.into()),
            weight,
        }
    }

    pub fn critical(
        id: impl Into<String>,
        title: impl Into<String>,
        detail: impl Into<String>,
        remediation: impl Into<String>,
        weight: u8,
    ) -> Self {
        Self {
            id: id.into(),
            title: title.into(),
            status: Severity::Critical,
            detail: detail.into(),
            remediation: Some(remediation.into()),
            weight,
        }
    }

    pub fn na(id: impl Into<String>, title: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            title: title.into(),
            status: Severity::NotApplicable,
            detail: detail.into(),
            remediation: None,
            weight: 0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActionSpec {
    pub id: String,
    pub shield_id: String,
    pub label: String,
    pub description: String,
    pub requires_root: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActionOutcome {
    pub action_id: String,
    pub success: bool,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShieldReport {
    pub id: String,
    pub name: String,
    pub tagline: String,
    pub applicable: bool,
    pub status: Severity,
    pub score: u8,
    pub checks: Vec<CheckResult>,
    pub actions: Vec<ActionSpec>,
}

impl ShieldReport {
    pub fn from_checks(
        id: impl Into<String>,
        name: impl Into<String>,
        tagline: impl Into<String>,
        checks: Vec<CheckResult>,
        actions: Vec<ActionSpec>,
    ) -> Self {
        let mut total_weight: u32 = 0;
        let mut earned: u32 = 0;
        let mut worst = Severity::Ok;

        for c in &checks {
            match c.status {
                Severity::NotApplicable => continue,
                Severity::Ok => {
                    total_weight += c.weight as u32;
                    earned += (c.weight as u32) * 100;
                }
                Severity::Warn => {
                    total_weight += c.weight as u32;
                    earned += (c.weight as u32) * 50;
                    if worst == Severity::Ok {
                        worst = Severity::Warn;
                    }
                }
                Severity::Critical => {
                    total_weight += c.weight as u32;
                    worst = Severity::Critical;
                }
            }
        }

        let (applicable, score, status) = if total_weight == 0 {
            (false, 100, Severity::NotApplicable)
        } else {
            (true, ((earned + total_weight / 2) / total_weight).min(100) as u8, worst)
        };

        Self {
            id: id.into(),
            name: name.into(),
            tagline: tagline.into(),
            applicable,
            status,
            score,
            checks,
            actions,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum DistroKind {
    #[default]
    FedoraKinoite,
    FedoraWorkstation,
    Ubuntu,
    CachyOs,
    Bluefin,
    Unknown,
}

impl DistroKind {
    pub fn label(self) -> &'static str {
        match self {
            DistroKind::FedoraKinoite => "Fedora Kinoite",
            DistroKind::FedoraWorkstation => "Fedora Workstation",
            DistroKind::Ubuntu => "Ubuntu",
            DistroKind::CachyOs => "CachyOS",
            DistroKind::Bluefin => "Bluefin (Dakota)",
            DistroKind::Unknown => "Linux (Generic)",
        }
    }

    pub fn slug(self) -> &'static str {
        match self {
            DistroKind::FedoraKinoite => "fedora-kinoite",
            DistroKind::FedoraWorkstation => "fedora-workstation",
            DistroKind::Ubuntu => "ubuntu",
            DistroKind::CachyOs => "cachyos",
            DistroKind::Bluefin => "bluefin",
            DistroKind::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum InboundFirewall {
    #[default]
    Firewalld,
    Ufw,
    Nftables,
    None,
}

impl InboundFirewall {
    pub fn label(self) -> &'static str {
        match self {
            InboundFirewall::Firewalld => "firewalld",
            InboundFirewall::Ufw => "ufw",
            InboundFirewall::Nftables => "nftables",
            InboundFirewall::None => "none",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum MacSystem {
    #[default]
    Selinux,
    AppArmor,
    None,
}

impl MacSystem {
    pub fn label(self) -> &'static str {
        match self {
            MacSystem::Selinux => "SELinux",
            MacSystem::AppArmor => "AppArmor",
            MacSystem::None => "None",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlatformInfo {
    pub hostname: String,
    pub os_pretty: String,
    pub kernel: String,
    pub is_ostree: bool,
    pub has_systemd: bool,
    pub has_flatpak: bool,
    pub has_firmware_attributes: bool,
    pub gpu_vendor: String,
    #[serde(default)]
    pub distro_kind: DistroKind,
    #[serde(default)]
    pub is_bootc: bool,
    #[serde(default)]
    pub inbound_firewall: InboundFirewall,
    #[serde(default)]
    pub mac_system: MacSystem,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemSnapshot {
    pub timestamp: DateTime<Utc>,
    pub distro_name: String,
    pub platform: PlatformInfo,
    pub overall_status: Severity,
    pub overall_score: u8,
    pub shields: Vec<ShieldReport>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ActivitySource {
    Blocky,
    OpenSnitch,
    Vault,
    Edr,
}

impl ActivitySource {
    pub fn label(self) -> &'static str {
        match self {
            ActivitySource::Blocky => "BLOCKY",
            ActivitySource::OpenSnitch => "OPENSNITCH",
            ActivitySource::Vault => "VAULT",
            ActivitySource::Edr => "EDR",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActivityEvent {
    pub timestamp: String,
    pub source: ActivitySource,
    pub severity: Severity,
    pub summary: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirmwareAttribute {
    pub driver: String,
    pub name: String,
    pub current_value: String,
    pub possible_values: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HsiItem {
    pub title: String,
    pub status: Severity,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BiosReport {
    pub board_vendor: String,
    pub board_name: String,
    pub bios_vendor: String,
    pub bios_version: String,
    pub bios_date: String,
    pub secure_boot_enabled: bool,
    pub setup_mode: bool,
    pub firmware_attributes_supported: bool,
    pub firmware_attributes: Vec<FirmwareAttribute>,
    pub hsi_summary: Option<String>,
    pub hsi_items: Vec<HsiItem>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProvisionStatus {
    Applied,
    Pending,
    Manual,
}

impl ProvisionStatus {
    pub fn label(self) -> &'static str {
        match self {
            ProvisionStatus::Applied => "APPLIED",
            ProvisionStatus::Pending => "PENDING",
            ProvisionStatus::Manual => "MANUAL",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProvisionStep {
    pub id: String,
    pub module: String,
    pub title: String,
    pub status: ProvisionStatus,
    pub summary: String,
    pub lesson_note: Option<String>,
}
