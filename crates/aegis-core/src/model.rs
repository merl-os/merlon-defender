use crate::{l10n::tr, trn};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Ok,
    Warn,
    Critical,
    NotApplicable,
    Unknown,
    Error,
}

pub fn score_label(score: Option<u8>) -> String {
    score.map_or_else(|| "—".into(), |value| format!("{value}/100"))
}

impl Severity {
    pub(crate) fn combine(self, other: Self) -> Self {
        let rank = |status| match status {
            Self::NotApplicable => 0,
            Self::Ok => 1,
            Self::Unknown => 2,
            Self::Error => 3,
            Self::Warn => 4,
            Self::Critical => 5,
        };
        if rank(other) > rank(self) {
            other
        } else {
            self
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Severity::Ok => "OK",
            Severity::Warn => "WARN",
            Severity::Critical => "CRITICAL",
            Severity::NotApplicable => "N/A",
            Severity::Unknown => "UNKNOWN",
            Severity::Error => "ERROR",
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
    pub fn ok(
        id: impl Into<String>,
        title: impl Into<String>,
        detail: impl Into<String>,
        weight: u8,
    ) -> Self {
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
    pub score: Option<u8>,
    pub checks: Vec<CheckResult>,
    pub actions: Vec<ActionSpec>,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ReviewCounts {
    pub critical: usize,
    pub warnings: usize,
    pub incomplete: usize,
}

impl ReviewCounts {
    pub fn from_reports(reports: &[ShieldReport]) -> Self {
        let mut result = Self::default();
        for check in reports.iter().flat_map(|report| &report.checks) {
            match check.status {
                Severity::Critical => result.critical += 1,
                Severity::Warn => result.warnings += 1,
                Severity::Error | Severity::Unknown => result.incomplete += 1,
                Severity::Ok | Severity::NotApplicable => {}
            }
        }
        result
    }

    pub fn pending(self) -> usize {
        self.critical + self.warnings
    }

    pub fn label(self) -> String {
        match self.pending() {
            0 if self.incomplete > 0 => tr("Incomplete evaluation").into(),
            0 => tr("No pending actions").into(),
            n => trn!(n, "1 item to review", "{n} items to review"),
        }
    }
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
        let mut worst = Severity::NotApplicable;

        for c in &checks {
            worst = worst.combine(c.status);
            match c.status {
                Severity::NotApplicable | Severity::Unknown | Severity::Error => continue,
                Severity::Ok => {
                    total_weight += c.weight as u32;
                    earned += (c.weight as u32) * 100;
                }
                Severity::Warn => {
                    total_weight += c.weight as u32;
                    earned += (c.weight as u32) * 50;
                }
                Severity::Critical => {
                    total_weight += c.weight as u32;
                }
            }
        }

        let applicable = worst != Severity::NotApplicable;
        let status = worst;
        let score =
            (total_weight > 0).then(|| ((earned + total_weight / 2) / total_weight).min(100) as u8);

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
    BluefinClassic,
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
            DistroKind::BluefinClassic => "Bluefin Classic",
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
            DistroKind::BluefinClassic => "bluefin-classic",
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
    pub overall_score: Option<u8>,
    #[serde(default)]
    pub coverage: AuditCoverage,
    pub shields: Vec<ShieldReport>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AuditCoverage {
    pub evaluated: usize,
    pub unknown: usize,
    pub errors: usize,
    pub not_applicable: usize,
}

impl AuditCoverage {
    pub fn applicable(&self) -> usize {
        self.evaluated + self.unknown + self.errors
    }

    pub(crate) fn summarize(reports: &[ShieldReport]) -> (Self, Option<u8>, Severity) {
        let mut coverage = Self::default();
        let mut status = Severity::NotApplicable;
        let mut sum = 0u32;
        let mut count = 0u32;
        for report in reports {
            for check in &report.checks {
                match check.status {
                    Severity::NotApplicable => coverage.not_applicable += 1,
                    Severity::Unknown => coverage.unknown += 1,
                    Severity::Error => coverage.errors += 1,
                    _ => coverage.evaluated += 1,
                }
            }
            if report.applicable {
                status = status.combine(report.status);
                if let Some(score) = report.score {
                    sum += u32::from(score);
                    count += 1;
                }
            }
        }
        let score = (count > 0).then(|| ((sum + count / 2) / count).min(100) as u8);
        (coverage, score, status)
    }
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
    #[serde(default)]
    pub raw: Option<String>,
    #[serde(default)]
    pub technical: bool,
    #[serde(default)]
    pub sort_key: i64,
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
    /// The action that fixes it, if there is one.
    #[serde(default)]
    pub fix: Option<String>,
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

#[cfg(test)]
mod coverage_tests {
    use super::*;

    fn report(statuses: &[Severity]) -> ShieldReport {
        let checks = statuses
            .iter()
            .map(|&status| CheckResult {
                status,
                ..CheckResult::ok("test", "Test", "", 10)
            })
            .collect();
        ShieldReport::from_checks("test", "Test", "", checks, vec![])
    }

    #[test]
    fn empty_or_inapplicable_audits_have_no_score() {
        for reports in [vec![], vec![report(&[Severity::NotApplicable])]] {
            let (coverage, score, status) = AuditCoverage::summarize(&reports);
            assert_eq!(score, None);
            assert_eq!(status, Severity::NotApplicable);
            assert_eq!(coverage.applicable(), 0);
            assert_eq!(coverage.not_applicable, reports.len());
        }
    }

    #[test]
    fn reviews_separate_risks_from_missing_results() {
        use Severity::*;
        let reviews = ReviewCounts::from_reports(&[
            report(&[Critical, Warn, Ok]),
            report(&[Unknown, Error, NotApplicable]),
        ]);
        assert_eq!(reviews.pending(), 2);
        assert_eq!(reviews.incomplete, 2);
        assert_eq!(reviews.label(), "2 items to review");
        assert_eq!(
            ReviewCounts::from_reports(&[report(&[Warn])]).label(),
            "1 item to review"
        );
        assert_eq!(
            ReviewCounts::from_reports(&[report(&[Unknown])]).label(),
            "Incomplete evaluation"
        );
    }

    #[test]
    fn failed_checks_have_no_score_and_count_toward_coverage() {
        let shield = report(&[Severity::Unknown, Severity::Error]);
        assert!(shield.applicable);
        assert_eq!(shield.score, None);
        let (coverage, score, status) = AuditCoverage::summarize(&[shield]);
        assert_eq!((score, status), (None, Severity::Error));
        assert_eq!((coverage.evaluated, coverage.applicable()), (0, 2));
        assert_eq!((coverage.unknown, coverage.errors), (1, 1));
    }

    #[test]
    fn partial_checks_preserve_weighting_and_critical_findings() {
        let reports = [
            report(&[Severity::Ok, Severity::Warn, Severity::Error]),
            report(&[Severity::Critical]),
            report(&[Severity::Unknown]),
        ];
        let (coverage, score, status) = AuditCoverage::summarize(&reports);
        assert_eq!(reports[0].score, Some(75));
        assert_eq!((score, status), (Some(38), Severity::Critical));
        assert_eq!((coverage.evaluated, coverage.applicable()), (3, 5));
    }
}
