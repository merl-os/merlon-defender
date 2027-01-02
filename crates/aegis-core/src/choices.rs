//! What the person has decided not to use. While it is off, the audit and the monitor leave it out:
//! it is neither a warning nor points less.
//!
//! Only what was decided counts. What nobody has been asked about yet is still recommended, and what
//! is set to start with the computer and has stopped is a failure, whatever was said before.
use crate::config::AegisConfig;
use crate::dns_config::{DnsMode, inspect_dns_state_with_env};
use crate::edr::audit_watches_this_account;
use crate::env::SystemEnv;
use crate::l10n::{mark, tr};
use crate::model::{CheckResult, Severity, ShieldReport};
use crate::opensnitch_config::{
    OPENSNITCH_CONFIG_PATH, OpenSnitchAction, OpenSnitchSettings, detect_opensnitch_unit,
    parse_opensnitch_settings,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// Tetragon is not here: nothing asks for it until it is installed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Protection {
    /// Encrypting the DNS.
    Dns,
    Vpn,
    /// OpenSnitch.
    Firewall,
    /// That OpenSnitch blocks what nobody answers.
    Blocking,
    /// The rules of auditd.
    Audit,
    /// Strict inbound firewall zone (drop / deny incoming).
    InboundFirewall,
    /// Managed kernel sysctl hardening.
    SysctlHardening,
    /// Disabling memory coredumps on disk.
    CoredumpsDisabled,
    /// Boot kernel memory-hardening arguments.
    KernelKargs,
    /// Chrony NTS authenticated time sync.
    ChronyNts,
    /// Browser WebRTC anti-leak policies.
    WebrtcGuards,
    /// Automatic OS & Flatpak security updates.
    AutoUpdates,
}

const LEFT_OUT: &str = mark("You chose not to use it.");

fn path(env: &dyn SystemEnv) -> PathBuf {
    env.home_dir().join(".config/aegis/declined.json")
}

/// A file that cannot be understood hides nothing.
fn declined(env: &dyn SystemEnv) -> BTreeSet<Protection> {
    env.read_file(&path(env))
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default()
}

/// Whether the person wants it. If it cannot be saved, it is still checked.
pub(crate) fn decide(protection: Protection, wanted: bool, env: &dyn SystemEnv) {
    let mut all = declined(env);
    let changed = if wanted {
        all.remove(&protection)
    } else {
        all.insert(protection)
    };
    if !changed {
        return;
    }
    let saved = serde_json::to_vec(&all)
        .map_err(std::io::Error::from)
        .and_then(|json| crate::local_file::replace(&env.resolve_path(&path(env)), &json));
    if let Err(error) = saved {
        eprintln!("Aegis: {}: {error}", path(env).display());
    }
}

fn starts_with_the_computer(unit: &str, env: &dyn SystemEnv) -> bool {
    env.run_cmd("systemctl", &["is-enabled", unit])
        .is_ok_and(|out| matches!(out.stdout.trim(), "enabled" | "enabled-runtime" | "static"))
}

fn vpn_unit(cfg: &AegisConfig) -> String {
    format!("wg-quick@{}.service", cfg.warp_interface)
}

/// Off, and not because it has failed: nothing is going to turn it on.
fn is_off(protection: Protection, cfg: &AegisConfig, env: &dyn SystemEnv) -> bool {
    let unused =
        |unit: &str| !env.service_is_active(unit, false) && !starts_with_the_computer(unit, env);
    let platform = || crate::platform::detect_platform_with_env(env);
    match protection {
        Protection::Dns => {
            let state = inspect_dns_state_with_env(cfg, env);
            state.settings.resolution.mode == DnsMode::SystemDhcp
        }
        Protection::Vpn => unused(&vpn_unit(cfg)),
        Protection::Firewall => unused(&detect_opensnitch_unit(env)),
        Protection::Blocking => lets_through(env),
        // Only an administrator can look inside of its folder in some distributions.
        Protection::Audit => audit_watches_this_account(env) == Some(false),
        Protection::InboundFirewall => {
            !crate::toggles::is_inbound_firewall_strict(cfg, &platform(), env)
        }
        Protection::SysctlHardening => !crate::toggles::is_sysctl_hardened(env),
        Protection::CoredumpsDisabled => crate::coredumps::check(env).status != Severity::Ok,
        Protection::KernelKargs => {
            let p = platform();
            let profile = crate::distro::DistroProfile::for_platform(&p);
            !crate::toggles::inspect(crate::toggles::Feature::KernelKargs, cfg, &p, &profile, env)
                .enabled
        }
        Protection::ChronyNts => {
            let p = platform();
            let profile = crate::distro::DistroProfile::for_platform(&p);
            !crate::toggles::inspect(crate::toggles::Feature::ChronyNts, cfg, &p, &profile, env)
                .enabled
        }
        Protection::WebrtcGuards => !crate::toggles::is_webrtc_guarded(env),
        Protection::AutoUpdates => {
            let p = platform();
            let profile = crate::distro::DistroProfile::for_platform(&p);
            !crate::toggles::inspect(crate::toggles::Feature::AutoUpdates, cfg, &p, &profile, env)
                .enabled
        }
    }
}

fn lets_through(env: &dyn SystemEnv) -> bool {
    env.read_file(Path::new(OPENSNITCH_CONFIG_PATH))
        .is_ok_and(|raw| parse_opensnitch_settings(&raw).default_action == OpenSnitchAction::Allow)
}

/// Whether it is off because the person wants it so.
pub fn is_left_out(protection: Protection, cfg: &AegisConfig, env: &dyn SystemEnv) -> bool {
    declined(env).contains(&protection) && is_off(protection, cfg, env)
}

/// The assistant has ended without these. Those that are already there are not affected: there,
/// leaving them out only means not changing them.
pub fn leave_out(protections: &[Protection], cfg: &AegisConfig, env: &dyn SystemEnv) {
    for &protection in protections {
        if is_off(protection, cfg, env) {
            decide(protection, false, env);
        }
    }
}

/// The person has done this with a service. Stopping one that starts with the computer is only a
/// pause, and starting one does not say that it has to be always on.
pub(crate) fn service_changed(unit: &str, verb: &str, env: &dyn SystemEnv) {
    let protection = if matches!(unit, "opensnitch.service" | "opensnitchd.service") {
        Protection::Firewall
    } else if unit.starts_with("wg-quick@")
        && unit == vpn_unit(&AegisConfig::load_report(env).config)
    {
        Protection::Vpn
    } else {
        return;
    };
    match verb {
        "enable" => decide(protection, true, env),
        "disable" => decide(protection, false, env),
        "stop" if !starts_with_the_computer(unit, env) => decide(protection, false, env),
        _ => {}
    }
}

/// The person is changing the settings of the firewall. Its package already lets everything through,
/// so it only counts as decided if it is what changes.
pub(crate) fn answers_changed(
    before: OpenSnitchAction,
    settings: &OpenSnitchSettings,
    env: &dyn SystemEnv,
) {
    if settings.default_action != before {
        let blocks = settings.default_action != OpenSnitchAction::Allow;
        decide(Protection::Blocking, blocks, env);
    }
}

/// The protections that each check is about. It is left out if any of them is.
fn protections_of(check: &str) -> &'static [Protection] {
    match check {
        "blocky-status" | "blocky-api" | "dns-leaks" => &[Protection::Dns],
        "warp-tunnel" => &[Protection::Vpn],
        "opensnitch-daemon" | "opensnitch-warp-excl" => &[Protection::Firewall],
        "opensnitch-policy" => &[Protection::Firewall, Protection::Blocking],
        "firewalld-zone" => &[Protection::InboundFirewall],
        "sysctl-hardening" => &[Protection::SysctlHardening],
        "coredumps-disabled" => &[Protection::CoredumpsDisabled],
        "kernel-kargs" => &[Protection::KernelKargs],
        "chrony-nts" => &[Protection::ChronyNts],
        "webrtc-guards" => &[Protection::WebrtcGuards],
        "auto-updates" => &[Protection::AutoUpdates],
        _ => &[],
    }
}

/// The report without what the person does not want.
pub(crate) fn respect(
    report: ShieldReport,
    cfg: &AegisConfig,
    env: &dyn SystemEnv,
) -> ShieldReport {
    let declined = declined(env);
    let out: BTreeSet<Protection> = report
        .checks
        .iter()
        .flat_map(|check| protections_of(&check.id))
        .copied()
        .filter(|protection| declined.contains(protection))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .filter(|&protection| is_off(protection, cfg, env))
        .collect();
    if out.is_empty() {
        return report;
    }
    let checks = report.checks.into_iter().map(|check| {
        let left_out = protections_of(&check.id).iter().any(|p| out.contains(p));
        if left_out && check.status != Severity::NotApplicable {
            CheckResult::na(check.id, check.title, tr(LEFT_OUT))
        } else {
            check
        }
    });
    ShieldReport::from_checks(
        report.id,
        report.name,
        report.tagline,
        checks.collect(),
        report.actions,
    )
}
