//! Reversible on/off controls for system and privacy hardening features.
//!
//! Each feature can be inspected, turned on, or turned off cleanly, and turning one off records the
//! choice in [`crate::choices`] so the audit respects it instead of warning about it.
mod apply;

pub(crate) use apply::apply_system;

use crate::choices::{self, Protection};
use crate::config::AegisConfig;
use crate::coredumps;
use crate::distro::DistroProfile;
use crate::env::SystemEnv;
use crate::hardening::{HARDENING_SYSCTL_PATH, MANAGED_SYSCTLS, NM_MAC_RAND_PATH};
use crate::l10n::tr;
use crate::model::{ActionOutcome, InboundFirewall, PlatformInfo, Severity};
use crate::platform::detect_platform_with_env;
use crate::provisioner::isolation::BROWSER_POLICIES;
use crate::shields::network_dns::uses_nts;
use crate::system::Request;
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Feature {
    InboundFirewall,
    SysctlHardening,
    CoredumpsDisabled,
    KernelKargs,
    MacRandomization,
    ChronyNts,
    WebrtcGuards,
    AutoUpdates,
}

impl Feature {
    pub const ALL: [Self; 8] = [
        Self::InboundFirewall,
        Self::SysctlHardening,
        Self::CoredumpsDisabled,
        Self::KernelKargs,
        Self::MacRandomization,
        Self::ChronyNts,
        Self::WebrtcGuards,
        Self::AutoUpdates,
    ];

    pub fn id(self) -> &'static str {
        match self {
            Self::InboundFirewall => "inbound-firewall",
            Self::SysctlHardening => "sysctl-hardening",
            Self::CoredumpsDisabled => "coredumps-disabled",
            Self::KernelKargs => "kernel-kargs",
            Self::MacRandomization => "mac-randomization",
            Self::ChronyNts => "chrony-nts",
            Self::WebrtcGuards => "webrtc-guards",
            Self::AutoUpdates => "auto-updates",
        }
    }

    pub fn parse(id: &str) -> Option<Self> {
        serde_json::from_value(id.into()).ok()
    }

    pub(crate) fn protection(self) -> Option<Protection> {
        match self {
            Self::InboundFirewall => Some(Protection::InboundFirewall),
            Self::SysctlHardening => Some(Protection::SysctlHardening),
            Self::CoredumpsDisabled => Some(Protection::CoredumpsDisabled),
            Self::KernelKargs => Some(Protection::KernelKargs),
            Self::MacRandomization => None,
            Self::ChronyNts => Some(Protection::ChronyNts),
            Self::WebrtcGuards => Some(Protection::WebrtcGuards),
            Self::AutoUpdates => Some(Protection::AutoUpdates),
        }
    }

    /// Whether enabling or disabling needs administrator rights, and whether it also touches the user account.
    fn parts(self, enable: bool, platform: &PlatformInfo) -> (bool, bool) {
        let profile = DistroProfile::for_platform(platform);
        match self {
            Self::InboundFirewall
            | Self::SysctlHardening
            | Self::CoredumpsDisabled
            | Self::KernelKargs
            | Self::MacRandomization
            | Self::ChronyNts => (true, false),
            Self::WebrtcGuards => (true, !enable),
            Self::AutoUpdates => (
                !profile.expected_os_update_timers().is_empty(),
                platform.has_flatpak,
            ),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToggleStatus {
    pub id: Feature,
    pub enabled: bool,
    /// Pending next boot (e.g. boot kernel parameters were changed).
    pub staged: bool,
    pub available: bool,
    pub needs_restart: bool,
}

pub fn inspect_all(cfg: &AegisConfig, env: &dyn SystemEnv) -> BTreeMap<String, ToggleStatus> {
    let platform = detect_platform_with_env(env);
    let profile = DistroProfile::for_platform(&platform);
    Feature::ALL
        .into_iter()
        .map(|feature| {
            let status = inspect(feature, cfg, &platform, &profile, env);
            (feature.id().to_owned(), status)
        })
        .collect()
}

pub fn inspect(
    feature: Feature,
    cfg: &AegisConfig,
    platform: &PlatformInfo,
    profile: &DistroProfile,
    env: &dyn SystemEnv,
) -> ToggleStatus {
    match feature {
        Feature::InboundFirewall => {
            let available = platform.inbound_firewall != InboundFirewall::None;
            let enabled = available && is_inbound_firewall_strict(cfg, platform, env);
            ToggleStatus {
                id: feature,
                enabled,
                staged: false,
                available,
                needs_restart: false,
            }
        }
        Feature::SysctlHardening => ToggleStatus {
            id: feature,
            enabled: is_sysctl_hardened(env),
            staged: false,
            available: true,
            needs_restart: false,
        },
        Feature::CoredumpsDisabled => ToggleStatus {
            id: feature,
            enabled: coredumps::check(env).status == Severity::Ok,
            staged: false,
            available: true,
            needs_restart: false,
        },
        Feature::KernelKargs => {
            let (enabled, staged) = inspect_kargs(cfg, platform, env);
            ToggleStatus {
                id: feature,
                enabled,
                staged,
                available: true,
                needs_restart: true,
            }
        }
        Feature::MacRandomization => {
            let available =
                env.command_exists("nmcli") || env.path_exists(Path::new("/etc/NetworkManager"));
            let enabled = env
                .read_file(Path::new(NM_MAC_RAND_PATH))
                .is_ok_and(|text| text.contains("wifi.cloned-mac-address"));
            ToggleStatus {
                id: feature,
                enabled,
                staged: false,
                available,
                needs_restart: false,
            }
        }
        Feature::ChronyNts => {
            let available = ["/usr/sbin/chronyd", "/usr/bin/chronyd"]
                .iter()
                .any(|p| env.path_exists(Path::new(p)));
            let conf = env
                .read_file_trimmed(Path::new(profile.chrony_conf_path()))
                .unwrap_or_default();
            let enabled = available
                && env.service_is_active(profile.chrony_service_name(), false)
                && uses_nts(&conf);
            ToggleStatus {
                id: feature,
                enabled,
                staged: false,
                available,
                needs_restart: false,
            }
        }
        Feature::WebrtcGuards => ToggleStatus {
            id: feature,
            enabled: is_webrtc_guarded(env),
            staged: false,
            available: true,
            needs_restart: false,
        },
        Feature::AutoUpdates => {
            let os_timers = profile.expected_os_update_timers();
            let available = !os_timers.is_empty() || platform.has_flatpak;
            let os_ok =
                os_timers.is_empty() || os_timers.iter().any(|t| env.service_is_active(t, false));
            let fp_ok =
                !platform.has_flatpak || env.service_is_active("flatpak-auto-update.timer", true);
            ToggleStatus {
                id: feature,
                enabled: available && os_ok && fp_ok,
                staged: false,
                available,
                needs_restart: false,
            }
        }
    }
}

pub fn set(
    feature: Feature,
    enable: bool,
    cfg: &AegisConfig,
    prefer_pkexec: bool,
    env: &dyn SystemEnv,
) -> ActionOutcome {
    let action_id = format!(
        "toggle-{}-{}",
        feature.id(),
        if enable { "on" } else { "off" }
    );
    match try_set(feature, enable, cfg, prefer_pkexec, env) {
        Ok(message) => ActionOutcome {
            action_id,
            success: true,
            message,
        },
        Err(error) => ActionOutcome {
            action_id,
            success: false,
            message: format!("{error:#}"),
        },
    }
}

fn try_set(
    feature: Feature,
    enable: bool,
    cfg: &AegisConfig,
    prefer_pkexec: bool,
    env: &dyn SystemEnv,
) -> Result<String> {
    let platform = detect_platform_with_env(env);
    let (needs_system, needs_user) = feature.parts(enable, &platform);
    crate::watch_guard::begin_maintenance_window_with_env(
        120,
        tr("Changing a system security setting"),
        env,
    );
    if needs_system {
        let out = Request::Toggle { feature, enable }.submit(prefer_pkexec, env)?;
        ensure!(out.success, "{}", out.stderr.trim());
    }
    if needs_user {
        apply::apply_user(feature, enable, cfg, &platform, env)?;
    }
    if let Some(protection) = feature.protection() {
        choices::decide(protection, enable, env);
    }
    Ok(if feature == Feature::KernelKargs {
        tr("Done. Restart the computer to finish.").into()
    } else {
        tr("Done.").into()
    })
}

pub(crate) fn is_inbound_firewall_strict(
    cfg: &AegisConfig,
    platform: &PlatformInfo,
    env: &dyn SystemEnv,
) -> bool {
    match platform.inbound_firewall {
        InboundFirewall::Firewalld => {
            env.service_is_active("firewalld.service", false)
                && env
                    .run_cmd("firewall-cmd", &["--get-default-zone"])
                    .is_ok_and(|o| o.success && o.stdout.trim() == cfg.expected_firewall_zone)
        }
        InboundFirewall::Ufw => {
            env.service_is_active("ufw.service", false)
                && env.run_cmd("ufw", &["status", "verbose"]).is_ok_and(|o| {
                    let lower = o.stdout.to_lowercase();
                    o.success
                        && lower.contains("status: active")
                        && lower.contains("deny (incoming)")
                })
        }
        InboundFirewall::Nftables => {
            env.service_is_active(crate::provisioner::NFTABLES_SERVICE, false)
                && env.path_exists(Path::new(crate::provisioner::NFTABLES_RULES_PATH))
        }
        InboundFirewall::None => false,
    }
}

pub(crate) fn is_sysctl_hardened(env: &dyn SystemEnv) -> bool {
    if env.is_container_mode() {
        return env.path_exists(Path::new(HARDENING_SYSCTL_PATH));
    }
    MANAGED_SYSCTLS.iter().all(|spec| {
        env.read_sysctl(spec.key)
            .and_then(|v| v.parse::<i64>().ok())
            .is_some_and(|n| n >= spec.min_compliant)
    })
}

pub(crate) fn is_webrtc_guarded(env: &dyn SystemEnv) -> bool {
    let home = env.home_dir();
    let chromium_flags = home.join(".var/app/org.chromium.Chromium/config/chromium-flags.conf");
    let has_chromium = env.path_exists(Path::new(BROWSER_POLICIES[0].0))
        || env
            .read_file(&chromium_flags)
            .is_ok_and(|t| t.contains("disable_non_proxied_udp"));
    let has_firefox = env.path_exists(Path::new(BROWSER_POLICIES[1].0));
    has_chromium && has_firefox
}

fn inspect_kargs(cfg: &AegisConfig, platform: &PlatformInfo, env: &dyn SystemEnv) -> (bool, bool) {
    let cmdline = env
        .read_file_trimmed(Path::new("/proc/cmdline"))
        .unwrap_or_default();
    let active = !cmdline.is_empty()
        && cfg
            .expected_kargs
            .iter()
            .all(|k| cmdline.split_whitespace().any(|w| w == k));

    let next_boot = if platform.is_ostree
        && let Ok(out) = crate::memo::rpm_ostree(env, &["kargs"])
        && out.success
    {
        Some(
            cfg.expected_kargs
                .iter()
                .all(|k| out.stdout.split_whitespace().any(|w| w == k)),
        )
    } else {
        let mut sources = Vec::new();
        for path in [
            "/etc/default/grub.d/99-aegis-hardening.cfg",
            "/etc/default/grub",
            "/etc/sdboot-manage.conf",
            "/etc/default/limine",
            "/etc/kernel/cmdline.d/10-aegis-hardening.conf",
            "/etc/aegis/bootc/10-aegis-kargs.toml",
            "/usr/lib/bootc/kargs.d/10-merlos-hardening.toml",
        ] {
            if let Some(txt) = env.read_file_trimmed(Path::new(path)) {
                sources.push(txt);
            }
        }
        let combined = sources.join("\n");
        if combined.is_empty() {
            None
        } else {
            Some(
                cfg.expected_kargs
                    .iter()
                    .all(|k| combined.contains(k.as_str())),
            )
        }
    };

    match next_boot {
        Some(next) if next != active => (next, true),
        Some(next) => (next, false),
        None => (active, false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env::ChrootFsEnv;

    fn test_env() -> (tempfile::TempDir, ChrootFsEnv) {
        let dir = tempfile::tempdir().unwrap();
        let env = ChrootFsEnv::new(dir.path().into(), true, Some("tester"));
        for (path, text) in [
            (
                "/etc/os-release",
                "ID=fedora\nVARIANT_ID=kinoite\nNAME=\"MerlOS\"\n",
            ),
            ("/run/ostree-booted", ""),
            ("/usr/bin/rpm-ostree", ""),
            ("/usr/bin/flatpak", ""),
            ("/usr/sbin/chronyd", ""),
            ("/usr/bin/nmcli", ""),
        ] {
            env.write_file(Path::new(path), text, 0o755).unwrap();
        }
        (dir, env)
    }

    #[test]
    fn webrtc_and_mac_and_coredumps_and_sysctl_toggle_cleanly_on_and_off() {
        let (_dir, env) = test_env();
        let cfg = AegisConfig::default();

        for feature in [
            Feature::WebrtcGuards,
            Feature::MacRandomization,
            Feature::CoredumpsDisabled,
            Feature::SysctlHardening,
        ] {
            let on = set(feature, true, &cfg, false, &env);
            assert!(on.success, "{feature:?} on failed: {}", on.message);
            assert!(
                inspect_all(&cfg, &env)[feature.id()].enabled,
                "{feature:?} should be enabled"
            );

            let off = set(feature, false, &cfg, false, &env);
            assert!(off.success, "{feature:?} off failed: {}", off.message);
            assert!(
                !inspect_all(&cfg, &env)[feature.id()].enabled,
                "{feature:?} should be disabled"
            );
        }
    }

    #[test]
    fn chrony_nts_preserves_and_restores_previous_config() {
        let (_dir, env) = test_env();
        let cfg = AegisConfig::default();
        let original = "pool 2.fedora.pool.ntp.org iburst\ndriftfile /var/lib/chrony/drift\n";
        env.write_file(Path::new("/etc/chrony.conf"), original, 0o644)
            .unwrap();

        assert!(set(Feature::ChronyNts, true, &cfg, false, &env).success);
        let after_on = env.read_file(Path::new("/etc/chrony.conf")).unwrap();
        assert!(uses_nts(&after_on));

        assert!(set(Feature::ChronyNts, false, &cfg, false, &env).success);
        let after_off = env.read_file(Path::new("/etc/chrony.conf")).unwrap();
        assert_eq!(after_off, original);
    }
}
