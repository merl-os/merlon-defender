//! System and user side effects for [`super::Feature`] toggles.
use super::Feature;
use crate::config::AegisConfig;
use crate::coredumps;
use crate::distro::DistroProfile;
use crate::env::SystemEnv;
use crate::hardening::{HARDENING_SYSCTL_PATH, drop_old_sysctls, render_hardening_sysctl_conf};
use crate::model::{DistroKind, InboundFirewall, PlatformInfo};
use crate::platform::detect_platform_with_env;
use crate::provisioner::files::write_managed;
use crate::provisioner::firewall::{
    NFTABLES_RULES_PATH, NFTABLES_SERVICE, after_change, physical_interfaces,
    step_inbound_firewall, trust_container_subnets,
};
use crate::provisioner::isolation::BROWSER_POLICIES;
use crate::provisioner::kernel::{stage_kargs, unstage_kargs};
use crate::provisioner::time_sync::CHRONY_NTS_CONF;
use crate::provisioner::updates::step_auto_updates;
use crate::provisioner::{Commands, Phase, ProvisionOptions, no_failures};
use crate::shields::network_dns::uses_nts;
use crate::system::{Plan, checked};
use anyhow::Result;
use std::path::Path;

const SAVED_ZONE_PATH: &str = "/etc/aegis/previous-firewall-zone";
const SAVED_CHRONY_PATH: &str = "/etc/aegis/chrony.conf.before-nts";
const CHRONY_FALLBACK_CONF: &str = "\
# Standard NTP synchronization (NTS turned off by user)
pool 2.fedora.pool.ntp.org iburst
driftfile /var/lib/chrony/drift
makestep 1.0 3
rtcsync
logdir /var/log/chrony
";

/// Standard Linux/Fedora kernel defaults restored when sysctl hardening is turned off.
const DEFAULT_SYSCTLS: [(&str, &str); 6] = [
    ("kernel.yama.ptrace_scope", "1"),
    ("kernel.kptr_restrict", "0"),
    ("kernel.dmesg_restrict", "0"),
    ("kernel.unprivileged_bpf_disabled", "0"),
    ("net.core.bpf_jit_harden", "0"),
    ("kernel.io_uring_disabled", "0"),
];

pub(crate) fn apply_system(feature: Feature, enable: bool, env: &dyn SystemEnv) -> Result<()> {
    let platform = detect_platform_with_env(env);
    let profile = DistroProfile::for_platform(&platform);
    let cfg = AegisConfig::load_system_report(env).config;
    match feature {
        Feature::InboundFirewall => toggle_inbound_firewall(enable, &cfg, &profile, env),
        Feature::SysctlHardening => toggle_sysctl(enable, env),
        Feature::CoredumpsDisabled => toggle_coredumps(enable, env),
        Feature::KernelKargs => toggle_kargs(enable, &profile, env),
        Feature::MacRandomization => crate::system::set_mac_randomization(env, enable),
        Feature::ChronyNts => toggle_chrony_nts(enable, &profile, env),
        Feature::WebrtcGuards => toggle_webrtc_system(enable, env),
        Feature::AutoUpdates => toggle_auto_updates_system(enable, &profile, env),
    }
}

pub(super) fn apply_user(
    feature: Feature,
    enable: bool,
    _cfg: &AegisConfig,
    platform: &PlatformInfo,
    env: &dyn SystemEnv,
) -> Result<()> {
    match feature {
        Feature::WebrtcGuards if !enable => strip_chromium_webrtc_flag(env),
        Feature::AutoUpdates if platform.has_flatpak => {
            if enable {
                let profile = DistroProfile::for_platform(platform);
                let step =
                    step_auto_updates(&profile, env, &ProvisionOptions::default(), Phase::User)?;
                no_failures(&step.failures)
            } else if !env.is_container_mode() {
                let _ = env.run_cmd(
                    "systemctl",
                    &["--user", "disable", "--now", "flatpak-auto-update.timer"],
                );
                Ok(())
            } else {
                Ok(())
            }
        }
        _ => Ok(()),
    }
}

fn toggle_inbound_firewall(
    enable: bool,
    cfg: &AegisConfig,
    profile: &DistroProfile,
    env: &dyn SystemEnv,
) -> Result<()> {
    if enable {
        if profile.inbound_firewall == InboundFirewall::Firewalld
            && !env.path_exists(Path::new(SAVED_ZONE_PATH))
            && let Ok(out) = env.run_cmd("firewall-cmd", &["--get-default-zone"])
            && out.success
        {
            let zone = out.stdout.trim();
            if valid_zone(zone) && zone != cfg.expected_firewall_zone {
                let _ = env.write_file(Path::new(SAVED_ZONE_PATH), &format!("{zone}\n"), 0o644);
            }
        }
        let step = step_inbound_firewall(cfg, profile, env, &ProvisionOptions::default())?;
        return no_failures(&step.failures);
    }

    let mut commands = Commands::new(env);
    match profile.inbound_firewall {
        InboundFirewall::Firewalld => {
            let zone = restored_firewalld_zone(profile.kind, cfg, env);
            commands.run("firewall-cmd", &["--set-default-zone", &zone]);
            let zone_arg = format!("--zone={zone}");
            for iface in physical_interfaces(env) {
                let ch = format!("--change-interface={iface}");
                commands.run("firewall-cmd", &["--permanent", &zone_arg, &ch]);
            }
            commands.run("firewall-cmd", &["--reload"]);
            if env.service_is_active("blocky.service", false) {
                let _ = trust_container_subnets(env, &cfg.expected_trusted_sources);
            }
            after_change(env, &mut commands);
        }
        InboundFirewall::Ufw => {
            commands.run("ufw", &["default", "allow", "incoming"]);
            after_change(env, &mut commands);
        }
        InboundFirewall::Nftables => {
            commands.run("systemctl", &["disable", "--now", NFTABLES_SERVICE]);
            if env.path_exists(Path::new(NFTABLES_RULES_PATH)) {
                env.remove_path(Path::new(NFTABLES_RULES_PATH))?;
            }
            after_change(env, &mut commands);
        }
        InboundFirewall::None => {}
    }
    commands.finish()
}

fn valid_zone(zone: &str) -> bool {
    !zone.is_empty()
        && zone
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
}

fn restored_firewalld_zone(kind: DistroKind, cfg: &AegisConfig, env: &dyn SystemEnv) -> String {
    if let Ok(saved) = env.read_file(Path::new(SAVED_ZONE_PATH)) {
        let zone = saved.trim();
        if valid_zone(zone) && zone != cfg.expected_firewall_zone {
            return zone.to_owned();
        }
    }
    match kind {
        DistroKind::FedoraKinoite | DistroKind::FedoraWorkstation => "FedoraWorkstation".into(),
        _ => "public".into(),
    }
}

fn toggle_sysctl(enable: bool, env: &dyn SystemEnv) -> Result<()> {
    let mut plan = Plan::new(env);
    let conf = render_hardening_sysctl_conf(env);
    plan.set(
        HARDENING_SYSCTL_PATH,
        enable.then_some(conf.as_str()),
        0o644,
    )?;
    drop_old_sysctls(&mut plan)?;
    let reload = || {
        if env.is_container_mode() {
            return Ok(());
        }
        if enable {
            checked(
                env,
                "sysctl",
                &["--ignore", "--load", HARDENING_SYSCTL_PATH],
            )
        } else {
            let _ = env.run_cmd("sysctl", &["--system"]);
            for (key, value) in DEFAULT_SYSCTLS {
                let arg = format!("{key}={value}");
                let _ = env.run_cmd("sysctl", &["--ignore", "-w", &arg]);
            }
            Ok(())
        }
    };
    plan.apply(reload, reload)
}

fn toggle_coredumps(enable: bool, env: &dyn SystemEnv) -> Result<()> {
    let mut plan = Plan::new(env);
    coredumps::drop_old_conf(&mut plan)?;
    for (path, conf) in [
        (coredumps::CONF_PATH, coredumps::CONF),
        (coredumps::SYSCTL_PATH, coredumps::SYSCTL_CONF),
    ] {
        plan.set(path, enable.then_some(conf), 0o644)?;
    }
    let reload = || {
        if env.is_container_mode() {
            return Ok(());
        }
        if enable {
            checked(
                env,
                "sysctl",
                &["--ignore", "--load", coredumps::SYSCTL_PATH],
            )
        } else {
            let _ = env.run_cmd("sysctl", &["--system"]);
            if env.read_sysctl("fs.suid_dumpable").as_deref() == Some("0") {
                let _ = env.run_cmd("sysctl", &["--ignore", "-w", "fs.suid_dumpable=2"]);
            }
            Ok(())
        }
    };
    plan.apply(reload, reload)
}

fn toggle_kargs(enable: bool, profile: &DistroProfile, env: &dyn SystemEnv) -> Result<()> {
    let mut commands = Commands::new(env);
    let options = ProvisionOptions::default();
    if enable {
        stage_kargs(profile, env, &options, &mut commands)?;
    } else {
        unstage_kargs(profile, env, &options, &mut commands)?;
    }
    commands.finish()
}

fn toggle_chrony_nts(enable: bool, profile: &DistroProfile, env: &dyn SystemEnv) -> Result<()> {
    let path = Path::new(profile.chrony_conf_path());
    let service = profile.chrony_service_name();
    if enable {
        let current = env.read_file(path).unwrap_or_default();
        if !current.trim().is_empty()
            && !uses_nts(&current)
            && !env.path_exists(Path::new(SAVED_CHRONY_PATH))
        {
            let _ = env.write_file(Path::new(SAVED_CHRONY_PATH), &current, 0o644);
        }
        if !uses_nts(&current) {
            write_managed(env, path, CHRONY_NTS_CONF, 0o644, false)?;
        }
        if !env.is_container_mode() {
            checked(env, "systemctl", &["enable", service])?;
            checked(env, "systemctl", &["restart", service])?;
        }
        return Ok(());
    }

    let restored = env
        .read_file(Path::new(SAVED_CHRONY_PATH))
        .ok()
        .filter(|text| !text.trim().is_empty() && !uses_nts(text))
        .or_else(|| {
            env.read_file(Path::new("/usr/etc/chrony.conf"))
                .ok()
                .filter(|text| !text.trim().is_empty() && !uses_nts(text))
        })
        .unwrap_or_else(|| CHRONY_FALLBACK_CONF.to_owned());
    write_managed(env, path, &restored, 0o644, false)?;
    if !env.is_container_mode() {
        checked(env, "systemctl", &["restart", service])?;
    }
    Ok(())
}

fn toggle_webrtc_system(enable: bool, env: &dyn SystemEnv) -> Result<()> {
    for (path, policy) in BROWSER_POLICIES {
        let target = Path::new(path);
        if enable {
            write_managed(env, target, policy, 0o644, false)?;
        } else if env.path_exists(target) {
            env.remove_path(target)?;
        }
    }
    Ok(())
}

fn strip_chromium_webrtc_flag(env: &dyn SystemEnv) -> Result<()> {
    let home = env.home_dir();
    let enc = home.join(".local/share/plasma-vault/flatpak-org.chromium.Chromium.enc");
    let app_dir = home.join(".var/app/org.chromium.Chromium");
    if env.path_exists(&enc) && !crate::vault_manager::is_path_mounted_with_env(&app_dir, env) {
        return Ok(());
    }
    let flags = app_dir.join("config/chromium-flags.conf");
    let Ok(text) = env.read_file(&flags) else {
        return Ok(());
    };
    let kept: Vec<&str> = text
        .lines()
        .filter(|l| !l.contains("force-webrtc-ip-handling-policy"))
        .collect();
    let next = if kept.is_empty() {
        String::new()
    } else {
        format!("{}\n", kept.join("\n"))
    };
    if next != text {
        env.write_file(&flags, &next, 0o644)?;
    }
    Ok(())
}

fn toggle_auto_updates_system(
    enable: bool,
    profile: &DistroProfile,
    env: &dyn SystemEnv,
) -> Result<()> {
    if enable {
        let step = step_auto_updates(profile, env, &ProvisionOptions::default(), Phase::System)?;
        return no_failures(&step.failures);
    }
    if profile.kind == DistroKind::FedoraKinoite
        && let Ok(cur) = env.read_file(Path::new("/etc/rpm-ostreed.conf"))
    {
        let lines: Vec<String> = cur
            .lines()
            .map(|line| {
                if line.trim().starts_with("AutomaticUpdatePolicy=") {
                    "AutomaticUpdatePolicy=none".to_owned()
                } else {
                    line.to_owned()
                }
            })
            .collect();
        write_managed(
            env,
            Path::new("/etc/rpm-ostreed.conf"),
            &format!("{}\n", lines.join("\n")),
            0o644,
            false,
        )?;
    }
    if !env.is_container_mode() {
        let mut commands = Commands::new(env);
        for timer in profile.expected_os_update_timers() {
            commands.run("systemctl", &["disable", "--now", timer]);
        }
        if profile.kind == DistroKind::FedoraKinoite {
            let _ = env.run_cmd("systemctl", &["reload-or-restart", "rpm-ostreed.service"]);
        }
        commands.finish()?;
    }
    Ok(())
}
