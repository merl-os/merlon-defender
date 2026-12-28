//! One thing of the provisioning at a time, for what a check has found. They stop at the first
//! failure, because whoever asked for them is waiting for the answer.
use super::files::{write_if_missing, write_managed};
use super::{Phase, ProvisionOptions, isolation, kernel, time_sync, updates};
use crate::config::AegisConfig;
use crate::distro::DistroProfile;
use crate::env::SystemEnv;
use crate::l10n::tr;
use crate::platform::detect_platform_with_env;
use crate::repair::Repair;
use crate::system::{Plan, checked};
use anyhow::{Context, Result};
use std::path::Path;

/// In the administration helper.
pub(crate) fn as_administrator(repair: Repair, env: &dyn SystemEnv) -> Result<()> {
    let profile = DistroProfile::for_platform(&detect_platform_with_env(env));
    let options = ProvisionOptions::default();
    match repair {
        Repair::Selinux => enforce_selinux(env),
        Repair::SysctlHardening => {
            let path = Path::new(kernel::SYSCTL_HARDENING_PATH);
            write_managed(env, path, &sysctls_to_raise(env), 0o644, false)?;
            // Not all of them exist in every kernel, for example without IPv6.
            env.run_cmd("sysctl", &["--load", kernel::SYSCTL_HARDENING_PATH])?;
            Ok(())
        }
        Repair::CoredumpsDisabled => crate::system::turn_off_dumps(env),
        Repair::KernelKargs => kernel::stage_kargs(&profile, env, &options).map(drop),
        Repair::AutoUpdates => {
            updates::step_auto_updates(&profile, env, &options, Phase::System).map(drop)
        }
        Repair::ChronyNts => {
            let path = Path::new(profile.chrony_conf_path());
            let current = env.read_file(path).unwrap_or_default();
            if !crate::shields::network_dns::uses_nts(&current) {
                write_managed(env, path, time_sync::CHRONY_NTS_CONF, 0o644, false)?;
            }
            let service = profile.chrony_service_name();
            checked(env, "systemctl", &["enable", service])?;
            checked(env, "systemctl", &["restart", service])
        }
        Repair::WebrtcGuards => {
            // Those that somebody has already written are theirs.
            for (path, policy) in isolation::BROWSER_POLICIES {
                write_if_missing(env, Path::new(path), policy, 0o644, false)?;
            }
            Ok(())
        }
        Repair::GameSandbox
        | Repair::FlatpakBrowsers
        | Repair::FlatpakApps
        | Repair::NvidiaFlatpakGl => Ok(()),
    }
}

/// With the account of whoever asks for it.
pub(crate) fn as_user(repair: Repair, cfg: &AegisConfig, env: &dyn SystemEnv) -> Result<()> {
    match repair {
        Repair::AutoUpdates => {
            let profile = DistroProfile::for_platform(&detect_platform_with_env(env));
            let options = ProvisionOptions::default();
            updates::step_auto_updates(&profile, env, &options, Phase::User).map(drop)
        }
        Repair::GameSandbox => isolation::install_game_sandbox(env, false).map(drop),
        Repair::FlatpakBrowsers => limit(
            env,
            &cfg.hardened_browser_flatpaks,
            &["!home", "!host", "!x11"],
            &[
                "--nosocket=x11",
                "--nosocket=fallback-x11",
                "--nofilesystem=home",
                "--nofilesystem=host",
            ],
        ),
        Repair::FlatpakApps => limit(
            env,
            &cfg.hardened_app_flatpaks,
            &["!host"],
            &["--nofilesystem=host"],
        ),
        // It also brings the driver of the graphics card that matches the one of the system.
        Repair::NvidiaFlatpakGl => checked(
            env,
            "flatpak",
            &["update", "--noninteractive", "--assumeyes"],
        ),
        Repair::Selinux
        | Repair::SysctlHardening
        | Repair::CoredumpsDisabled
        | Repair::KernelKargs
        | Repair::ChronyNts
        | Repair::WebrtcGuards => Ok(()),
    }
}

/// Takes permissions away from the applications that still have them. They keep the downloads folder,
/// so as not to be left without a place to save anything.
fn limit(env: &dyn SystemEnv, apps: &[String], wanted: &[&str], options: &[&str]) -> Result<()> {
    let installed = crate::shields::isolation::installed_apps(env);
    let is_installed = |app: &&String| installed.as_ref().is_none_or(|ids| ids.contains(*app));
    for app in apps.iter().filter(is_installed) {
        let limited = crate::memo::flatpak_override(env, app)
            .is_ok_and(|out| out.success && wanted.iter().all(|item| out.stdout.contains(item)));
        if !limited {
            let mut args = vec!["override", "--user"];
            args.extend(options);
            args.extend(["--filesystem=xdg-download", app]);
            checked(env, "flatpak", &args)?;
        }
    }
    Ok(())
}

/// The recommended values, without those of the kernel that already are as strict or more: this file
/// is read after that of `aegisctl harden`, and would lower them.
fn sysctls_to_raise(env: &dyn SystemEnv) -> String {
    let number = |text: &str| text.trim().parse::<i64>().ok();
    kernel::SYSCTL_HARDENING_CONF
        .lines()
        .filter(|line| {
            let Some((key, wanted)) = line.split_once('=') else {
                return true;
            };
            let current = env.read_sysctl(key.trim()).as_deref().and_then(number);
            !key.starts_with("kernel.") || current < number(wanted)
        })
        .map(|line| format!("{line}\n"))
        .collect()
}

/// Now and in the next boots. If it cannot be turned on now, the file stays as it was.
fn enforce_selinux(env: &dyn SystemEnv) -> Result<()> {
    let mut plan = Plan::new(env);
    plan.update("/etc/selinux/config", 0o644, |text| {
        let text = text.context(tr("The configuration of SELinux is missing"))?;
        let mut found = false;
        let mut lines: Vec<_> = text
            .lines()
            .map(|line| {
                if line.trim_start().starts_with("SELINUX=") {
                    found = true;
                    "SELINUX=enforcing"
                } else {
                    line
                }
            })
            .collect();
        if !found {
            lines.push("SELINUX=enforcing");
        }
        Ok(Some(lines.join("\n") + "\n"))
    })?;
    plan.apply(|| checked(env, "setenforce", &["1"]), || Ok(()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env::ChrootFsEnv;

    #[test]
    fn a_stricter_value_is_never_lowered() {
        let dir = tempfile::tempdir().unwrap();
        let env = ChrootFsEnv::new(dir.path().into(), true, Some("tester"));
        let set = |key: &str, value: &str| {
            let path = Path::new("/proc/sys").join(key);
            env.write_file(&path, value, 0o644).unwrap();
        };
        set("kernel/yama/ptrace_scope", "2\n");
        set("kernel/kptr_restrict", "0\n");
        set("net/ipv4/conf/all/accept_redirects", "1\n");
        let conf = sysctls_to_raise(&env);
        assert!(!conf.contains("ptrace_scope"));
        assert!(conf.contains("kernel.kptr_restrict = 2\n"));
        assert!(conf.contains("kernel.dmesg_restrict = 1\n")); // it could not be read
        assert!(conf.contains("net.ipv4.conf.all.accept_redirects = 0\n"));
    }

    #[test]
    fn selinux_is_also_enforced_in_the_next_boots() {
        let dir = tempfile::tempdir().unwrap();
        let env = ChrootFsEnv::new(dir.path().into(), true, Some("tester"));
        let path = Path::new("/etc/selinux/config");
        assert!(enforce_selinux(&env).is_err());
        env.write_file(
            path,
            "# SELINUX= can be\nSELINUX=permissive\nSELINUXTYPE=targeted\n",
            0o644,
        )
        .unwrap();
        enforce_selinux(&env).unwrap();
        assert_eq!(
            env.read_file(path).unwrap(),
            "# SELINUX= can be\nSELINUX=enforcing\nSELINUXTYPE=targeted\n"
        );
        assert_eq!(env.recorded_commands(), ["setenforce 1"]);
    }
}
