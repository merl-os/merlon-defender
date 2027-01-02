//! One thing of the provisioning at a time, for what a check has found. They stop at the first
//! failure, because whoever asked for them is waiting for the answer.
use super::files::{write_if_missing, write_managed};
use super::{
    Commands, Phase, ProvisionOptions, isolation, kernel, no_failures, time_sync, updates,
};
use crate::config::AegisConfig;
use crate::distro::DistroProfile;
use crate::env::SystemEnv;
use crate::platform::detect_platform_with_env;
use crate::repair::Repair;
use crate::shields::isolation as isolation_shield;
use crate::system::{Plan, checked};
use crate::{l10n::tr, trf};
use anyhow::{Context, Result};
use std::path::Path;

/// In the administration helper.
pub(crate) fn as_administrator(repair: Repair, env: &dyn SystemEnv) -> Result<()> {
    let profile = DistroProfile::for_platform(&detect_platform_with_env(env));
    let options = ProvisionOptions::default();
    match repair {
        Repair::FirewalldZone => {
            crate::toggles::apply_system(crate::toggles::Feature::InboundFirewall, true, env)
        }
        Repair::Selinux => enforce_selinux(env),
        Repair::SysctlHardening => crate::system::harden_kernel(env),
        Repair::CoredumpsDisabled => crate::system::turn_off_dumps(env),
        Repair::BlockyApi => crate::system::close_filter_api(env),
        Repair::KernelKargs => {
            let mut commands = Commands::new(env);
            kernel::stage_kargs(&profile, env, &options, &mut commands)?;
            commands.finish()
        }
        Repair::AutoUpdates => {
            let step = updates::step_auto_updates(&profile, env, &options, Phase::System)?;
            no_failures(&step.failures)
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
            let step = updates::step_auto_updates(&profile, env, &options, Phase::User)?;
            no_failures(&step.failures)
        }
        Repair::GameSandbox => isolation::install_game_sandbox(env, false).map(drop),
        Repair::FlatpakBrowsers => limit(env, &cfg.hardened_browser_flatpaks, true),
        Repair::FlatpakApps => limit(env, &cfg.hardened_app_flatpaks, false),
        Repair::NvidiaFlatpakGl => crate::flatpak_nvidia::install(env),
        Repair::FirewalldZone
        | Repair::Selinux
        | Repair::SysctlHardening
        | Repair::CoredumpsDisabled
        | Repair::KernelKargs
        | Repair::ChronyNts
        | Repair::WebrtcGuards
        | Repair::BlockyApi => Ok(()),
    }
}

/// Takes permissions away from the applications that still have them. They keep the downloads folder,
/// so as not to be left without a place to save anything.
fn limit(env: &dyn SystemEnv, apps: &[String], windows: bool) -> Result<()> {
    let installed = isolation_shield::installed_apps(env);
    let is_installed = |app: &&String| installed.as_ref().is_none_or(|ids| ids.contains(*app));
    for app in apps.iter().filter(is_installed) {
        let broad = isolation_shield::too_much(env, app, windows)
            .with_context(|| trf!("Flatpak does not say what {app} can do", app))?;
        if !broad.is_empty() {
            let mut args = vec!["override", "--user"];
            args.extend(broad.iter().map(String::as_str));
            args.extend(["--filesystem=xdg-download", app]);
            checked(env, "flatpak", &args)?;
        }
    }
    Ok(())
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
