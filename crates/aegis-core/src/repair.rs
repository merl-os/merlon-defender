//! What can be done from here about what the checks of the computer find. A repair has the id of its
//! check. What needs an administrator goes in a single request, however many repairs there are.
use crate::config::AegisConfig;
use crate::env::SystemEnv;
use crate::l10n::tr;
use crate::model::{ActionOutcome, CheckResult, Severity};
use crate::system::Request;
use crate::{AegisEngine, presentation, provisioner, trf};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

/// What the actions that run a repair start with.
const ACTION: &str = "repair-";
/// The same, for what fwupd knows how to fix in the board. The id of its attribute goes after it.
const FIRMWARE_ACTION: &str = "repair-firmware-";
const FIRMWARE_ATTRIBUTE: &str = "org.fwupd.hsi.";

/// Restarts the computer in the settings of the board, where there is something that only can be
/// changed there.
pub const OPEN_FIRMWARE: &str = "reboot-firmware";
/// What was changed is waiting for the next boot.
pub const RESTART: &str = "restart";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Repair {
    Selinux,
    SysctlHardening,
    CoredumpsDisabled,
    KernelKargs,
    AutoUpdates,
    ChronyNts,
    WebrtcGuards,
    GameSandbox,
    FlatpakBrowsers,
    FlatpakApps,
    NvidiaFlatpakGl,
}

impl Repair {
    /// From the id of its check.
    pub fn of(check: &str) -> Option<Self> {
        serde_json::from_value(check.into()).ok()
    }

    pub fn action(self) -> String {
        let id = serde_json::to_value(self).expect("it is a text");
        format!("{ACTION}{}", id.as_str().unwrap_or_default())
    }

    /// Whether some of it needs an administrator, and whether some of it is of the user.
    fn parts(self, env: &dyn SystemEnv) -> (bool, bool) {
        match self {
            Self::Selinux
            | Self::SysctlHardening
            | Self::CoredumpsDisabled
            | Self::KernelKargs
            | Self::ChronyNts
            | Self::WebrtcGuards => (true, false),
            Self::GameSandbox
            | Self::FlatpakBrowsers
            | Self::FlatpakApps
            | Self::NvidiaFlatpakGl => (false, true),
            Self::AutoUpdates => {
                let platform = crate::platform::detect_platform_with_env(env);
                let timers = crate::distro::DistroProfile::for_platform(&platform)
                    .expected_os_update_timers();
                let active = |timer: &&str| env.service_is_active(timer, false);
                (
                    !timers.is_empty() && !timers.iter().any(active),
                    platform.has_flatpak
                        && !env.service_is_active("flatpak-auto-update.timer", true),
                )
            }
        }
    }
}

/// The action that fixes what a check has found, if there is one. The rest has to be done by hand.
pub fn offered(check: &CheckResult, cfg: &AegisConfig, env: &dyn SystemEnv) -> Option<String> {
    if !matches!(check.status, Severity::Warn | Severity::Critical) {
        return None;
    }
    let detail = check.detail.as_str();
    let firmware = || env.path_exists(Path::new("/sys/firmware/efi"));
    let possible = match check.id.as_str() {
        "secure-boot" => return firmware().then(|| OPEN_FIRMWARE.into()),
        // The kernel turns it on by itself with Secure Boot.
        "kernel-lockdown" => {
            let state = env.secure_boot_state().unwrap_or_default().to_lowercase();
            let off = !state.contains("secureboot enabled");
            return (off && firmware()).then(|| OPEN_FIRMWARE.into());
        }
        "kernel-kargs" if detail.starts_with("Staged") => return Some(RESTART.into()),
        "kernel-kargs" => cfg
            .expected_kargs
            .iter()
            .all(|karg| provisioner::KARGS.contains(&karg.as_str())),
        // From being off, all the files have to be labelled again first.
        "selinux" => detail.contains("`Permissive`"),
        "chrony-nts" => {
            detail.contains("not using NTS")
                && ["/usr/sbin/chronyd", "/usr/bin/chronyd"]
                    .iter()
                    .any(|path| env.path_exists(Path::new(path)))
        }
        _ => true,
    };
    Repair::of(&check.id)
        .filter(|_| possible)
        .map(Repair::action)
}

/// Whether the action of a repair needs an administrator.
pub fn needs_administrator(action: &str, env: &dyn SystemEnv) -> bool {
    action
        .strip_prefix(ACTION)
        .and_then(Repair::of)
        .is_some_and(|repair| repair.parts(env).0)
}

/// The action for an attribute that fwupd says that it can fix.
pub(crate) fn firmware_action(attribute: &str) -> Option<String> {
    valid_attribute(attribute).then(|| format!("{FIRMWARE_ACTION}{attribute}"))
}

fn valid_attribute(id: &str) -> bool {
    id.strip_prefix(FIRMWARE_ATTRIBUTE).is_some_and(|name| {
        !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    })
}

/// `None` if the action is not one of these.
pub(crate) fn execute(
    engine: &AegisEngine,
    action: &str,
    prefer_pkexec: bool,
    env: &dyn SystemEnv,
) -> Option<ActionOutcome> {
    if let Some(attribute) = action.strip_prefix(FIRMWARE_ACTION) {
        return Some(outcome(action, fix_firmware(attribute, env)));
    }
    let repair = Repair::of(action.strip_prefix(ACTION)?)?;
    Some(run(engine, &[repair], prefer_pkexec, env))
}

fn outcome(action: &str, result: Result<String>) -> ActionOutcome {
    ActionOutcome {
        action_id: action.into(),
        success: result.is_ok(),
        message: result.unwrap_or_else(|error| format!("{error:#}")),
    }
}

/// fwupd asks for the authorization itself.
fn fix_firmware(attribute: &str, env: &dyn SystemEnv) -> Result<String> {
    ensure!(valid_attribute(attribute), tr("Invalid firmware attribute"));
    let out = env.run_cmd("fwupdmgr", &["security-fix", attribute])?;
    let error = [&out.stderr, &out.stdout]
        .map(|text| text.trim())
        .into_iter()
        .find(|text| !text.is_empty())
        .unwrap_or(tr("unknown failure"));
    ensure!(
        out.success,
        trf!("fwupd could not change it. {error}", error)
    );
    Ok(tr("Done. Restart the computer to finish.").into())
}

/// Why each one could not be done.
type Failures = BTreeMap<Repair, String>;

/// In the administration helper. One that fails does not stop the others.
pub(crate) fn run_as_administrator(repairs: &[Repair], env: &dyn SystemEnv) -> Failures {
    failures(repairs, |repair| provisioner::as_administrator(repair, env))
}

fn failures(repairs: &[Repair], fix: impl Fn(Repair) -> Result<()>) -> Failures {
    repairs
        .iter()
        .filter_map(|repair| Some((*repair, format!("{:#}", fix(*repair).err()?))))
        .collect()
}

/// Does all of them, looks again at their checks, and tells how it went.
pub fn run(
    engine: &AegisEngine,
    repairs: &[Repair],
    prefer_pkexec: bool,
    env: &dyn SystemEnv,
) -> ActionOutcome {
    let action = match repairs {
        [repair] => repair.action(),
        _ => format!("{ACTION}several"),
    };
    outcome(&action, try_run(engine, repairs, prefer_pkexec, env))
}

fn try_run(
    engine: &AegisEngine,
    repairs: &[Repair],
    prefer_pkexec: bool,
    env: &dyn SystemEnv,
) -> Result<String> {
    crate::watch_guard::begin_maintenance_window_with_env(
        300,
        tr("Fixing what the checks have found"),
        env,
    );
    let parts: Vec<_> = repairs.iter().map(|repair| repair.parts(env)).collect();
    let those = |chosen: fn(&(bool, bool)) -> bool| -> Vec<Repair> {
        let pairs = repairs.iter().zip(&parts);
        pairs
            .filter(|(_, parts)| chosen(parts))
            .map(|(repair, _)| *repair)
            .collect()
    };
    let (system, user) = (those(|parts| parts.0), those(|parts| parts.1));

    let mut failed = Failures::new();
    if !system.is_empty() {
        // First, because if it is not authorized nothing has been done yet.
        let out = Request::Repair { checks: system }.submit(prefer_pkexec, env)?;
        ensure!(out.success, "{}", out.stderr.trim());
        failed = serde_json::from_str(&out.stdout)?;
    }
    for (repair, error) in failures(&user, |repair| {
        provisioner::as_user(repair, &engine.config, env)
    }) {
        failed.entry(repair).or_insert(error);
    }
    // A simulated system does not notice the changes.
    if !env.is_container_mode() {
        for repair in still_wrong(engine, repairs, env) {
            let same = || tr("The check still finds the same.").to_owned();
            failed.entry(repair).or_insert_with(same);
        }
    }

    let failed: Vec<_> = failed
        .iter()
        .map(|(repair, error)| {
            let action = repair.action();
            let check = action.trim_start_matches(ACTION);
            format!("{}: {error}", presentation::check_title(check, check))
        })
        .collect();
    ensure!(failed.is_empty(), "{}", failed.join("\n"));
    Ok(if repairs.contains(&Repair::KernelKargs) {
        tr("Done. Restart the computer to finish.").into()
    } else {
        tr("Done.").into()
    })
}

/// Those whose check would offer the same again.
fn still_wrong(engine: &AegisEngine, repairs: &[Repair], env: &dyn SystemEnv) -> Vec<Repair> {
    let snapshot = engine.inspect_with_env(env);
    let offered: Vec<_> = snapshot
        .shields
        .iter()
        .flat_map(|shield| &shield.checks)
        .filter_map(|check| offered(check, &engine.config, env))
        .collect();
    let again = |repair: &&Repair| offered.contains(&repair.action());
    repairs.iter().filter(again).copied().collect()
}
