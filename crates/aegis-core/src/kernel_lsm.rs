//! Boot-time activation of the BPF LSM and Landlock.
//!
//! LSMs are chosen by the kernel at boot from the `lsm=` argument, so enabling
//! them is a two-step process: Aegis stages `lsm=` for the next boot and the
//! change only takes effect after a reboot. This module reports both what is
//! running now (`/sys/kernel/security/lsm`) and what the next boot is
//! configured with, so the UI can say "pending reboot" instead of silently
//! showing nothing.

use crate::env::{RealEnv, SystemEnv};
use crate::model::ActionOutcome;
use crate::{l10n::tr, trf};
use serde::{Deserialize, Serialize};
mod boot;
pub(crate) use boot::detect_method;
pub use boot::set_lsm_in_option_line;
use boot::{lsm_arg, next_boot_cmdline, read_active_lsms, split_lsms};
use std::path::Path;

/// LSMs Aegis wants active, in the order they are appended to `lsm=`.
pub const WANTED_LSMS: [&str; 2] = ["bpf", "landlock"];

const LSM_SECURITYFS: &str = "/sys/kernel/security/lsm";
const GRUB_DROPIN: &str = "/etc/default/grub.d/99-aegis-lsm.cfg";
const CMDLINE_DROPIN: &str = "/etc/kernel/cmdline.d/20-aegis-lsm.conf";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum LsmBootState {
    /// BPF LSM and Landlock are both running now.
    Active,
    /// Configured for the next boot but not running yet: a reboot is required.
    PendingReboot,
    /// Missing now and not configured for the next boot.
    NotConfigured,
    /// The running LSM list could not be read.
    #[default]
    Unknown,
}

/// How Aegis changes the kernel command line on this system.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KargsMethod {
    RpmOstree,
    Grubby,
    SdbootManage,
    Limine,
    GrubDropIn,
    GrubDefault,
    KernelCmdlineD,
}

impl KargsMethod {
    pub fn label(self) -> &'static str {
        match self {
            Self::RpmOstree => "rpm-ostree kargs",
            Self::Grubby => "grubby",
            Self::SdbootManage => "sdboot-manage",
            Self::Limine => "/etc/default/limine",
            Self::GrubDropIn => "/etc/default/grub.d + update-grub",
            Self::GrubDefault => "/etc/default/grub + grub-mkconfig",
            Self::KernelCmdlineD => "/etc/kernel/cmdline.d",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LsmBootStatus {
    pub state: LsmBootState,
    /// LSMs running right now, as reported by securityfs.
    pub active_lsms: Vec<String>,
    pub bpf_active: bool,
    pub landlock_active: bool,
    /// `lsm=` value the next boot will use, when one is configured.
    pub next_boot_lsm_arg: Option<String>,
    pub bpf_next_boot: bool,
    pub landlock_next_boot: bool,
    pub method: Option<KargsMethod>,
}

impl LsmBootStatus {
    pub fn reboot_required(&self) -> bool {
        self.state == LsmBootState::PendingReboot
    }
}

pub fn inspect_lsm_boot_status() -> LsmBootStatus {
    inspect_lsm_boot_status_with_env(&RealEnv)
}

pub fn inspect_lsm_boot_status_with_env(env: &dyn SystemEnv) -> LsmBootStatus {
    let method = detect_method(env);
    let Some(active) = read_active_lsms(env) else {
        return LsmBootStatus {
            method,
            ..Default::default()
        };
    };
    let has = |list: &[String], m: &str| list.iter().any(|x| x == m);
    let bpf_active = has(&active, "bpf");
    let landlock_active = has(&active, "landlock");

    let next_boot_cmdline = method.and_then(|m| next_boot_cmdline(env, m));
    let next_boot_lsm_arg = next_boot_cmdline.as_deref().and_then(lsm_arg);
    // Without `lsm=` the kernel falls back to its built-in CONFIG_LSM order,
    // which is what is running now unless the current boot overrode it.
    let next_boot_lsms: Option<Vec<String>> = match (&next_boot_cmdline, &next_boot_lsm_arg) {
        (_, Some(arg)) => Some(split_lsms(arg)),
        (Some(_), None) => {
            let current = env.read_file_trimmed(Path::new("/proc/cmdline"));
            match current.as_deref().and_then(lsm_arg) {
                None => Some(active.clone()),
                Some(_) => None,
            }
        }
        (None, None) => None,
    };
    let bpf_next_boot = next_boot_lsms.as_ref().is_some_and(|l| has(l, "bpf"));
    let landlock_next_boot = next_boot_lsms.as_ref().is_some_and(|l| has(l, "landlock"));

    let state = if bpf_active && landlock_active {
        LsmBootState::Active
    } else if bpf_next_boot && landlock_next_boot {
        LsmBootState::PendingReboot
    } else {
        LsmBootState::NotConfigured
    };

    LsmBootStatus {
        state,
        active_lsms: active,
        bpf_active,
        landlock_active,
        next_boot_lsm_arg,
        bpf_next_boot,
        landlock_next_boot,
        method,
    }
}

/// The `lsm=` value Aegis stages: the running LSMs (so SELinux/AppArmor, Yama,
/// IMA… stay enabled), plus any missing module of [`WANTED_LSMS`].
pub fn desired_lsm_value(active: &[String]) -> String {
    let mut list: Vec<String> = active
        .iter()
        .filter(|m| m.as_str() != "capability")
        .cloned()
        .collect();
    for wanted in WANTED_LSMS {
        if !list.iter().any(|m| m == wanted) {
            list.push(wanted.to_string());
        }
    }
    list.join(",")
}

/// Boot changes with a human-readable preview that is never executed.
#[derive(Debug, Clone)]
pub struct LsmStagingPlan {
    pub method: KargsMethod,
    pub lsm_value: String,
    pub script: String,
    command: Option<(&'static str, Vec<String>)>,
    file: Option<(&'static str, Option<String>, String)>,
}

pub fn plan_lsm_staging(env: &dyn SystemEnv) -> Result<LsmStagingPlan, String> {
    let active = read_active_lsms(env).ok_or_else(|| {
        trf!(
            "{path} could not be read; lsm= is not changed, so as not to turn SELinux/AppArmor off by mistake."
        , path = LSM_SECURITYFS)
    })?;
    let method =
        detect_method(env).ok_or(tr("No supported boot loader was found to change lsm=."))?;
    let lsm_value = desired_lsm_value(&active);
    let karg = format!("lsm={lsm_value}");

    let mut file = None;
    let mut rewrite = |path: &'static str, key: &str| -> Result<(), String> {
        let current = env.read_file(Path::new(path)).map_err(|_| {
            trf!(
                "{path} could not be read. The boot configuration is kept.",
                path
            )
        })?;
        let updated = set_lsm_in_option_line(&current, key, &karg);
        file = Some((path, Some(current), updated));
        Ok(())
    };
    let command = match method {
        KargsMethod::RpmOstree => {
            let pending = next_boot_cmdline(env, method)
                .ok_or(tr("The boot parameters of rpm-ostree could not be read."))?;
            match lsm_arg(&pending) {
                Some(existing) if existing == lsm_value => None,
                Some(_) => Some((
                    "rpm-ostree",
                    vec!["kargs".into(), format!("--replace={karg}")],
                )),
                None => Some((
                    "rpm-ostree",
                    vec!["kargs".into(), format!("--append={karg}")],
                )),
            }
        }
        KargsMethod::Grubby => Some((
            "grubby",
            vec!["--update-kernel=ALL".into(), format!("--args={karg}")],
        )),
        KargsMethod::SdbootManage => {
            rewrite("/etc/sdboot-manage.conf", "LINUX_OPTIONS")?;
            Some(("sdboot-manage", vec!["gen".into()]))
        }
        KargsMethod::Limine => {
            rewrite("/etc/default/limine", "KERNEL_CMDLINE[default]")?;
            env.command_exists("limine-mkinitcpio")
                .then_some(("limine-mkinitcpio", vec![]))
        }
        KargsMethod::GrubDropIn => {
            file = Some((
                GRUB_DROPIN,
                None,
                format!("GRUB_CMDLINE_LINUX_DEFAULT=\"$GRUB_CMDLINE_LINUX_DEFAULT {karg}\"\n"),
            ));
            Some(("update-grub", vec![]))
        }
        KargsMethod::GrubDefault => {
            rewrite("/etc/default/grub", "GRUB_CMDLINE_LINUX_DEFAULT")?;
            Some((
                "grub-mkconfig",
                vec!["-o".into(), "/boot/grub/grub.cfg".into()],
            ))
        }
        KargsMethod::KernelCmdlineD => {
            file = Some((CMDLINE_DROPIN, None, format!("{karg}\n")));
            None
        }
    };
    let mut script = file
        .as_ref()
        .map(|(path, _, _)| format!("{path} · {karg}\n"))
        .unwrap_or_default();
    if let Some((name, args)) = &command {
        script.push_str(&format!("{name} {}", args.join(" ")));
    }
    Ok(LsmStagingPlan {
        method,
        lsm_value,
        script,
        command,
        file,
    })
}

pub(crate) fn apply_boot_plan(env: &dyn SystemEnv) -> anyhow::Result<()> {
    use crate::system::{Plan, checked};
    let spec = plan_lsm_staging(env).map_err(anyhow::Error::msg)?;
    let mut plan = Plan::new(env);
    let reload = || {
        if let Some((name, args)) = &spec.command {
            let args = args.iter().map(String::as_str).collect::<Vec<_>>();
            checked(env, name, &args)?;
        }
        Ok(())
    };
    let Some((path, old, new)) = spec.file else {
        return reload();
    };
    plan.update(path, 0o644, |current| {
        if let Some(raw) = &old {
            anyhow::ensure!(
                current == Some(raw.as_str()),
                trf!("The boot configuration in {path} changed", path)
            );
        }
        Ok(Some(new))
    })?;
    if let Some(old) = old {
        plan.update(&format!("{path}.aegis-bak"), 0o600, |existing| {
            Ok(Some(existing.map(str::to_owned).unwrap_or(old)))
        })?;
    }
    plan.apply(reload, reload)
}

/// Stages `lsm=…,bpf,landlock` for the next boot. The modules only become
/// active after a reboot; the outcome message says so explicitly.
pub fn enable_bpf_landlock_lsm(prefer_pkexec: bool) -> ActionOutcome {
    enable_bpf_landlock_lsm_with_env(prefer_pkexec, &RealEnv)
}

pub fn enable_bpf_landlock_lsm_with_env(prefer_pkexec: bool, env: &dyn SystemEnv) -> ActionOutcome {
    let action_id = "kernel-enable-bpf-landlock-lsm".to_string();
    let fail = |message: String| ActionOutcome {
        action_id: action_id.clone(),
        success: false,
        message,
    };

    let before = inspect_lsm_boot_status_with_env(env);
    if before.state == LsmBootState::Active {
        return ActionOutcome {
            action_id,
            success: true,
            message: tr("BPF LSM and Landlock are already active in the running kernel.").into(),
        };
    }
    if before.state == LsmBootState::PendingReboot {
        return ActionOutcome {
            action_id,
            success: true,
            message: trf!(
                "lsm={modules} is already set for the next boot. Restart to turn on BPF LSM and Landlock.",
                modules = before.next_boot_lsm_arg.unwrap_or_default()
            ),
        };
    }

    let plan = match plan_lsm_staging(env) {
        Ok(p) => p,
        Err(e) => return fail(e),
    };

    match crate::system::Request::Lsm.submit(prefer_pkexec, env) {
        Ok(o) if o.success => {}
        Ok(o) => {
            let detail = if o.stderr.trim().is_empty() {
                trf!("exit code {code}", code = o.code)
            } else {
                o.stderr.trim().to_string()
            };
            return fail(trf!(
                "lsm= could not be set with {method}: {error}",
                method = plan.method.label(),
                error = detail
            ));
        }
        Err(e) => {
            return fail(trf!(
                "The elevation of privileges failed: {error}",
                error = e
            ));
        }
    }

    let after = inspect_lsm_boot_status_with_env(env);
    let verified = after.state == LsmBootState::PendingReboot;
    ActionOutcome {
        action_id,
        success: true,
        message: if verified {
            trf!(
                "lsm={modules} set with {method}. Restart the computer to turn on BPF LSM and Landlock.",
                modules = plan.lsm_value,
                method = plan.method.label()
            )
        } else {
            trf!(
                "lsm={modules} was applied with {method}, but the configuration of the next boot could not be verified. Restart and check {path}.",
                modules = plan.lsm_value,
                method = plan.method.label(),
                path = LSM_SECURITYFS
            )
        },
    }
}

/// Asks logind for a reboot (allowed without root for the active local session).
pub fn request_reboot() -> ActionOutcome {
    request_reboot_with_env(&RealEnv)
}

pub fn request_reboot_with_env(env: &dyn SystemEnv) -> ActionOutcome {
    let action_id = "system-reboot".to_string();
    match env.run_cmd("systemctl", &["reboot"]) {
        Ok(o) if o.success => ActionOutcome {
            action_id,
            success: true,
            message: tr("Restarting the system…").into(),
        },
        Ok(o) => ActionOutcome {
            action_id,
            success: false,
            message: trf!("Could not restart: {error}", error = o.stderr.trim()),
        },
        Err(e) => ActionOutcome {
            action_id,
            success: false,
            message: trf!("Could not restart: {error}", error = e),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn desired_value_keeps_running_lsms_and_appends_missing() {
        let active = split_lsms("lockdown,capability,yama,selinux,ipe");
        assert_eq!(
            desired_lsm_value(&active),
            "lockdown,yama,selinux,ipe,bpf,landlock"
        );
        let full = split_lsms("lockdown,capability,yama,selinux,bpf,landlock");
        assert_eq!(
            desired_lsm_value(&full),
            "lockdown,yama,selinux,bpf,landlock"
        );
    }

    #[test]
    fn split_rejects_shell_metacharacters() {
        assert_eq!(split_lsms("yama,$(id),selinux; rm"), vec!["yama"]);
    }

    #[test]
    fn last_lsm_arg_wins() {
        assert_eq!(
            lsm_arg("quiet lsm=yama lsm=yama,bpf rw").as_deref(),
            Some("yama,bpf")
        );
        assert_eq!(lsm_arg("quiet rw"), None);
    }
}
