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
use serde::{Deserialize, Serialize};
mod boot;
pub use boot::set_lsm_in_option_line;
use boot::{
    detect_method, lsm_arg, next_boot_cmdline, read_active_lsms, rewrite_option_line, split_lsms,
};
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

/// A privileged shell script that stages `lsm=` for the next boot.
#[derive(Debug, Clone)]
pub struct LsmStagingPlan {
    pub method: KargsMethod,
    pub lsm_value: String,
    pub script: String,
}

pub fn plan_lsm_staging(env: &dyn SystemEnv) -> Result<LsmStagingPlan, String> {
    let active = read_active_lsms(env).ok_or_else(|| {
        format!(
            "No se pudo leer {LSM_SECURITYFS}; no se modifica lsm= para no desactivar SELinux/AppArmor por error."
        )
    })?;
    let method = detect_method(env)
        .ok_or("No se ha encontrado un gestor de arranque compatible para cambiar lsm=.")?;
    let lsm_value = desired_lsm_value(&active);
    let karg = format!("lsm={lsm_value}");

    let mut script = String::from("set -euo pipefail\n");
    match method {
        KargsMethod::RpmOstree => {
            let pending = next_boot_cmdline(env, method).unwrap_or_default();
            match lsm_arg(&pending) {
                Some(existing) if existing == lsm_value => {}
                Some(_) => script.push_str(&format!("rpm-ostree kargs --replace={karg}\n")),
                None => script.push_str(&format!("rpm-ostree kargs --append={karg}\n")),
            }
        }
        KargsMethod::Grubby => {
            // grubby replaces an existing argument that has the same key.
            script.push_str(&format!("grubby --update-kernel=ALL --args={karg}\n"));
        }
        KargsMethod::SdbootManage => {
            script.push_str(&rewrite_option_line(
                env,
                "/etc/sdboot-manage.conf",
                "LINUX_OPTIONS",
                &karg,
            )?);
            script.push_str("sdboot-manage gen\n");
        }
        KargsMethod::Limine => {
            script.push_str(&rewrite_option_line(
                env,
                "/etc/default/limine",
                "KERNEL_CMDLINE[default]",
                &karg,
            )?);
            if env.command_exists("limine-mkinitcpio") {
                script.push_str("limine-mkinitcpio\n");
            }
        }
        KargsMethod::GrubDropIn => {
            // The kernel keeps the last `lsm=` it sees, so a later drop-in wins.
            script.push_str("mkdir -p /etc/default/grub.d\n");
            script.push_str(&format!(
                "printf '%s\\n' 'GRUB_CMDLINE_LINUX_DEFAULT=\"$GRUB_CMDLINE_LINUX_DEFAULT {karg}\"' > {GRUB_DROPIN}\n"
            ));
            script.push_str("update-grub\n");
        }
        KargsMethod::GrubDefault => {
            script.push_str(&rewrite_option_line(
                env,
                "/etc/default/grub",
                "GRUB_CMDLINE_LINUX_DEFAULT",
                &karg,
            )?);
            script.push_str("grub-mkconfig -o /boot/grub/grub.cfg\n");
        }
        KargsMethod::KernelCmdlineD => {
            script.push_str("mkdir -p /etc/kernel/cmdline.d\n");
            script.push_str(&format!("printf '%s\\n' '{karg}' > {CMDLINE_DROPIN}\n"));
        }
    }

    Ok(LsmStagingPlan {
        method,
        lsm_value,
        script,
    })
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
            message: "BPF LSM y Landlock ya están activos en el kernel en ejecución.".into(),
        };
    }
    if before.state == LsmBootState::PendingReboot {
        return ActionOutcome {
            action_id,
            success: true,
            message: format!(
                "lsm={} ya está configurado para el próximo arranque. Reinicia para activar BPF LSM y Landlock.",
                before.next_boot_lsm_arg.unwrap_or_default()
            ),
        };
    }

    let plan = match plan_lsm_staging(env) {
        Ok(p) => p,
        Err(e) => return fail(e),
    };

    match env.run_privileged("bash", &["-c", &plan.script], prefer_pkexec) {
        Ok(o) if o.success => {}
        Ok(o) => {
            let detail = if o.stderr.trim().is_empty() {
                format!("código de salida {}", o.code)
            } else {
                o.stderr.trim().to_string()
            };
            return fail(format!(
                "No se pudo configurar lsm= con {}: {detail}",
                plan.method.label()
            ));
        }
        Err(e) => return fail(format!("Falló la elevación de privilegios: {e}")),
    }

    let after = inspect_lsm_boot_status_with_env(env);
    let verified = after.state == LsmBootState::PendingReboot;
    ActionOutcome {
        action_id,
        success: true,
        message: if verified {
            format!(
                "lsm={} configurado con {}. Reinicia el equipo para activar BPF LSM y Landlock.",
                plan.lsm_value,
                plan.method.label()
            )
        } else {
            format!(
                "Se aplicó lsm={} con {}, pero no se pudo verificar la configuración del próximo arranque. Reinicia y comprueba {LSM_SECURITYFS}.",
                plan.lsm_value,
                plan.method.label()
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
            message: "Reiniciando el sistema…".into(),
        },
        Ok(o) => ActionOutcome {
            action_id,
            success: false,
            message: format!("No se pudo reiniciar: {}", o.stderr.trim()),
        },
        Err(e) => ActionOutcome {
            action_id,
            success: false,
            message: format!("No se pudo reiniciar: {e}"),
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
