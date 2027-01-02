mod dns;
pub(crate) mod files;
pub(crate) mod firewall;
pub(crate) mod isolation;
pub(crate) mod kernel;
mod opensnitch;
mod packages;
mod repairs;
pub(crate) mod time_sync;
pub(crate) mod updates;
mod vpn;

use crate::config::AegisConfig;
use crate::distro::DistroProfile;
use crate::env::SystemEnv;
use crate::model::DistroKind;
use crate::platform::detect_platform_with_env;
use crate::trf;
use anyhow::{Result, ensure};
use dns::step_blocky;
use firewall::step_inbound_firewall;
use isolation::step_isolation_vaults;
use kernel::step_kernel_hardening;
use opensnitch::step_opensnitch;
use packages::step_packages;
use serde::{Deserialize, Serialize};
use std::path::Path;
use time_sync::step_chrony_nts;
use updates::step_auto_updates;
use vpn::step_warp;

pub(crate) use dns::{BLOCKY_IMAGE, render_blocky_quadlet};
pub(crate) use firewall::{
    NFTABLES_RULES_PATH, NFTABLES_SERVICE, container_subnets, trust_container_subnets,
};
pub(crate) use kernel::KARGS;
pub(crate) use opensnitch::{build_or_patch_system_fw, enable_localhost_in_system_fw};
pub(crate) use repairs::{as_administrator, as_user};
pub(crate) use vpn::{NM_WARP_DISPATCHER, render_warp_bypass_sh};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProvisionOptions {
    pub dry_run: bool,
    pub container_mode: bool,
    pub skip_packages: bool,
    pub target_user: String,
}

impl Default for ProvisionOptions {
    fn default() -> Self {
        let target_user = std::env::var("SUDO_USER")
            .ok()
            .filter(|u| !u.is_empty() && u != "root")
            .or_else(|| std::env::var("USER").ok().filter(|u| !u.is_empty()))
            .unwrap_or_else(|| "root".into());
        Self {
            dry_run: false,
            container_mode: false,
            skip_packages: false,
            target_user,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutedStep {
    pub id: String,
    pub module: String,
    pub description: String,
    pub changed: bool,
    pub skipped: bool,
    pub note: Option<String>,
    /// What was asked of the system and did not work.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failures: Vec<String>,
}

/// Runs the commands of a step. One that fails does not stop the others, because a computer half
/// protected is better than one without protection, but it is told.
pub(crate) struct Commands<'a> {
    env: &'a dyn SystemEnv,
    pub(crate) failures: Vec<String>,
}

impl<'a> Commands<'a> {
    pub(crate) fn new(env: &'a dyn SystemEnv) -> Self {
        Self {
            env,
            failures: Vec::new(),
        }
    }

    /// Those of the system run in a process that is already the administrator, and those of the
    /// user in one of theirs, so nothing has to be raised here.
    pub(crate) fn run(&mut self, command: &str, args: &[&str]) -> bool {
        let error = match self.env.run_cmd(command, args) {
            Ok(out) if out.success => return true,
            Ok(out) if out.stderr.trim().is_empty() => trf!("exit code {code}", code = out.code),
            Ok(out) => out.stderr.trim().to_owned(),
            Err(error) => format!("{error:#}"),
        };
        self.failures
            .push(format!("{command} {} · {error}", args.join(" ")));
        false
    }

    /// For whoever is waiting for only one thing.
    pub(crate) fn finish(self) -> Result<()> {
        no_failures(&self.failures)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProvisionReport {
    pub distro: DistroKind,
    pub steps_executed: Vec<ExecutedStep>,
    pub dry_run: bool,
}

/// A system invocation must never use the target user's home, even with
/// --container-mode. An unprivileged offline sysroot can simulate both phases.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Phase {
    System,
    User,
    Both,
}

impl Phase {
    fn detect(env: &dyn SystemEnv, preview_system: bool) -> Self {
        if privileged() || env.uid() == 0 {
            Self::System
        } else if env.root() != Path::new("/") || preview_system {
            Self::Both
        } else {
            Self::User
        }
    }

    fn system(self) -> bool {
        self != Self::User
    }
    fn user(self) -> bool {
        self != Self::System
    }
}

pub(crate) fn no_failures(failures: &[String]) -> Result<()> {
    ensure!(failures.is_empty(), failures.join("\n"));
    Ok(())
}

pub fn privileged() -> bool {
    unsafe extern "C" {
        fn geteuid() -> u32;
    }
    // SAFETY: geteuid has no arguments or preconditions.
    unsafe { geteuid() == 0 }
}

pub struct AegisProvisioner;

impl ProvisionReport {
    /// With the name of the step of each one.
    pub fn failures(&self) -> Vec<String> {
        self.steps_executed
            .iter()
            .flat_map(|step| {
                step.failures
                    .iter()
                    .map(move |error| format!("{} · {error}", step.id))
            })
            .collect()
    }
}

impl AegisProvisioner {
    pub fn validate_user(name: &str) -> Result<()> {
        vpn::validate_posix_username(name)
    }

    pub fn bootstrap(
        cfg: &AegisConfig,
        env: &dyn SystemEnv,
        opts: &ProvisionOptions,
    ) -> Result<ProvisionReport> {
        Self::validate_user(&opts.target_user)?;
        let phase = Phase::detect(env, opts.dry_run);
        let platform = detect_platform_with_env(env);
        let profile = DistroProfile::for_platform(&platform);
        let mut steps = Vec::new();
        if phase.system() {
            steps.push(step_packages(&profile, env, opts)?);
            steps.push(step_blocky(cfg, &profile, env, opts)?);
            steps.push(step_chrony_nts(&profile, env, opts)?);
        }
        steps.push(step_warp(cfg, env, opts, phase)?);
        if phase.system() {
            steps.push(step_inbound_firewall(cfg, &profile, env, opts)?);
            steps.push(step_opensnitch(cfg, &profile, env, opts)?);
            steps.push(step_kernel_hardening(&profile, env, opts)?);
        }
        steps.push(step_auto_updates(&profile, env, opts, phase)?);
        steps.push(step_isolation_vaults(cfg, &profile, env, opts, phase)?);

        Ok(ProvisionReport {
            distro: profile.kind,
            steps_executed: steps,
            dry_run: opts.dry_run,
        })
    }

    /// Restore only files with a recorded original and a matching installed version.
    pub fn rollback(
        _cfg: &AegisConfig,
        env: &dyn SystemEnv,
        opts: &ProvisionOptions,
    ) -> Result<ProvisionReport> {
        Self::validate_user(&opts.target_user)?;
        let phase = Phase::detect(env, false);
        let mut steps = Vec::new();
        if phase.system() {
            steps.push(files::rollback(env, false, opts.dry_run)?);
        }
        if phase.user() {
            steps.push(files::rollback(env, true, opts.dry_run)?);
        }
        Ok(ProvisionReport {
            distro: detect_platform_with_env(env).distro_kind,
            steps_executed: steps,
            dry_run: opts.dry_run,
        })
    }
}
