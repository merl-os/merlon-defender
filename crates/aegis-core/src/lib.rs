pub mod activity;
pub mod app_network;
pub mod bios;
pub mod boot_trust;
pub mod choices;
pub mod config;
pub mod coredumps;
pub mod desktop_menus;
pub mod dialog;
pub mod distro;
pub mod dns_config;
pub mod edr;
pub mod env;
pub mod flatpak_nvidia;
pub mod hardening;
pub mod history;
pub mod icons;
pub mod installer;
pub mod journal;
pub mod kernel_lsm;
mod kernel_modules;
pub mod l10n;
pub mod landlock_sandbox;
pub mod local_file;
pub mod memo;
pub mod model;
pub mod notices;
pub mod opensnitch_config;
pub mod platform;
pub mod presentation;
pub mod privacy;
pub mod provision;
pub mod provisioner;
pub mod repair;
pub mod report;
pub mod services;
pub mod setup;
pub mod shields;
pub mod startup;
pub mod sys;
pub mod system;
pub mod toggles;
pub mod vault_manager;
pub mod vault_monitor;
pub mod vpn_config;
pub mod wallet;
pub mod watch_guard;

use chrono::Utc;
use config::AegisConfig;
use env::{RealEnv, SystemEnv};
use model::{ActionOutcome, ActionSpec, ActivityEvent, BiosReport, ProvisionStep, SystemSnapshot};
use shields::Shield;

pub struct AegisEngine {
    pub config: AegisConfig,
    shields: Vec<Box<dyn Shield>>,
}

impl Default for AegisEngine {
    fn default() -> Self {
        Self::new(AegisConfig::load())
    }
}

impl AegisEngine {
    pub fn new(config: AegisConfig) -> Self {
        Self {
            config,
            shields: shields::default_shields(),
        }
    }

    /// Registers an additional modular shield (for distro-specific extensions).
    pub fn register_shield(&mut self, shield: Box<dyn Shield>) {
        self.shields.push(shield);
    }

    pub fn inspect(&self) -> SystemSnapshot {
        self.inspect_with_env(&RealEnv)
    }

    pub fn inspect_with_env(&self, env: &dyn SystemEnv) -> SystemSnapshot {
        self.inspect_selected(env, &self.shields)
    }

    /// Inspect only the requested shield. An unknown ID runs no checks.
    pub fn inspect_shield(&self, id: &str) -> Option<SystemSnapshot> {
        self.inspect_shield_with_env(id, &RealEnv)
    }

    pub fn inspect_shield_with_env(&self, id: &str, env: &dyn SystemEnv) -> Option<SystemSnapshot> {
        let shield = self.shields.iter().find(|shield| shield.id() == id)?;
        Some(self.inspect_selected(env, std::slice::from_ref(shield)))
    }

    fn inspect_selected(&self, env: &dyn SystemEnv, shields: &[Box<dyn Shield>]) -> SystemSnapshot {
        let platform = platform::detect_platform_with_env(env);
        let reports: Vec<_> = shields
            .iter()
            .map(|shield| shield.inspect_with_env(&self.config, &platform, env))
            .map(|report| choices::respect(report, &self.config, env))
            .collect();
        let (coverage, overall_score, overall_status) = model::AuditCoverage::summarize(&reports);

        SystemSnapshot {
            timestamp: Utc::now(),
            distro_name: self.config.distro_name.clone(),
            platform,
            overall_status,
            overall_score,
            coverage,
            shields: reports,
        }
    }

    pub fn list_actions(&self) -> Vec<ActionSpec> {
        self.list_actions_with_env(&RealEnv)
    }

    pub fn list_actions_with_env(&self, env: &dyn SystemEnv) -> Vec<ActionSpec> {
        let platform = platform::detect_platform_with_env(env);
        self.shields
            .iter()
            .flat_map(|s| s.actions_with_env(&self.config, &platform, env))
            .collect()
    }

    pub fn execute_action(&self, action_id: &str, prefer_pkexec: bool) -> ActionOutcome {
        self.execute_action_with_env(action_id, prefer_pkexec, &RealEnv)
    }

    pub fn execute_action_with_env(
        &self,
        action_id: &str,
        prefer_pkexec: bool,
        env: &dyn SystemEnv,
    ) -> ActionOutcome {
        watch_guard::begin_maintenance_window_with_env(
            20,
            &trf!("Security action: {id}", id = action_id),
            env,
        );
        if let Some(outcome) = repair::execute(self, action_id, prefer_pkexec, env) {
            return outcome;
        }
        for shield in &self.shields {
            if let Some(outcome) =
                shield.execute_action_with_env(action_id, &self.config, prefer_pkexec, env)
            {
                return outcome;
            }
        }
        ActionOutcome {
            action_id: action_id.into(),
            success: false,
            message: format!(
                "Unknown action `{action_id}`. Run `aegisctl actions` to list available actions."
            ),
        }
    }

    pub fn collect_activity(&self, limit: usize) -> Vec<ActivityEvent> {
        activity::collect_activity(&self.config, limit)
    }

    pub fn inspect_bios(&self) -> BiosReport {
        bios::inspect_bios()
    }

    pub fn provision_plan(&self, snapshot: &SystemSnapshot) -> Vec<ProvisionStep> {
        provision::build_provision_plan(snapshot)
    }

    pub fn flatpak_vault_apps(&self) -> Vec<vault_manager::FlatpakAppVaultInfo> {
        vault_manager::list_flatpak_apps_for_config(&self.config)
    }

    pub fn pending_vault_suggestions(&self) -> Vec<vault_manager::FlatpakAppVaultInfo> {
        vault_manager::pending_vault_suggestions(&self.config)
    }

    pub fn list_services(&self) -> services::ServicesReport {
        services::collect_services()
    }

    pub fn wallet_status(&self) -> wallet::WalletStatus {
        wallet::wallet_status()
    }

    pub fn dns_state(&self) -> dns_config::DnsLiveState {
        dns_config::inspect_dns_state(&self.config)
    }

    pub fn vpn_state(&self) -> vpn_config::VpnLiveState {
        vpn_config::inspect_vpn_state(&self.config)
    }

    pub fn opensnitch_state(&self) -> opensnitch_config::OpenSnitchLiveState {
        opensnitch_config::inspect_opensnitch_state(&self.config)
    }

    pub fn edr_status(&self) -> edr::EdrStatus {
        edr::inspect_edr_status()
    }
}
