pub mod activity;
pub mod bios;
pub mod config;
pub mod desktop_menus;
pub mod distro;
pub mod dns_config;
pub mod edr;
pub mod env;
pub mod hardening;
pub mod installer;
pub mod landlock_sandbox;
pub mod model;
pub mod opensnitch_config;
pub mod platform;
pub mod privacy;
pub mod provision;
pub mod provisioner;
pub mod report;
pub mod services;
pub mod shields;
pub mod sys;
pub mod vault_manager;
pub mod vault_monitor;
pub mod vpn_config;
pub mod wallet;
pub mod watch_guard;

use chrono::Utc;
use config::AegisConfig;
use env::{RealEnv, SystemEnv};
use model::{ActionOutcome, ActionSpec, ActivityEvent, BiosReport, ProvisionStep, Severity, SystemSnapshot};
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
        let platform = platform::detect_platform_with_env(env);
        let mut reports = Vec::with_capacity(self.shields.len());

        let mut score_sum: u32 = 0;
        let mut applicable_count: u32 = 0;
        let mut overall_status = Severity::Ok;

        for shield in &self.shields {
            let rep = shield.inspect_with_env(&self.config, &platform, env);
            if rep.applicable {
                score_sum += rep.score as u32;
                applicable_count += 1;
                match rep.status {
                    Severity::Critical => overall_status = Severity::Critical,
                    Severity::Warn if overall_status == Severity::Ok => overall_status = Severity::Warn,
                    _ => {}
                }
            }
            reports.push(rep);
        }

        let overall_score = if applicable_count == 0 {
            100
        } else {
            ((score_sum + applicable_count / 2) / applicable_count).min(100) as u8
        };

        SystemSnapshot {
            timestamp: Utc::now(),
            distro_name: self.config.distro_name.clone(),
            platform,
            overall_status,
            overall_score,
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
            &format!("Acción Aegis: {action_id}"),
            env,
        );
        for shield in &self.shields {
            if let Some(outcome) = shield.execute_action_with_env(action_id, &self.config, prefer_pkexec, env) {
                return outcome;
            }
        }
        ActionOutcome {
            action_id: action_id.into(),
            success: false,
            message: format!("Unknown action `{action_id}`. Run `aegisctl actions` to list available actions."),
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
