pub mod firewalls;
pub mod hardware_firmware;
pub mod isolation;
pub mod network_dns;
pub mod system_updates;
pub mod vaults;

use crate::config::AegisConfig;
use crate::env::{RealEnv, SystemEnv};
use crate::model::{ActionOutcome, ActionSpec, PlatformInfo, ShieldReport};

/// Modular Security Shield trait.
/// Each shield is an independent, self-contained security domain that can be
/// inspected, scored, and acted upon from both `aegisctl` and `aegis-ui`,
/// against the live host (`RealEnv`) or any simulated/container root (`SystemEnv`).
pub trait Shield: Send + Sync {
    fn id(&self) -> &'static str;
    fn name(&self) -> &'static str;
    fn tagline(&self) -> &'static str;

    fn inspect(&self, cfg: &AegisConfig, platform: &PlatformInfo) -> ShieldReport {
        self.inspect_with_env(cfg, platform, &RealEnv)
    }

    fn inspect_with_env(
        &self,
        cfg: &AegisConfig,
        platform: &PlatformInfo,
        env: &dyn SystemEnv,
    ) -> ShieldReport;

    fn actions(&self, cfg: &AegisConfig, platform: &PlatformInfo) -> Vec<ActionSpec> {
        self.actions_with_env(cfg, platform, &RealEnv)
    }

    fn actions_with_env(
        &self,
        cfg: &AegisConfig,
        platform: &PlatformInfo,
        env: &dyn SystemEnv,
    ) -> Vec<ActionSpec>;

    fn execute_action(
        &self,
        action_id: &str,
        cfg: &AegisConfig,
        prefer_pkexec: bool,
    ) -> Option<ActionOutcome> {
        self.execute_action_with_env(action_id, cfg, prefer_pkexec, &RealEnv)
    }

    fn execute_action_with_env(
        &self,
        action_id: &str,
        cfg: &AegisConfig,
        prefer_pkexec: bool,
        env: &dyn SystemEnv,
    ) -> Option<ActionOutcome>;
}

pub fn default_shields() -> Vec<Box<dyn Shield>> {
    vec![
        Box::new(network_dns::NetworkDnsShield),
        Box::new(firewalls::FirewallsShield),
        Box::new(hardware_firmware::HardwareFirmwareShield),
        Box::new(vaults::VaultsShield),
        Box::new(isolation::IsolationShield),
        Box::new(system_updates::SystemUpdatesShield),
    ]
}
