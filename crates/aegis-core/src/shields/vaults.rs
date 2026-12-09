use crate::config::AegisConfig;
use crate::env::{RealEnv, SystemEnv};
use crate::model::{ActionOutcome, ActionSpec, CheckResult, PlatformInfo, ShieldReport};
use crate::shields::Shield;
use serde::Deserialize;
use std::path::Path;

pub struct VaultsShield;

#[derive(Debug, Clone, Deserialize)]
pub struct VaultMonitorState {
    pub autolock_enabled: bool,
    pub open_count: usize,
    pub total_apps: usize,
    pub vaults: Vec<VaultEntry>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct VaultEntry {
    pub name: String,
    pub device: String,
    pub mount_point: String,
    pub backend: String,
    pub open: bool,
    pub apps: Vec<VaultAppEntry>,
    pub closing_in: Option<i64>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct VaultAppEntry {
    pub name: String,
    pub processes: usize,
    pub handles: usize,
}

pub fn load_vault_state(cfg: &AegisConfig) -> Option<VaultMonitorState> {
    load_vault_state_with_env(cfg, &RealEnv)
}

pub fn load_vault_state_with_env(
    cfg: &AegisConfig,
    env: &dyn SystemEnv,
) -> Option<VaultMonitorState> {
    let path = cfg.vault_state_path_with_env(env);
    let txt = env.read_file(&path).ok()?;
    serde_json::from_str(&txt).ok()
}

fn read_suid_dumpable(env: &dyn SystemEnv) -> String {
    if let Some(val) = env.read_sysctl("fs.suid_dumpable") {
        if !env.is_container_mode() || val == "0" {
            return val;
        }
    }
    if env.is_container_mode() {
        if let Some(conf) = env.read_file_trimmed(Path::new("/etc/sysctl.d/99-hardening.conf")) {
            for line in conf.lines() {
                let t = line.trim();
                if let Some((k, v)) = t.split_once('=') {
                    if k.trim() == "fs.suid_dumpable" {
                        return v.trim().to_string();
                    }
                }
            }
        }
    }
    String::new()
}

impl Shield for VaultsShield {
    fn id(&self) -> &'static str {
        "vaults"
    }

    fn name(&self) -> &'static str {
        "Vaults & Data"
    }

    fn tagline(&self) -> &'static str {
        "Encrypted Plasma Vaults, live file-access auto-lock, and memory dump protection"
    }

    fn inspect_with_env(
        &self,
        cfg: &AegisConfig,
        platform: &PlatformInfo,
        env: &dyn SystemEnv,
    ) -> ShieldReport {
        let mut checks = Vec::new();

        // 1. Vault auto-lock daemon
        let daemon_active = env.service_is_active("vault-autolockd.service", true);
        let state = load_vault_state_with_env(cfg, env);

        if daemon_active {
            if let Some(ref st) = state {
                if st.autolock_enabled {
                    checks.push(CheckResult::ok(
                        "vault-autolock",
                        "Vault Auto-Lock Daemon",
                        format!(
                            "Active (auto-lock ON; {} open vault(s), {} active app(s))",
                            st.open_count, st.total_apps
                        ),
                        30,
                    ));
                } else {
                    checks.push(CheckResult::warn(
                        "vault-autolock",
                        "Vault Auto-Lock Daemon",
                        "Daemon running, but auto-lock is currently PAUSED",
                        "Toggle auto-lock back ON via `aegisctl action vault-toggle-autolock`",
                        30,
                    ));
                }
            } else {
                checks.push(CheckResult::ok(
                    "vault-autolock",
                    "Vault Auto-Lock Daemon",
                    "vault-autolockd.service is active",
                    30,
                ));
            }
        } else {
            checks.push(CheckResult::warn(
                "vault-autolock",
                "Vault Auto-Lock Daemon",
                "vault-autolockd.service is not active",
                "Enable with `systemctl --user enable --now vault-autolockd.service`",
                30,
            ));
        }

        // 2. Configured vaults & live access summary
        if let Some(ref st) = state {
            if st.vaults.is_empty() {
                checks.push(CheckResult::warn(
                    "vault-inventory",
                    "Encrypted Vaults",
                    "No Plasma Vaults configured",
                    "Create a gocryptfs vault in KDE Plasma Vaults for sensitive browser/app profiles",
                    35,
                ));
            } else {
                let mut summaries = Vec::new();
                for v in &st.vaults {
                    if v.open {
                        if v.apps.is_empty() {
                            if let Some(secs) = v.closing_in {
                                summaries.push(format!("{} (OPEN, auto-closing in {}s)", v.name, secs));
                            } else {
                                summaries.push(format!("{} (OPEN, 0 apps)", v.name));
                            }
                        } else {
                            let app_names: Vec<String> = v
                                .apps
                                .iter()
                                .map(|a| format!("{} [{}f]", a.name, a.handles))
                                .collect();
                            summaries.push(format!("{} (OPEN: {})", v.name, app_names.join(", ")));
                        }
                    } else {
                        summaries.push(format!("{} (LOCKED/{})", v.name, v.backend));
                    }
                }
                checks.push(CheckResult::ok(
                    "vault-inventory",
                    "Encrypted Vaults & Live Access",
                    summaries.join(" | "),
                    35,
                ));
            }
        } else {
            // Fallback check directly via /proc/mounts
            let mounted = env
                .read_file_trimmed(Path::new("/proc/mounts"))
                .map(|m| m.lines().filter(|l| l.contains("fuse.gocryptfs")).count())
                .unwrap_or(0);
            checks.push(CheckResult::ok(
                "vault-inventory",
                "Encrypted Vaults (Fallback /proc/mounts)",
                format!("{mounted} gocryptfs vault mount(s) currently active"),
                35,
            ));
        }

        // 3. Coredump protection (prevents RAM secrets leaking outside encrypted vault)
        let coredump_cfg = env
            .read_file_trimmed(Path::new("/etc/systemd/coredump.conf.d/10-disable.conf"))
            .unwrap_or_default();
        let storage_none = coredump_cfg.contains("Storage=none");
        let suid_dump = read_suid_dumpable(env);

        if storage_none && suid_dump == "0" {
            checks.push(CheckResult::ok(
                "coredumps-disabled",
                "Memory Coredump Protection",
                "systemd-coredump Storage=none and fs.suid_dumpable=0",
                35,
            ));
        } else {
            checks.push(CheckResult::warn(
                "coredumps-disabled",
                "Memory Coredump Protection",
                format!(
                    "Storage=none: {storage_none}, fs.suid_dumpable={}",
                    if suid_dump.is_empty() { "?" } else { &suid_dump }
                ),
                "Disable coredumps in `/etc/systemd/coredump.conf.d/10-disable.conf` and set `fs.suid_dumpable=0`",
                35,
            ));
        }

        ShieldReport::from_checks(
            self.id(),
            self.name(),
            self.tagline(),
            checks,
            self.actions_with_env(cfg, platform, env),
        )
    }

    fn actions_with_env(
        &self,
        cfg: &AegisConfig,
        _platform: &PlatformInfo,
        env: &dyn SystemEnv,
    ) -> Vec<ActionSpec> {
        let state = load_vault_state_with_env(cfg, env);
        let autolock_on = state.as_ref().map(|s| s.autolock_enabled).unwrap_or(true);
        vec![
            ActionSpec {
                id: "vault-toggle-autolock".into(),
                shield_id: self.id().into(),
                label: if autolock_on { "Pause Auto-Lock".into() } else { "Enable Auto-Lock".into() },
                description: "Toggle automatic vault closing when all accessing apps exit".into(),
                requires_root: false,
            },
            ActionSpec {
                id: "vault-close-all".into(),
                shield_id: self.id().into(),
                label: "Lock All Vaults".into(),
                description: "Ask KDE Plasma Vault to lock all open vaults immediately".into(),
                requires_root: false,
            },
        ]
    }

    fn execute_action_with_env(
        &self,
        action_id: &str,
        _cfg: &AegisConfig,
        _prefer_pkexec: bool,
        env: &dyn SystemEnv,
    ) -> Option<ActionOutcome> {
        match action_id {
            "vault-toggle-autolock" => {
                let bin = env.home_dir().join(".local/bin/vault-autolockd");
                let bin_str = bin.to_string_lossy().to_string();
                let program = if env.path_exists(&bin) {
                    bin_str
                } else {
                    "vault-autolockd".into()
                };
                let res = env.run_cmd(&program, &["--toggle-autolock"]);
                Some(match res {
                    Ok(out) if out.success => ActionOutcome {
                        action_id: action_id.into(),
                        success: true,
                        message: format!("Vault auto-lock switched to: {}", out.stdout.trim()),
                    },
                    Ok(out) => ActionOutcome {
                        action_id: action_id.into(),
                        success: false,
                        message: format!("Toggle failed: {}", out.stderr.trim()),
                    },
                    Err(e) => ActionOutcome {
                        action_id: action_id.into(),
                        success: false,
                        message: format!("Failed to run vault-autolockd: {e}"),
                    },
                })
            }
            "vault-close-all" => {
                let res = env.run_cmd(
                    "busctl",
                    &[
                        "--user",
                        "call",
                        "org.kde.kded6",
                        "/modules/plasmavault",
                        "org.kde.plasmavault",
                        "closeAllVaults",
                    ],
                );
                Some(match res {
                    Ok(out) if out.success => ActionOutcome {
                        action_id: action_id.into(),
                        success: true,
                        message: "Requested KDE Plasma Vault to close all open vaults.".into(),
                    },
                    Ok(out) => ActionOutcome {
                        action_id: action_id.into(),
                        success: false,
                        message: format!("closeAllVaults failed: {}", out.stderr.trim()),
                    },
                    Err(e) => ActionOutcome {
                        action_id: action_id.into(),
                        success: false,
                        message: format!("D-Bus error: {e}"),
                    },
                })
            }
            _ => None,
        }
    }
}
