use crate::config::AegisConfig;
use crate::env::{RealEnv, SystemEnv};
use crate::model::{ActionOutcome, ActionSpec, CheckResult, PlatformInfo, ShieldReport};
use crate::shields::Shield;
use crate::vault_manager::access::{Mode, mounted_mode};
use crate::vault_monitor;
use crate::{l10n::tr, trf};
use serde::{Deserialize, Serialize};
use std::path::Path;

pub struct VaultsShield;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultMonitorState {
    pub autolock_enabled: bool,
    pub open_count: usize,
    pub total_apps: usize,
    pub vaults: Vec<VaultEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultEntry {
    pub name: String,
    pub device: String,
    pub mount_point: String,
    pub backend: String,
    pub open: bool,
    #[serde(default)]
    pub access_mode: Option<Mode>,
    pub apps: Vec<VaultAppEntry>,
    pub closing_in: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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
    if let Some(val) = env.read_sysctl("fs.suid_dumpable")
        && (!env.is_container_mode() || val == "0")
    {
        return val;
    }
    if env.is_container_mode()
        && let Some(conf) = env.read_file_trimmed(Path::new("/etc/sysctl.d/99-hardening.conf"))
    {
        for line in conf.lines() {
            let t = line.trim();
            if let Some((k, v)) = t.split_once('=')
                && k.trim() == "fs.suid_dumpable"
            {
                return v.trim().to_string();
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

        // 1. Vault auto-lock monitor (integrated natively in aegis-watchd, with legacy vault-autolockd fallback)
        let watchd_active = env.service_is_active("aegis-watchd.service", true);
        let legacy_active = env.service_is_active("vault-autolockd.service", true);
        let daemon_active = watchd_active || legacy_active;
        let state = load_vault_state_with_env(cfg, env);

        if daemon_active {
            let source = if watchd_active {
                "aegis-watchd"
            } else {
                "vault-autolockd"
            };
            if let Some(ref st) = state {
                if st.autolock_enabled {
                    checks.push(CheckResult::ok(
                        "vault-autolock",
                        "Vault Auto-Lock Monitor",
                        format!(
                            "Active via {source} (auto-lock ON; {} open vault(s), {} active app(s))",
                            st.open_count, st.total_apps
                        ),
                        30,
                    ));
                } else {
                    checks.push(CheckResult::warn(
                        "vault-autolock",
                        "Vault Auto-Lock Monitor",
                        format!("Monitor active via {source}, but auto-lock is currently PAUSED"),
                        "Toggle auto-lock back ON via `aegisctl action vault-toggle-autolock`",
                        30,
                    ));
                }
            } else {
                checks.push(CheckResult::ok(
                    "vault-autolock",
                    "Vault Auto-Lock Monitor",
                    format!("{source}.service is active"),
                    30,
                ));
            }
        } else {
            checks.push(CheckResult::warn(
                "vault-autolock",
                "Vault Auto-Lock Monitor",
                "aegis-watchd.service is not active",
                "Enable with `systemctl --user enable --now aegis-watchd.service`",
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
                                summaries
                                    .push(format!("{} (OPEN, auto-closing in {}s)", v.name, secs));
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

        let base = env.home_dir().join(".var/app");
        let registered = state.as_ref().is_some_and(|st| {
            st.vaults
                .iter()
                .any(|v| Path::new(&v.mount_point).starts_with(&base))
        }) || env
            .read_file(&env.home_dir().join(".config/plasmavaultrc"))
            .is_ok_and(|text| {
                crate::vault_manager::parse_plasmavaultrc(&text)
                    .iter()
                    .any(|v| Path::new(&v.mount_point).starts_with(&base))
            });
        let table = env
            .read_file(Path::new("/proc/self/mounts"))
            .or_else(|_| env.read_file(Path::new("/proc/mounts")));
        let counts = table
            .as_ref()
            .map(|text| flatpak_mounts(text, &base))
            .unwrap_or_default();
        if registered || counts.total() > 0 {
            checks.push(counts.report(table.is_ok()));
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
                label: if autolock_on {
                    "Pause Auto-Lock".into()
                } else {
                    "Enable Auto-Lock".into()
                },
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
            "vault-toggle-autolock" => Some(vault_monitor::toggle_autolock_with_env(env)),
            "vault-close-all" => Some(vault_monitor::close_all_open_vaults_with_env(env)),
            _ => None,
        }
    }
}

#[derive(Default, Debug, PartialEq)]
struct MountCounts {
    monitor: usize,
    interactive: usize,
    strict: usize,
}
impl MountCounts {
    fn total(&self) -> usize {
        self.monitor + self.interactive + self.strict
    }
    fn report(&self, readable: bool) -> CheckResult {
        let id = "vault-private-mounts";
        let title = tr("Access to Flatpak vaults");
        if !readable {
            return CheckResult::warn(
                id,
                title,
                tr("The effective access could not be verified."),
                tr("Check the desktop mounts."),
                40,
            );
        }
        let detail = trf!(
            "On the desktop: {total} · Monitoring only: {monitor} · Interactive: {interactive} · Strict: {strict}",
            total = self.total(),
            monitor = self.monitor,
            interactive = self.interactive,
            strict = self.strict
        );
        if self.monitor > 0 {
            CheckResult::warn(
                id,
                title,
                detail,
                tr(
                    "Vaults in monitoring mode allow access from other processes of the user. Review their mode in My vaults.",
                ),
                40,
            )
        } else {
            CheckResult::ok(id, title, detail, 40)
        }
    }
}

fn flatpak_mounts(table: &str, base: &Path) -> MountCounts {
    let mut counts = MountCounts::default();
    for line in table.lines() {
        let mut fields = line.split_whitespace();
        let Some(path) = fields.nth(1) else { continue };
        if Path::new(&path.replace("\\040", " ")).parent() != Some(base) {
            continue;
        }
        match fields.next().and_then(mounted_mode) {
            Some(Mode::Monitor) => counts.monitor += 1,
            Some(Mode::Interactive) => counts.interactive += 1,
            Some(Mode::Strict) => counts.strict += 1,
            None => {}
        }
    }
    counts
}

#[test]
fn count_only_direct_app_vault_mounts() {
    let table = r"dev /home/a\040b/.var/app/org.test.App fuse.gocryptfs rw
dev /home/a\040b/.var/app/org.test.Other tmpfs rw
dev /home/a\040b/Vaults/docs fuse.gocryptfs rw
dev /home/a\040b/.var/app/org.test.Game fuse.gocryptfs-strict rw
dev /home/a\040b/.var/app/org.test.Browser fuse.gocryptfs-strict rw
dev /home/a\040b/.var/app/org.test.Chat fuse.gocryptfs-interactive rw";
    let counts = flatpak_mounts(table, Path::new("/home/a b/.var/app"));
    assert_eq!(
        counts,
        MountCounts {
            monitor: 1,
            interactive: 1,
            strict: 2
        }
    );
    assert_eq!(counts.total(), 4);
}
