//! Native Rust Vault Monitor & Auto-Lock Engine (replaces the legacy external KDE widget
//! and Python `vault-autolockd` daemon).
//!
//! Runs transparently inside `aegis-watchd` and feeds live state into `aegis-ui`, `aegis-gtk`,
//! `aegisctl`, and the KDE System Tray icon:
//! - Detects open `gocryptfs` / FUSE vaults from `~/.config/plasmavaultrc` + `/proc/mounts`.
//! - Scans `/proc/<pid>` (`cgroup`, `fd`, `cwd`, `maps`) by `st_dev` with zero subprocesses to
//!   identify which apps are currently using each open vault. While one known process keeps using
//!   it, only that process is checked.
//! - Automatically closes idle vaults after `idle_seconds` (once all apps exit) or `grace_seconds`
//!   (if opened with no app accessing it), and publishes atomic JSON state at
//!   `$XDG_RUNTIME_DIR/vault-monitor.json`.

mod autolock;
mod scan;
use crate::config::AegisConfig;
use crate::env::{RealEnv, SystemEnv};
use crate::model::ActionOutcome;
use crate::shields::vaults::{VaultEntry, VaultMonitorState};
use crate::vault_manager;
use crate::{
    l10n::{tr, trc},
    trf,
};
pub use autolock::{
    OpenMode, VaultAutolockConfig, autolock_config_path_with_env, load_autolock_config,
    load_autolock_config_with_env, save_autolock_config, save_autolock_config_with_env,
    toggle_autolock, toggle_autolock_with_env,
};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Closes all currently mounted vaults configured in `~/.config/plasmavaultrc`.
pub fn close_all_open_vaults() -> ActionOutcome {
    close_all_open_vaults_with_env(&RealEnv)
}

pub fn close_all_open_vaults_with_env(env: &dyn SystemEnv) -> ActionOutcome {
    let rc_path = env.home_dir().join(".config/plasmavaultrc");
    let content = env.read_file(&rc_path).unwrap_or_default();
    let records = vault_manager::parse_plasmavaultrc(&content);
    let mounted = mounted_fuse_paths_with_env(env);

    let mut closed = Vec::new();
    let mut failed = Vec::new();

    for rec in records {
        let mp = expand_tilde(&rec.mount_point, &env.home_dir());
        let mp_canon = fs::canonicalize(env.resolve_path(&mp)).unwrap_or_else(|_| mp.clone());
        if mounted.contains_key(&mp_canon) || mounted.contains_key(&mp) {
            let res = vault_manager::close_vault_by_device_with_env(&rec.device, env);
            if res.success {
                closed.push(rec.name);
            } else {
                failed.push(format!("{}: {}", rec.name, res.message));
            }
        }
    }

    if !failed.is_empty() {
        ActionOutcome {
            action_id: "vault-close-all".into(),
            success: false,
            message: trf!(
                "Closed: {closed}. With errors: {failed}",
                closed = if closed.is_empty() {
                    trc("vaults", "none").into()
                } else {
                    closed.join(", ")
                },
                failed = failed.join(" | ")
            ),
        }
    } else if closed.is_empty() {
        ActionOutcome {
            action_id: "vault-close-all".into(),
            success: true,
            message: tr("There was no open vault.").into(),
        }
    } else {
        ActionOutcome {
            action_id: "vault-close-all".into(),
            success: true,
            message: trf!("Vaults closed: {n}.", n = closed.join(", ")),
        }
    }
}

fn expand_tilde(path: &str, home: &Path) -> PathBuf {
    vault_manager::expand_tilde_path(path, home)
}

fn mounted_fuse_paths_with_env(
    env: &dyn SystemEnv,
) -> BTreeMap<PathBuf, Option<crate::vault_manager::access::Mode>> {
    let mut set = BTreeMap::new();
    let Ok(mounts) = env.read_file(Path::new("/proc/mounts")) else {
        return set;
    };
    for line in mounts.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 3 && parts[2].starts_with("fuse.") {
            let mode = crate::vault_manager::access::mounted_mode(parts[2]);
            let mp = parts[1].replace("\\040", " ");
            let p = PathBuf::from(&mp);
            if let Ok(canon) = fs::canonicalize(&p) {
                set.insert(canon, mode);
            }
            set.insert(p, mode);
        }
    }
    set
}

const AUTO_CLOSE_RETRY: Duration = Duration::from_secs(15);
/// How often the list of applications is renewed while nothing else asks for it.
const RENEW: Duration = Duration::from_secs(30);
/// Flatpak says that the application runs, but none of its processes shows the vault. It may use a
/// private portal, so only asking again tells when it ends.
const ASK_FLATPAK: Duration = Duration::from_secs(10);

#[derive(Debug, Clone)]
struct VaultIdleTracker {
    opened_at: Instant,
    had_apps: bool,
    empty_since: Option<Instant>,
    last_close_attempt: Option<Instant>,
    looked: Option<Instant>,
    usage: scan::Usage,
    /// Whether Flatpak says that the application of the vault runs.
    running: bool,
}

impl VaultIdleTracker {
    fn new(now: Instant) -> Self {
        Self {
            opened_at: now,
            had_apps: false,
            empty_since: None,
            last_close_attempt: None,
            looked: None,
            usage: scan::Usage::default(),
            running: false,
        }
    }

    /// Whether every process has to be checked again. A vault that may close is always checked,
    /// so it never closes with old information.
    fn must_look(&self, now: Instant, autolock: bool, mount: &Path) -> bool {
        let Some(looked) = self.looked else {
            return true;
        };
        let wait = if self.usage.witness.is_some() {
            RENEW
        } else if self.running {
            ASK_FLATPAK
        } else if !autolock {
            RENEW
        } else if self.last_close_attempt.is_some() {
            AUTO_CLOSE_RETRY
        } else {
            Duration::ZERO
        };
        now.duration_since(looked) >= wait
            || self
                .usage
                .witness
                .is_some_and(|pid| !scan::still_uses(pid, mount))
    }
}

/// Stateful native Vault Monitor & Auto-Lock engine hosted inside `aegis-watchd`.
#[derive(Debug, Default)]
pub struct VaultMonitorEngine {
    trackers: HashMap<String, VaultIdleTracker>,
}

impl VaultMonitorEngine {
    pub fn new() -> Self {
        Self::default()
    }

    /// Finds out who uses the open vaults, if what is already known may have changed.
    fn look(
        &mut self,
        open: &[(&vault_manager::PlasmaVaultRecord, PathBuf)],
        now: Instant,
        autolock: bool,
        env: &dyn SystemEnv,
    ) {
        for (v, _) in open {
            self.trackers
                .entry(v.device.clone())
                .or_insert_with(|| VaultIdleTracker::new(now));
        }
        if !open
            .iter()
            .any(|(v, mount)| self.trackers[&v.device].must_look(now, autolock, mount))
        {
            return;
        }
        let mounts: Vec<&Path> = open.iter().map(|(_, mount)| mount.as_path()).collect();
        let home = env.home_dir();
        let running = std::cell::OnceCell::new();
        for ((v, _), usage) in open.iter().zip(scan::scan(&mounts)) {
            let Some(tracker) = self.trackers.get_mut(&v.device) else {
                continue;
            };
            tracker.running = usage.witness.is_none()
                && env.is_live_desktop()
                && vault_manager::runtime::app_id(&home, v).is_some_and(|id| {
                    running
                        .get_or_init(|| vault_manager::runtime::RunningApps::query(env))
                        .as_ref()
                        .map_or(true, |ids| ids.contains(id))
                });
            tracker.usage = usage;
            tracker.looked = Some(now);
        }
    }

    /// Runs one lightweight scan & auto-lock tick, writes `$XDG_RUNTIME_DIR/vault-monitor.json`,
    /// and returns `(live_state, newly_auto_closed_vault_names)`.
    pub fn tick(
        &mut self,
        aegis_cfg: &AegisConfig,
        env: &dyn SystemEnv,
    ) -> (VaultMonitorState, Vec<String>) {
        let cfg = load_autolock_config_with_env(env);
        let autolock = cfg.autolock_enabled;
        let idle_secs = cfg.idle_seconds.max(3);
        let grace_secs = cfg.grace_seconds.max(5);

        let now = Instant::now();
        let mounts = mounted_fuse_paths_with_env(env);
        let rc_path = env.home_dir().join(".config/plasmavaultrc");
        let rc_content = env.read_file(&rc_path).unwrap_or_default();
        let vaults_cfg = vault_manager::parse_plasmavaultrc(&rc_content);

        let open_mount = |v: &vault_manager::PlasmaVaultRecord| {
            let mp = expand_tilde(&v.mount_point, &env.home_dir());
            let canon = fs::canonicalize(env.resolve_path(&mp)).unwrap_or_else(|_| mp.clone());
            let mode = mounts.get(&canon).or_else(|| mounts.get(&mp)).copied();
            (mp, canon, mode)
        };
        if !env.is_container_mode() {
            let open: Vec<_> = vaults_cfg
                .iter()
                .filter_map(|v| {
                    let (_, canon, mode) = open_mount(v);
                    mode.map(|_| (v, canon))
                })
                .collect();
            self.look(&open, now, autolock, env);
        }
        let mut vault_states = Vec::with_capacity(vaults_cfg.len());
        let mut open_count = 0usize;
        let mut total_apps = 0usize;
        let mut auto_closed = Vec::new();

        for v in vaults_cfg {
            let (mp, _, mounted) = open_mount(&v);
            let Some(access_mode) = mounted else {
                self.trackers.remove(&v.device);
                vault_states.push(VaultEntry {
                    name: v.name,
                    device: v.device,
                    mount_point: mp.to_string_lossy().to_string(),
                    backend: v.backend,
                    open: false,
                    access_mode: None,
                    apps: Vec::new(),
                    closing_in: None,
                });
                continue;
            };

            let st = self
                .trackers
                .entry(v.device.clone())
                .or_insert_with(|| VaultIdleTracker::new(now));
            let apps = st.usage.apps.clone();

            let mut closing_in: Option<i64> = None;
            let mut still_open = true;

            if st.running || !apps.is_empty() {
                st.had_apps = true;
                st.empty_since = None;
                st.last_close_attempt = None;
            } else if autolock {
                let empty_since = *st.empty_since.get_or_insert(now);
                let (wait_limit, base_time) = if st.had_apps {
                    (idle_secs, empty_since)
                } else {
                    (grace_secs, st.opened_at)
                };
                let elapsed = now.duration_since(base_time).as_secs();
                if elapsed < wait_limit {
                    closing_in = Some((wait_limit - elapsed) as i64);
                } else {
                    let retry_ready = st
                        .last_close_attempt
                        .is_none_or(|t| now.duration_since(t) >= AUTO_CLOSE_RETRY);
                    if retry_ready {
                        st.last_close_attempt = Some(now);
                        let res = vault_manager::close_vault_by_device_with_env(&v.device, env);
                        if res.success {
                            still_open = false;
                            self.trackers.remove(&v.device);
                            if cfg.notify {
                                auto_closed.push(v.name.clone());
                            }
                        } else {
                            closing_in = Some(0);
                        }
                    } else {
                        closing_in = Some(0);
                    }
                }
            } else {
                st.empty_since = None;
                st.last_close_attempt = None;
            }

            if still_open {
                open_count += 1;
                total_apps += apps.len();
            }

            vault_states.push(VaultEntry {
                name: v.name,
                device: v.device,
                mount_point: mp.to_string_lossy().to_string(),
                backend: v.backend,
                open: still_open,
                access_mode: access_mode.filter(|_| still_open),
                apps: if still_open { apps } else { Vec::new() },
                closing_in: if still_open { closing_in } else { None },
            });
        }

        let state = VaultMonitorState {
            autolock_enabled: autolock,
            open_count,
            total_apps,
            vaults: vault_states,
        };

        // Publish compatible atomic JSON state at $XDG_RUNTIME_DIR/vault-monitor.json
        let state_path = aegis_cfg.vault_state_path_with_env(env);
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let payload = serde_json::json!({
            "timestamp": ts,
            "autolock_enabled": state.autolock_enabled,
            "idle_seconds": idle_secs,
            "grace_seconds": grace_secs,
            "open_count": state.open_count,
            "total_apps": state.total_apps,
            "vaults": state.vaults,
        });
        if let Ok(txt) = serde_json::to_string(&payload) {
            let real_path = env.resolve_path(&state_path);
            if let Some(parent) = real_path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let tmp = real_path.with_extension("json.tmp");
            if fs::write(&tmp, format!("{txt}\n")).is_ok() {
                let _ = fs::rename(&tmp, &real_path);
            }
        }

        (state, auto_closed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_vault_is_checked_again_only_when_something_may_have_changed() {
        let start = Instant::now();
        let after = |secs| start + Duration::from_secs(secs);
        let mount = Path::new("/nonexistent");
        let mut tracker = VaultIdleTracker::new(start);
        assert!(tracker.must_look(start, false, mount));
        tracker.looked = Some(start);
        // Nobody uses it, so it may close at any moment.
        assert!(tracker.must_look(after(3), true, mount));
        assert!(!tracker.must_look(after(3), false, mount));
        assert!(tracker.must_look(after(30), false, mount));
        tracker.last_close_attempt = Some(start);
        assert!(!tracker.must_look(after(14), true, mount));
        assert!(tracker.must_look(after(15), true, mount));
        tracker.running = true;
        assert!(!tracker.must_look(after(9), true, mount));
        assert!(tracker.must_look(after(10), true, mount));
        // The process that used it is gone.
        tracker.usage.witness = Some(u32::MAX);
        assert!(tracker.must_look(after(1), true, mount));
    }
}
