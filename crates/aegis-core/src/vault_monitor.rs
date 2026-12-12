//! Native Rust Vault Monitor & Auto-Lock Engine (replaces the legacy external KDE widget
//! and Python `vault-autolockd` daemon).
//!
//! Runs transparently inside `aegis-watchd` and feeds live state into `aegis-ui`, `aegis-gtk`,
//! `aegisctl`, and the KDE System Tray icon:
//! - Detects open `gocryptfs` / FUSE vaults from `~/.config/plasmavaultrc` + `/proc/mounts`.
//! - Scans `/proc/<pid>` (`cgroup`, `fd`, `cwd`, `maps`) by `st_dev` with zero subprocesses to
//!   identify which apps are currently using each open vault.
//! - Automatically closes idle vaults after `idle_seconds` (once all apps exit) or `grace_seconds`
//!   (if opened with no app accessing it), and publishes atomic JSON state at
//!   `$XDG_RUNTIME_DIR/vault-monitor.json`.

use crate::config::AegisConfig;
use crate::env::{RealEnv, SystemEnv};
use crate::model::ActionOutcome;
use crate::shields::vaults::{VaultAppEntry, VaultEntry, VaultMonitorState};
use crate::vault_manager;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const IGNORE_COMMS: &[&str] = &[
    "gocryptfs",
    "cryfs",
    "encfs",
    "fusermount",
    "fusermount3",
    "vault-autolockd",
    "aegis-watchd",
    "kded6",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultAutolockConfig {
    #[serde(default = "default_true")]
    pub autolock_enabled: bool,
    #[serde(default = "default_idle_secs")]
    pub idle_seconds: u64,
    #[serde(default = "default_grace_secs")]
    pub grace_seconds: u64,
    #[serde(default = "default_poll_secs")]
    pub poll_seconds: u64,
    #[serde(default = "default_true")]
    pub notify: bool,
}

fn default_true() -> bool {
    true
}
fn default_idle_secs() -> u64 {
    10
}
fn default_grace_secs() -> u64 {
    25
}
fn default_poll_secs() -> u64 {
    3
}

impl Default for VaultAutolockConfig {
    fn default() -> Self {
        Self {
            autolock_enabled: true,
            idle_seconds: 10,
            grace_seconds: 25,
            poll_seconds: 3,
            notify: true,
        }
    }
}

pub fn autolock_config_path_with_env(env: &dyn SystemEnv) -> PathBuf {
    env.home_dir().join(".config/vault-autolock.json")
}

pub fn load_autolock_config() -> VaultAutolockConfig {
    load_autolock_config_with_env(&RealEnv)
}

pub fn load_autolock_config_with_env(env: &dyn SystemEnv) -> VaultAutolockConfig {
    let p = autolock_config_path_with_env(env);
    env.read_file(&p)
        .ok()
        .and_then(|s| serde_json::from_str::<VaultAutolockConfig>(&s).ok())
        .unwrap_or_default()
}

pub fn save_autolock_config(cfg: &VaultAutolockConfig) -> Result<()> {
    save_autolock_config_with_env(cfg, &RealEnv)
}

pub fn save_autolock_config_with_env(
    cfg: &VaultAutolockConfig,
    env: &dyn SystemEnv,
) -> Result<()> {
    let p = autolock_config_path_with_env(env);
    let content = format!("{}\n", serde_json::to_string_pretty(cfg)?);
    env.write_file(&p, &content, 0o600)?;
    Ok(())
}

pub fn toggle_autolock() -> ActionOutcome {
    toggle_autolock_with_env(&RealEnv)
}

pub fn toggle_autolock_with_env(env: &dyn SystemEnv) -> ActionOutcome {
    let mut cfg = load_autolock_config_with_env(env);
    cfg.autolock_enabled = !cfg.autolock_enabled;
    match save_autolock_config_with_env(&cfg, env) {
        Ok(()) => ActionOutcome {
            action_id: "vault-toggle-autolock".into(),
            success: true,
            message: if cfg.autolock_enabled {
                "Autocierre de bóvedas ACTIVADO.".into()
            } else {
                "Autocierre de bóvedas PAUSADO.".into()
            },
        },
        Err(e) => ActionOutcome {
            action_id: "vault-toggle-autolock".into(),
            success: false,
            message: format!("Error guardando configuración de autocierre: {e}"),
        },
    }
}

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
        if mounted.contains(&mp_canon) || mounted.contains(&mp) {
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
            message: format!(
                "Cerradas: {}. Con errores: {}",
                if closed.is_empty() {
                    "ninguna".into()
                } else {
                    closed.join(", ")
                },
                failed.join(" | ")
            ),
        }
    } else if closed.is_empty() {
        ActionOutcome {
            action_id: "vault-close-all".into(),
            success: true,
            message: "No había ninguna bóveda abierta.".into(),
        }
    } else {
        ActionOutcome {
            action_id: "vault-close-all".into(),
            success: true,
            message: format!("Bóvedas cerradas: {}.", closed.join(", ")),
        }
    }
}

fn expand_tilde(path: &str, home: &Path) -> PathBuf {
    if let Some(rest) = path.strip_prefix("~/") {
        home.join(rest)
    } else if path == "~" {
        home.to_path_buf()
    } else {
        PathBuf::from(path)
    }
}

fn mounted_fuse_paths_with_env(env: &dyn SystemEnv) -> BTreeSet<PathBuf> {
    let mut set = BTreeSet::new();
    let Ok(mounts) = env.read_file(Path::new("/proc/mounts")) else {
        return set;
    };
    for line in mounts.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 3 && parts[2].starts_with("fuse.") {
            let mp = parts[1].replace("\\040", " ");
            let p = PathBuf::from(&mp);
            if let Ok(canon) = fs::canonicalize(&p) {
                set.insert(canon);
            }
            set.insert(p);
        }
    }
    set
}

fn flatpak_id_for_mount(mount_point: &Path) -> Option<String> {
    let comps: Vec<String> = mount_point
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_string())
        .collect();
    if comps.len() >= 3 && comps[comps.len() - 3] == ".var" && comps[comps.len() - 2] == "app" {
        return Some(comps[comps.len() - 1].clone());
    }
    None
}

fn friendly_app_name(pid_dir: &Path, comm: &str) -> String {
    if let Ok(cgroup) = fs::read_to_string(pid_dir.join("cgroup")) {
        if let Some(idx) = cgroup.find("app-flatpak-") {
            let rest = &cgroup[idx + "app-flatpak-".len()..];
            let app_id = rest.split('-').next().unwrap_or("");
            if let Some(short) = app_id.rsplit('.').next() {
                if !short.is_empty() {
                    return format!("{short} (Flatpak)");
                }
            }
        }
    }

    let lower = comm.to_lowercase();
    if lower.contains("steam") || lower.contains("pressure-vessel") {
        return "Steam".into();
    }
    if lower.contains("wine")
        || lower.contains("proton")
        || lower.contains("wineserver")
        || lower.contains("reaper")
    {
        return "Steam / Proton".into();
    }
    if lower.contains("chromium") || lower.contains("chrome") || lower.contains("cobalt") {
        return "Chromium".into();
    }
    if lower.contains("firefox")
        || lower.contains("gecko")
        || lower.contains("web content")
        || lower.contains("isolated web")
    {
        return "Firefox".into();
    }
    if lower.contains("telegram") {
        return "Telegram".into();
    }
    if lower.contains("signal") {
        return "Signal".into();
    }
    if lower.contains("dolphin") {
        return "Dolphin".into();
    }
    if lower.contains("konsole") {
        return "Konsole".into();
    }
    if lower.contains("bwrap") {
        if let Ok(raw) = fs::read(pid_dir.join("cmdline")) {
            let cmd = String::from_utf8_lossy(&raw).to_lowercase();
            for known in ["steam", "firefox", "chromium", "telegram", "signal", "zapzap"] {
                if cmd.contains(known) {
                    let mut chars = known.chars();
                    let cap = match chars.next() {
                        Some(c) => format!("{}{}", c.to_uppercase(), chars.as_str()),
                        None => known.to_string(),
                    };
                    return format!("{cap} (Flatpak)");
                }
            }
        }
    }
    comm.to_string()
}

/// Linux `major(dev)` and `minor(dev)` extraction matching glibc/sysmacros.
fn dev_major_minor(dev: u64) -> (u64, u64) {
    let major = ((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff);
    let minor = (dev & 0xff) | ((dev >> 12) & !0xff);
    (major, minor)
}

/// Scans `/proc/<pid>` for live processes accessing `mount_point` (via Flatpak cgroup, open FDs,
/// working directory, or memory-mapped files) with zero subprocesses.
pub fn scan_vault_apps(mount_point: &Path) -> Vec<VaultAppEntry> {
    let Ok(meta) = fs::metadata(mount_point) else {
        return Vec::new();
    };
    let target_dev = meta.dev();
    let (maj, min) = dev_major_minor(target_dev);
    let target_hex_dev = format!("{maj:02x}:{min:02x}");
    let fp_needle = flatpak_id_for_mount(mount_point).map(|id| format!("app-flatpak-{id}-"));
    let my_uid = crate::sys::current_uid();
    let my_pid = std::process::id();

    let mut grouped: BTreeMap<String, (BTreeSet<u32>, usize)> = BTreeMap::new();

    let Ok(entries) = fs::read_dir("/proc") else {
        return Vec::new();
    };

    for entry in entries.flatten() {
        let fname = entry.file_name();
        let Some(pid_str) = fname.to_str() else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        if pid == my_pid {
            continue;
        }
        let pdir = entry.path();
        let Ok(pmeta) = fs::metadata(&pdir) else {
            continue;
        };
        if pmeta.uid() != my_uid {
            continue;
        }
        let Ok(comm_raw) = fs::read_to_string(pdir.join("comm")) else {
            continue;
        };
        let comm = comm_raw.trim();
        if IGNORE_COMMS.contains(&comm) {
            continue;
        }

        let mut handles = 0usize;

        // 0. Flatpak app cgroup check
        if let Some(ref needle) = fp_needle {
            if let Ok(cg) = fs::read_to_string(pdir.join("cgroup")) {
                if cg.contains(needle.as_str()) {
                    handles += 1;
                }
            }
        }

        // 1. Open file descriptors
        if let Ok(fds) = fs::read_dir(pdir.join("fd")) {
            for fd in fds.flatten() {
                if let Ok(m) = fs::metadata(fd.path()) {
                    if m.dev() == target_dev {
                        handles += 1;
                    }
                }
            }
        }

        // 2. Current working directory
        if let Ok(m) = fs::metadata(pdir.join("cwd")) {
            if m.dev() == target_dev {
                handles += 1;
            }
        }

        // 3. Memory-mapped files (SQLite/caches)
        if handles == 0 {
            if let Ok(maps) = fs::read_to_string(pdir.join("maps")) {
                for line in maps.lines() {
                    if let Some(dev_col) = line.split_whitespace().nth(3) {
                        if dev_col == target_hex_dev {
                            handles += 1;
                            break;
                        }
                    }
                }
            }
        }

        if handles > 0 {
            let app = friendly_app_name(&pdir, comm);
            let slot = grouped.entry(app).or_insert_with(|| (BTreeSet::new(), 0));
            slot.0.insert(pid);
            slot.1 += handles;
        }
    }

    let mut result: Vec<VaultAppEntry> = grouped
        .into_iter()
        .map(|(name, (pids, handles))| VaultAppEntry {
            name,
            processes: pids.len(),
            handles,
        })
        .collect();
    result.sort_by(|a, b| b.handles.cmp(&a.handles).then_with(|| a.name.cmp(&b.name)));
    result
}

#[derive(Debug, Clone)]
struct VaultIdleTracker {
    opened_at: Instant,
    had_apps: bool,
    empty_since: Option<Instant>,
    closing_sent: bool,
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

        let mut vault_states = Vec::with_capacity(vaults_cfg.len());
        let mut open_count = 0usize;
        let mut total_apps = 0usize;
        let mut auto_closed = Vec::new();

        for v in vaults_cfg {
            let mp = expand_tilde(&v.mount_point, &env.home_dir());
            let mp_canon = fs::canonicalize(env.resolve_path(&mp)).unwrap_or_else(|_| mp.clone());
            let is_open = mounts.contains(&mp_canon) || mounts.contains(&mp);

            if !is_open {
                self.trackers.remove(&v.device);
                vault_states.push(VaultEntry {
                    name: v.name,
                    device: v.device,
                    mount_point: mp.to_string_lossy().to_string(),
                    backend: v.backend,
                    open: false,
                    apps: Vec::new(),
                    closing_in: None,
                });
                continue;
            }

            let apps = if env.is_container_mode() {
                Vec::new()
            } else {
                scan_vault_apps(&mp_canon)
            };

            let st = self
                .trackers
                .entry(v.device.clone())
                .or_insert_with(|| VaultIdleTracker {
                    opened_at: now,
                    had_apps: false,
                    empty_since: None,
                    closing_sent: false,
                });

            let mut closing_in: Option<i64> = None;
            let mut still_open = true;

            if !apps.is_empty() {
                st.had_apps = true;
                st.empty_since = None;
                st.closing_sent = false;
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
                } else if !st.closing_sent {
                    st.closing_sent = true;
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
                }
            } else {
                st.empty_since = None;
                st.closing_sent = false;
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
