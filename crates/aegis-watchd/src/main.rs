//! `aegis-watchd` — Distro Background Health, Driver-Sync & Update Watchdog.
//!
//! Monitors silently in user space and sends deduplicated KDE desktop notifications for:
//!   1. Staged OS updates (`rpm-ostree` / `bootc`) ready for next reboot (with security advisory count)
//!   2. Background Flatpak app/runtime updates completed (listing updated apps & restart hint)
//!   3. NVIDIA host driver <-> Flatpak `GL.nvidia-*` runtime mismatches (plus auto-sync trigger!)
//!   4. Podman container image updates (e.g. Blocky updated in background)
//!   5. Real-time Aegis Security Shield degradations & recoveries (Warn / Critical transitions)
//!   6. Sensitive unprotected Flatpak encryption suggestions (with "Encrypt" / "Don't remind me" actions)

mod tray;

use aegis_core::AegisEngine;
use aegis_core::config::AegisConfig;
use aegis_core::edr;
use aegis_core::env::RealEnv;
use aegis_core::model::Severity;
use aegis_core::privacy;
use aegis_core::shields::vaults::load_vault_state;
use aegis_core::sys::{read_file_trimmed, run_cmd};
use aegis_core::vault_manager;
use aegis_core::vault_monitor::VaultMonitorEngine;
use aegis_core::watch_guard;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};
use tray::{TrayHandle, TraySnapshot};

#[derive(Debug, Default, Serialize, Deserialize)]
struct WatchState {
    initialized: bool,
    last_staged_ostree_commit: Option<String>,
    last_flatpak_commits: BTreeMap<String, String>,
    last_nvidia_mismatch: Option<String>,
    last_blocky_image_id: Option<String>,
    last_shield_statuses: BTreeMap<String, Severity>,
    #[serde(default)]
    notified_vault_suggestions: BTreeSet<String>,
    #[serde(default)]
    notified_edr_alerts: BTreeSet<String>,
    #[serde(default)]
    persistence_fingerprints: BTreeMap<String, String>,
}

fn state_path() -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
    PathBuf::from(home).join(".local/state/aegis/watchd-state.json")
}

fn load_state() -> WatchState {
    let p = state_path();
    fs::read_to_string(p)
        .ok()
        .and_then(|txt| serde_json::from_str(&txt).ok())
        .unwrap_or_default()
}

fn save_state(state: &WatchState) {
    let p = state_path();
    if let Some(parent) = p.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(txt) = serde_json::to_string_pretty(state) {
        let tmp = p.with_extension("json.tmp");
        if fs::write(&tmp, txt).is_ok() {
            let _ = fs::rename(&tmp, &p);
        }
    }
}

fn shield_to_page(shield_id: &str) -> &'static str {
    match shield_id {
        "network-dns" => "dns",
        "firewalls" => "opensnitch",
        "hardware-firmware" => "firmware",
        "vaults" => "vaults",
        _ => "overview",
    }
}

/// Sends a clickable KDE desktop notification: clicking the notification body (`default`)
/// or the action button (`open`) opens `aegis-ui --page <page>` directly on the relevant view.
fn notify_page(
    urgency: &str,
    icon: &str,
    title: &str,
    body: &str,
    page: &'static str,
    action_label: &'static str,
    interactive: bool,
) {
    if !interactive {
        let _ = run_cmd(
            "notify-send",
            &[
                "-a",
                "Aegis Watchdog",
                "-u",
                urgency,
                "-i",
                icon,
                title,
                body,
            ],
        );
        return;
    }

    let urgency = urgency.to_string();
    let icon = icon.to_string();
    let title = title.to_string();
    let body = body.to_string();
    let open_arg = format!("open={action_label}");

    thread::spawn(move || {
        let Ok(out) = run_cmd(
            "notify-send",
            &[
                "-a",
                "Aegis Watchdog",
                "-u",
                &urgency,
                "-i",
                &icon,
                "-A",
                "default=Abrir en Aegis",
                "-A",
                &open_arg,
                &title,
                &body,
            ],
        ) else {
            return;
        };

        let clicked = out.stdout.trim();
        if clicked == "default" || clicked == "open" {
            tray::open_aegis_page(page);
        }
    });
}

fn notify(urgency: &str, icon: &str, title: &str, body: &str) {
    notify_page(urgency, icon, title, body, "overview", "Abrir Aegis", true);
}

/// 1. Check for staged `rpm-ostree` deployments ready for reboot.
fn check_ostree_staged(state: &mut WatchState, interactive: bool) {
    let Ok(out) = run_cmd("rpm-ostree", &["status", "--json"]) else {
        return;
    };
    if !out.success {
        return;
    }
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&out.stdout) else {
        return;
    };
    let Some(deployments) = val.get("deployments").and_then(|v| v.as_array()) else {
        return;
    };

    for dep in deployments {
        let staged = dep.get("staged").and_then(|v| v.as_bool()).unwrap_or(false);
        let booted = dep.get("booted").and_then(|v| v.as_bool()).unwrap_or(false);
        if staged && !booted {
            let checksum = dep
                .get("checksum")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown")
                .to_string();
            let version = dep
                .get("version")
                .and_then(|v| v.as_str())
                .unwrap_or("new version");

            if state.last_staged_ostree_commit.as_deref() != Some(checksum.as_str()) {
                state.last_staged_ostree_commit = Some(checksum);
                notify_page(
                    "normal",
                    "system-software-update",
                    "Actualización del sistema lista para aplicar",
                    &format!(
                        "Fedora Atomic dejó preparada la versión {version}. Reinicia cuando quieras para aplicarla."
                    ),
                    "overview",
                    "Abrir Aegis",
                    interactive,
                );
            }
            return;
        }
    }
}

/// 2. Detect Flatpak apps & runtimes updated in the background.
fn check_flatpak_updates(state: &mut WatchState) {
    let Ok(out) = run_cmd("flatpak", &["list", "--columns=application,branch,active"]) else {
        return;
    };
    if !out.success {
        return;
    }

    let mut current = BTreeMap::new();
    for line in out.stdout.lines() {
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() >= 3 {
            let key = format!("{}/{}", cols[0].trim(), cols[1].trim());
            current.insert(key, cols[2].trim().to_string());
        }
    }
    if current.is_empty() {
        return;
    }

    if state.initialized && !state.last_flatpak_commits.is_empty() {
        let mut changed = Vec::new();
        let mut nvidia_gl_updated = false;

        for (k, commit) in &current {
            match state.last_flatpak_commits.get(k) {
                Some(old) if old != commit => {
                    changed.push(k.clone());
                    if k.contains("Platform.GL.nvidia-") {
                        nvidia_gl_updated = true;
                    }
                }
                None if k.contains("Platform.GL.nvidia-") => {
                    changed.push(k.clone());
                    nvidia_gl_updated = true;
                }
                _ => {}
            }
        }

        if !changed.is_empty() {
            let shown: Vec<String> = changed
                .iter()
                .take(4)
                .map(|s| s.split('/').next().unwrap_or(s).to_string())
                .collect();
            let extra = if changed.len() > 4 {
                format!(" (+{} more)", changed.len() - 4)
            } else {
                String::new()
            };
            let hint = if nvidia_gl_updated {
                "NVIDIA Flatpak GL driver synced — restart open Flatpak browsers/games to restore full GPU acceleration."
            } else {
                "Restart any running updated Flatpak apps to use the new version."
            };
            notify(
                "normal",
                "system-software-update",
                "Flatpak background update completed",
                &format!("Updated: {}{extra}.\n{hint}", shown.join(", ")),
            );
        }
    }

    state.last_flatpak_commits = current;
}

/// 3. Verify NVIDIA host driver matches Flatpak `GL.nvidia-*` runtime (and auto-sync if missing!).
fn check_nvidia_flatpak_sync(state: &mut WatchState) {
    let Some(host_ver) = read_file_trimmed("/sys/module/nvidia/version") else {
        return;
    };
    let expected_rt = format!(
        "org.freedesktop.Platform.GL.nvidia-{}",
        host_ver.replace('.', "-")
    );
    let Ok(out) = run_cmd("flatpak", &["list", "--runtime", "--columns=application"]) else {
        return;
    };
    if !out.success {
        return;
    }

    let present = out.stdout.lines().any(|l| l.trim() == expected_rt);
    if present {
        if state.last_nvidia_mismatch.is_some() {
            state.last_nvidia_mismatch = None;
            notify(
                "normal",
                "video-display",
                "NVIDIA Flatpak GPU runtime synced",
                &format!(
                    "`{expected_rt}` is now installed. Restart open Flatpak apps (Firefox, Chromium) to enable hardware acceleration."
                ),
            );
        }
    } else if state.last_nvidia_mismatch.as_deref() != Some(host_ver.as_str()) {
        state.last_nvidia_mismatch = Some(host_ver.clone());
        notify(
            "critical",
            "dialog-warning",
            "NVIDIA Flatpak GPU driver mismatch",
            &format!(
                "Host NVIDIA driver is {host_ver}, but `{expected_rt}` is missing. Triggering background `flatpak update`..."
            ),
        );
        // Proactively pull matching NVIDIA Flatpak runtime immediately!
        let _ = run_cmd("flatpak", &["update", "--noninteractive", "--assumeyes"]);
    }
}

/// 4. Detect Blocky container background updates (`podman-auto-update`).
fn check_blocky_container_update(state: &mut WatchState) {
    // Check image digest via Blocky systemd journal or podman ps (works if readable)
    let Ok(out) = run_cmd(
        "journalctl",
        &[
            "-u",
            "podman-auto-update.service",
            "-n",
            "15",
            "--no-pager",
            "-o",
            "short",
        ],
    ) else {
        return;
    };
    if !out.success {
        return;
    }
    if let Some(updated_line) = out
        .stdout
        .lines()
        .rev()
        .find(|l| l.contains("blocky.service") && l.contains("true"))
    {
        let key = updated_line.chars().take(64).collect::<String>();
        if state.initialized && state.last_blocky_image_id.as_deref() != Some(key.as_str()) {
            notify_page(
                "normal",
                "security-high",
                "Blocky DNS container updated",
                "podman-auto-update updated Blocky to the latest image in the background.",
                "dns",
                "Abrir DNS",
                true,
            );
        }
        state.last_blocky_image_id = Some(key);
    }
}

/// 5. Watch Aegis security shields for live degradations or recoveries with:
/// - Boot warm-up suppression (while systemd is `starting`/`initializing` or uptime < 90s)
/// - Maintenance-window suppression (while Aegis GUI/CLI is applying DNS/VPN/OpenSnitch/service changes)
/// - 2-cycle debouncing (degradations must persist >= 12s before firing a notification)
fn check_shield_transitions(
    engine: &AegisEngine,
    state: &mut WatchState,
    pending_degradations: &mut BTreeMap<String, (Severity, Instant)>,
    suppress_alerts: bool,
    interactive: bool,
) -> (Option<u8>, Severity, bool) {
    let snap = engine.inspect();
    let mut next_map = BTreeMap::new();
    let mut has_pending = false;

    if suppress_alerts {
        pending_degradations.clear();
        for shield in &snap.shields {
            if shield.applicable {
                next_map.insert(shield.id.clone(), shield.status);
            }
        }
        state.last_shield_statuses = next_map;
        return (snap.overall_score, snap.overall_status, false);
    }

    let now = Instant::now();
    let debounce_secs = Duration::from_secs(12);

    for shield in &snap.shields {
        if !shield.applicable {
            continue;
        }

        if !state.initialized {
            next_map.insert(shield.id.clone(), shield.status);
            continue;
        }

        let prev = state
            .last_shield_statuses
            .get(&shield.id)
            .copied()
            .unwrap_or(Severity::Ok);

        if shield.status == prev {
            pending_degradations.remove(&shield.id);
            next_map.insert(shield.id.clone(), shield.status);
            continue;
        }

        let is_degradation = matches!(
            (prev, shield.status),
            (
                Severity::Ok | Severity::Error | Severity::Unknown | Severity::NotApplicable,
                Severity::Warn | Severity::Critical
            ) | (Severity::Warn, Severity::Critical)
        );

        if is_degradation {
            let confirmed = match pending_degradations.get(&shield.id) {
                Some(&(pending_sev, since))
                    if pending_sev == shield.status
                        && now.duration_since(since) >= debounce_secs =>
                {
                    true
                }
                _ => {
                    pending_degradations.insert(shield.id.clone(), (shield.status, now));
                    false
                }
            };

            if !confirmed {
                // Keep previous baseline until confirmed on the next rapid re-check (15s)
                next_map.insert(shield.id.clone(), prev);
                has_pending = true;
                continue;
            }

            pending_degradations.remove(&shield.id);
            next_map.insert(shield.id.clone(), shield.status);

            let target_page = shield_to_page(&shield.id);
            match shield.status {
                Severity::Critical => {
                    let failing: Vec<String> = shield
                        .checks
                        .iter()
                        .filter(|c| c.status == Severity::Critical)
                        .map(|c| format!("• {}: {}", c.title, c.detail))
                        .collect();
                    notify_page(
                        "critical",
                        "security-low",
                        &format!("Aegis CRÍTICO: {}", shield.name),
                        &failing.join("\n"),
                        target_page,
                        "Revisar en Aegis",
                        interactive,
                    );
                }
                Severity::Warn => {
                    let warns: Vec<String> = shield
                        .checks
                        .iter()
                        .filter(|c| c.status == Severity::Warn)
                        .map(|c| format!("• {}: {}", c.title, c.detail))
                        .collect();
                    notify_page(
                        "normal",
                        "security-medium",
                        &format!("Aegis Aviso: {}", shield.name),
                        &warns.join("\n"),
                        target_page,
                        "Ver detalles",
                        interactive,
                    );
                }
                _ => {}
            }
        } else {
            // Recovery (only notifies if prev was already a confirmed Warn/Critical state)
            pending_degradations.remove(&shield.id);
            next_map.insert(shield.id.clone(), shield.status);
            if shield.status == Severity::Ok && matches!(prev, Severity::Critical | Severity::Warn)
            {
                let target_page = shield_to_page(&shield.id);
                notify_page(
                    "low",
                    "security-high",
                    &format!("Aegis Recuperado: {}", shield.name),
                    &format!(
                        "{} volvió a estado saludable ({}).",
                        shield.name,
                        aegis_core::model::score_label(shield.score)
                    ),
                    target_page,
                    "Abrir Aegis",
                    interactive,
                );
            }
        }
    }

    state.last_shield_statuses = next_map;
    (snap.overall_score, snap.overall_status, has_pending)
}

/// 6. Suggest encrypting newly detected sensitive Flatpak apps (respecting permanent dismissals).
fn check_flatpak_vault_suggestions(
    engine: &AegisEngine,
    state: &mut WatchState,
    interactive: bool,
) {
    let suggestions = engine.pending_vault_suggestions();
    let pending_ids: BTreeSet<String> = suggestions.iter().map(|s| s.app_id.clone()).collect();

    // Prune apps that are now encrypted, uninstalled, or dismissed
    state
        .notified_vault_suggestions
        .retain(|id| pending_ids.contains(id));

    for app in suggestions {
        if !state.notified_vault_suggestions.insert(app.app_id.clone()) {
            continue;
        }

        let app_id = app.app_id.clone();
        let app_name = app.name.clone();
        let title = format!("Encrypt {app_name} with Aegis Vault?");
        let body = format!(
            "{app_name} ({app_id}) stores sensitive sessions/data unencrypted in ~/.var/app/{app_id}."
        );

        if !interactive {
            notify(
                "normal",
                "plasmavault",
                &title,
                &format!(
                    "{body}\nRun `aegisctl vault encrypt {app_id}` or `aegisctl vault dismiss {app_id}`."
                ),
            );
            continue;
        }

        // Detached thread so interactive `notify-send -A ...` never blocks the 60s watchdog loop
        thread::spawn(move || {
            let Ok(out) = run_cmd(
                "notify-send",
                &[
                    "-a",
                    "Aegis Vault",
                    "-u",
                    "normal",
                    "-i",
                    "plasmavault",
                    "-A",
                    "default=Abrir Bóvedas",
                    "-A",
                    "encrypt=Cifrar app",
                    "-A",
                    "dismiss=No volver a recordar",
                    &title,
                    &body,
                ],
            ) else {
                return;
            };

            match out.stdout.trim() {
                "default" => {
                    tray::open_aegis_page("vaults");
                }
                "encrypt" => {
                    let res = vault_manager::encrypt_flatpak_app(&app_id, None);
                    notify(
                        if res.success { "normal" } else { "critical" },
                        if res.success {
                            "security-high"
                        } else {
                            "dialog-warning"
                        },
                        if res.success {
                            "Flatpak Vault Created"
                        } else {
                            "Flatpak Encryption Notice"
                        },
                        &res.message,
                    );
                }
                "dismiss" => {
                    let res = vault_manager::dismiss_flatpak_suggestion(&app_id);
                    if res.success {
                        notify(
                            "low",
                            "plasmavault",
                            "Vault reminder muted",
                            &format!("Aegis will no longer remind you to encrypt {app_name}."),
                        );
                    }
                }
                _ => {}
            }
        });
    }
}

/// 7. Real-time EDR suspicious activity alerts (cross-vault snooping, unauthorized oo7 wallet access,
///    fileless execution, and Tetragon eBPF alerts).
fn check_edr_alerts(state: &mut WatchState, interactive: bool) -> (usize, Option<String>) {
    let alerts = edr::collect_edr_alerts(10);
    let count = alerts.len();
    let first_summary = alerts
        .first()
        .map(|a| format!("[{}] {}", a.rule_id, a.summary));
    let current_ids: BTreeSet<String> = alerts.iter().map(|a| a.id.clone()).collect();
    // Clear resolved alerts so future re-occurrences notify again
    state
        .notified_edr_alerts
        .retain(|id| current_ids.contains(id));

    for alert in alerts {
        if state.notified_edr_alerts.insert(alert.id.clone()) {
            notify_page(
                "critical",
                "security-low",
                &format!("Aegis EDR Alerta [{}]", alert.rule_id),
                &format!("{}\n{}", alert.summary, alert.recommended_action),
                "edr",
                "Revisar en Aegis EDR",
                interactive,
            );
        }
    }
    (count, first_summary)
}

/// 8. Lightweight File Integrity Monitoring (FIM) for user persistence locations:
///    shell dotfiles, `~/.config/autostart/`, `~/.config/systemd/user/`, and `~/.local/bin/`.
fn file_fingerprint(path: &std::path::Path) -> Option<String> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    Some(format!("{}:{mtime}", meta.len()))
}

fn check_persistence_fim(state: &mut WatchState, interactive: bool) {
    let home = PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| "/tmp".into()));
    let mut current: BTreeMap<String, String> = BTreeMap::new();

    for dotfile in [".bashrc", ".bash_profile", ".zshrc", ".profile"] {
        let p = home.join(dotfile);
        if let Some(fp) = file_fingerprint(&p) {
            current.insert(p.to_string_lossy().to_string(), fp);
        }
    }

    for dir_rel in [".config/autostart", ".config/systemd/user", ".local/bin"] {
        let dir = home.join(dir_rel);
        if let Ok(entries) = fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if let Some(fp) = file_fingerprint(&p) {
                    current.insert(p.to_string_lossy().to_string(), fp);
                }
            }
        }
    }

    if state.persistence_fingerprints.is_empty() {
        // First run: silently capture clean baseline
        state.persistence_fingerprints = current;
        return;
    }

    let mut added = Vec::new();
    let mut modified = Vec::new();
    for (path, fp) in &current {
        match state.persistence_fingerprints.get(path) {
            None => added.push(path.clone()),
            Some(prev) if prev != fp => modified.push(path.clone()),
            _ => {}
        }
    }

    if !added.is_empty() || !modified.is_empty() {
        let mut details = Vec::new();
        if !added.is_empty() {
            let names: Vec<&str> = added
                .iter()
                .filter_map(|p| std::path::Path::new(p).file_name().and_then(|s| s.to_str()))
                .take(4)
                .collect();
            details.push(format!("New: {}", names.join(", ")));
        }
        if !modified.is_empty() {
            let names: Vec<&str> = modified
                .iter()
                .filter_map(|p| std::path::Path::new(p).file_name().and_then(|s| s.to_str()))
                .take(4)
                .collect();
            details.push(format!("Modified: {}", names.join(", ")));
        }
        notify_page(
            "normal",
            "dialog-warning",
            "Aegis EDR [AEGIS-EDR-005]: Persistencia de usuario modificada",
            &format!(
                "{}\nVerifica que este cambio sea intencionado (dotfiles / autostart / systemd-user / ~/.local/bin).",
                details.join(" · ")
            ),
            "edr",
            "Revisar en Aegis EDR",
            interactive,
        );
    }

    state.persistence_fingerprints = current;
}

/// 9. Bluetooth on-demand auto-off when powered on with 0 connected devices.
fn check_bluetooth_auto_off(bt_idle_since: &mut Option<Instant>) {
    let cfg = privacy::load_privacy_config();
    if cfg.bluetooth_auto_off_mins == 0 {
        *bt_idle_since = None;
        return;
    }

    let status = privacy::inspect_bluetooth();
    if !status.available || !status.powered || !status.connected_devices.is_empty() {
        *bt_idle_since = None;
        return;
    }

    let now = Instant::now();
    let started = bt_idle_since.get_or_insert(now);
    let threshold = Duration::from_secs(cfg.bluetooth_auto_off_mins.saturating_mul(60));
    if now.duration_since(*started) >= threshold {
        let res = privacy::set_bluetooth_power(false);
        *bt_idle_since = None;
        if res.success {
            notify(
                "low",
                "network-bluetooth-inactive",
                "Bluetooth apagado automáticamente",
                &format!(
                    "Sin dispositivos conectados durante {} min. Enciéndelo bajo demanda cuando lo necesites.",
                    cfg.bluetooth_auto_off_mins
                ),
            );
        }
    }
}

/// 10. Lightweight clipboard auto-clear background loop (spawns 0 subprocesses when disabled).
fn spawn_clipboard_autoclear_loop() {
    thread::spawn(|| {
        let mut last_hash: u64 = 0;
        let mut last_change = Instant::now();
        loop {
            let cfg = privacy::load_privacy_config();
            if cfg.clipboard_autoclear_secs == 0 {
                last_hash = 0;
                thread::sleep(Duration::from_secs(15));
                continue;
            }

            let h = privacy::current_clipboard_hash();
            if h == 0 {
                last_hash = 0;
            } else if h != last_hash {
                last_hash = h;
                last_change = Instant::now();
            } else if last_change.elapsed() >= Duration::from_secs(cfg.clipboard_autoclear_secs) {
                let _ = privacy::clear_clipboard_now();
                last_hash = 0;
            }

            thread::sleep(Duration::from_secs(5));
        }
    });
}

/// 11. Integrated native Vault Monitor & Auto-Lock background loop (replaces legacy external
///     `vault-autolockd` Python script and standalone KDE widget).
fn spawn_vault_monitor_loop(config: AegisConfig, tray: TrayHandle) {
    thread::spawn(move || {
        let mut monitor = VaultMonitorEngine::new();
        loop {
            let (st, auto_closed) = monitor.tick(&config, &RealEnv);
            let open_names: Vec<String> = st
                .vaults
                .iter()
                .filter(|v| v.open)
                .map(|v| v.name.clone())
                .collect();
            tray.update_vaults(open_names, st.autolock_enabled);

            for vault_name in auto_closed {
                notify_page(
                    "low",
                    "plasmavault",
                    &format!("Bóveda '{vault_name}' cerrada automáticamente"),
                    "Se cerraron todas las aplicaciones que accedían a la bóveda.",
                    "vaults",
                    "Abrir Bóvedas",
                    true,
                );
            }

            let sleep_secs = if st.open_count > 0 { 3 } else { 5 };
            thread::sleep(Duration::from_secs(sleep_secs));
        }
    });
}

fn run_once(
    engine: &AegisEngine,
    state: &mut WatchState,
    bt_idle_since: &mut Option<Instant>,
    pending_degradations: &mut BTreeMap<String, (Severity, Instant)>,
    tray: Option<&TrayHandle>,
    interactive: bool,
) -> Duration {
    let boot = watch_guard::inspect_boot_state();
    let maint = watch_guard::active_maintenance_window();
    let suppress_shield_alerts = boot.booting || maint.is_some();

    let transient_status = if let Some(ref m) = maint {
        Some(format!("Aplicando cambio: {}…", m.reason))
    } else if boot.booting {
        if boot.grace_remaining_secs > 0 {
            Some(format!(
                "Iniciando sistema ({}s)…",
                boot.grace_remaining_secs
            ))
        } else {
            Some("Iniciando servicios del sistema…".into())
        }
    } else {
        None
    };

    // EDR real-time threat alerts are NEVER suppressed during boot or maintenance
    let (edr_alert_count, last_alert_summary) = check_edr_alerts(state, interactive);
    check_persistence_fim(state, interactive);
    check_ostree_staged(state, interactive);
    check_nvidia_flatpak_sync(state);
    check_flatpak_updates(state);
    check_blocky_container_update(state);
    let (score, status, has_pending) = check_shield_transitions(
        engine,
        state,
        pending_degradations,
        suppress_shield_alerts,
        interactive,
    );
    check_flatpak_vault_suggestions(engine, state, interactive);
    check_bluetooth_auto_off(bt_idle_since);

    if let Some(tray_handle) = tray {
        let priv_cfg = privacy::load_privacy_config();
        let bt = privacy::inspect_bluetooth();
        let vst = load_vault_state(&engine.config);
        let open_vault_names = vst
            .as_ref()
            .map(|v| {
                v.vaults
                    .iter()
                    .filter(|e| e.open)
                    .map(|e| e.name.clone())
                    .collect()
            })
            .unwrap_or_default();
        let vault_autolock_enabled = vst.as_ref().map(|v| v.autolock_enabled).unwrap_or(true);
        tray_handle.update(TraySnapshot {
            score,
            status,
            edr_alert_count,
            last_alert_summary,
            open_vault_names,
            vault_autolock_enabled,
            transient_status,
            bluetooth_available: bt.available,
            bluetooth_powered: bt.powered,
            clipboard_autoclear_secs: priv_cfg.clipboard_autoclear_secs,
        });
    }

    // Only mark baseline initialized once boot warm-up is over
    if !boot.booting {
        state.initialized = true;
    }
    save_state(state);

    // Rapid 15s cadence while booting, applying changes, or confirming a debounced degradation
    if suppress_shield_alerts || has_pending {
        Duration::from_secs(15)
    } else {
        Duration::from_secs(60)
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let once = args.iter().any(|a| a == "--once");

    let engine = AegisEngine::default();
    let mut state = load_state();
    let mut bt_idle_since: Option<Instant> = None;
    let mut pending_degradations: BTreeMap<String, (Severity, Instant)> = BTreeMap::new();

    if once {
        let _ = run_once(
            &engine,
            &mut state,
            &mut bt_idle_since,
            &mut pending_degradations,
            None,
            false,
        );
        return;
    }

    // Spawn native KDE Plasma System Tray icon (StatusNotifierItem + DBusMenu) immediately
    let tray = tray::spawn_tray();

    // Start integrated Vault Monitor & Auto-Lock loop immediately so vault state is live from second 0
    spawn_vault_monitor_loop(engine.config.clone(), tray.clone());

    // Small startup delay on login so KDE notification daemon is ready
    thread::sleep(Duration::from_secs(5));
    spawn_clipboard_autoclear_loop();

    loop {
        let next_sleep = run_once(
            &engine,
            &mut state,
            &mut bt_idle_since,
            &mut pending_degradations,
            Some(&tray),
            true,
        );
        thread::sleep(next_sleep);
    }
}
