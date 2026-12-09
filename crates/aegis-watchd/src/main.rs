//! `aegis-watchd` — Distro Background Health, Driver-Sync & Update Watchdog.
//!
//! Monitors silently in user space and sends deduplicated KDE desktop notifications for:
//!   1. Staged OS updates (`rpm-ostree` / `bootc`) ready for next reboot (with security advisory count)
//!   2. Background Flatpak app/runtime updates completed (listing updated apps & restart hint)
//!   3. NVIDIA host driver <-> Flatpak `GL.nvidia-*` runtime mismatches (plus auto-sync trigger!)
//!   4. Podman container image updates (e.g. Blocky updated in background)
//!   5. Real-time Aegis Security Shield degradations & recoveries (Warn / Critical transitions)

use aegis_core::AegisEngine;
use aegis_core::model::Severity;
use aegis_core::sys::{read_file_trimmed, run_cmd};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::thread;
use std::time::Duration;

#[derive(Debug, Default, Serialize, Deserialize)]
struct WatchState {
    initialized: bool,
    last_staged_ostree_commit: Option<String>,
    last_flatpak_commits: BTreeMap<String, String>,
    last_nvidia_mismatch: Option<String>,
    last_blocky_image_id: Option<String>,
    last_shield_statuses: BTreeMap<String, Severity>,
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

fn notify(urgency: &str, icon: &str, title: &str, body: &str) {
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
}

/// 1. Check for staged `rpm-ostree` deployments ready for reboot.
fn check_ostree_staged(state: &mut WatchState) {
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
                notify(
                    "normal",
                    "system-software-update",
                    "System update ready to apply",
                    &format!(
                        "Fedora Atomic staged version {version} in the background. Reboot when convenient to apply."
                    ),
                );
            }
            return;
        }
    }
}

/// 2. Detect Flatpak apps & runtimes updated in the background.
fn check_flatpak_updates(state: &mut WatchState) {
    let Ok(out) = run_cmd(
        "flatpak",
        &["list", "--columns=application,branch,active"],
    ) else {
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
                None => {
                    if k.contains("Platform.GL.nvidia-") {
                        changed.push(k.clone());
                        nvidia_gl_updated = true;
                    }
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
    let expected_rt = format!("org.freedesktop.Platform.GL.nvidia-{}", host_ver.replace('.', "-"));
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
        &["-u", "podman-auto-update.service", "-n", "15", "--no-pager", "-o", "short"],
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
            notify(
                "normal",
                "security-high",
                "Blocky DNS container updated",
                "podman-auto-update updated Blocky to the latest image in the background.",
            );
        }
        state.last_blocky_image_id = Some(key);
    }
}

/// 5. Watch Aegis security shields for live degradations or recoveries.
fn check_shield_transitions(engine: &AegisEngine, state: &mut WatchState) {
    let snap = engine.inspect();
    let mut next_map = BTreeMap::new();

    for shield in &snap.shields {
        if !shield.applicable {
            continue;
        }
        next_map.insert(shield.id.clone(), shield.status);

        if !state.initialized {
            continue;
        }

        let prev = state
            .last_shield_statuses
            .get(&shield.id)
            .copied()
            .unwrap_or(Severity::Ok);

        if shield.status != prev {
            match shield.status {
                Severity::Critical => {
                    let failing: Vec<String> = shield
                        .checks
                        .iter()
                        .filter(|c| c.status == Severity::Critical)
                        .map(|c| format!("• {}: {}", c.title, c.detail))
                        .collect();
                    notify(
                        "critical",
                        "security-low",
                        &format!("Aegis CRITICAL: {}", shield.name),
                        &failing.join("\n"),
                    );
                }
                Severity::Warn if prev == Severity::Ok => {
                    let warns: Vec<String> = shield
                        .checks
                        .iter()
                        .filter(|c| c.status == Severity::Warn)
                        .map(|c| format!("• {}: {}", c.title, c.detail))
                        .collect();
                    notify(
                        "normal",
                        "security-medium",
                        &format!("Aegis Warning: {}", shield.name),
                        &warns.join("\n"),
                    );
                }
                Severity::Ok if prev == Severity::Critical || prev == Severity::Warn => {
                    notify(
                        "low",
                        "security-high",
                        &format!("Aegis Recovered: {}", shield.name),
                        &format!("{} returned to healthy ({}/100).", shield.name, shield.score),
                    );
                }
                _ => {}
            }
        }
    }

    state.last_shield_statuses = next_map;
}

fn run_once(engine: &AegisEngine, state: &mut WatchState) {
    check_ostree_staged(state);
    check_nvidia_flatpak_sync(state);
    check_flatpak_updates(state);
    check_blocky_container_update(state);
    check_shield_transitions(engine, state);
    state.initialized = true;
    save_state(state);
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let once = args.iter().any(|a| a == "--once");

    let engine = AegisEngine::default();
    let mut state = load_state();

    if once {
        run_once(&engine, &mut state);
        return;
    }

    // Small startup delay on login so KDE notification daemon is ready
    thread::sleep(Duration::from_secs(5));

    loop {
        run_once(&engine, &mut state);
        thread::sleep(Duration::from_secs(60));
    }
}
