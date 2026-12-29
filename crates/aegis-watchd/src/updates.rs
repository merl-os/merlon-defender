use crate::notifications::notify_page;
use crate::state::WatchState;
use aegis_core::env::RealEnv;
use aegis_core::icons;
use aegis_core::sys::{read_file_trimmed, run_cmd};
use aegis_core::{flatpak_nvidia, journal, memo};
use aegis_core::{l10n::tr, trf};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};

static NVIDIA_SYNC_RUNNING: AtomicBool = AtomicBool::new(false);

struct SyncGuard;
impl Drop for SyncGuard {
    fn drop(&mut self) {
        NVIDIA_SYNC_RUNNING.store(false, Ordering::SeqCst);
    }
}

/// 1. Check for staged `rpm-ostree` deployments ready for reboot.
pub(super) fn check_ostree_staged(state: &mut WatchState, interactive: bool) {
    if !std::path::Path::new(memo::STAGED_DEPLOYMENT).exists() {
        return;
    }
    let Ok(out) = memo::rpm_ostree(&RealEnv, &["status", "--json"]) else {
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
                    tr("System update ready to apply"),
                    &trf!(
                        "Fedora Atomic has prepared version {version}. Restart whenever you want to apply it.",
                        version
                    ),
                    "overview",
                    interactive,
                );
            }
            return;
        }
    }
}

/// 2. Detect Flatpak apps & runtimes updated in the background.
pub(super) fn check_flatpak_updates(state: &mut WatchState, interactive: bool) {
    let Ok(out) = memo::flatpak_list(&RealEnv, &["--columns=application,branch,active"]) else {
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
                trf!(" (+{more} more)", more = changed.len() - 4)
            } else {
                String::new()
            };
            let hint = if nvidia_gl_updated {
                tr("Restart your applications to use the new NVIDIA driver.")
            } else {
                tr("Restart the open applications to use the new version.")
            };
            notify_page(
                "normal",
                "system-software-update",
                tr("Flatpak applications updated"),
                &format!("{}{extra}.\n{hint}", shown.join(", ")),
                "overview",
                interactive,
            );
        }
    }

    state.last_flatpak_commits = current;
}

/// 3. Verify NVIDIA host driver matches Flatpak `GL.nvidia-*` runtime (and auto-sync asynchronously if missing!).
pub(super) fn check_nvidia_flatpak_sync(state: &mut WatchState, interactive: bool) {
    let Some(host_ver) = read_file_trimmed("/sys/module/nvidia/version") else {
        return;
    };
    let expected_rt = flatpak_nvidia::expected(&host_ver);
    let Ok(out) = memo::flatpak_list(&RealEnv, &["--runtime", "--columns=application"]) else {
        return;
    };
    if !out.success {
        return;
    }

    let present = out.stdout.lines().any(|l| l.trim() == expected_rt);
    if present {
        if state.last_nvidia_mismatch.is_some() {
            state.last_nvidia_mismatch = None;
            notify_page(
                "normal",
                "video-display",
                tr("NVIDIA driver updated"),
                &trf!(
                    "Restart your Flatpak applications to turn graphics acceleration on.\n{runtime}",
                    runtime = expected_rt
                ),
                "overview",
                interactive,
            );
        }
    } else if state.last_nvidia_mismatch.as_deref() != Some(host_ver.as_str()) {
        state.last_nvidia_mismatch = Some(host_ver.clone());
        notify_page(
            "critical",
            "dialog-warning",
            tr("The NVIDIA driver of Flatpak does not match"),
            &trf!(
                "Security will install the right one in the background.\nSystem: {version} · Missing {runtime}",
                version = host_ver,
                runtime = expected_rt
            ),
            "overview",
            interactive,
        );
        // Proactively pull matching NVIDIA Flatpak runtime off the watchdog main loop
        if interactive
            && NVIDIA_SYNC_RUNNING
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
        {
            std::thread::spawn(move || {
                let _guard = SyncGuard;
                // If it works, the next look finds it and tells.
                if let Err(error) = flatpak_nvidia::install(&RealEnv) {
                    notify_page(
                        "critical",
                        "dialog-warning",
                        tr("The NVIDIA driver of Flatpak could not be installed"),
                        &trf!(
                            "Without it, Flatpak applications have no graphics acceleration. Try again from Security.\n{error}",
                            error = format!("{error:#}")
                        ),
                        "system",
                        interactive,
                    );
                }
            });
        }
    }
}

/// 4. Detect Blocky container background updates (`podman-auto-update`).
pub(super) fn check_blocky_container_update(state: &mut WatchState, interactive: bool) {
    const UNIT: &str = "podman-auto-update.service";
    // It runs once a day, so its log only has something new after it ends again.
    let ended = run_cmd(
        "systemctl",
        &[
            "show",
            UNIT,
            "--property=ExecMainExitTimestampMonotonic",
            "--value",
        ],
    )
    .ok()
    .and_then(|out| out.stdout.trim().parse().ok())
    .unwrap_or(0);
    if ended == state.podman_update_ended {
        return;
    }
    let Some(log) = journal::recent(&RealEnv, UNIT, 15, "short") else {
        return;
    };
    state.podman_update_ended = ended;
    if let Some(updated_line) = log
        .lines()
        .rev()
        .find(|l| l.contains("blocky.service") && l.contains("true"))
    {
        let key = updated_line.chars().take(64).collect::<String>();
        if state.initialized && state.last_blocky_image_id.as_deref() != Some(key.as_str()) {
            notify_page(
                "normal",
                icons::OK,
                tr("Blocky has been updated"),
                tr("Podman updated the DNS filtering service."),
                "dns",
                interactive,
            );
        }
        state.last_blocky_image_id = Some(key);
    }
}
