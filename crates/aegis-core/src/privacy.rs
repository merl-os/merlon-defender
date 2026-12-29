//! Privacy & hardware hygiene controls:
//! - Clipboard auto-clear timer (e.g. 30s) via KDE Klipper D-Bus (`qdbus6`) + Wayland `wl-copy`.
//!   `aegis-watchd` does the waiting.
//! - Bluetooth on-demand power toggle & idle auto-off via `bluetoothctl`.

pub mod recovery;
use crate::env::{RealEnv, SystemEnv};
use crate::model::ActionOutcome;
use crate::{l10n::tr, trf};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct PrivacyConfig {
    /// Seconds before non-empty clipboard contents are automatically wiped (`0` = disabled).
    #[serde(default)]
    pub clipboard_autoclear_secs: u64,
    /// Minutes of idle Bluetooth (powered on with 0 connected devices) before auto-powering off (`0` = disabled).
    #[serde(default)]
    pub bluetooth_auto_off_mins: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BluetoothStatus {
    pub available: bool,
    pub powered: bool,
    pub discoverable: bool,
    pub connected_devices: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivacyStatus {
    pub config_path: String,
    pub config: PrivacyConfig,
    pub klipper_available: bool,
    pub bluetooth: BluetoothStatus,
}

/// What whoever shows the timer of the clipboard needs to know.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClipboardTimer {
    /// `0` when it is never cleared on its own.
    pub seconds: u64,
    /// Whether there is somebody to clear it: without `aegis-watchd`, nothing happens.
    pub watched: bool,
}

pub fn clipboard_timer_with_env(env: &dyn SystemEnv) -> ClipboardTimer {
    ClipboardTimer {
        seconds: load_privacy_config_with_env(env).clipboard_autoclear_secs,
        watched: env.service_is_active("aegis-watchd.service", true),
    }
}

/// Changes only that timer. It can be undone with `aegisctl privacy undo`.
pub fn set_clipboard_timer(seconds: u64) -> ActionOutcome {
    let result = recovery::apply(recovery::Change::Clipboard(seconds));
    ActionOutcome {
        action_id: "privacy-clipboard-timer".into(),
        success: result.is_ok(),
        message: match result {
            Ok(()) if seconds > 0 => trf!(
                "The clipboard is cleared after {seconds} s (managed by aegis-watchd).",
                seconds
            ),
            Ok(()) => tr("Automatic clearing of the clipboard turned off.").into(),
            Err(error) => error.to_string(),
        },
    }
}

pub fn privacy_config_path_with_env(env: &dyn SystemEnv) -> PathBuf {
    env.home_dir().join(".config/aegis/privacy.toml")
}

pub fn load_privacy_config() -> PrivacyConfig {
    load_privacy_config_with_env(&RealEnv)
}

pub fn load_privacy_config_with_env(env: &dyn SystemEnv) -> PrivacyConfig {
    let path = privacy_config_path_with_env(env);
    env.read_file(&path)
        .ok()
        .and_then(|s| toml::from_str::<PrivacyConfig>(&s).ok())
        .unwrap_or_default()
}

pub fn save_privacy_config(cfg: &PrivacyConfig) -> Result<()> {
    save_privacy_config_with_env(cfg, &RealEnv)
}

pub fn save_privacy_config_with_env(cfg: &PrivacyConfig, env: &dyn SystemEnv) -> Result<()> {
    let path = privacy_config_path_with_env(env);
    let content = toml::to_string_pretty(cfg)?;
    env.write_file(&path, &content, 0o600)?;
    Ok(())
}

/// FNV-1a 64-bit hash so we track clipboard changes in RAM without ever storing clipboard text.
pub fn hash_clipboard_bytes(bytes: &[u8]) -> u64 {
    if bytes.is_empty() {
        return 0;
    }
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    if h == 0 { 1 } else { h }
}

fn find_qdbus(env: &dyn SystemEnv) -> Option<&'static str> {
    ["qdbus6", "qdbus-qt6", "qdbus"]
        .into_iter()
        .find(|&bin| env.command_exists(bin))
        .map(|v| v as _)
}

/// Reads current clipboard hash without exposing plaintext. Returns `0` if empty or unavailable.
pub fn current_clipboard_hash() -> u64 {
    current_clipboard_hash_with_env(&RealEnv)
}

pub fn current_clipboard_hash_with_env(env: &dyn SystemEnv) -> u64 {
    if let Some(qdbus) = find_qdbus(env)
        && let Ok(out) = env.run_cmd(
            qdbus,
            &["org.kde.klipper", "/klipper", "getClipboardContents"],
        )
        && out.success
    {
        let text = out.stdout.trim_end_matches('\n');
        return hash_clipboard_bytes(text.as_bytes());
    }
    if env.command_exists("wl-paste")
        && let Ok(out) = env.run_cmd("wl-paste", &["--no-newline"])
        && out.success
    {
        return hash_clipboard_bytes(out.stdout.as_bytes());
    }
    0
}

/// Clears KDE Klipper clipboard history + active Wayland selection.
pub fn clear_clipboard_now() -> ActionOutcome {
    clear_clipboard_now_with_env(&RealEnv)
}

pub fn clear_clipboard_now_with_env(env: &dyn SystemEnv) -> ActionOutcome {
    let mut cleared = false;
    if let Some(qdbus) = find_qdbus(env) {
        if let Ok(out) = env.run_cmd(
            qdbus,
            &["org.kde.klipper", "/klipper", "clearClipboardHistory"],
        ) && out.success
        {
            cleared = true;
        }
        let _ = env.run_cmd(
            qdbus,
            &["org.kde.klipper", "/klipper", "setClipboardContents", ""],
        );
    }
    if env.command_exists("wl-copy")
        && let Ok(out) = env.run_cmd("wl-copy", &["--clear"])
        && out.success
    {
        cleared = true;
    }
    ActionOutcome {
        action_id: "privacy-clear-clipboard".into(),
        success: cleared,
        message: if cleared {
            tr("Clipboard and Klipper history cleared.").into()
        } else {
            tr("Neither Klipper (`qdbus6`) nor `wl-copy` was found in the active session.").into()
        },
    }
}

pub fn parse_bluetooth_show(show_stdout: &str, connected_stdout: &str) -> BluetoothStatus {
    let available = show_stdout.contains("Controller ");
    let mut powered = false;
    let mut discoverable = false;
    for line in show_stdout.lines() {
        let trimmed = line.trim();
        if let Some(v) = trimmed.strip_prefix("Powered:") {
            powered = v.trim().eq_ignore_ascii_case("yes");
        } else if let Some(v) = trimmed.strip_prefix("Discoverable:") {
            discoverable = v.trim().eq_ignore_ascii_case("yes");
        }
    }

    let mut connected_devices = Vec::new();
    for line in connected_stdout.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Device ") {
            // Format: Device AA:BB:CC:DD:EE:FF Device Name
            let name = rest
                .split_once(' ')
                .map(|x| x.1)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| rest.to_string());
            connected_devices.push(name);
        }
    }

    BluetoothStatus {
        available,
        powered,
        discoverable,
        connected_devices,
    }
}

pub fn inspect_bluetooth() -> BluetoothStatus {
    inspect_bluetooth_with_env(&RealEnv)
}

pub fn inspect_bluetooth_with_env(env: &dyn SystemEnv) -> BluetoothStatus {
    if env.is_container_mode() || !env.command_exists("bluetoothctl") {
        return BluetoothStatus {
            available: false,
            powered: false,
            discoverable: false,
            connected_devices: Vec::new(),
        };
    }
    let show = env
        .run_cmd("bluetoothctl", &["show"])
        .ok()
        .filter(|o| o.success)
        .map(|o| o.stdout)
        .unwrap_or_default();
    let conn = env
        .run_cmd("bluetoothctl", &["devices", "Connected"])
        .ok()
        .filter(|o| o.success)
        .map(|o| o.stdout)
        .unwrap_or_default();
    parse_bluetooth_show(&show, &conn)
}

pub fn set_bluetooth_power(on: bool) -> ActionOutcome {
    set_bluetooth_power_with_env(on, &RealEnv)
}

pub fn set_bluetooth_power_with_env(on: bool, env: &dyn SystemEnv) -> ActionOutcome {
    if !env.command_exists("bluetoothctl") {
        return ActionOutcome {
            action_id: "privacy-bluetooth-power".into(),
            success: false,
            message: tr("`bluetoothctl` is not installed.").into(),
        };
    }
    let arg = if on { "on" } else { "off" };
    match env.run_cmd("bluetoothctl", &["power", arg]) {
        Ok(out) if out.success => ActionOutcome {
            action_id: "privacy-bluetooth-power".into(),
            success: true,
            message: if on {
                tr("Bluetooth turned on on demand.").into()
            } else {
                tr("Bluetooth turned off.").into()
            },
        },
        Ok(out) => ActionOutcome {
            action_id: "privacy-bluetooth-power".into(),
            success: false,
            message: trf!(
                "Bluetooth could not be switched {state}: {error}",
                error = out.stderr.trim(),
                state = arg
            ),
        },
        Err(e) => ActionOutcome {
            action_id: "privacy-bluetooth-power".into(),
            success: false,
            message: trf!("Error running bluetoothctl: {error}", error = e),
        },
    }
}

pub fn inspect_privacy_status() -> PrivacyStatus {
    inspect_privacy_status_with_env(&RealEnv)
}

pub fn inspect_privacy_status_with_env(env: &dyn SystemEnv) -> PrivacyStatus {
    let config_path = privacy_config_path_with_env(env)
        .to_string_lossy()
        .to_string();
    let config = load_privacy_config_with_env(env);
    let klipper_available = find_qdbus(env).is_some() || env.command_exists("wl-copy");
    let bluetooth = inspect_bluetooth_with_env(env);
    PrivacyStatus {
        config_path,
        config,
        klipper_available,
        bluetooth,
    }
}
