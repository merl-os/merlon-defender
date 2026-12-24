use super::paths::flatpak_slice_dropin_path;
use super::validation::validate_flatpak_id;
use super::{VpnAppEntry, VpnDesktopEntry};
use crate::config::AegisConfig;
use crate::env::SystemEnv;
use std::collections::BTreeSet;
use std::path::PathBuf;

/// Value of a key in the main group of a desktop file.
pub(crate) fn desktop_entry(content: &str, key: &str) -> Option<String> {
    let mut in_entry = false;
    for line in content.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            in_entry = t == "[Desktop Entry]";
            continue;
        }
        if in_entry
            && let Some((name, value)) = t.split_once('=')
            && name.trim_end() == key
            && !value.trim().is_empty()
        {
            return Some(value.trim().to_string());
        }
    }
    None
}

fn parse_desktop_name(content: &str, fallback: &str) -> String {
    desktop_entry(content, "Name")
        .unwrap_or_else(|| fallback.trim_end_matches(".desktop").to_string())
}

fn desktop_has_sin_warp(content: &str) -> bool {
    content.lines().any(|l| {
        let t = l.trim();
        t.starts_with("Exec=") && (t.contains("/sin-warp ") || t.starts_with("Exec=sin-warp "))
    })
}

/// Discovers active systemd scopes/units currently running inside `vpnbypass.slice`.
pub(super) fn discover_running_bypass_units(cfg: &AegisConfig, env: &dyn SystemEnv) -> Vec<String> {
    let uid = env.uid();
    let cgroup_dir = PathBuf::from(format!(
        "/sys/fs/cgroup/user.slice/user-{uid}.slice/user@{uid}.service/{}",
        cfg.bypass_slice
    ));
    let mut units = Vec::new();
    if let Ok(entries) = env.list_dir(&cgroup_dir) {
        for p in entries {
            if env.is_dir(&p)
                && let Some(name) = p.file_name().and_then(|s| s.to_str())
                && (name.ends_with(".scope") || name.ends_with(".service"))
            {
                units.push(name.to_string());
            }
        }
    }
    units.sort();
    units
}

pub(super) fn discover_flatpak_apps(
    cfg: &AegisConfig,
    running_bypass_units: &[String],
    env: &dyn SystemEnv,
) -> Vec<VpnAppEntry> {
    let home = env.home_dir();
    let mut apps_map: std::collections::BTreeMap<String, String> =
        std::collections::BTreeMap::new();

    if let Ok(out) = crate::memo::flatpak_list(env, &["--app", "--columns=application,name"])
        && out.success
    {
        for line in out.stdout.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let mut parts = trimmed.split('\t');
            let app_id = parts.next().unwrap_or("").trim();
            let name = parts.next().unwrap_or(app_id).trim();
            if validate_flatpak_id(app_id).is_ok() {
                apps_map.insert(app_id.to_string(), name.to_string());
            }
        }
    }

    // Also pick up any configured bypass drop-ins even if flatpak CLI is unavailable (e.g. sysroot test)
    let user_systemd_dir = home.join(".config/systemd/user");
    if let Ok(entries) = env.list_dir(&user_systemd_dir) {
        for entry in entries {
            if let Some(fname) = entry.file_name().and_then(|s| s.to_str())
                && let Some(rest) = fname
                    .strip_prefix("app-flatpak-")
                    .and_then(|s| s.strip_suffix("-.scope.d"))
                && validate_flatpak_id(rest).is_ok()
            {
                apps_map
                    .entry(rest.to_string())
                    .or_insert_with(|| rest.rsplit('.').next().unwrap_or(rest).to_string());
            }
        }
    }

    let mut result = Vec::with_capacity(apps_map.len());
    for (app_id, name) in apps_map {
        let dropin = flatpak_slice_dropin_path(&home, &app_id);
        let bypassed = env
            .read_file(&dropin)
            .map(|c| c.contains(&format!("Slice={}", cfg.bypass_slice)))
            .unwrap_or(false);
        let prefix = format!("app-flatpak-{app_id}-");
        let running_in_bypass = running_bypass_units.iter().any(|u| u.starts_with(&prefix));
        result.push(VpnAppEntry {
            app_id,
            name,
            bypassed,
            running_in_bypass,
        });
    }

    // Sort bypassed apps first, then alphabetical by display name
    result.sort_by(|a, b| {
        b.bypassed
            .cmp(&a.bypassed)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    result
}

pub(super) fn discover_desktop_apps(
    flatpak_ids: &BTreeSet<String>,
    env: &dyn SystemEnv,
) -> Vec<VpnDesktopEntry> {
    let home = env.home_dir();
    let apps_dir = home.join(".local/share/applications");
    let mut result = Vec::new();

    if let Ok(entries) = env.list_dir(&apps_dir) {
        for path in entries {
            let Some(fname) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if !fname.ends_with(".desktop") {
                continue;
            }
            // Skip Aegis own tools and Flatpak desktop wrappers (Flatpaks use systemd slice drop-ins)
            if fname.starts_with("aegis-") {
                continue;
            }
            let stem = fname.trim_end_matches(".desktop");
            if flatpak_ids.contains(stem) {
                continue;
            }
            if let Ok(content) = env.read_file(&path) {
                if content.contains("flatpak run") {
                    continue;
                }
                let name = parse_desktop_name(&content, fname);
                let bypassed = desktop_has_sin_warp(&content);
                result.push(VpnDesktopEntry {
                    desktop_file: fname.to_string(),
                    name,
                    bypassed,
                });
            }
        }
    }

    result.sort_by(|a, b| {
        b.bypassed
            .cmp(&a.bypassed)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    result
}
