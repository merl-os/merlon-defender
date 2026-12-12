use crate::shields::vaults::VaultAppEntry;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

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
    if let Ok(cgroup) = fs::read_to_string(pid_dir.join("cgroup"))
        && let Some(idx) = cgroup.find("app-flatpak-")
    {
        let rest = &cgroup[idx + "app-flatpak-".len()..];
        let app_id = rest.split('-').next().unwrap_or("");
        if let Some(short) = app_id.rsplit('.').next()
            && !short.is_empty()
        {
            return format!("{short} (Flatpak)");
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
    if lower.contains("bwrap")
        && let Ok(raw) = fs::read(pid_dir.join("cmdline"))
    {
        let cmd = String::from_utf8_lossy(&raw).to_lowercase();
        for known in [
            "steam", "firefox", "chromium", "telegram", "signal", "zapzap",
        ] {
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
        if let Some(ref needle) = fp_needle
            && let Ok(cg) = fs::read_to_string(pdir.join("cgroup"))
            && cg.contains(needle.as_str())
        {
            handles += 1;
        }

        // 1. Open file descriptors
        if let Ok(fds) = fs::read_dir(pdir.join("fd")) {
            for fd in fds.flatten() {
                if let Ok(m) = fs::metadata(fd.path())
                    && m.dev() == target_dev
                {
                    handles += 1;
                }
            }
        }

        // 2. Current working directory
        if let Ok(m) = fs::metadata(pdir.join("cwd"))
            && m.dev() == target_dev
        {
            handles += 1;
        }

        // 3. Memory-mapped files (SQLite/caches)
        if handles == 0
            && let Ok(maps) = fs::read_to_string(pdir.join("maps"))
        {
            for line in maps.lines() {
                if let Some(dev_col) = line.split_whitespace().nth(3)
                    && dev_col == target_hex_dev
                {
                    handles += 1;
                    break;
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
