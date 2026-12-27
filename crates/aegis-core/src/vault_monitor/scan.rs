use crate::shields::vaults::VaultAppEntry;
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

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

/// How to recognize that a process uses a vault.
struct Vault {
    dev: u64,
    /// The device as `/proc/<pid>/maps` writes it.
    mapped: String,
    /// Control group of the Flatpak that owns it.
    scope: Option<String>,
}

impl Vault {
    fn new(mount_point: &Path) -> Option<Self> {
        let dev = fs::metadata(mount_point).ok()?.dev();
        let (major, minor) = dev_major_minor(dev);
        Some(Self {
            dev,
            mapped: format!("{major:02x}:{minor:02x}"),
            scope: flatpak_id_for_mount(mount_point).map(|id| format!("app-flatpak-{id}-")),
        })
    }

    fn owns(&self, cgroup: &str) -> bool {
        self.scope
            .as_ref()
            .is_some_and(|scope| cgroup.contains(scope))
    }

    fn is_mapped_by(&self, process: &Path) -> bool {
        fs::read_to_string(process.join("maps")).is_ok_and(|maps| {
            maps.lines()
                .any(|line| line.split_whitespace().nth(3) == Some(self.mapped.as_str()))
        })
    }
}

/// Devices of the working directory and the open files.
fn open_devices(process: &Path) -> impl Iterator<Item = u64> {
    let files = fs::read_dir(process.join("fd")).into_iter().flatten();
    std::iter::once(process.join("cwd"))
        .chain(files.flatten().map(|fd| fd.path()))
        .filter_map(|path| fs::metadata(path).ok())
        .map(|meta| meta.dev())
}

/// Who uses a vault.
#[derive(Clone, Debug, Default)]
pub(super) struct Usage {
    pub(super) apps: Vec<VaultAppEntry>,
    /// The process with the most open files. While it keeps using the vault, the vault is in use
    /// and there is no need to look at the others.
    pub(super) witness: Option<u32>,
}

/// Whether the process uses the vault now. The number may belong to another one that came later.
pub(super) fn still_uses(pid: u32, mount_point: &Path) -> bool {
    let process = Path::new("/proc").join(pid.to_string());
    Vault::new(mount_point).is_some_and(|vault| {
        fs::read_to_string(process.join("cgroup")).is_ok_and(|cgroup| vault.owns(&cgroup))
            || open_devices(&process).any(|dev| dev == vault.dev)
            || vault.is_mapped_by(&process)
    })
}

/// Processes of the user that can hold a vault open, with their names.
fn processes() -> Vec<(u32, PathBuf, String)> {
    let my_uid = crate::sys::current_uid();
    let my_pid = std::process::id();
    let entries = fs::read_dir("/proc").into_iter().flatten().flatten();
    entries
        .filter_map(|entry| {
            let pid = entry.file_name().to_str()?.parse::<u32>().ok()?;
            if pid == my_pid || entry.metadata().ok()?.uid() != my_uid {
                return None;
            }
            let path = entry.path();
            let comm = fs::read_to_string(path.join("comm"))
                .ok()?
                .trim()
                .to_owned();
            (!IGNORE_COMMS.contains(&comm.as_str())).then_some((pid, path, comm))
        })
        .collect()
}

/// Looks for the processes that use each vault, by the control group of its Flatpak, the open
/// files and the working directory. It walks `/proc` once for all of them.
///
/// Mapped files are only checked for a vault that nobody seems to use, because the kernel takes
/// longer to list them than everything else.
pub(super) fn scan(mount_points: &[&Path]) -> Vec<Usage> {
    let vaults: Vec<_> = mount_points.iter().map(|mount| Vault::new(mount)).collect();
    let processes = processes();
    let mut found: Vec<Vec<(usize, usize)>> = vec![Vec::new(); vaults.len()];
    for (index, (_, path, _)) in processes.iter().enumerate() {
        let cgroup = fs::read_to_string(path.join("cgroup")).unwrap_or_default();
        let mut handles: Vec<usize> = vaults
            .iter()
            .map(|vault| vault.as_ref().is_some_and(|v| v.owns(&cgroup)).into())
            .collect();
        for dev in open_devices(path) {
            for (count, vault) in handles.iter_mut().zip(&vaults) {
                *count += usize::from(vault.as_ref().is_some_and(|v| v.dev == dev));
            }
        }
        for (users, count) in found.iter_mut().zip(handles) {
            if count > 0 {
                users.push((index, count));
            }
        }
    }
    vaults
        .iter()
        .zip(found)
        .map(|(vault, mut users)| {
            if users.is_empty()
                && let Some(vault) = vault
            {
                users = (0..processes.len())
                    .filter(|index| vault.is_mapped_by(&processes[*index].1))
                    .map(|index| (index, 1))
                    .collect();
            }
            let witness = users.iter().max_by_key(|(_, count)| *count);
            let mut grouped: BTreeMap<String, (usize, usize)> = BTreeMap::new();
            for (index, count) in &users {
                let (_, path, comm) = &processes[*index];
                let app = grouped.entry(friendly_app_name(path, comm)).or_default();
                app.0 += 1;
                app.1 += count;
            }
            let mut apps: Vec<_> = grouped
                .into_iter()
                .map(|(name, (processes, handles))| VaultAppEntry {
                    name,
                    processes,
                    handles,
                })
                .collect();
            apps.sort_by(|a, b| b.handles.cmp(&a.handles).then_with(|| a.name.cmp(&b.name)));
            Usage {
                apps,
                witness: witness.map(|(index, _)| processes[*index].0),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};

    /// `/dev/shm` is a file system of its own, so its device identifies who uses it.
    #[test]
    fn a_witness_is_found_and_stops_counting_when_it_ends() {
        let Ok(dir) = tempfile::tempdir_in("/dev/shm") else {
            return;
        };
        let file = fs::File::create(dir.path().join("open")).unwrap();
        let mut child = Command::new("sleep")
            .arg("30")
            .stdin(Stdio::from(file))
            .spawn()
            .unwrap();
        // The system gives it its name a moment after it has started.
        let comm = format!("/proc/{}/comm", child.id());
        let end = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while fs::read_to_string(&comm).unwrap().trim() != "sleep" {
            assert!(std::time::Instant::now() < end, "without a name");
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let elsewhere = Path::new("/proc");
        let usages = scan(&[dir.path(), elsewhere]);
        assert_eq!(usages.len(), 2);
        assert!(usages[0].apps.iter().any(|app| app.name == "sleep"));
        assert!(usages[0].witness.is_some());
        assert!(still_uses(child.id(), dir.path()));
        assert!(!still_uses(child.id(), Path::new("/sys")));
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(!still_uses(child.id(), dir.path()));
    }

    #[test]
    fn a_missing_mount_point_has_no_users() {
        let usages = scan(&[Path::new("/nonexistent")]);
        assert!(usages[0].apps.is_empty() && usages[0].witness.is_none());
    }
}
