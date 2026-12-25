//! Extensible, config-driven detection and safe cleanup of known disposable files
//! created by external desktop integrators (such as KDE `plasma-browser-integration`)
//! inside closed Flatpak vault mountpoints (`~/.var/app/<app_id>`).
//!
//! Security invariants:
//! - Never uses `gocryptfs -nonempty`.
//! - Never follows symlinks (`symlink_metadata` + `O_NOFOLLOW`).
//! - Never uses `remove_dir_all`; removes only individually verified regular files
//!   and then removes only their now-empty ancestor directories via `fs::remove_dir`.
//! - Fails closed: any unrecognized file, symlink, special file, extra directory,
//!   size limit breach, or I/O error classifies the mountpoint as `Occupied`.

use crate::config::{AegisConfig, DEFAULT_MOUNT_ARTIFACT_MAX_BYTES, VaultMountIgnoreRule};
use crate::env::RealEnv;
use crate::l10n::tr;
use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};

#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm",
    target_arch = "powerpc",
    target_arch = "powerpc64"
))]
const O_NOFOLLOW: i32 = 0o0100000;
#[cfg(not(any(
    target_arch = "aarch64",
    target_arch = "arm",
    target_arch = "powerpc",
    target_arch = "powerpc64"
)))]
const O_NOFOLLOW: i32 = 0o0400000;
const O_CLOEXEC: i32 = 0o2000000;

const MAX_WALK_DEPTH: usize = 12;
const MAX_WALK_ENTRIES: usize = 128;

const KDE_INTEGRATOR_BROWSERS: &[&str] = &[
    "org.mozilla.firefox",
    "io.gitlab.librewolf-community",
    "net.waterfox.waterfox",
    "org.chromium.Chromium",
    "io.github.ungoogled_software.ungoogled_chromium",
    "com.google.Chrome",
    "com.google.ChromeDev",
    "com.microsoft.Edge",
];

const KDE_BROWSER_MANIFESTS: &[(&[&str], &str)] = &[
    (
        &["org.mozilla.firefox"],
        ".mozilla/native-messaging-hosts/org.kde.plasma.browser_integration.json",
    ),
    (
        &["io.gitlab.librewolf-community"],
        ".librewolf/native-messaging-hosts/org.kde.plasma.browser_integration.json",
    ),
    (
        &["net.waterfox.waterfox"],
        ".waterfox/native-messaging-hosts/org.kde.plasma.browser_integration.json",
    ),
    (
        &[
            "org.chromium.Chromium",
            "io.github.ungoogled_software.ungoogled_chromium",
        ],
        "config/chromium/NativeMessagingHosts/org.kde.plasma.browser_integration.json",
    ),
    (
        &["com.google.Chrome"],
        "config/google-chrome/NativeMessagingHosts/org.kde.plasma.browser_integration.json",
    ),
    (
        &["com.google.ChromeDev"],
        "config/google-chrome-unstable/NativeMessagingHosts/org.kde.plasma.browser_integration.json",
    ),
    (
        &["com.microsoft.Edge"],
        "config/microsoft-edge/NativeMessagingHosts/org.kde.plasma.browser_integration.json",
    ),
];

/// Built-in desktop integrator rules shipped with Aegis.
/// Users can disable these via `vault_mount_clean_builtin = false` or add new
/// rules via `[[vault_mount_ignore_rules]]` in `aegis.toml`.
pub fn builtin_rules() -> Vec<VaultMountIgnoreRule> {
    let mut rules = Vec::with_capacity(1 + KDE_BROWSER_MANIFESTS.len());
    rules.push(VaultMountIgnoreRule {
        name: "kde-plasma-browser-integration-host".into(),
        app_ids: KDE_INTEGRATOR_BROWSERS
            .iter()
            .map(|id| (*id).to_string())
            .collect(),
        relative_path: "plasma-browser-integration-host".into(),
        content_markers: vec!["org.kde.plasma.browser.integration".into()],
        max_bytes: DEFAULT_MOUNT_ARTIFACT_MAX_BYTES,
    });
    for &(apps, rel_path) in KDE_BROWSER_MANIFESTS {
        rules.push(VaultMountIgnoreRule {
            name: "kde-plasma-browser-integration-manifest".into(),
            app_ids: apps.iter().map(|id| (*id).to_string()).collect(),
            relative_path: rel_path.into(),
            content_markers: vec![
                "org.kde.plasma.browser_integration".into(),
                "plasma-browser-integration-host".into(),
            ],
            max_bytes: DEFAULT_MOUNT_ARTIFACT_MAX_BYTES,
        });
    }
    rules
}

/// Resolves the effective rule set from `AegisConfig` (optional built-ins + user rules).
pub fn effective_rules(cfg: &AegisConfig) -> Vec<VaultMountIgnoreRule> {
    let mut rules = if cfg.vault_mount_clean_builtin {
        builtin_rules()
    } else {
        Vec::new()
    };
    rules.extend(cfg.vault_mount_ignore_rules.iter().cloned());
    rules
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct BenignCleanupPlan {
    pub files: Vec<PathBuf>,
    /// Ancestor directories sorted deepest-first so `fs::remove_dir` removes leaves first.
    pub dirs: Vec<PathBuf>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum MountOccupancy {
    Empty,
    OnlyBenign(BenignCleanupPlan),
    Occupied,
}

/// Returns `true` when `mount` contains files/entries that are NOT covered by
/// the configured benign mount-artifact rules (read-only; never mutates disk).
pub(super) fn has_unexpected_files(app_id: &str, mount: &Path, cfg: &AegisConfig) -> bool {
    let rules = effective_rules(cfg);
    matches!(
        classify_mount(app_id, mount, &rules),
        MountOccupancy::Occupied
    )
}

/// Safely removes known benign integrator artifacts from a closed, registered
/// Flatpak vault mountpoint. Caller MUST hold `session::lock_device(&device)`.
pub(super) fn clean_benign_mountpoint(
    id: &str,
    home: &Path,
    device: &Path,
    mount: &Path,
    cfg: &AegisConfig,
) -> bool {
    if super::is_path_mounted_with_env(mount, &RealEnv)
        || !super::session::valid_paths(home, device, mount)
        || super::recovery::mounted_below_path(mount)
        || super::runtime::stopped(&RealEnv, id) != Ok(true)
    {
        return false;
    }
    let rules = effective_rules(cfg);
    execute_cleanup(id, mount, &rules).unwrap_or(false)
}

pub(crate) fn classify_mount(
    app_id: &str,
    mount: &Path,
    rules: &[VaultMountIgnoreRule],
) -> MountOccupancy {
    let meta = match mount.symlink_metadata() {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return MountOccupancy::Empty,
        Err(_) => return MountOccupancy::Occupied,
    };
    if !meta.is_dir() {
        return MountOccupancy::Occupied;
    }

    let applicable: Vec<&VaultMountIgnoreRule> =
        rules.iter().filter(|r| r.applies_to(app_id)).collect();
    if applicable.is_empty() {
        return match fs::read_dir(mount) {
            Ok(mut entries) => match entries.next() {
                None => MountOccupancy::Empty,
                Some(_) => MountOccupancy::Occupied,
            },
            Err(_) => MountOccupancy::Occupied,
        };
    }

    let mut matched_files: Vec<PathBuf> = Vec::new();
    let mut visited_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    let mut stack: Vec<(PathBuf, PathBuf, usize)> = vec![(mount.to_path_buf(), PathBuf::new(), 0)];
    let mut entries_seen = 0usize;

    while let Some((abs_dir, rel_dir, depth)) = stack.pop() {
        if depth > MAX_WALK_DEPTH {
            return MountOccupancy::Occupied;
        }
        let Ok(read_dir) = fs::read_dir(&abs_dir) else {
            return MountOccupancy::Occupied;
        };
        for item in read_dir {
            entries_seen += 1;
            if entries_seen > MAX_WALK_ENTRIES {
                return MountOccupancy::Occupied;
            }
            let Ok(entry) = item else {
                return MountOccupancy::Occupied;
            };
            let abs = entry.path();
            let rel = rel_dir.join(entry.file_name());
            let Ok(entry_meta) = abs.symlink_metadata() else {
                return MountOccupancy::Occupied;
            };
            let ft = entry_meta.file_type();
            if ft.is_symlink() {
                return MountOccupancy::Occupied;
            }
            if ft.is_dir() {
                visited_dirs.insert(rel.clone());
                stack.push((abs, rel, depth + 1));
            } else if ft.is_file() {
                if !matches_any_rule(&abs, &rel, entry_meta.len(), &applicable) {
                    return MountOccupancy::Occupied;
                }
                matched_files.push(rel);
            } else {
                return MountOccupancy::Occupied;
            }
        }
    }

    if matched_files.is_empty() && visited_dirs.is_empty() {
        return MountOccupancy::Empty;
    }
    if matched_files.is_empty() {
        return MountOccupancy::Occupied;
    }

    let mut allowed_ancestors = BTreeSet::new();
    for file in &matched_files {
        let mut cur = file.parent();
        while let Some(parent) = cur {
            if parent.as_os_str().is_empty() {
                break;
            }
            allowed_ancestors.insert(parent.to_path_buf());
            cur = parent.parent();
        }
    }
    if visited_dirs.iter().any(|d| !allowed_ancestors.contains(d)) {
        return MountOccupancy::Occupied;
    }

    let mut dirs: Vec<PathBuf> = visited_dirs.into_iter().collect();
    dirs.sort_by(|a, b| {
        b.components()
            .count()
            .cmp(&a.components().count())
            .then_with(|| a.cmp(b))
    });
    matched_files.sort();

    MountOccupancy::OnlyBenign(BenignCleanupPlan {
        files: matched_files,
        dirs,
    })
}

fn matches_any_rule(
    abs: &Path,
    rel: &Path,
    meta_len: u64,
    rules: &[&VaultMountIgnoreRule],
) -> bool {
    let Some(rel_str) = rel.to_str() else {
        return false;
    };
    let candidates: Vec<&VaultMountIgnoreRule> = rules
        .iter()
        .copied()
        .filter(|r| r.relative_path == rel_str && meta_len <= r.max_bytes)
        .collect();
    if candidates.is_empty() {
        return false;
    }
    let max_limit = candidates.iter().map(|r| r.max_bytes).max().unwrap_or(0);
    let Ok(bytes) = read_regular_nofollow(abs, max_limit) else {
        return false;
    };
    candidates.into_iter().any(|rule| {
        if bytes.len() as u64 > rule.max_bytes {
            return false;
        }
        if rule.content_markers.is_empty() {
            return true;
        }
        std::str::from_utf8(&bytes)
            .is_ok_and(|text| rule.content_markers.iter().all(|m| text.contains(m)))
    })
}

fn read_regular_nofollow(path: &Path, max_bytes: u64) -> io::Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_CLOEXEC)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() > max_bytes {
        return Err(io::Error::other("unexpected file type or size"));
    }
    let mut buf = Vec::with_capacity(meta.len() as usize);
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() as u64 > max_bytes {
        return Err(io::Error::other("file exceeded size limit during read"));
    }
    Ok(buf)
}

pub(crate) fn execute_cleanup(
    app_id: &str,
    mount: &Path,
    rules: &[VaultMountIgnoreRule],
) -> io::Result<bool> {
    let root_meta = mount.symlink_metadata()?;
    if !root_meta.is_dir() {
        return Ok(false);
    }
    let root_id = (root_meta.dev(), root_meta.ino());
    let MountOccupancy::OnlyBenign(plan) = classify_mount(app_id, mount, rules) else {
        return Ok(false);
    };

    for rel in &plan.files {
        verify_unmodified_root(mount, root_id)?;
        let abs = checked_descendant(mount, rel, false)?;
        fs::remove_file(&abs)?;
    }
    for rel in &plan.dirs {
        verify_unmodified_root(mount, root_id)?;
        let abs = checked_descendant(mount, rel, true)?;
        fs::remove_dir(&abs)?;
    }

    Ok(fs::read_dir(mount)?.next().is_none())
}

fn verify_unmodified_root(mount: &Path, expected: (u64, u64)) -> io::Result<()> {
    let meta = mount.symlink_metadata()?;
    if !meta.is_dir() || (meta.dev(), meta.ino()) != expected {
        return Err(io::Error::other("mountpoint changed during cleanup"));
    }
    Ok(())
}

fn checked_descendant(mount: &Path, rel: &Path, expect_dir: bool) -> io::Result<PathBuf> {
    let mut cur = mount.to_path_buf();
    let comps: Vec<_> = rel.components().collect();
    if comps.is_empty() {
        return Err(io::Error::other("empty relative path"));
    }
    for (idx, comp) in comps.iter().enumerate() {
        let Component::Normal(part) = comp else {
            return Err(io::Error::other("invalid relative path component"));
        };
        cur.push(part);
        let meta = cur.symlink_metadata()?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            return Err(io::Error::other("refusing to traverse or remove symlink"));
        }
        let is_last = idx + 1 == comps.len();
        if is_last {
            if expect_dir && !ft.is_dir() {
                return Err(io::Error::other("expected directory"));
            }
            if !expect_dir && !ft.is_file() {
                return Err(io::Error::other("expected regular file"));
            }
        } else if !ft.is_dir() {
            return Err(io::Error::other("expected intermediate directory"));
        }
    }
    Ok(cur)
}

/// Collects a bounded, sanitized preview of entries occupying `mount` so interactive
/// recovery dialogs can show the user which files are preventing the vault from opening.
pub(super) fn preview_entries(mount: &Path, limit: usize) -> (Vec<String>, usize) {
    let mut shown = Vec::new();
    let mut extra = 0usize;
    let mut stack = vec![(mount.to_path_buf(), PathBuf::new(), 0usize)];
    let mut visited = 0usize;

    while let Some((abs_dir, rel_dir, depth)) = stack.pop() {
        let Ok(read_dir) = fs::read_dir(&abs_dir) else {
            continue;
        };
        let mut children: Vec<_> = read_dir.flatten().collect();
        children.sort_by_key(|e| e.file_name());
        let mut dir_had_children = false;
        for entry in children {
            dir_had_children = true;
            visited += 1;
            if visited > MAX_WALK_ENTRIES {
                extra += 1;
                break;
            }
            let abs = entry.path();
            let rel = rel_dir.join(entry.file_name());
            let Ok(meta) = abs.symlink_metadata() else {
                continue;
            };
            let ft = meta.file_type();
            if ft.is_dir() && depth < MAX_WALK_DEPTH {
                stack.push((abs, rel, depth + 1));
            } else {
                let mut label = sanitize_label(&rel.to_string_lossy());
                if ft.is_symlink() {
                    label.push_str(tr(" (link)"));
                }
                if shown.len() < limit {
                    shown.push(label);
                } else {
                    extra += 1;
                }
            }
        }
        if !dir_had_children && !rel_dir.as_os_str().is_empty() {
            let mut label = sanitize_label(&rel_dir.to_string_lossy());
            label.push('/');
            if shown.len() < limit {
                shown.push(label);
            } else {
                extra += 1;
            }
        }
    }
    (shown, extra)
}

fn sanitize_label(raw: &str) -> String {
    raw.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .take(120)
        .collect()
}

#[cfg(test)]
mod tests;
