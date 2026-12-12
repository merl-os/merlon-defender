use super::VaultSymlinkRef;
use super::plasma::is_path_mounted_with_env;
use crate::env::SystemEnv;
use std::fs;
use std::path::{Component, Path, PathBuf};

pub(super) fn unmount_fuse_path_with_env(mount_point: &Path, env: &dyn SystemEnv) -> bool {
    let mp_s = mount_point.to_string_lossy().to_string();
    for cmd in ["fusermount3", "fusermount"] {
        if env.command_exists(cmd) {
            if env
                .run_cmd(cmd, &["-u", &mp_s])
                .map(|o| o.success)
                .unwrap_or(false)
            {
                return true;
            }
        }
    }
    if env.command_exists("umount") {
        if env
            .run_cmd("umount", &[&mp_s])
            .map(|o| o.success)
            .unwrap_or(false)
        {
            return true;
        }
    }
    !is_path_mounted_with_env(mount_point, env)
}

pub(super) fn dir_is_non_empty(path: &Path) -> bool {
    fs::read_dir(path)
        .ok()
        .and_then(|mut it| it.next())
        .is_some()
}

pub(super) fn dir_size_bounded(path: &Path, max_entries: usize) -> u64 {
    let mut total = 0u64;
    let mut visited = 0usize;
    let mut stack = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if visited >= max_entries {
            break;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            visited += 1;
            if visited >= max_entries {
                break;
            }
            let Ok(meta) = entry.path().symlink_metadata() else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                stack.push(entry.path());
            } else {
                total = total.saturating_add(meta.len());
            }
        }
    }
    total
}

/// Finds symlinks inside `app_dir` (up to depth 4) whose target lives inside `~/Vaults/<VaultName>/...`.
/// Used during `encrypt_flatpak_app` to transparently dereference and import external vault symlinks
/// directly into the new self-contained encrypted `~/.var/app/<app_id>` mount.
pub(super) fn find_external_vault_symlinks(app_dir: &Path, vaults_root: &Path) -> Vec<VaultSymlinkRef> {
    let mut found = Vec::new();
    let mut stack = vec![(app_dir.to_path_buf(), PathBuf::new(), 0usize)];
    while let Some((cur_abs, cur_rel, depth)) = stack.pop() {
        let Ok(entries) = fs::read_dir(&cur_abs) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            let rel = cur_rel.join(entry.file_name());
            let Ok(meta) = p.symlink_metadata() else {
                continue;
            };
            if meta.file_type().is_symlink() {
                if let Ok(target) = fs::read_link(&p) {
                    if let Some(vault_name) = extract_vault_name_from_target(&target, vaults_root) {
                        found.push(VaultSymlinkRef {
                            rel_path: rel,
                            target,
                            vault_name,
                        });
                    }
                }
            } else if meta.is_dir() && depth < 4 {
                stack.push((p, rel, depth + 1));
            }
        }
    }
    found
}

fn extract_vault_name_from_target(target: &Path, vaults_root: &Path) -> Option<String> {
    if let Ok(rel) = target.strip_prefix(vaults_root) {
        if let Some(first) = rel.components().next() {
            let v = first.as_os_str().to_string_lossy().to_string();
            if !v.is_empty() {
                return Some(v);
            }
        }
    }
    let t_str = target.to_string_lossy();
    if let Some(idx) = t_str.find("/Vaults/") {
        let rest = &t_str[idx + "/Vaults/".len()..];
        if let Some(vname) = rest.split('/').next() {
            if !vname.is_empty() {
                return Some(vname.to_string());
            }
        }
    }
    None
}

/// Computes a clean relative path from `from_dir` to `to_path` (both relative to the same root).
fn make_relative_path(from_dir: &Path, to_path: &Path) -> PathBuf {
    let from_comps: Vec<Component<'_>> = from_dir.components().collect();
    let to_comps: Vec<Component<'_>> = to_path.components().collect();

    let mut common = 0usize;
    while common < from_comps.len()
        && common < to_comps.len()
        && from_comps[common] == to_comps[common]
    {
        common += 1;
    }

    let mut rel = PathBuf::new();
    for _ in common..from_comps.len() {
        rel.push("..");
    }
    for comp in &to_comps[common..] {
        rel.push(comp.as_os_str());
    }
    if rel.as_os_str().is_empty() {
        rel.push(".");
    }
    rel
}

/// Rewrites any internal symlinks inside `staging_root` that still point to a migrated
/// external `~/Vaults/...` path so they become portable relative symlinks inside `~/.var/app/<app_id>`
/// (valid both on the host and inside Flatpak's sandbox!).
pub(super) fn rewrite_internal_vault_symlinks(staging_root: &Path, migrated: &[VaultSymlinkRef]) {
    if migrated.is_empty() {
        return;
    }
    let mut stack = vec![(staging_root.to_path_buf(), PathBuf::new(), 0usize)];
    while let Some((cur_abs, cur_rel, depth)) = stack.pop() {
        let Ok(entries) = fs::read_dir(&cur_abs) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            let rel = cur_rel.join(entry.file_name());
            let Ok(meta) = p.symlink_metadata() else {
                continue;
            };
            if meta.file_type().is_symlink() {
                if let Ok(raw_target) = fs::read_link(&p) {
                    // Normalize trailing slash before matching migrated prefix
                    let target_clean = PathBuf::from(
                        raw_target
                            .to_string_lossy()
                            .trim_end_matches('/'),
                    );
                    for m in migrated {
                        let m_clean = PathBuf::from(
                            m.target.to_string_lossy().trim_end_matches('/'),
                        );
                        if let Ok(suffix) = target_clean.strip_prefix(&m_clean) {
                            let new_dest_rel = if suffix.as_os_str().is_empty() {
                                m.rel_path.clone()
                            } else {
                                m.rel_path.join(suffix)
                            };
                            let parent_rel = rel.parent().unwrap_or(Path::new(""));
                            let rel_link = make_relative_path(parent_rel, &new_dest_rel);
                            let _ = fs::remove_file(&p);
                            let _ = std::os::unix::fs::symlink(&rel_link, &p);
                            break;
                        }
                    }
                }
            } else if meta.is_dir() && depth < 4 {
                stack.push((p, rel, depth + 1));
            }
        }
    }
}

/// Strips obsolete `~/Vaults/...` entries from `~/.local/share/flatpak/overrides/<app_id>`
/// while preserving every other override (`!home`, `!host`, `!x11`, `dri`, `xdg-download`,
/// `~/Juegos/SteamLibrary`, NVIDIA environment variables, etc.).
pub(super) fn strip_vault_entries_from_flatpak_override(app_id: &str, env: &dyn SystemEnv) {
    let override_path = env
        .home_dir()
        .join(".local/share/flatpak/overrides")
        .join(app_id);
    let Ok(content) = env.read_file(&override_path) else {
        return;
    };
    if !content.contains("/Vaults/") {
        return;
    }

    let mut out = String::new();
    let mut changed = false;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("filesystems=") {
            let kept: Vec<&str> = rest
                .split(';')
                .filter(|item| !item.is_empty())
                .filter(|item| {
                    if item.contains("/Vaults/") {
                        changed = true;
                        false
                    } else {
                        true
                    }
                })
                .collect();
            if !kept.is_empty() {
                out.push_str("filesystems=");
                out.push_str(&kept.join(";"));
                out.push_str(";\n");
            }
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }

    if changed {
        let _ = env.write_file(&override_path, &out, 0o644);
    }
}
