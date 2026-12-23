use crate::env::SystemEnv;
use std::path::Path;

pub(super) fn notify_kde_vault_daemon(env: &dyn SystemEnv) {
    let _ = env.run_cmd(
        "busctl",
        &[
            "--user",
            "call",
            "org.kde.kded6",
            "/modules/plasmavault",
            "org.kde.plasmavault",
            "updateStatus",
        ],
    );
}

pub(super) fn register_in_plasmavaultrc_with_env(
    env: &dyn SystemEnv,
    name: &str,
    enc_dir: &Path,
    mount_dir: &Path,
) -> Result<(), String> {
    let rc_path = env.home_dir().join(".config/plasmavaultrc");
    let enc_str = enc_dir.to_string_lossy();
    let mount_str = mount_dir.to_string_lossy();

    let existing = env.read_file(&rc_path).unwrap_or_default();
    if existing.contains(&format!("[{enc_str}]")) {
        return Ok(());
    }

    let section_block = format!(
        "[{enc_str}]\nactivities=\nbackend=gocryptfs\nmountPoint={mount_str}\nname={name}\nofflineOnly=false\n\n"
    );

    let updated = if existing.contains("[EncryptedDevices]") {
        let mut out = String::new();
        let mut inserted_device = false;
        out.push_str(&section_block);
        for line in existing.lines() {
            out.push_str(line);
            out.push('\n');
            if line.trim() == "[EncryptedDevices]" && !inserted_device {
                out.push_str(&format!("{enc_str}=true\n"));
                inserted_device = true;
            }
        }
        out
    } else if existing.trim().is_empty() {
        format!("{section_block}[EncryptedDevices]\n{enc_str}=true\n")
    } else {
        format!("{existing}\n{section_block}[EncryptedDevices]\n{enc_str}=true\n")
    };

    env.write_file(&rc_path, &updated, 0o600)
        .map_err(|e| e.to_string())
}

pub(super) fn unregister_from_plasmavaultrc_with_env(
    env: &dyn SystemEnv,
    enc_dir: &Path,
) -> Result<(), String> {
    let rc_path = env.home_dir().join(".config/plasmavaultrc");
    let Ok(existing) = env.read_file(&rc_path) else {
        return Ok(());
    };
    let enc_str = enc_dir.to_string_lossy().to_string();
    let target_header = format!("[{enc_str}]");
    let target_entry = format!("{enc_str}=");

    let mut out = String::new();
    let mut skip_section = false;
    for line in existing.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            skip_section = trimmed == target_header;
            if skip_section {
                continue;
            }
        }
        if skip_section {
            continue;
        }
        if trimmed.starts_with(&target_entry) {
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }

    env.write_file(&rc_path, &out, 0o600)
        .map_err(|e| e.to_string())
}

/// Whether Plasma already knows this vault, which rules out an unfinished one.
pub(super) fn is_registered_with_env(env: &dyn SystemEnv, enc_dir: &Path, mount: &Path) -> bool {
    let rc = env
        .read_file(&env.home_dir().join(".config/plasmavaultrc"))
        .unwrap_or_default();
    super::parse_plasmavaultrc(&rc)
        .iter()
        .any(|r| Path::new(&r.device) == enc_dir && Path::new(&r.mount_point) == mount)
}
