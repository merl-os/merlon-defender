//! Single-step undo for the user's privacy timers.
use super::PrivacyConfig;
use crate::l10n::tr;
use crate::local_file::replace;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy)]
pub enum Change {
    Clipboard(u64),
    Bluetooth(u64),
    Undo,
}

#[derive(Serialize, Deserialize)]
struct Backup {
    previous: Option<String>,
    applied: String,
}

pub fn apply(change: Change) -> Result<()> {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .context(tr("HOME not available"))?;
    apply_in(&home.join(".config/aegis"), change)
}

fn apply_in(dir: &Path, change: Change) -> Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    let lock = File::open(dir)?;
    lock.lock()?;
    let path = dir.join("privacy.toml");
    let backup = dir.join("privacy.undo.json");
    ensure!(
        !path.is_symlink() && !backup.is_symlink(),
        tr("A normal local file is required")
    );
    let previous = match fs::read_to_string(&path) {
        Ok(text) => Some(text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.into()),
    };

    if matches!(change, Change::Undo) {
        let data = fs::read(&backup).context(tr("No privacy copy was found"))?;
        let saved: Backup = serde_json::from_slice(&data)?;
        ensure!(
            previous.as_ref() == Some(&saved.applied),
            tr("The preferences changed after the operation. The current changes are kept.")
        );
        if let Some(text) = saved.previous {
            toml::from_str::<PrivacyConfig>(&text)?;
            replace(&path, text.as_bytes())?;
        } else {
            fs::remove_file(path)?;
        }
        fs::remove_file(backup)?;
        return Ok(());
    }

    let text = previous.as_deref().unwrap_or("");
    let mut cfg: PrivacyConfig = toml::from_str(text)?;
    let before = cfg.clone();
    match change {
        Change::Clipboard(secs) => cfg.clipboard_autoclear_secs = secs,
        Change::Bluetooth(mins) => cfg.bluetooth_auto_off_mins = mins,
        Change::Undo => unreachable!(),
    }
    if before == cfg {
        return Ok(());
    }
    let mut table: toml::Table = toml::from_str(text)?;
    for (key, value) in toml::Table::try_from(cfg)? {
        table.insert(key, value);
    }
    let saved = Backup {
        previous,
        applied: toml::to_string_pretty(&table)?,
    };
    replace(&backup, &serde_json::to_vec(&saved)?)?;
    replace(&path, saved.applied.as_bytes())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn undo_preserves_external_edits_and_restores_original_bytes() {
        let dir = std::env::temp_dir().join(format!(
            "aegis-undo-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap()
        ));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("privacy.toml");
        apply_in(&dir, Change::Clipboard(15)).unwrap();
        apply_in(&dir, Change::Undo).unwrap();
        assert!(!path.exists());
        let original = "# manual\nclipboard_autoclear_secs = 12\nextra = true\n";
        fs::write(&path, original).unwrap();
        apply_in(&dir, Change::Bluetooth(3)).unwrap();
        let updated = fs::read_to_string(&path).unwrap();
        assert!(updated.contains("extra = true"));
        apply_in(&dir, Change::Bluetooth(3)).unwrap();
        fs::write(&path, "# external change").unwrap();
        assert!(apply_in(&dir, Change::Undo).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "# external change");
        fs::write(&path, updated).unwrap();
        apply_in(&dir, Change::Undo).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), original);
        assert!(apply_in(&dir, Change::Undo).is_err());
        fs::remove_dir_all(dir).unwrap();
    }
}
