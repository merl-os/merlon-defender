//! Per-user operation metadata. Never persist free-form outcome messages or IDs.
use crate::model::ActionOutcome;
use crate::{l10n::tr, trf};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};

const LIMIT: usize = 200;

#[derive(Clone, Copy, Serialize, Deserialize, Debug, PartialEq, Eq)]
pub enum Origin {
    Cli,
    /// The interface, which was in GTK when the file got its format.
    #[serde(rename = "Gtk")]
    Window,
}

#[derive(Clone, Copy, Serialize, Deserialize, Debug, PartialEq, Eq)]
pub enum Operation {
    Dns,
    Vpn,
    OpenSnitch,
    Service,
    Edr,
    Privacy,
    Wallet,
    VaultOpen,
    VaultClose,
    Vault,
    QuickAction,
    PrivacyRestore,
}

impl Operation {
    fn classify(id: &str) -> Self {
        match id.split('-').next() {
            Some("dns" | "blocky") => Self::Dns,
            Some("vpn" | "warp") => Self::Vpn,
            Some("opensnitch") => Self::OpenSnitch,
            Some("service") => Self::Service,
            Some("edr") => Self::Edr,
            Some("privacy" | "clipboard" | "bluetooth") => Self::Privacy,
            Some("wallet") => Self::Wallet,
            Some("vault") if id.starts_with("vault-open") => Self::VaultOpen,
            Some("vault") if id.starts_with("vault-close") => Self::VaultClose,
            Some("vault") => Self::Vault,
            _ => Self::QuickAction,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Dns => "DNS",
            Self::Vpn => "VPN",
            Self::OpenSnitch => "OpenSnitch",
            Self::Service => tr("Services"),
            Self::Edr => "EDR",
            Self::Privacy => tr("Privacy"),
            Self::Wallet => tr("Wallet"),
            Self::VaultOpen => tr("Open vault"),
            Self::VaultClose => tr("Close vault"),
            Self::Vault => tr("Vaults"),
            Self::QuickAction => tr("Security action"),
            Self::PrivacyRestore => tr("Restore privacy preferences"),
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Entry {
    pub timestamp: DateTime<Utc>,
    pub origin: Origin,
    pub operation: Operation,
    pub success: bool,
}

fn directory() -> io::Result<PathBuf> {
    let base = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| {
            std::env::var_os("HOME")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .map(|p| p.join(".local/state"))
        })
        .ok_or_else(|| io::Error::other(tr("The state directory was not found")))?;
    Ok(base.join("aegis"))
}

fn read(dir: &Path) -> io::Result<Vec<Entry>> {
    match fs::read(dir.join("history.json")) {
        Ok(data) => serde_json::from_slice(&data).map_err(io::Error::other),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e),
    }
}

pub fn recent(limit: usize) -> io::Result<Vec<Entry>> {
    let mut entries = read(&directory()?)?;
    entries.truncate(limit.min(LIMIT));
    Ok(entries)
}

pub fn clear() -> io::Result<()> {
    let dir = directory()?;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)?;
    let lock = File::open(&dir)?;
    lock.lock()?;
    crate::local_file::replace(&dir.join("history.json"), b"[]")
}

fn append(dir: &Path, entry: Entry) -> io::Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    // Lock the directory because the file itself is replaced on each write.
    let lock = File::open(dir)?;
    lock.lock()?;
    let mut entries = read(dir)?;
    entries.insert(0, entry);
    entries.truncate(LIMIT);
    let bytes = serde_json::to_vec(&entries)?;
    crate::local_file::replace(&dir.join("history.json"), &bytes)
}

pub fn record(origin: Origin, operation: Operation, success: bool) {
    let entry = Entry {
        timestamp: Utc::now(),
        origin,
        operation,
        success,
    };
    if let Err(e) = directory().and_then(|dir| append(&dir, entry)) {
        eprintln!(
            "{}",
            trf!("Aegis: the history could not be saved: {error}", error = e)
        );
    }
}

pub fn record_outcome(origin: Origin, outcome: &ActionOutcome) {
    record(
        origin,
        Operation::classify(&outcome.action_id),
        outcome.success,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn history_is_private_bounded_and_excludes_dynamic_identifiers() {
        let dir = std::env::temp_dir().join(format!(
            "aegis-log-{}-{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap()
        ));
        fs::create_dir(&dir).unwrap();
        let entry = || Entry {
            timestamp: Utc::now(),
            origin: Origin::Cli,
            operation: Operation::classify("vault-open-private-name"),
            success: true,
        };
        let initial: Vec<_> = (0..LIMIT).map(|_| entry()).collect();
        let path = dir.join("history.json");
        fs::write(&path, serde_json::to_vec(&initial).unwrap()).unwrap();
        append(
            &dir,
            Entry {
                success: false,
                ..entry()
            },
        )
        .unwrap();
        let rows = read(&dir).unwrap();
        assert_eq!(rows.len(), LIMIT);
        assert!(!rows[0].success);
        assert_eq!(rows[0].operation, Operation::VaultOpen);
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(!fs::read_to_string(&path).unwrap().contains("private-name"));
        fs::write(&path, "broken").unwrap();
        assert!(append(&dir, entry()).is_err());
        assert_eq!(fs::read_to_string(path).unwrap(), "broken");
        fs::remove_dir_all(dir).unwrap();
    }
}
