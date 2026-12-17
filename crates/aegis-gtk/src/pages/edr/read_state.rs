use aegis_core::edr::{EdrAlert, EdrSource};
use gtk4::{gio, gio::prelude::*, glib};
use std::io;
use std::path::{Path, PathBuf};

const LIMIT: usize = 1000;

pub(crate) fn path() -> PathBuf {
    aegis_core::notices::state_directory()
        .unwrap_or_else(|| PathBuf::from("/tmp/aegis"))
        .join("edr-read.json")
}

// A live scan timestamps the observation, not the underlying event.
pub(crate) fn key(alert: &EdrAlert) -> String {
    let mut digest = glib::Checksum::new(glib::ChecksumType::Sha256).unwrap();
    let mut add = |value: &str| {
        digest.update(value.as_bytes());
        digest.update(&[0]);
    };
    add(alert.source.label());
    add(&alert.rule_id);
    add(&alert.id);
    add(&alert.detail);
    add(&alert.summary);
    if alert.source == EdrSource::LiveHeuristic {
        if let Some(pid) = alert.pid {
            if let Ok(boot) = std::fs::read_to_string("/proc/sys/kernel/random/boot_id") {
                add(&boot);
            }
            // Field 22, after the parenthesized process name.
            if let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat"))
                && let Some((_, tail)) = stat.rsplit_once(')')
                && let Some(start) = tail.split_whitespace().nth(19)
            {
                add(start);
            }
        }
    } else {
        add(&alert.timestamp);
    }
    digest.string().unwrap().to_string()
}

pub(crate) fn load(path: &Path) -> io::Result<Vec<String>> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(serde_json::from_slice(&bytes)?),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e),
    }
}

pub(crate) fn set(path: &Path, keys: &[String], read: bool) -> io::Result<Vec<String>> {
    use std::os::unix::fs::DirBuilderExt;
    let mut marks = load(path)?;
    marks.retain(|key| !keys.contains(key));
    if read {
        marks.extend_from_slice(keys);
    }
    marks.drain(..marks.len().saturating_sub(LIMIT));
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path.parent().unwrap())?;
    gio::File::for_path(path)
        .replace_contents(
            &serde_json::to_vec(&marks)?,
            None,
            false,
            gio::FileCreateFlags::PRIVATE | gio::FileCreateFlags::REPLACE_DESTINATION,
            gio::Cancellable::NONE,
        )
        .map_err(io::Error::other)?;
    Ok(marks)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn read_marks_survive_refresh_and_can_be_undone() {
        let path = std::env::temp_dir()
            .join(format!("aegis-read-{}", std::process::id()))
            .join("marks.json");
        let mut alert = aegis_core::edr::evaluate_fd_access(
            std::process::id(),
            "helper",
            "/tmp/helper",
            "",
            "/home/me/.var/app/org.example.Private/file",
            "/home/me",
        )
        .unwrap();
        let first = key(&alert);
        alert.timestamp = "later".into();
        assert_eq!(first, key(&alert));
        alert.detail.push_str(" changed");
        let second = key(&alert);
        assert_ne!(first, second);
        set(&path, &[first.clone(), second.clone()], true).unwrap();
        assert_eq!(load(&path).unwrap().len(), 2);
        assert!(!std::fs::read_to_string(&path).unwrap().contains("Private"));
        set(&path, &[first], false).unwrap();
        assert_eq!(load(&path).unwrap(), vec![second]);
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }
}

#[test]
fn repeated_logged_access_is_a_new_event() {
    let line = r#"{"time":"2026-12-01T10:00:00.001Z","process_kprobe":{"process":{"pid":23,"binary":"helper"}}}"#;
    let events = aegis_core::edr::parse_tetragon_events(
        &format!("{line}\n{}", line.replace(".001Z", ".002Z")),
        2,
    );
    assert_ne!(key(&events[0]), key(&events[1]));
}
