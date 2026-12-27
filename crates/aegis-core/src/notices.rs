//! Unified persistent event & notice log:
//! - Full event records (including messages and technical details) persist in
//!   `$XDG_STATE_HOME/aegis/events.json` (mode `0o600`, bounded to `LOG_LIMIT` entries).
//! - `$XDG_RUNTIME_DIR/aegis-notices/foreground` is used only as a live IPC datagram
//!   socket to wake an open window immediately.
use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};

pub const LOG_LIMIT: usize = 500;
const EVENTS_FILE: &str = "events.json";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Notice {
    pub title: String,
    pub body: String,
    pub page: String,
    pub critical: bool,
    pub review: bool,
    #[serde(default)]
    pub rules: Vec<String>,
    pub details: String,
    pub time: i64,
    #[serde(default)]
    pub check_id: Option<String>,
    #[serde(default)]
    pub resolved_at: Option<i64>,
    /// Dismissed, so it is only in the history.
    #[serde(default)]
    pub read: bool,
    #[serde(default)]
    pub edr_ids: Vec<String>,
}

impl Notice {
    /// Whether it waits for somebody: neither dismissed nor solved.
    pub fn pending(&self) -> bool {
        self.review && !self.read && self.resolved_at.is_none()
    }
}

/// Runtime directory used exclusively for the live foreground notification socket.
pub fn runtime_directory() -> Option<PathBuf> {
    std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .map(|p| p.join("aegis-notices"))
}

/// Persistent private state directory (`$XDG_STATE_HOME/aegis` or `~/.local/state/aegis`).
pub fn state_directory() -> Option<PathBuf> {
    std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| {
            std::env::var_os("HOME")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .map(|p| p.join(".local/state"))
        })
        .map(|base| base.join("aegis"))
}

pub fn brief(text: &str, max: usize) -> String {
    let clean = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut chars = clean.chars();
    let mut result: String = chars.by_ref().take(max).collect();
    if chars.next().is_some() && max > 0 {
        result.pop();
        result.push('…');
    }
    result
}

pub fn format_short_local(micros: i64) -> String {
    chrono::DateTime::from_timestamp_micros(micros)
        .map(|dt| {
            dt.with_timezone(&chrono::Local)
                .format("%d/%m %H:%M")
                .to_string()
        })
        .unwrap_or_else(|| "—".into())
}

pub fn read(dir: &Path) -> io::Result<Vec<Notice>> {
    match fs::read(dir.join(EVENTS_FILE)) {
        Ok(data) => serde_json::from_slice(&data).map_err(io::Error::other),
        Err(e) if e.kind() == io::ErrorKind::NotFound => match fs::read(dir.join("recent.json")) {
            Ok(data) => serde_json::from_slice(&data).map_err(io::Error::other),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(err) => Err(err),
        },
        Err(e) => Err(e),
    }
}

/// Reads the unified persistent event log from `$XDG_STATE_HOME/aegis/events.json`,
/// falling back once to any legacy runtime `recent.json` if `events.json` has not been created yet.
pub fn recent(limit: usize) -> Vec<Notice> {
    let cap = limit.min(LOG_LIMIT);
    if cap == 0 {
        return Vec::new();
    }
    let Some(state_dir) = state_directory() else {
        return Vec::new();
    };
    let mut items = if state_dir.join(EVENTS_FILE).exists() {
        read(&state_dir).unwrap_or_default()
    } else if let Some(rt_dir) = runtime_directory() {
        read(&rt_dir).unwrap_or_default()
    } else {
        Vec::new()
    };
    items.truncate(cap);
    for item in &mut items {
        crate::edr::present_legacy(item);
    }
    items
}

pub fn save(dir: &Path, notice: Notice) -> io::Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    let lock = fs::File::open(dir)?;
    lock.lock()?;
    let mut items = read(dir)?;
    let place = items.partition_point(|item| item.time > notice.time);
    items.insert(place, notice);
    // The history gives way first, so that nothing pending goes away by itself.
    while items.len() > LOG_LIMIT {
        let oldest = items.iter().rposition(|item| !item.pending());
        items.remove(oldest.unwrap_or(items.len() - 1));
    }
    crate::local_file::replace(&dir.join(EVENTS_FILE), &serde_json::to_vec(&items)?)
}

/// Marks active unresolved notices matching `check_id` (or `page` if `check_id` is None)
/// as resolved at `resolved_at`. Returns true if any notice was updated.
pub fn resolve_matching(
    dir: &Path,
    check_id: Option<&str>,
    page: &str,
    resolved_at: i64,
) -> io::Result<bool> {
    if !dir.join(EVENTS_FILE).exists() {
        return Ok(false);
    }
    let lock = fs::File::open(dir)?;
    lock.lock()?;
    let mut items = read(dir)?;
    let mut changed = false;
    for item in &mut items {
        if !item.review || item.resolved_at.is_some() {
            continue;
        }
        let matches = match check_id {
            Some(cid) => item.check_id.as_deref() == Some(cid),
            None => item.page == page,
        };
        if matches {
            item.resolved_at = Some(resolved_at);
            changed = true;
        }
    }
    if changed {
        crate::local_file::replace(&dir.join(EVENTS_FILE), &serde_json::to_vec(&items)?)?;
    }
    Ok(changed)
}

pub fn mark_read(dir: &Path, times: &[i64], read_state: bool) -> io::Result<Vec<Notice>> {
    if !dir.join(EVENTS_FILE).exists() {
        return Ok(Vec::new());
    }
    let lock = fs::File::open(dir)?;
    lock.lock()?;
    let mut items = read(dir)?;
    for item in &mut items {
        if times.contains(&item.time) {
            item.read = read_state;
        }
    }
    crate::local_file::replace(&dir.join(EVENTS_FILE), &serde_json::to_vec(&items)?)?;
    Ok(items)
}

/// Clears the history in `dir`, but not what is pending, and removes legacy `incidents.json` if present.
pub fn clear(dir: &Path) -> io::Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    let lock = fs::File::open(dir)?;
    lock.lock()?;
    let mut items = read(dir).unwrap_or_default();
    items.retain(Notice::pending);
    crate::local_file::replace(&dir.join(EVENTS_FILE), &serde_json::to_vec(&items)?)?;
    let legacy_incidents = dir.join("incidents.json");
    if legacy_incidents.exists() {
        let _ = fs::remove_file(legacy_incidents);
    }
    Ok(())
}

/// Clears the persisted history and any legacy runtime `recent.json` file.
pub fn clear_default() -> io::Result<()> {
    if let Some(state_dir) = state_directory() {
        clear(&state_dir)?;
    }
    if let Some(rt_dir) = runtime_directory() {
        let legacy = rt_dir.join("recent.json");
        if legacy.exists() {
            let _ = fs::remove_file(legacy);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn persistent_log_rotates_resolves_marks_read_and_clears() {
        assert_eq!(brief("  áé\n  hola", 5), "áé h…");
        let dir = std::env::temp_dir().join(format!("aegis-events-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();

        let total = (LOG_LIMIT + 5) as i64;
        for time in 0..total {
            save(
                &dir,
                Notice {
                    title: "DNS".into(),
                    body: "Actualizado".into(),
                    page: "dns".into(),
                    critical: false,
                    review: time == total - 1,
                    rules: Vec::new(),
                    details: format!("detail-{time}"),
                    time,
                    check_id: (time == total - 1).then(|| "dns-leaks".into()),
                    resolved_at: None,
                    read: false,
                    edr_ids: Vec::new(),
                },
            )
            .unwrap();
        }

        let path = dir.join(EVENTS_FILE);
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let items = read(&dir).unwrap();
        assert_eq!(items.len(), LOG_LIMIT);
        assert_eq!(items[0].time, total - 1);
        assert_eq!(items[LOG_LIMIT - 1].time, 5);

        assert!(resolve_matching(&dir, Some("dns-leaks"), "dns", 9999).unwrap());
        let updated = read(&dir).unwrap();
        assert_eq!(updated[0].resolved_at, Some(9999));

        mark_read(&dir, &[total - 1], true).unwrap();
        assert!(read(&dir).unwrap()[0].read);

        fs::write(dir.join("incidents.json"), b"[]").unwrap();
        clear(&dir).unwrap();
        assert!(read(&dir).unwrap().is_empty());
        assert!(!dir.join("incidents.json").exists());

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn what_is_pending_is_neither_cleared_nor_pushed_out() {
        let dir = std::env::temp_dir().join(format!("aegis-pending-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let notice = |time, review, read| Notice {
            title: "DNS".into(),
            body: String::new(),
            page: "dns".into(),
            critical: false,
            review,
            rules: Vec::new(),
            details: String::new(),
            time,
            check_id: None,
            resolved_at: None,
            read,
            edr_ids: Vec::new(),
        };
        let times =
            |dir: &Path| -> Vec<i64> { read(dir).unwrap().iter().map(|item| item.time).collect() };
        save(&dir, notice(1, true, false)).unwrap();
        save(&dir, notice(3, false, false)).unwrap();
        // One that is saved when it is dismissed goes to its place.
        save(&dir, notice(2, true, true)).unwrap();
        assert_eq!(times(&dir), [3, 2, 1]);
        for time in 0..LOG_LIMIT as i64 {
            save(&dir, notice(10 + time, false, false)).unwrap();
        }
        let kept = times(&dir);
        assert_eq!(kept.len(), LOG_LIMIT);
        assert_eq!(kept[LOG_LIMIT - 2..], [11, 1]);

        clear(&dir).unwrap();
        assert_eq!(times(&dir), [1]);
        mark_read(&dir, &[1], true).unwrap();
        clear(&dir).unwrap();
        assert!(times(&dir).is_empty());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn deserializes_legacy_notice_without_edr_ids() {
        let raw = r#"[{
            "title": "Acceso a bóveda",
            "body": "helper abrió datos",
            "page": "edr",
            "critical": true,
            "review": true,
            "rules": ["AEGIS-EDR-001"],
            "details": "raw",
            "time": 42
        }]"#;
        let parsed: Vec<Notice> = serde_json::from_str(raw).unwrap();
        assert_eq!(parsed.len(), 1);
        assert!(parsed[0].edr_ids.is_empty());
        assert!(!parsed[0].read);
    }
}
