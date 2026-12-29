mod seen;

use crate::notifications::{notify_full, record_silent};
use crate::state::WatchState;
use aegis_core::edr;
use aegis_core::env::SystemEnv;
use aegis_core::icons;
use aegis_core::{l10n::tr, trf};
use seen::{LIVE_WINDOW, prioritize, take_new};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// 7. Real-time EDR suspicious activity alerts (cross-vault snooping, unauthorized oo7 wallet access,
///    fileless execution, and Tetragon eBPF alerts).
pub(super) fn check_edr_alerts(
    state: &mut WatchState,
    interactive: bool,
) -> (usize, Option<String>) {
    let (mut alerts, log) = edr::collect_with_log_status(50, &aegis_core::env::RealEnv);
    if lost_log_access(state.tetragon_log, log) {
        notify_full(
            "normal",
            "dialog-warning",
            tr("Security · Tetragon log"),
            tr(
                "Security cannot read the Tetragon events. Check the service and the permissions of the log.",
            ),
            "edr",
            interactive,
            Vec::new(),
            Some("tetragon-log"),
            Vec::new(),
        );
    }
    state.tetragon_log = log;
    // The log could be read, so an alert that is gone from it is resolved. A failed read proves nothing.
    let complete = log == edr::EventLogStatus::Readable || log == edr::EventLogStatus::Missing;
    if !std::mem::replace(&mut state.edr_seen_beyond_window, true) {
        // Older versions only remembered the first ones. Do not announce the rest now.
        let older = alerts
            .iter()
            .skip(LIVE_WINDOW)
            .filter(|a| !a.tetragon_killed());
        state
            .notified_edr_alerts
            .extend(older.map(|a| a.id.clone()));
    }
    let mut new = take_new(&alerts, &mut state.notified_edr_alerts, complete);
    prioritize(&mut new);
    prioritize(&mut alerts);
    let count = alerts.len();
    let first_summary = alerts.first().map(|a| {
        let m = a.message();
        format!("{} · {}", m.title, m.body)
    });

    let mut new = new.into_iter();
    if let Some(alert) = new.next() {
        let message = alert.message();
        let all = std::iter::once(alert).chain(new).collect::<Vec<_>>();
        let blocks = blocks(&all);
        let edr::AlertMessage { title, mut body } = message.grouped(blocks.len());
        for block in blocks {
            body.push_str("\n\n");
            body.push_str(&block);
        }

        let is_critical = all
            .iter()
            .any(|a| a.severity == aegis_core::model::Severity::Critical);
        let (urgency, icon) = if is_critical {
            ("critical", icons::ALERT)
        } else {
            ("normal", icons::WARNING)
        };
        let mut rules: Vec<String> = Vec::new();
        for alert in &all {
            if !rules.contains(&alert.rule_id) {
                rules.push(alert.rule_id.clone());
            }
        }
        let edr_ids = all.iter().map(|a| a.id.clone()).collect();
        crate::notifications::notify_edr(
            urgency,
            icon,
            &title,
            body.as_str(),
            "edr",
            interactive,
            rules,
            edr_ids,
        );
    }
    (count, first_summary)
}

/// What the notice tells about each alert. Those that a person could not tell apart are told once.
fn blocks(alerts: &[edr::EdrAlert]) -> Vec<String> {
    let mut blocks: Vec<String> = Vec::new();
    for alert in alerts {
        let edr::AlertMessage { title, body } = alert.message();
        let pid = alert
            .pid
            .map(|pid| format!(" · PID {pid}"))
            .unwrap_or_default();
        let mut block = format!(
            "{title} · {}{pid}\n{body}\n{}\n{}",
            alert.rule_id, alert.exe_path, alert.target_path
        );
        if alert.rule_id.starts_with("TETRAGON:") {
            block.push_str(if alert.tetragon_killed() {
                tr("\nTetragon reported that it ended the process.")
            } else {
                tr("\nEvent recorded by Tetragon.")
            });
        }
        if !blocks.contains(&block) {
            blocks.push(block);
        }
    }
    blocks
}

/// 8. Lightweight File Integrity Monitoring (FIM) for user persistence locations: what starts by
///    itself (`edr::startup_files`) and `~/.local/bin/`.
///
/// What a file says of itself, and its content. The time is that of the last change of any kind,
/// which a program cannot choose, and the content is only read if something of it is different.
fn file_fingerprint(path: &Path, before: Option<&String>) -> Option<String> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let stamp = format!(
        "{}:{}:{}.{}",
        meta.len(),
        meta.ino(),
        meta.ctime(),
        meta.ctime_nsec()
    );
    if let Some(before) = before
        && before.split_once(' ').is_some_and(|(old, _)| old == stamp)
    {
        return Some(before.clone());
    }
    let mut file = fs::File::open(path).ok()?;
    let mut digest = Sha256::new();
    let mut buffer = vec![0; 65536];
    loop {
        match file.read(&mut buffer).ok()? {
            0 => break,
            size => digest.update(&buffer[..size]),
        }
    }
    let content: String = digest
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    Some(format!("{stamp} {content}"))
}

fn same_content(one: &str, other: &str) -> bool {
    let content = |print: &str| print.split_once(' ').map(|(_, content)| content.to_owned());
    one == other || (content(one).is_some() && content(one) == content(other))
}

#[derive(Debug, Default, PartialEq)]
struct Changes {
    added: Vec<String>,
    modified: Vec<String>,
    /// Those that a project of the user has built, and where.
    from_projects: BTreeMap<String, PathBuf>,
}

/// What has changed since the last time. Only what is right inside `programs` can come from a
/// project: what starts by itself is always told.
fn changes(
    before: &BTreeMap<String, String>,
    now: &BTreeMap<String, String>,
    programs: &Path,
    built: impl Fn(&Path) -> Option<PathBuf>,
) -> Changes {
    let mut changes = Changes::default();
    for (path, fingerprint) in now {
        let previous = before.get(path);
        if previous.is_some_and(|previous| same_content(previous, fingerprint)) {
            continue;
        }
        let file = Path::new(path);
        if file.parent() == Some(programs)
            && let Some(source) = built(file)
        {
            changes.from_projects.insert(path.clone(), source);
        } else if previous.is_none() {
            changes.added.push(path.clone());
        } else {
            changes.modified.push(path.clone());
        }
    }
    changes
}

/// The first ones, without their folders.
fn names<'a>(paths: impl IntoIterator<Item = &'a String>) -> String {
    let names: Vec<&str> = paths
        .into_iter()
        .filter_map(|path| Path::new(path).file_name()?.to_str())
        .take(4)
        .collect();
    names.join(", ")
}

pub(super) fn check_persistence_fim(state: &mut WatchState, interactive: bool) {
    let env = &aegis_core::env::RealEnv;
    let programs = env.home_dir().join(".local/bin");
    let mut files = edr::startup_files::shell_files(env);
    files.extend(edr::startup_files::unit_files(env));
    files.extend(env.list_dir(&programs).unwrap_or_default());
    let mut current: BTreeMap<String, String> = BTreeMap::new();
    for path in files {
        let key = path.to_string_lossy().to_string();
        if let Some(print) = file_fingerprint(&path, state.persistence_fingerprints.get(&key)) {
            current.insert(key, print);
        }
    }

    // The first time, or the first one of a version that looks at more, there is nothing to compare.
    let version = edr::startup_files::VERSION;
    if state.persistence_fingerprints.is_empty() || state.persistence_version != version {
        state.persistence_fingerprints = current;
        state.persistence_version = version;
        return;
    }

    let folders = edr::load_edr_config().project_folders;
    let changes = changes(
        &state.persistence_fingerprints,
        &current,
        &programs,
        |path| edr::built_in_project(&folders, path),
    );
    let Changes {
        added,
        modified,
        from_projects,
    } = changes;

    if !from_projects.is_empty() {
        let list: Vec<String> = from_projects
            .iter()
            .map(|(path, built)| format!("{path}\n{}", built.display()))
            .collect();
        record_silent(
            tr("Programs installed from your projects"),
            &format!("{}\n\n{}", names(from_projects.keys()), list.join("\n\n")),
            "edr",
            None,
        );
    }

    if !added.is_empty() || !modified.is_empty() {
        let mut details = Vec::new();
        if !added.is_empty() {
            details.push(trf!("New: {names}", names = names(&added)));
        }
        if !modified.is_empty() {
            details.push(trf!("Changed: {names}", names = names(&modified)));
        }
        notify_full(
            "normal",
            "dialog-warning",
            tr("Changes in startup files or executables"),
            &details.join(" · "),
            "edr",
            interactive,
            Vec::new(),
            Some("persistence-fim"),
            Vec::new(),
        );
    }

    state.persistence_fingerprints = current;
}

/// Keeps the login entries of encrypted applications behind their vault.
/// Only what Aegis itself rewrites is left out of the integrity check.
pub(super) fn protect_autostart(state: &mut WatchState) {
    let known: Vec<String> = state
        .persistence_fingerprints
        .iter()
        .filter(|(path, fp)| {
            file_fingerprint(Path::new(path), Some(fp)).is_some_and(|now| same_content(&now, fp))
        })
        .map(|(path, _)| path.clone())
        .collect();
    for path in aegis_core::vault_manager::protect_autostart() {
        let key = path.to_string_lossy().to_string();
        if known.contains(&key)
            && let Some(fp) = file_fingerprint(&path, None)
        {
            state.persistence_fingerprints.insert(key, fp);
        }
    }
}

fn lost_log_access(previous: edr::EventLogStatus, current: edr::EventLogStatus) -> bool {
    use edr::EventLogStatus::*;
    matches!(
        (previous, current),
        (Readable, Missing | Unreadable) | (Unknown | Missing, Unreadable)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn helper(pid: u32) -> edr::Process<'static> {
        edr::Process {
            pid,
            comm: "helper",
            exe: "/usr/bin/helper",
            flatpak: None,
            program: Some("helper"),
        }
    }

    #[test]
    fn a_change_is_seen_even_if_its_date_and_size_are_kept() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join(".bashrc");
        let old = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000);
        let write = |text: &str| {
            fs::write(&path, text).unwrap();
            let file = fs::File::options().write(true).open(&path).unwrap();
            file.set_modified(old).unwrap();
        };
        write("alias a=b");
        let before = file_fingerprint(&path, None).unwrap();
        assert_eq!(file_fingerprint(&path, Some(&before)), Some(before.clone()));

        // Touching it changes nothing.
        write("alias a=b");
        let touched = file_fingerprint(&path, Some(&before)).unwrap();
        assert!(same_content(&before, &touched));

        write("alias c=d");
        let changed = file_fingerprint(&path, Some(&before)).unwrap();
        assert!(!same_content(&before, &changed));
        assert_eq!(file_fingerprint(folder.path(), None), None);
    }
    #[test]
    fn vault_notice_names_both_sides_without_private_path() {
        let alert = edr::evaluate_fd_access(
            &helper(123),
            "/home/me/.var/app/org.example.App/private",
            "/home/me",
        )
        .unwrap();
        let body = alert.message().body;
        assert_eq!(body, "helper opened data of org.example.App.");
    }
    #[test]
    fn the_same_thing_seen_twice_is_told_once() {
        let alert = |pid, file: &str| {
            let path = format!("/home/me/.var/app/org.example.App/{file}");
            edr::evaluate_fd_access(&helper(pid), &path, "/home/me").unwrap()
        };
        let mut again = alert(1, "a");
        again.id = "another".into();
        let told = blocks(&[alert(1, "a"), again, alert(2, "a"), alert(1, "b")]);
        assert_eq!(told.len(), 3, "{told:?}");
        assert!(told.iter().all(|block| !block.contains("\n\n")));
    }
    #[test]
    fn a_program_of_a_project_is_not_news_but_the_rest_is() {
        let prints = |list: &[(&str, &str)]| -> BTreeMap<String, String> {
            list.iter()
                .map(|(path, print)| (format!("/home/me/{path}"), print.to_string()))
                .collect()
        };
        let before = prints(&[
            (".bashrc", "1"),
            (".local/bin/player", "1"),
            (".local/bin/same", "1"),
            (".local/bin/tool", "1"),
        ]);
        let now = prints(&[
            (".bashrc", "2"),
            (".config/autostart/store", "1"),
            (".local/bin/other", "1"),
            (".local/bin/player", "2"),
            (".local/bin/same", "1"),
            (".local/bin/store", "1"),
            (".local/bin/tool", "2"),
        ]);
        let programs = Path::new("/home/me/.local/bin");
        // Even if it says that it has built everything, what starts by itself is told.
        let ours = ["player", "store", ".bashrc"];
        let built = |path: &Path| {
            let name = path.file_name()?.to_str()?;
            ours.contains(&name).then(|| Path::new("/src").join(name))
        };
        let found = changes(&before, &now, programs, built);
        assert_eq!(names(&found.added), "store, other");
        assert_eq!(names(&found.modified), ".bashrc, tool");
        assert_eq!(names(found.from_projects.keys()), "player, store");
        assert_eq!(
            names(&changes(&before, &now, programs, |_| None).added),
            "store, other, store"
        );
    }
    #[test]
    fn report_log_loss_once_and_rearm_on_recovery() {
        use edr::EventLogStatus::*;
        assert!(!lost_log_access(Unknown, Missing));
        assert!(lost_log_access(Unknown, Unreadable));
        assert!(lost_log_access(Readable, Missing));
        assert!(!lost_log_access(Missing, Missing));
        assert!(!lost_log_access(Unreadable, Unreadable));
        assert!(!lost_log_access(Unreadable, Readable));
        assert!(lost_log_access(Readable, Unreadable));
    }
}
