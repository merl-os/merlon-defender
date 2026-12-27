//! Compact, presentation-only labels. Alert IDs, raw evidence and read keys stay intact.
use super::{EdrAlert, browser::BROWSERS};
use crate::notices::{Notice, brief};
use crate::{l10n::tr, trf};
use std::path::Path;

#[derive(Debug, PartialEq, Eq)]
pub struct AlertMessage {
    pub title: String,
    pub body: String,
}

fn short(value: &str, limit: usize) -> String {
    let clean: String = value
        .chars()
        .filter(
            |c| !matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}'|'\u{200e}'|'\u{200f}'),
        )
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    brief(&clean, limit)
}

fn basename(path: &str) -> &str {
    Path::new(path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(tr("file"))
}

impl AlertMessage {
    fn new(title: &str, body: &str) -> Self {
        Self {
            title: short(title, 26),
            body: short(body, 94),
        }
    }

    pub fn grouped(mut self, count: usize) -> Self {
        if count > 1 {
            self.body = format!("{} (+{})", self.body.trim_end_matches('.'), count - 1);
        }
        self
    }
}

impl EdrAlert {
    pub fn message(&self) -> AlertMessage {
        describe(
            &self.rule_id,
            &self.process_name,
            &self.target_path,
            self.tetragon_killed(),
        )
    }
}

fn browser_target(path: &str) -> Option<(String, String)> {
    let browser = BROWSERS.iter().find(|browser| {
        browser
            .dirs
            .iter()
            .any(|dir| path.contains(&format!("/{dir}/")))
    })?;
    let (label, subject) = match basename(path) {
        "Cookies" | "Cookies-journal" | "cookies.sqlite" | "cookies.sqlite-wal" => {
            ("Cookies", tr("the cookies"))
        }
        "logins.json" | "Login Data" => (tr("Passwords"), tr("the passwords")),
        "key4.db" => (tr("Keys"), tr("the keys")),
        "History" | "places.sqlite" => (tr("History"), tr("the history")),
        "Local State" => (tr("Settings"), tr("the settings")),
        "recovery.jsonlz4" | "recovery.baklz4" | "sessionstore.jsonlz4" => {
            (tr("Sessions"), tr("the sessions"))
        }
        _ if path.contains("/Sessions/") || path.contains("/sessionstore-backups/") => {
            (tr("Sessions"), tr("the sessions"))
        }
        _ => return None,
    };
    let name = if browser.id == "chrome" {
        "Chrome"
    } else {
        browser.label
    };
    Some((
        trf!("{label} of {name}", label, name),
        trf!("{subject} of {name}", subject, name),
    ))
}

fn describe(rule: &str, process: &str, path: &str, killed: bool) -> AlertMessage {
    let process = short(
        if process.is_empty() || process == "unknown" {
            tr("Unknown process")
        } else {
            basename(process)
        },
        24,
    );
    let file = short(basename(path), 38);
    let access = |title: &str, subject: &str| {
        if killed {
            AlertMessage::new(
                &trf!("Blocked · {process}", process),
                &trf!("It tried to open {subject}.", subject),
            )
        } else {
            AlertMessage::new(title, &trf!("{process} asked for access.", process))
        }
    };
    let tetra = rule.starts_with("TETRAGON:");
    if (tetra || matches!(rule, "AEGIS-EDR-001" | "AEGIS-EDR-006"))
        && let Some((title, subject)) = browser_target(path)
    {
        return access(&title, &subject);
    }
    if tetra
        && !path.contains('/')
        && (path == "ptrace" || path == "sys_ptrace" || path.ends_with("_sys_ptrace"))
    {
        return if killed {
            AlertMessage::new(
                &trf!("Blocked · {process}", process),
                tr("It tried to use ptrace to inspect another process."),
            )
        } else {
            AlertMessage::new(
                tr("Process inspection"),
                &trf!("{process} used ptrace.", process),
            )
        };
    }
    if rule == "AEGIS-EDR-002" || (tetra && path.contains("/.local/share/aegis/keyrings")) {
        return access(tr("Security keyring"), tr("the Security keyring"));
    }
    if (tetra || rule == "AEGIS-EDR-006") && path.ends_with("/.ssh/known_hosts") && !killed {
        return AlertMessage::new(
            tr("SSH data"),
            &trf!("{process} read known_hosts.", process),
        );
    }
    if tetra || rule == "AEGIS-EDR-006" {
        for (dir, label, subject) in [
            ("/.ssh/", tr("SSH files"), tr("an SSH file")),
            ("/.aws/", tr("AWS credentials"), tr("an AWS file")),
            ("/.kube/", tr("Kubernetes data"), tr("a Kubernetes file")),
            (
                "/.cargo/",
                tr("Cargo credentials"),
                tr("the Cargo credentials"),
            ),
        ] {
            if path.contains(dir) {
                return access(label, subject);
            }
        }
    }
    match rule {
        "AEGIS-EDR-001" => {
            let app = path
                .split_once("/.var/app/")
                .and_then(|(_, tail)| tail.split('/').next())
                .unwrap_or(tr("another application"));
            AlertMessage::new(
                tr("Access to a vault"),
                &trf!(
                    "{process} opened data of {app}.",
                    app = short(app, 46),
                    process
                ),
            )
        }
        "AEGIS-EDR-003" if path.ends_with(" (deleted)") => AlertMessage::new(
            tr("Deleted executable"),
            &trf!("{process} is still running.", process),
        ),
        "AEGIS-EDR-003" => AlertMessage::new(
            tr("Running from memory"),
            &trf!("Check where {process} comes from.", process),
        ),
        "AEGIS-EDR-004" => AlertMessage::new(
            tr("Terminal startup"),
            &trf!("Unusual instructions in {file}.", file),
        ),
        "AEGIS-EDR-005" => AlertMessage::new(
            tr("Automatic startup"),
            &trf!("Check the instructions of {file}.", file),
        ),
        "AEGIS-EDR-006" => access(tr("Credentials"), tr("a credentials file")),
        "AEGIS-EDR-007" => {
            let mut labels = path.trim_end_matches('.').rsplit('.');
            let body = match (labels.next(), labels.next()) {
                (Some(tld), Some(domain)) => trf!("Lookup of {domain}.{tld}.", domain, tld),
                _ => tr("Check the DNS lookups.").into(),
            };
            AlertMessage::new(tr("Unusual DNS"), &body)
        }
        _ if killed => AlertMessage::new(
            &trf!("Blocked · {process}", process),
            tr("Tetragon ended the process."),
        ),
        _ if path.starts_with('/') => AlertMessage::new(
            tr("Protected file"),
            &trf!("{process} tried to open {file}.", process, file),
        ),
        _ => AlertMessage::new(
            &trf!("Review · {process}", process),
            tr("See the details of the event."),
        ),
    }
}

/// Older watchd notices kept the first event in a fixed four-line detail
/// block. Only reinterpret that known shape, leaving the original details alone.
pub(crate) fn present_legacy(notice: &mut Notice) {
    if notice.page != "edr"
        || !matches!(
            notice.title.as_str(),
            "Actividad detectada por el EDR" | "Proceso bloqueado por Aegis"
        )
    {
        return;
    }
    let Some(rule) = notice.rules.first().filter(|r| r.starts_with("TETRAGON:")) else {
        return;
    };
    let Some((_, details)) = notice.details.split_once("\n\n") else {
        return;
    };
    let mut lines = details.lines();
    let (Some(header), Some(_), Some(exe), Some(target)) =
        (lines.next(), lines.next(), lines.next(), lines.next())
    else {
        return;
    };
    if !header.split(" · ").any(|part| part == rule) || !exe.starts_with('/') || target.is_empty()
    {
        return;
    }
    let killed = notice.title == "Proceso bloqueado por Aegis"
        || lines.next() == Some("Tetragon indicó que terminó el proceso.");
    let message =
        describe(rule, exe, target, killed).grouped(notice.edr_ids.len().max(notice.rules.len()));
    notice.title = message.title;
    notice.body = message.body;
}

#[cfg(test)]
mod tests {
    use super::*;
    const RULE: &str = "TETRAGON:aegis-vault-edr";
    const TARGET: &str =
        "/var/home/user/.var/app/org.chromium.Chromium/config/chromium/Default/Cookies-journal";

    #[test]
    fn short_titles_depend_on_resource_and_outcome() {
        let plain = describe(RULE, "chrome", TARGET, false);
        assert_eq!(plain.title, "Cookies of Chromium");
        assert_eq!(plain.body, "chrome asked for access.");
        let killed = describe(RULE, "cat", TARGET, true);
        assert_eq!(killed.title, "Blocked · cat");
        assert_eq!(killed.body, "It tried to open the cookies of Chromium.");
        for (target, title) in [
            (
                "/home/user/.mozilla/profile/logins.json",
                "Passwords of Firefox",
            ),
            (
                "/home/user/.var/app/com.google.Chrome/Default/Login Data",
                "Passwords of Chrome",
            ),
            (
                "/home/user/.config/BraveSoftware/Default/History",
                "History of Brave",
            ),
            (
                "/home/user/.librewolf/p/sessionstore-backups/recovery.jsonlz4",
                "Sessions of LibreWolf",
            ),
            (
                "/home/user/.local/share/aegis/keyrings/v1",
                "Security keyring",
            ),
            ("/home/user/.ssh/known_hosts", "SSH data"),
            ("/home/user/.aws/credentials", "AWS credentials"),
            ("__x64_sys_ptrace", "Process inspection"),
        ] {
            let msg = describe(RULE, "helper", target, false);
            assert_eq!(msg.title, title);
            assert!(!msg.body.contains("/home"));
            assert!(msg.body.contains("helper"));
        }
    }

    #[test]
    fn bounded_single_line_with_safe_fallback() {
        let msg = describe(
            RULE,
            "/usr/bin/e\nvil\u{202e}xxxxxxxxxxxxxxxxxxxxx",
            "/secret/test",
            true,
        )
        .grouped(4);
        assert!(msg.title.chars().count() <= 26);
        assert!(!msg.title.contains(['\n', '\u{202e}', '/']));
        assert!(msg.body.ends_with("(+3)"));
        let msg = describe("other", "sample", "unknown", false);
        assert!(msg.title.contains("sample"));
        assert!(!msg.title.contains("Blocked"));
    }

    #[test]
    fn legacy_notice_keeps_evidence_and_unread_state() {
        let title = "Actividad detectada por el EDR";
        let raw = format!(
            "Revisa la actividad de chrome. · 1 más\n\n{title} · {RULE} · PID 1\nRevisa la actividad de chrome.\n/app/chromium/chrome\n{TARGET}\nNo se ha confirmado el bloqueo."
        );
        let mut notice = Notice {
            page: "edr".into(),
            title: title.into(),
            body: "old".into(),
            critical: false,
            review: true,
            details: raw.clone(),
            rules: vec![RULE.into(), RULE.into()],
            time: 1,
            check_id: None,
            edr_ids: vec!["one".into(), "two".into()],
            repeated: None,
            read: false,
            resolved_at: None,
        };
        present_legacy(&mut notice);
        assert_eq!(notice.title, "Cookies of Chromium");
        assert_eq!(notice.body, "chrome asked for access (+1)");
        assert_eq!(notice.details, raw);
        assert!(!notice.read);
        assert_eq!(notice.edr_ids, ["one", "two"]);
        notice.title = title.into();
        notice.details = "truncated".into();
        present_legacy(&mut notice);
        assert_eq!(notice.title, title);
    }
}
