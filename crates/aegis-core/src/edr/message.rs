//! Compact, presentation-only labels. Alert IDs, raw evidence and read keys stay intact.
use super::{EdrAlert, browser::BROWSERS};
use crate::notices::{Notice, brief};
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
        .unwrap_or("archivo")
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
            ("Cookies", "las cookies")
        }
        "logins.json" | "Login Data" => ("Contraseñas", "las contraseñas"),
        "key4.db" => ("Claves", "las claves"),
        "History" | "places.sqlite" => ("Historial", "el historial"),
        "Local State" => ("Ajustes", "los ajustes"),
        "recovery.jsonlz4" | "recovery.baklz4" | "sessionstore.jsonlz4" => {
            ("Sesiones", "las sesiones")
        }
        _ if path.contains("/Sessions/") || path.contains("/sessionstore-backups/") => {
            ("Sesiones", "las sesiones")
        }
        _ => return None,
    };
    let name = if browser.id == "chrome" {
        "Chrome"
    } else {
        browser.label
    };
    Some((format!("{label} de {name}"), format!("{subject} de {name}")))
}

fn describe(rule: &str, process: &str, path: &str, killed: bool) -> AlertMessage {
    let process = short(
        if process.is_empty() || process == "unknown" {
            "Proceso desconocido"
        } else {
            basename(process)
        },
        24,
    );
    let file = short(basename(path), 38);
    let access = |title: &str, subject: &str| {
        if killed {
            AlertMessage::new(
                &format!("Bloqueado · {process}"),
                &format!("Intentó abrir {subject}."),
            )
        } else {
            AlertMessage::new(title, &format!("{process} solicitó acceso."))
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
                &format!("Bloqueado · {process}"),
                "Intentó usar ptrace para inspeccionar otro proceso.",
            )
        } else {
            AlertMessage::new("Inspección de procesos", &format!("{process} usó ptrace."))
        };
    }
    if rule == "AEGIS-EDR-002" || (tetra && path.contains("/.local/share/aegis/keyrings")) {
        return access("Llavero de Aegis", "el llavero de Aegis");
    }
    if (tetra || rule == "AEGIS-EDR-006") && path.ends_with("/.ssh/known_hosts") && !killed {
        return AlertMessage::new(
            "Datos SSH",
            &format!("{process} consultó known_hosts."),
        );
    }
    if tetra || rule == "AEGIS-EDR-006" {
        for (dir, label, subject) in [
            ("/.ssh/", "Archivos SSH", "un archivo SSH"),
            ("/.aws/", "Credenciales AWS", "un archivo de AWS"),
            ("/.kube/", "Datos de Kubernetes", "un archivo de Kubernetes"),
            (
                "/.cargo/",
                "Credenciales de Cargo",
                "las credenciales de Cargo",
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
                .unwrap_or("otra aplicación");
            AlertMessage::new(
                "Acceso a una bóveda",
                &format!("{process} abrió datos de {}.", short(app, 46)),
            )
        }
        "AEGIS-EDR-003" if path.ends_with(" (deleted)") => AlertMessage::new(
            "Ejecutable eliminado",
            &format!("{process} sigue en ejecución."),
        ),
        "AEGIS-EDR-003" => AlertMessage::new(
            "Ejecución en memoria",
            &format!("Revisa el origen de {process}."),
        ),
        "AEGIS-EDR-004" => AlertMessage::new(
            "Inicio de la terminal",
            &format!("Instrucciones inusuales en {file}."),
        ),
        "AEGIS-EDR-005" => AlertMessage::new(
            "Inicio automático",
            &format!("Revisa las instrucciones de {file}."),
        ),
        "AEGIS-EDR-006" => access("Credenciales", "un archivo de credenciales"),
        "AEGIS-EDR-007" => {
            let mut labels = path.trim_end_matches('.').rsplit('.');
            let body = match (labels.next(), labels.next()) {
                (Some(tld), Some(domain)) => format!("Consulta hacia {domain}.{tld}."),
                _ => "Revisa las consultas de DNS.".into(),
            };
            AlertMessage::new("DNS inusual", &body)
        }
        _ if killed => AlertMessage::new(
            &format!("Bloqueado · {process}"),
            "Tetragon terminó el proceso.",
        ),
        _ if path.starts_with('/') => AlertMessage::new(
            "Archivo protegido",
            &format!("{process} intentó abrir {file}."),
        ),
        _ => AlertMessage::new(
            &format!("Revisar · {process}"),
            "Consulta los detalles del evento.",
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
        assert_eq!(plain.title, "Cookies de Chromium");
        assert_eq!(plain.body, "chrome solicitó acceso.");
        let killed = describe(RULE, "cat", TARGET, true);
        assert_eq!(killed.title, "Bloqueado · cat");
        assert_eq!(killed.body, "Intentó abrir las cookies de Chromium.");
        for (target, title) in [
            (
                "/home/user/.mozilla/profile/logins.json",
                "Contraseñas de Firefox",
            ),
            (
                "/home/user/.var/app/com.google.Chrome/Default/Login Data",
                "Contraseñas de Chrome",
            ),
            (
                "/home/user/.config/BraveSoftware/Default/History",
                "Historial de Brave",
            ),
            (
                "/home/user/.librewolf/p/sessionstore-backups/recovery.jsonlz4",
                "Sesiones de LibreWolf",
            ),
            (
                "/home/user/.local/share/aegis/keyrings/v1",
                "Llavero de Aegis",
            ),
            ("/home/user/.ssh/known_hosts", "Datos SSH"),
            ("/home/user/.aws/credentials", "Credenciales AWS"),
            ("__x64_sys_ptrace", "Inspección de procesos"),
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
        assert!(!msg.title.contains("Bloqueado"));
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
            read: false,
            resolved_at: None,
        };
        present_legacy(&mut notice);
        assert_eq!(notice.title, "Cookies de Chromium");
        assert_eq!(notice.body, "chrome solicitó acceso (+1)");
        assert_eq!(notice.details, raw);
        assert!(!notice.read);
        assert_eq!(notice.edr_ids, ["one", "two"]);
        notice.title = title.into();
        notice.details = "truncated".into();
        present_legacy(&mut notice);
        assert_eq!(notice.title, title);
    }
}
