use crate::notifications::notify_full;
use crate::state::WatchState;
use aegis_core::edr;
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

fn describe(rule: &str, process: &str, path: &str) -> (&'static str, String) {
    let file = std::path::Path::new(path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("archivo desconocido");
    match rule {
        "AEGIS-EDR-001" => {
            let app = path
                .split_once("/.var/app/")
                .and_then(|(_, tail)| tail.split('/').next())
                .unwrap_or("una aplicación");
            (
                "Acceso a una bóveda",
                format!("{process} abrió datos de {app}."),
            )
        }
        "AEGIS-EDR-002" => (
            "Acceso al llavero",
            format!("{process} abrió el llavero de Aegis."),
        ),
        "AEGIS-EDR-003" => (
            "Ejecución inusual",
            format!("Revisa el origen de {process}."),
        ),
        "AEGIS-EDR-004" => (
            "Inicio de la terminal",
            format!("Hay instrucciones sospechosas en {file}."),
        ),
        "AEGIS-EDR-005" => (
            "Inicio automático",
            format!("Revisa las instrucciones de {file}."),
        ),
        "AEGIS-EDR-006" => ("Acceso a credenciales", format!("{process} abrió {file}.")),
        "AEGIS-EDR-007" => {
            let parts: Vec<&str> = path.trim_end_matches('.').split('.').collect();
            let msg = if parts.len() >= 2 {
                let base = format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1]);
                format!("Consulta DNS inusual hacia {base}.")
            } else {
                "Revisa las consultas detectadas por el EDR.".into()
            };
            ("Actividad DNS inusual", msg)
        }
        _ => (
            "Actividad detectada por el EDR",
            format!("Revisa la actividad de {process}."),
        ),
    }
}

/// 7. Real-time EDR suspicious activity alerts (cross-vault snooping, unauthorized oo7 wallet access,
///    fileless execution, and Tetragon eBPF alerts).
pub(super) fn check_edr_alerts(
    state: &mut WatchState,
    interactive: bool,
) -> (usize, Option<String>) {
    let (alerts, log) = edr::collect_with_log_status(10, &aegis_core::env::RealEnv);
    if lost_log_access(state.tetragon_log, log) {
        notify_full(
            "normal",
            "dialog-warning",
            "Aegis · Registro de Tetragon",
            "Aegis no puede leer los eventos de Tetragon. Revisa el servicio y los permisos del registro.",
            "edr",
            interactive,
            Vec::new(),
            Some("tetragon-log"),
            Vec::new(),
        );
    }
    state.tetragon_log = log;
    let count = alerts.len();
    let first_summary = alerts
        .first()
        .map(|a| describe(&a.rule_id, &a.process_name, &a.target_path).1);
    let current_ids: BTreeSet<String> = alerts.iter().map(|a| a.id.clone()).collect();
    // Clear resolved alerts only when Tetragon log was readable (never prune on transient read errors)
    if log == edr::EventLogStatus::Readable || log == edr::EventLogStatus::Missing {
        state
            .notified_edr_alerts
            .retain(|id| current_ids.contains(id));
    }

    let mut new = alerts
        .into_iter()
        .filter(|a| state.notified_edr_alerts.insert(a.id.clone()));
    if let Some(alert) = new.next() {
        let (title, mut body) = describe(&alert.rule_id, &alert.process_name, &alert.target_path);
        let all = std::iter::once(alert).chain(new).collect::<Vec<_>>();
        let more = all.len() - 1;
        if more > 0 {
            body = format!("{} · {more} más", aegis_core::notices::brief(&body, 95));
        }

        let is_critical = all
            .iter()
            .any(|a| a.severity == aegis_core::model::Severity::Critical);
        let (urgency, icon) = if is_critical {
            ("critical", "security-low")
        } else {
            ("normal", "security-medium")
        };
        let rules = all.iter().map(|a| a.rule_id.clone()).collect();
        let edr_ids = all.iter().map(|a| a.id.clone()).collect();
        for entry in all {
            let (kind, message) = describe(&entry.rule_id, &entry.process_name, &entry.target_path);
            let pid = entry
                .pid
                .map(|pid| format!(" · PID {pid}"))
                .unwrap_or_default();
            body.push_str(&format!(
                "\n\n{kind} · {}{pid}\n{message}\n{}\n{}",
                entry.rule_id, entry.exe_path, entry.target_path
            ));
            if entry.rule_id.starts_with("TETRAGON:") {
                body.push_str(if entry.detail.ends_with("action=KPROBE_ACTION_SIGKILL") {
                    "\nTetragon indicó que terminó el proceso."
                } else {
                    "\nNo se ha confirmado el bloqueo."
                });
            }
        }
        crate::notifications::notify_edr(
            urgency,
            icon,
            title,
            body.as_str(),
            "edr",
            interactive,
            rules,
            edr_ids,
        );
    }
    (count, first_summary)
}

/// 8. Lightweight File Integrity Monitoring (FIM) for user persistence locations:
///    shell dotfiles, `~/.config/autostart/`, `~/.config/systemd/user/`, and `~/.local/bin/`.
fn file_fingerprint(path: &std::path::Path) -> Option<String> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    Some(format!("{}:{mtime}", meta.len()))
}

pub(super) fn check_persistence_fim(state: &mut WatchState, interactive: bool) {
    let home = PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| "/tmp".into()));
    let mut current: BTreeMap<String, String> = BTreeMap::new();

    for dotfile in [".bashrc", ".bash_profile", ".zshrc", ".profile"] {
        let p = home.join(dotfile);
        if let Some(fp) = file_fingerprint(&p) {
            current.insert(p.to_string_lossy().to_string(), fp);
        }
    }

    for dir_rel in [".config/autostart", ".config/systemd/user", ".local/bin"] {
        let dir = home.join(dir_rel);
        if let Ok(entries) = fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if let Some(fp) = file_fingerprint(&p) {
                    current.insert(p.to_string_lossy().to_string(), fp);
                }
            }
        }
    }

    if state.persistence_fingerprints.is_empty() {
        // First run: silently capture clean baseline
        state.persistence_fingerprints = current;
        return;
    }

    let mut added = Vec::new();
    let mut modified = Vec::new();
    for (path, fp) in &current {
        match state.persistence_fingerprints.get(path) {
            None => added.push(path.clone()),
            Some(prev) if prev != fp => modified.push(path.clone()),
            _ => {}
        }
    }

    if !added.is_empty() || !modified.is_empty() {
        let mut details = Vec::new();
        if !added.is_empty() {
            let names: Vec<&str> = added
                .iter()
                .filter_map(|p| std::path::Path::new(p).file_name().and_then(|s| s.to_str()))
                .take(4)
                .collect();
            details.push(format!("Nuevos: {}", names.join(", ")));
        }
        if !modified.is_empty() {
            let names: Vec<&str> = modified
                .iter()
                .filter_map(|p| std::path::Path::new(p).file_name().and_then(|s| s.to_str()))
                .take(4)
                .collect();
            details.push(format!("Modificados: {}", names.join(", ")));
        }
        notify_full(
            "normal",
            "dialog-warning",
            "Cambios en archivos de inicio o ejecutables",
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
    #[test]
    fn vault_notice_names_both_sides_without_private_path() {
        let (_, body) = describe(
            "AEGIS-EDR-001",
            "helper",
            "/home/me/.var/app/org.example.App/private",
        );
        assert_eq!(body, "helper abrió datos de org.example.App.");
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
