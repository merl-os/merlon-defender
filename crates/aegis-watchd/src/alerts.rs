use crate::notifications::notify_page;
use crate::state::WatchState;
use aegis_core::edr;
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

/// 7. Real-time EDR suspicious activity alerts (cross-vault snooping, unauthorized oo7 wallet access,
///    fileless execution, and Tetragon eBPF alerts).
pub(super) fn check_edr_alerts(
    state: &mut WatchState,
    interactive: bool,
) -> (usize, Option<String>) {
    let (alerts, log) = edr::collect_with_log_status(10, &aegis_core::env::RealEnv);
    if lost_log_access(state.tetragon_log, log) {
        notify_page(
            "normal",
            "dialog-warning",
            "Aegis · Registro de Tetragon",
            "Aegis no puede leer los eventos de Tetragon. Revisa el servicio y los permisos del registro.",
            "edr",
            "Revisar sensores",
            interactive,
        );
    }
    state.tetragon_log = log;
    let count = alerts.len();
    let first_summary = alerts
        .first()
        .map(|a| format!("[{}] {}", a.rule_id, a.summary));
    let current_ids: BTreeSet<String> = alerts.iter().map(|a| a.id.clone()).collect();
    // Clear resolved alerts so future re-occurrences notify again
    state
        .notified_edr_alerts
        .retain(|id| current_ids.contains(id));

    for alert in alerts {
        if state.notified_edr_alerts.insert(alert.id.clone()) {
            notify_page(
                "critical",
                "security-low",
                &format!("Aegis EDR Alerta [{}]", alert.rule_id),
                &format!("{}\n{}", alert.summary, alert.recommended_action),
                "edr",
                "Revisar en Aegis EDR",
                interactive,
            );
        }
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
            details.push(format!("New: {}", names.join(", ")));
        }
        if !modified.is_empty() {
            let names: Vec<&str> = modified
                .iter()
                .filter_map(|p| std::path::Path::new(p).file_name().and_then(|s| s.to_str()))
                .take(4)
                .collect();
            details.push(format!("Modified: {}", names.join(", ")));
        }
        notify_page(
            "normal",
            "dialog-warning",
            "Aegis EDR [AEGIS-EDR-005]: Persistencia de usuario modificada",
            &format!(
                "{}\nVerifica que este cambio sea intencionado (dotfiles / autostart / systemd-user / ~/.local/bin).",
                details.join(" · ")
            ),
            "edr",
            "Revisar en Aegis EDR",
            interactive,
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
