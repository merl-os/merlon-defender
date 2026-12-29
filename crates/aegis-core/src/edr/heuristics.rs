use super::{EdrAlert, EdrSource};
use crate::model::Severity;
use chrono::Local;
use std::path::Path;

/// Evaluates whether a process executable path indicates suspicious fileless, `/dev/shm`,
/// or unlinked dropper `(deleted)` execution from writable user/temp paths (`AEGIS-EDR-003`).
pub fn evaluate_exec_path(pid: u32, comm: &str, exe: &str) -> Option<EdrAlert> {
    let now = || Local::now().format("%H:%M:%S").to_string();

    if exe.starts_with("/memfd:") || exe.starts_with("memfd:") || exe.starts_with("/dev/shm/") {
        return Some(EdrAlert {
            id: format!("edr-fileless-{pid}-{comm}"),
            timestamp: now(),
            severity: Severity::Critical,
            source: EdrSource::LiveHeuristic,
            rule_id: "AEGIS-EDR-003".into(),
            pid: Some(pid),
            process_name: comm.to_string(),
            exe_path: exe.to_string(),
            target_path: exe.to_string(),
            summary: format!("Fileless / shared-memory execution: `{comm}` (PID {pid})"),
            detail: format!("Executable resolved to `{exe}` (common malware evasion technique)"),
            recommended_action: format!("Inspect `/proc/{pid}/cmdline` and kill if unexpected"),
        });
    }

    // Deleted executable running from temp or user-writable dir (ignore `/usr/` package updates)
    if exe.ends_with(" (deleted)")
        && (exe.starts_with("/tmp/")
            || exe.starts_with("/var/tmp/")
            || exe.starts_with("/dev/shm/"))
    {
        return Some(EdrAlert {
            id: format!("edr-deleted-{pid}-{comm}"),
            timestamp: now(),
            severity: Severity::Critical,
            source: EdrSource::LiveHeuristic,
            rule_id: "AEGIS-EDR-003".into(),
            pid: Some(pid),
            process_name: comm.to_string(),
            exe_path: exe.to_string(),
            target_path: exe.to_string(),
            summary: format!("Deleted temp binary running: `{comm}` (PID {pid})"),
            detail: format!(
                "Executable `{exe}` was deleted from disk while running (dropper pattern)"
            ),
            recommended_action: format!(
                "Inspect `/proc/{pid}/cmdline` and `kill -9 {pid}` if unknown"
            ),
        });
    }

    None
}

/// Evaluates shell dotfiles (`~/.bashrc`, `~/.zshrc`, `~/.profile`, `~/.bash_profile`) for
/// sudo-hijack aliases, `LD_PRELOAD` injection, or piped remote execution (`AEGIS-EDR-004`).
pub fn evaluate_shell_dotfile(path: &str, content: &str) -> Vec<EdrAlert> {
    let now = Local::now().format("%H:%M:%S").to_string();
    let mut alerts = Vec::new();

    for (idx, raw_line) in content.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let lower = line.to_lowercase();

        let reason = if lower.contains("alias sudo=")
            || lower.starts_with("function sudo")
            || lower.starts_with("sudo()")
            || lower.starts_with("sudo ()")
        {
            Some("sudo hijack (alias/function intercepting sudo password)")
        } else if lower.contains("ld_preload=") {
            Some("LD_PRELOAD library injection in shell startup")
        } else if (lower.contains("curl ") || lower.contains("wget "))
            && (lower.contains("| sh")
                || lower.contains("| bash")
                || lower.contains("|sh")
                || lower.contains("|bash"))
        {
            Some("remote script piped directly to shell (curl/wget | sh)")
        } else if lower.contains("base64 -d")
            && (lower.contains("| sh") || lower.contains("| bash") || lower.contains("eval"))
        {
            Some("obfuscated base64 payload executed at shell startup")
        } else if lower.contains("/dev/tcp/") {
            Some("bash reverse-shell /dev/tcp redirect in shell startup")
        } else {
            None
        };

        if let Some(why) = reason {
            let line_no = idx + 1;
            alerts.push(EdrAlert {
                id: format!("edr-shell-{path}-L{line_no}"),
                timestamp: now.clone(),
                severity: Severity::Critical,
                source: EdrSource::LiveHeuristic,
                rule_id: "AEGIS-EDR-004".into(),
                pid: None,
                process_name: "shell-dotfile".into(),
                exe_path: path.to_string(),
                target_path: path.to_string(),
                summary: format!(
                    "Suspicious shell persistence in `{path}` (line {line_no}): {why}"
                ),
                detail: format!(
                    "Matched line: {}",
                    line.chars().take(120).collect::<String>()
                ),
                recommended_action: format!(
                    "Inspect `{path}` line {line_no} immediately and remove unauthorized code"
                ),
            });
        }
    }

    alerts
}

/// Evaluates user autostart `.desktop` files, `systemd` user units and what changes them for
/// suspicious payload launch patterns (`AEGIS-EDR-005`).
pub fn evaluate_persistence_unit(path: &str, content: &str) -> Option<EdrAlert> {
    let now = Local::now().format("%H:%M:%S").to_string();
    for raw_line in content.lines() {
        let line = raw_line.trim();
        // Also `ExecStartPre=`, `ExecStop=`… and with spaces around the sign.
        let Some((key, cmd)) = line.split_once('=') else {
            continue;
        };
        if !key.trim_end().starts_with("Exec") {
            continue;
        }
        let lower = cmd.to_lowercase();
        let suspicious = lower.contains("/dev/shm/")
            || lower.contains("/tmp/")
            || lower.contains("/dev/tcp/")
            || (lower.contains("curl ") && (lower.contains("| sh") || lower.contains("| bash")))
            || (lower.contains("wget ") && (lower.contains("| sh") || lower.contains("| bash")))
            || (lower.contains("base64") && lower.contains("-d"))
            || (lower.contains("python3 -c") && lower.contains("socket"))
            || (lower.contains("python -c") && lower.contains("socket"));

        if suspicious {
            let fname = Path::new(path)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(path);
            // Those that change a service are all called the same.
            let folder = Path::new(path).parent().and_then(Path::file_name);
            let service = folder.filter(|name| name.as_encoded_bytes().ends_with(b".d"));
            let id = match service {
                Some(service) => format!("edr-persist-{}/{fname}", service.display()),
                None => format!("edr-persist-{fname}"),
            };
            return Some(EdrAlert {
                id,
                timestamp: now,
                severity: Severity::Critical,
                source: EdrSource::LiveHeuristic,
                rule_id: "AEGIS-EDR-005".into(),
                pid: None,
                process_name: fname.to_string(),
                exe_path: path.to_string(),
                target_path: path.to_string(),
                summary: format!("Suspicious user persistence entry `{fname}`"),
                detail: format!(
                    "Exec command: {}",
                    cmd.chars().take(140).collect::<String>()
                ),
                recommended_action: format!("Inspect and remove `{path}` if you did not create it"),
            });
        }
    }
    None
}
