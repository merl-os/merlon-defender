use super::policy::{
    CARGO_ALLOWED_PROCESSES, CLOUD_ALLOWED_PROCESSES, GIT_ALLOWED_PROCESSES, NPM_ALLOWED_PROCESSES,
    PYPI_ALLOWED_PROCESSES, SSH_ALLOWED_PROCESSES, TRUSTED_VAULT_PROCESSES,
    is_low_sensitivity_ssh_suffix,
};
use super::{EdrAlert, EdrSource};
use crate::model::Severity;
use chrono::Local;

fn is_trusted_vault_helper(comm: &str, exe: &str) -> bool {
    let c = comm.trim();
    if TRUSTED_VAULT_PROCESSES
        .iter()
        .any(|t| c == *t || c.starts_with(t))
    {
        return true;
    }
    if exe.contains("/aegis") || exe.ends_with("/gocryptfs") || exe.ends_with("/lanzar-con-boveda")
    {
        return true;
    }
    false
}

fn is_trusted_for_credential(
    target_path: &str,
    home_str: &str,
    comm: &str,
    exe: &str,
) -> Option<&'static str> {
    if is_trusted_vault_helper(comm, exe) {
        return None;
    }
    let c = comm.trim();

    let ssh_prefix = format!("{home_str}/.ssh/");
    if target_path.starts_with(&ssh_prefix) {
        // Public keys & known_hosts are low-sensitivity; protect private keys & config
        if is_low_sensitivity_ssh_suffix(target_path) {
            return None;
        }
        if !SSH_ALLOWED_PROCESSES
            .iter()
            .any(|p| c == *p || c.starts_with(p))
        {
            return Some("SSH private keys/config");
        }
        return None;
    }

    let aws_prefix = format!("{home_str}/.aws/");
    let kube_prefix = format!("{home_str}/.kube/");
    if target_path.starts_with(&aws_prefix) || target_path.starts_with(&kube_prefix) {
        if !CLOUD_ALLOWED_PROCESSES
            .iter()
            .any(|p| c == *p || c.starts_with(p))
        {
            return Some("Cloud/Kubernetes credentials");
        }
        return None;
    }

    let git_cred = format!("{home_str}/.git-credentials");
    let netrc = format!("{home_str}/.netrc");
    if target_path == git_cred || target_path == netrc {
        if !GIT_ALLOWED_PROCESSES
            .iter()
            .any(|p| c == *p || c.starts_with(p))
        {
            return Some("Git/Netrc credentials");
        }
        return None;
    }

    let cargo_cred = format!("{home_str}/.cargo/credentials");
    if target_path.starts_with(&cargo_cred) {
        if !CARGO_ALLOWED_PROCESSES.contains(&c) {
            return Some("Cargo registry credentials");
        }
        return None;
    }

    let pypirc = format!("{home_str}/.pypirc");
    if target_path == pypirc {
        if !PYPI_ALLOWED_PROCESSES.contains(&c) {
            return Some("PyPI credentials");
        }
        return None;
    }

    let npmrc = format!("{home_str}/.npmrc");
    if target_path == npmrc {
        if !NPM_ALLOWED_PROCESSES.contains(&c) {
            return Some("NPM credentials");
        }
        return None;
    }

    None
}

/// Extracts the Flatpak app ID if a process is running inside `app-flatpak-<id>-*.scope`.
pub(super) fn extract_flatpak_id_from_cgroup(cgroup: &str) -> Option<String> {
    for line in cgroup.lines() {
        if let Some(idx) = line.find("app-flatpak-") {
            let after = &line[idx + "app-flatpak-".len()..];
            let scope = after.split('/').next().unwrap_or(after);
            let stripped = scope.strip_suffix(".scope").unwrap_or(scope);
            if let Some((app_id, _suffix)) = stripped.rsplit_once('-')
                && app_id.contains('.')
            {
                return Some(app_id.to_string());
            }
        }
    }
    None
}

/// Evaluates whether a given process (`comm`, `exe`, `cgroup`) accessing `target_path`
/// should trigger a cross-vault (`AEGIS-EDR-001`), unauthorized wallet (`AEGIS-EDR-002`),
/// or developer/cloud credential theft (`AEGIS-EDR-006`) alert.
pub fn evaluate_fd_access(
    pid: u32,
    comm: &str,
    exe: &str,
    cgroup: &str,
    target_path: &str,
    home_str: &str,
) -> Option<EdrAlert> {
    evaluate_access(
        pid,
        comm,
        exe,
        extract_flatpak_id_from_cgroup(cgroup).as_deref(),
        target_path,
        home_str,
    )
}

pub(super) fn evaluate_access(
    pid: u32,
    comm: &str,
    exe: &str,
    caller_fp: Option<&str>,
    target_path: &str,
    home_str: &str,
) -> Option<EdrAlert> {
    // Every rule is about something in the home folder, and most open files are not there.
    if !target_path.starts_with(home_str) {
        return None;
    }
    let now = || Local::now().format("%H:%M:%S").to_string();

    // 1. AEGIS-EDR-002: Unauthorized access to Aegis oo7 Master Wallet keyring
    let keyring_prefix = format!("{home_str}/.local/share/aegis/keyrings");
    if target_path.starts_with(&keyring_prefix) && !is_trusted_vault_helper(comm, exe) {
        return Some(EdrAlert {
            id: format!("edr-wallet-{pid}-{comm}"),
            timestamp: now(),
            severity: Severity::Critical,
            source: EdrSource::LiveHeuristic,
            rule_id: "AEGIS-EDR-002".into(),
            pid: Some(pid),
            process_name: comm.to_string(),
            exe_path: exe.to_string(),
            target_path: target_path.to_string(),
            summary: format!(
                "Unauthorized process `{comm}` (PID {pid}) accessing oo7 Master Wallet"
            ),
            detail: format!("exe={exe} opened {target_path}"),
            recommended_action: format!("Inspect or terminate PID {pid} (`kill -9 {pid}`)"),
        });
    }

    // 2. AEGIS-EDR-001: Cross-app access into another Flatpak's ~/.var/app/<victim_id>/ directory
    let var_app_prefix = format!("{home_str}/.var/app/");
    if let Some(rest) = target_path.strip_prefix(&var_app_prefix)
        && let Some(victim_app) = rest.split('/').next()
        && victim_app.contains('.')
        && !is_trusted_vault_helper(comm, exe)
    {
        let is_owner = caller_fp == Some(victim_app);
        if !is_owner {
            let caller_desc = match caller_fp {
                Some(other) => format!("Flatpak `{other}`"),
                None => format!("unattributed process `{comm}`"),
            };
            return Some(EdrAlert {
                id: format!("edr-xvault-{pid}-{victim_app}"),
                timestamp: now(),
                severity: Severity::Critical,
                source: EdrSource::LiveHeuristic,
                rule_id: "AEGIS-EDR-001".into(),
                pid: Some(pid),
                process_name: comm.to_string(),
                exe_path: exe.to_string(),
                target_path: target_path.to_string(),
                summary: format!(
                    "Cross-vault access: {caller_desc} (PID {pid}) opened `{victim_app}` data"
                ),
                detail: format!("exe={exe} -> {target_path}"),
                recommended_action: format!(
                    "Review PID {pid}, terminate if unexpected (`kill -9 {pid}`), or lock `{victim_app}` vault"
                ),
            });
        }
    }

    // 3. AEGIS-EDR-006: Unauthorized access to SSH/Cloud/Dev credentials (supply-chain stealer vector)
    let native_browser = target_path.strip_prefix(home_str).is_some_and(|rel| {
        [
            "/.config/chromium/",
            "/.config/google-chrome/",
            "/.config/BraveSoftware/",
            "/.mozilla/",
            "/.librewolf/",
            "/.config/mozilla/",
        ]
        .iter()
        .any(|prefix| rel.starts_with(prefix))
    }) && super::events::is_browser_secret(target_path);
    if let Some(cred_kind) = if native_browser {
        Some("browser profile")
    } else {
        is_trusted_for_credential(target_path, home_str, comm, exe)
    } {
        return Some(EdrAlert {
            id: format!("edr-cred-{pid}-{comm}"),
            timestamp: now(),
            severity: if native_browser {
                Severity::Warn
            } else {
                Severity::Critical
            },
            source: EdrSource::LiveHeuristic,
            rule_id: "AEGIS-EDR-006".into(),
            pid: Some(pid),
            process_name: comm.to_string(),
            exe_path: exe.to_string(),
            target_path: target_path.to_string(),
            summary: format!("Credential access: `{comm}` (PID {pid}) opened {cred_kind}"),
            detail: format!("exe={exe} -> {target_path}"),
            recommended_action: format!(
                "Verify if `{comm}` legitimately needed {cred_kind}; otherwise `kill -9 {pid}` and rotate keys"
            ),
        });
    }

    None
}
