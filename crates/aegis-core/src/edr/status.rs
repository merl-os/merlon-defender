use super::EventLogStatus;
use super::bridge::{BRIDGE_SOCKET_PATH, client_token_path, fetch_via_bridge};
use super::config::load_edr_config_with_env;
use super::events::parse_tetragon_events_filtered;
use super::readers::KnownReaders;
use super::scan::scan_with_owners;
use super::{
    AUDITD_ACCOUNTS_PATH, AUDITD_RULES_PATH, EdrAlert, EdrStatus, TETRAGON_EVENTS_LOG,
    TETRAGON_POLICY_PATH,
};
use crate::env::{RealEnv, SystemEnv};
use crate::model::{ActivityEvent, ActivitySource};
use std::path::Path;

/// Collects all current EDR alerts across Live Heuristics + Tetragon JSON.
pub fn collect_edr_alerts(limit: usize) -> Vec<EdrAlert> {
    collect_edr_alerts_with_env(limit, &RealEnv)
}

pub fn collect_edr_alerts_with_env(limit: usize, env: &dyn SystemEnv) -> Vec<EdrAlert> {
    collect_with_log_status(limit, env).0
}

pub fn collect_with_log_status(
    limit: usize,
    env: &dyn SystemEnv,
) -> (Vec<EdrAlert>, EventLogStatus) {
    let cfg = load_edr_config_with_env(env);
    let owners = super::browser::ProfileOwners::from_env(env);
    let mut alerts = scan_with_owners(env, &owners);
    let boot_time = env
        .read_file(Path::new("/proc/stat"))
        .ok()
        .and_then(|stat| {
            stat.lines()
                .find_map(|line| line.strip_prefix("btime ")?.trim().parse::<i64>().ok())
        });
    let filter_tetragon = |text: &str| {
        let mut known = KnownReaders::load(env);
        let alerts = parse_tetragon_events_filtered(
            text,
            limit,
            Some(&cfg),
            Some(&owners),
            boot_time,
            &mut known,
        );
        known.save(env);
        alerts
    };
    let path = Path::new(TETRAGON_EVENTS_LOG);
    let status = if env.is_live_desktop() {
        let token_path = client_token_path(&env.home_dir());
        let bridged = if env.uid() != 0 {
            fetch_via_bridge(Path::new(BRIDGE_SOCKET_PATH), &token_path)
        } else {
            None
        };
        if let Some((payload, st)) = bridged {
            if let Some(text) = payload {
                alerts.extend(filter_tetragon(&text));
            }
            st
        } else {
            match std::fs::File::open(path).and_then(|file| read_tail(file, 2 * 1024 * 1024)) {
                Ok(text) => {
                    alerts.extend(filter_tetragon(&text));
                    EventLogStatus::Readable
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => EventLogStatus::Missing,
                Err(_) => EventLogStatus::Unreadable,
            }
        }
    } else {
        match env.read_file(path).map_err(|e| {
            e.downcast::<std::io::Error>()
                .unwrap_or_else(std::io::Error::other)
        }) {
            Ok(text) => {
                alerts.extend(filter_tetragon(&text));
                EventLogStatus::Readable
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => EventLogStatus::Missing,
            Err(_) => EventLogStatus::Unreadable,
        }
    };
    alerts.truncate(limit);
    (alerts, status)
}

// Limit periodic scans to the most recent records, even before log rotation.
pub(super) fn read_tail(
    mut input: impl std::io::Read + std::io::Seek,
    cap: u64,
) -> std::io::Result<String> {
    use std::io::{Read, SeekFrom};
    let size = input.seek(SeekFrom::End(0))?;
    let start = size.saturating_sub(cap);
    input.seek(SeekFrom::Start(start.saturating_sub(1)))?;
    let mut bytes = Vec::new();
    input.take(cap + 1).read_to_end(&mut bytes)?;
    let skip = if start > 0 {
        bytes
            .iter()
            .position(|b| *b == b'\n')
            .map_or(bytes.len(), |i| i + 1)
    } else {
        0
    };
    Ok(String::from_utf8_lossy(&bytes[skip..]).into_owned())
}

/// Converts EDR alerts into `ActivityEvent`s so they appear natively in Aegis Live Activity.
pub fn edr_alerts_as_activity(limit: usize) -> Vec<ActivityEvent> {
    let now = chrono::Utc::now().timestamp();
    collect_edr_alerts(limit)
        .into_iter()
        .map(|a| {
            let message = a.message();
            let raw = format!(
                "{} · {} · {} · {}",
                a.rule_id,
                a.source.label(),
                a.exe_path,
                a.detail
            );
            ActivityEvent {
                timestamp: a.timestamp,
                source: ActivitySource::Edr,
                severity: a.severity,
                summary: message.title,
                detail: message.body,
                raw: Some(raw),
                technical: false,
                sort_key: now,
            }
        })
        .collect()
}

pub(super) fn tetragon_active(env: &dyn SystemEnv) -> bool {
    ["aegis-tetragon.service", "tetragon.service"]
        .iter()
        .any(|unit| env.service_is_active(unit, false))
}

/// Whether the audit rules are about this account. `None` if only an administrator can tell.
pub(crate) fn audit_watches_this_account(env: &dyn SystemEnv) -> Option<bool> {
    match env.read_file(Path::new(AUDITD_ACCOUNTS_PATH)) {
        Ok(accounts) => Some(accounts.lines().any(|uid| uid == env.uid().to_string())),
        // An older version of Security did not write it.
        Err(_) => env
            .resolve_path(Path::new(AUDITD_RULES_PATH))
            .try_exists()
            .ok(),
    }
}

/// Inspects full EDR subsystem posture (kernel LSMs, auditd, Tetragon, live heuristics).
pub fn inspect_edr_status() -> EdrStatus {
    inspect_edr_status_with_env(&RealEnv)
}

pub fn inspect_edr_status_with_env(env: &dyn SystemEnv) -> EdrStatus {
    let auditd_active = env.service_is_active("auditd.service", false);
    let presence = audit_watches_this_account(env);
    let auditd_rules_installed = presence == Some(true);
    let auditd_rules_verifiable = presence.is_some();
    let tetragon_active = tetragon_active(env);
    let tetragon_policy_raw = env
        .read_file(Path::new(TETRAGON_POLICY_PATH))
        .unwrap_or_default();
    let tetragon_policy_installed = !tetragon_policy_raw.trim().is_empty();
    let own_ssh = format!("\"{}/.ssh/\"", env.real_home().display());
    let tetragon_watches_other =
        tetragon_policy_installed && !tetragon_policy_raw.contains(&own_ssh);
    let tetragon_enforce_sigkill = tetragon_policy_raw
        .lines()
        .any(|l| !l.trim().starts_with('#') && l.contains("action: Sigkill"));

    let selinux_enforcing = env
        .read_file_trimmed(Path::new("/sys/fs/selinux/enforce"))
        .map(|v| v == "1")
        .unwrap_or(false);
    let yama_ptrace_scope = env
        .read_sysctl("kernel.yama.ptrace_scope")
        .and_then(|v| v.parse::<u8>().ok());
    let lsm = env
        .read_file_trimmed(Path::new("/sys/kernel/security/lsm"))
        .unwrap_or_default();
    let bpf_lsm_available = lsm.split(',').any(|m| m.trim() == "bpf");
    let landlock_available = lsm.split(',').any(|m| m.trim() == "landlock");
    let lsm_boot = crate::kernel_lsm::inspect_lsm_boot_status_with_env(env);

    let watchd_active = env.service_is_active("aegis-watchd.service", true);
    let config = load_edr_config_with_env(env);
    let (recent_alerts, tetragon_log) = collect_with_log_status(25, env);

    EdrStatus {
        live_heuristics_active: true,
        watchd_active,
        auditd_active,
        auditd_rules_installed,
        auditd_rules_verifiable,
        tetragon_active,
        tetragon_log,
        browser_shield: super::browser::Shield::configured(env),
        tetragon_policy_installed,
        tetragon_watches_other,
        tetragon_enforce_sigkill,
        selinux_enforcing,
        yama_ptrace_scope,
        bpf_lsm_available,
        landlock_available,
        lsm_boot,
        config,
        config_error: super::config_error(env),
        recent_alerts,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    #[test]
    fn short_reads_keep_whole_lines_and_skip_split_utf8() {
        let text = "uno\nárbol\nfin\n";
        for (limit, expected) in [
            (100, text),
            (11, "árbol\nfin\n"),
            (10, "fin\n"),
            (4, "fin\n"),
            (2, ""),
        ] {
            assert_eq!(read_tail(Cursor::new(text), limit).unwrap(), expected);
        }
    }
}
