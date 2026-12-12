use crate::config::AegisConfig;
use crate::model::{ActivityEvent, ActivitySource, Severity};
use crate::shields::vaults::load_vault_state;
use crate::sys::run_cmd;
use std::fs;

/// Collects live activity events across EDR, Plasma Vaults, Blocky, and OpenSnitch.
pub fn collect_activity(cfg: &AegisConfig, limit: usize) -> Vec<ActivityEvent> {
    let mut events = Vec::new();

    // 0. Live EDR suspicious-activity alerts (highest priority, always at top)
    events.extend(crate::edr::edr_alerts_as_activity(limit.min(20)));

    // 1. Live Vault access snapshot (always at top for immediate visibility)
    if let Some(vstate) = load_vault_state(cfg) {
        let now = chrono::Local::now().format("%H:%M:%S").to_string();
        for v in vstate.vaults {
            if v.open {
                if v.apps.is_empty() {
                    let detail = match v.closing_in {
                        Some(s) => format!("No active apps · auto-closing in {s}s"),
                        None => "No active apps · auto-lock paused".into(),
                    };
                    events.push(ActivityEvent {
                        timestamp: now.clone(),
                        source: ActivitySource::Vault,
                        severity: Severity::Warn,
                        summary: format!("Vault '{}' is OPEN (idle)", v.name),
                        detail,
                    });
                } else {
                    for app in v.apps {
                        events.push(ActivityEvent {
                            timestamp: now.clone(),
                            source: ActivitySource::Vault,
                            severity: Severity::Ok,
                            summary: format!("Vault '{}': {} accessing files", v.name, app.name),
                            detail: format!(
                                "{} process(es) · {} open handle(s)",
                                app.processes, app.handles
                            ),
                        });
                    }
                }
            }
        }
    }

    // 2. Recent Blocky blocked DNS queries from journalctl
    if let Ok(out) = run_cmd(
        "journalctl",
        &[
            "-u",
            "blocky.service",
            "-n",
            "120",
            "--no-pager",
            "-o",
            "short",
        ],
    ) && out.success
    {
        let mut blocky_events = Vec::new();
        for line in out.stdout.lines().rev() {
            if !line.contains("BLOCKED") {
                continue;
            }
            let domain = extract_kv(line, "question_name=").unwrap_or_else(|| "unknown".into());
            let reason = extract_kv(line, "response_reason=").unwrap_or_else(|| "BLOCKED".into());
            let ts = extract_bracket_time(line).unwrap_or_else(|| "recent".into());
            blocky_events.push(ActivityEvent {
                timestamp: ts,
                source: ActivitySource::Blocky,
                severity: Severity::Warn,
                summary: format!("Blocked DNS: {}", domain.trim_end_matches('.')),
                detail: reason,
            });
            if blocky_events.len() >= limit / 2 {
                break;
            }
        }
        events.extend(blocky_events);
    }

    // 3. Recent OpenSnitch rule & daemon events from /var/log/opensnitchd.log
    if let Ok(raw) = fs::read_to_string("/var/log/opensnitchd.log") {
        let mut os_events = Vec::new();
        for line in raw.lines().rev() {
            let t = line.trim();
            if t.is_empty() {
                continue;
            }
            if t.contains("Saved new rule")
                || t.contains("Added new rule")
                || t.contains("WAR")
                || t.contains("ERR")
                || t.contains("UI connected")
            {
                let ts = extract_bracket_time(t).unwrap_or_else(|| "recent".into());
                let sev = if t.contains("ERR") {
                    Severity::Critical
                } else if t.contains("WAR") || t.contains("deny") {
                    Severity::Warn
                } else {
                    Severity::Ok
                };
                let cleaned = t
                    .split_once("]  ")
                    .or_else(|| t.split_once("] "))
                    .map(|(_, r)| r.trim())
                    .unwrap_or(t);
                os_events.push(ActivityEvent {
                    timestamp: ts,
                    source: ActivitySource::OpenSnitch,
                    severity: sev,
                    summary: cleaned.chars().take(90).collect(),
                    detail: cleaned.to_string(),
                });
                if os_events.len() >= limit / 2 {
                    break;
                }
            }
        }
        events.extend(os_events);
    }

    events.truncate(limit);
    events
}

fn extract_kv(line: &str, prefix: &str) -> Option<String> {
    let idx = line.find(prefix)?;
    let rest = &line[idx + prefix.len()..];
    // Handle values with parentheses like `BLOCKED (strict: doubleclick.net)`
    if rest.starts_with("BLOCKED (")
        && let Some(end) = rest.find(')')
    {
        return Some(rest[..=end].to_string());
    }
    Some(rest.split_whitespace().next()?.to_string())
}

fn extract_bracket_time(line: &str) -> Option<String> {
    // Match `[YYYY-MM-DD HH:MM:SS]` rather than PID brackets like `blocky[2710]`
    let mut search = line;
    while let Some(start) = search.find('[') {
        let rest = &search[start + 1..];
        if let Some(end) = rest.find(']') {
            let inner = &rest[..end];
            if inner.contains(':') {
                return inner.split_whitespace().last().map(|s| s.to_string());
            }
            search = &rest[end + 1..];
        } else {
            break;
        }
    }
    None
}
