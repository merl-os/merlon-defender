use super::policy::is_benign_tetragon_event;
use super::{EdrAlert, EdrConfig, EdrSource};
use crate::model::Severity;
use chrono::Local;
use serde_json::Value;
use std::path::Path;

/// Parses Cilium Tetragon JSONL events (`/var/log/aegis/tetragon-events.json`) into Aegis `EdrAlert`s.
pub fn parse_tetragon_events(jsonl: &str, limit: usize) -> Vec<EdrAlert> {
    parse_tetragon_events_filtered(jsonl, limit, None)
}

/// Parses Cilium Tetragon JSONL events while honoring `EdrConfig::ignored_processes`
/// for non-`SIGKILL` events before enforcing `limit`.
pub(super) fn parse_tetragon_events_filtered(
    jsonl: &str,
    limit: usize,
    cfg: Option<&EdrConfig>,
) -> Vec<EdrAlert> {
    let mut alerts = Vec::new();
    for line in jsonl.lines().rev() {
        if alerts.len() >= limit {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        let Some(kp) = val.get("process_kprobe") else {
            continue;
        };
        let policy = kp
            .get("policy_name")
            .and_then(|v| v.as_str())
            .unwrap_or("tetragon-policy");
        let func = kp
            .get("function_name")
            .and_then(|v| v.as_str())
            .unwrap_or("kprobe");
        let action = kp
            .get("action")
            .and_then(|v| v.as_str())
            .unwrap_or("KPROBE_ACTION_POST");
        let proc_obj = kp.get("process");
        let binary = proc_obj
            .and_then(|p| p.get("binary"))
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        let pid = proc_obj
            .and_then(|p| p.get("pid"))
            .and_then(|v| v.as_u64())
            .map(|p| p as u32);
        let event_time = val.get("time").and_then(|v| v.as_str()).unwrap_or("");
        let ts = event_time.chars().skip(11).take(8).collect::<String>();

        let target_path = kp
            .get("args")
            .and_then(|a| a.as_array())
            .and_then(|arr| {
                arr.iter().find_map(|item| {
                    item.get("file_arg")
                        .and_then(|f| f.get("path"))
                        .and_then(|p| p.as_str())
                        .or_else(|| item.get("string_arg").and_then(|s| s.as_str()))
                })
            })
            .unwrap_or(func);

        let killed = action.contains("SIGKILL");
        if is_benign_tetragon_event(func, target_path, killed) {
            continue;
        }
        let proc_name = Path::new(binary)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(binary);
        if !killed && cfg.is_some_and(|c| c.is_process_ignored(proc_name)) {
            continue;
        }

        alerts.push(EdrAlert {
            id: format!(
                "edr-tetra-{policy}-{}-{target_path}-{event_time}",
                pid.unwrap_or(0)
            ),
            timestamp: if ts.is_empty() {
                Local::now().format("%H:%M:%S").to_string()
            } else {
                ts
            },
            severity: Severity::Critical,
            source: EdrSource::TetragonEbpf,
            rule_id: format!("TETRAGON:{policy}"),
            pid,
            process_name: proc_name.to_string(),
            exe_path: binary.to_string(),
            target_path: target_path.to_string(),
            summary: format!(
                "Tetragon eBPF ({policy}): `{proc_name}` triggered `{func}`{}",
                if killed { " [BLOCKED · SIGKILL]" } else { "" }
            ),
            detail: format!("binary={binary} target={target_path} action={action}"),
            recommended_action: if killed {
                "Process already terminated by kernel eBPF policy".into()
            } else {
                format!(
                    "Review process `{proc_name}` (PID {})",
                    pid.map(|p| p.to_string()).unwrap_or_else(|| "?".into())
                )
            },
        });
    }
    alerts
}
