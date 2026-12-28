use super::browser::ProfileOwners;
use super::policy::is_benign_tetragon_event;
use super::readers::{KnownReaders, Run};
use super::{EdrAlert, EdrConfig, EdrSource};
use crate::model::Severity;
use crate::trf;
use chrono::Local;
use serde_json::Value;
use std::path::Path;

/// Parses Cilium Tetragon JSONL events (`/var/log/aegis/tetragon-events.json`) into Aegis `EdrAlert`s.
pub fn parse_tetragon_events(jsonl: &str, limit: usize) -> Vec<EdrAlert> {
    parse_tetragon_events_filtered(jsonl, limit, None, None, None, &mut KnownReaders::default())
}

/// Parses Cilium Tetragon JSONL events while honoring `EdrConfig::ignored_processes`
/// for non-`SIGKILL` events before enforcing `limit`.
pub(super) fn parse_tetragon_events_filtered(
    jsonl: &str,
    limit: usize,
    cfg: Option<&EdrConfig>,
    owners: Option<&ProfileOwners>,
    boot_time: Option<i64>,
    known: &mut KnownReaders,
) -> Vec<EdrAlert> {
    // With what a browser process without a name opened: an event before it may still tell who it is.
    let mut alerts: Vec<(EdrAlert, Option<Run>)> = Vec::new();
    let mut named = 0;
    for line in jsonl.lines().rev() {
        if named >= limit {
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
        // A quieter feed must not promote previous-boot events into new live
        // notifications. Preserve undated records and all raw log parsing.
        if let Some(boot) = boot_time
            && let Ok(timestamp) = chrono::DateTime::parse_from_rfc3339(event_time)
            && timestamp.timestamp() < boot
        {
            continue;
        }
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

        let browser = func == "security_file_open" && is_browser_secret(target_path);
        let field = |key: &str| kp.pointer(key).and_then(Value::as_str).unwrap_or("?");
        let uid = kp
            .pointer("/process/process_credentials/euid")
            .or_else(|| kp.pointer("/process/uid"))
            .and_then(Value::as_u64);
        // Filter routine POSTs before counting towards the alert limit. Keep
        // all enforcement events and any ambiguous or privileged identities.
        let observed = browser
            && policy == "aegis-vault-edr"
            && kp.get("action").and_then(Value::as_str) == Some("KPROBE_ACTION_POST");
        let owns =
            |exe: &str, uid| owners.is_some_and(|o| o.owns(exe, Path::new(target_path), uid));
        let run = proc_obj.and_then(Run::of);
        if observed
            && kp.pointer("/process/uid").and_then(Value::as_u64) == uid
            && owns(binary, uid)
        {
            if let (Some(run), Some(uid)) = (run, uid) {
                known.learn(run, binary, uid);
            }
            continue;
        }
        // Only if the sensor says nothing at all about the process.
        let nameless = run.filter(|_| {
            observed && uid.is_none() && proc_obj.is_some_and(|p| p.get("binary").is_none())
        });
        if nameless.is_some_and(|run| is_routine(known, owners, &run, target_path)) {
            continue;
        }
        let parent = field("/parent/binary");
        let service = kp
            .pointer("/process/systemd/unit")
            .and_then(Value::as_str)
            .or_else(|| {
                field("/process/cgroup")
                    .split('/')
                    .rfind(|part| part.ends_with(".service"))
            })
            .unwrap_or("?");
        let uid_text = uid.map_or_else(|| "?".into(), |u| u.to_string());
        let flatpak = target_path
            .split_once("/.var/app/")
            .and_then(|(_, path)| path.split('/').next())
            .unwrap_or("?");
        let killed = action.contains("SIGKILL");
        if is_benign_tetragon_event(func, target_path, killed) {
            continue;
        }
        let proc_name = Path::new(binary)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(binary);
        if !killed
            && !(browser && uid == Some(0))
            && cfg.is_some_and(|c| c.is_process_ignored(proc_name))
        {
            continue;
        }

        let severity = if browser && !killed && uid.is_some_and(|id| id != 0) {
            Severity::Warn
        } else {
            Severity::Critical
        };
        let summary = if browser && !killed {
            trf!(
                "Browser data opened by {process} (UID {uid})",
                process = proc_name,
                uid = uid_text
            )
        } else {
            format!(
                "Tetragon eBPF ({policy}): `{proc_name}` triggered `{func}`{}",
                if killed { " [BLOCKED · SIGKILL]" } else { "" }
            )
        };
        named += usize::from(nameless.is_none());
        let alert = EdrAlert {
            id: format!(
                "edr-tetra-{policy}-{}-{target_path}-{event_time}",
                pid.unwrap_or(0)
            ),
            timestamp: if ts.is_empty() {
                Local::now().format("%H:%M:%S").to_string()
            } else {
                ts
            },
            severity,
            source: EdrSource::TetragonEbpf,
            rule_id: format!("TETRAGON:{policy}"),
            pid,
            process_name: proc_name.to_string(),
            exe_path: binary.to_string(),
            target_path: target_path.to_string(),
            summary,
            detail: format!(
                "action={action} binary={binary} target={target_path} uid={uid_text} parent={parent} service={service} profile_flatpak={flatpak}"
            ),
            recommended_action: if killed {
                "Process already terminated by kernel eBPF policy".into()
            } else {
                format!(
                    "Review process `{proc_name}` (PID {})",
                    pid.map(|p| p.to_string()).unwrap_or_else(|| "?".into())
                )
            },
        };
        alerts.push((alert, nameless));
    }
    alerts
        .into_iter()
        .filter(|(alert, nameless)| {
            !nameless.is_some_and(|run| is_routine(known, owners, &run, &alert.target_path))
        })
        .map(|(alert, _)| alert)
        .take(limit)
        .collect()
}

/// Whether a process that the sensor has forgotten is a browser with its own profile.
fn is_routine(known: &KnownReaders, owners: Option<&ProfileOwners>, run: &Run, path: &str) -> bool {
    known.find(run).is_some_and(|reader| {
        owners.is_some_and(|o| o.owns(&reader.exe, Path::new(path), Some(reader.uid)))
    })
}

pub(super) fn is_browser_secret(path: &str) -> bool {
    super::templates::BROWSER_FILES.contains(&path.rsplit('/').next().unwrap_or(""))
        || path.contains("/Sessions/")
        || path.contains("/sessionstore-backups/")
}
