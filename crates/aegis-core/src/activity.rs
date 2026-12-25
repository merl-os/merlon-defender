use crate::config::AegisConfig;
use crate::model::{ActivityEvent, ActivitySource, Severity};
use crate::shields::vaults::load_vault_state;
use crate::{l10n::tr, trf};
use chrono::{DateTime, Local, NaiveDateTime, TimeZone};
use std::fs;
use std::path::Path;

/// Collects live activity events across EDR, Vaults, Blocky, and OpenSnitch.
pub fn collect_activity(cfg: &AegisConfig, limit: usize) -> Vec<ActivityEvent> {
    let mut events = Vec::new();
    let per_source = limit.max(40);

    // 0. Live EDR suspicious-activity alerts
    events.extend(crate::edr::edr_alerts_as_activity(limit.min(25)));

    // 1. Live Vault access snapshot
    if let Some(vstate) = load_vault_state(cfg) {
        let now_dt = Local::now();
        let now = now_dt.format("%H:%M:%S").to_string();
        let now_ts = now_dt.timestamp();
        for v in vstate.vaults {
            if !v.open {
                continue;
            }
            if v.apps.is_empty() {
                let detail = match v.closing_in {
                    Some(s) => trf!("No active applications · automatic closing in {s}s", s),
                    None => tr("No active applications · automatic closing paused").into(),
                };
                events.push(ActivityEvent {
                    timestamp: now.clone(),
                    source: ActivitySource::Vault,
                    severity: Severity::Warn,
                    summary: trf!("Vault “{name}” open (inactive)", name = v.name),
                    detail: detail.clone(),
                    raw: Some(format!("Vault '{}' open (idle): {detail}", v.name)),
                    technical: false,
                    sort_key: now_ts,
                });
            } else {
                for app in v.apps {
                    let detail = trf!(
                        "Processes: {processes} · Open files: {handles}",
                        processes = app.processes,
                        handles = app.handles
                    );
                    events.push(ActivityEvent {
                        timestamp: now.clone(),
                        source: ActivitySource::Vault,
                        severity: Severity::Ok,
                        summary: trf!(
                            "Vault “{name}”: {app} using files",
                            name = v.name,
                            app = app.name
                        ),
                        detail: detail.clone(),
                        raw: Some(format!(
                            "Vault '{}': {} ({} processes, {} open handles)",
                            v.name, app.name, app.processes, app.handles
                        )),
                        technical: false,
                        sort_key: now_ts,
                    });
                }
            }
        }
    }

    // 2. Recent Blocky blocked DNS queries and daemon warnings/errors from journalctl
    if let Some(log) =
        crate::journal::recent(&crate::env::RealEnv, "blocky.service", 200, "short-iso")
    {
        let mut blocky_events = Vec::new();
        for line in log.lines().rev() {
            if let Some(ev) = parse_blocky_line(line) {
                blocky_events.push(ev);
                if blocky_events.len() >= per_source {
                    break;
                }
            }
        }
        events.extend(blocky_events);
    }

    // 3. Recent OpenSnitch rule & daemon events from /var/log/opensnitchd.log
    if let Ok(raw) = fs::read_to_string("/var/log/opensnitchd.log") {
        let mut os_events = Vec::new();
        let mut security_count = 0usize;
        let mut tech_count = 0usize;
        for line in raw.lines().rev() {
            if let Some(ev) = parse_opensnitch_line(line) {
                if ev.technical {
                    if tech_count < per_source / 2 {
                        tech_count += 1;
                        os_events.push(ev);
                    }
                } else if security_count < per_source {
                    security_count += 1;
                    os_events.push(ev);
                }
                if security_count >= per_source && tech_count >= per_source / 2 {
                    break;
                }
            }
        }
        events.extend(os_events);
    }

    // Chronological order (newest first), keeping EDR/critical tie-breaker first
    events.sort_by(|a, b| {
        b.sort_key
            .cmp(&a.sort_key)
            .then_with(|| severity_rank(b.severity).cmp(&severity_rank(a.severity)))
    });

    // Preserve up to `limit` primary (non-technical) events plus technical ones
    if limit > 0 {
        let mut primary = 0usize;
        let mut technical = 0usize;
        let tech_cap = limit.clamp(15, 60);
        events.retain(|ev| {
            if ev.technical {
                technical += 1;
                technical <= tech_cap
            } else {
                primary += 1;
                primary <= limit
            }
        });
    }
    events
}

fn severity_rank(sev: Severity) -> u8 {
    match sev {
        Severity::Critical => 3,
        Severity::Warn => 2,
        Severity::Error | Severity::Unknown => 1,
        Severity::Ok | Severity::NotApplicable => 0,
    }
}

/// Removes ANSI CSI/OSC escape sequences and stray control characters.
pub fn strip_ansi(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    for ch in chars.by_ref() {
                        if ('@'..='~').contains(&ch) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    chars.next();
                    while let Some(ch) = chars.next() {
                        if ch == '\x07' {
                            break;
                        }
                        if ch == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    chars.next();
                }
                None => {}
            }
        } else if !c.is_control() || c == '\t' {
            out.push(c);
        }
    }
    out
}

pub fn parse_blocky_line(line: &str) -> Option<ActivityEvent> {
    let clean = strip_ansi(line);
    let trimmed = clean.trim();
    if trimmed.is_empty() || trimmed.starts_with("-- ") {
        return None;
    }

    let (timestamp, sort_key) = extract_timestamp(trimmed);

    if trimmed.contains("BLOCKED") {
        let domain = extract_kv(trimmed, "question_name=")
            .unwrap_or_else(|| tr("unknown domain").into())
            .trim_end_matches('.')
            .to_string();
        let detail = match block_reason(trimmed) {
            Some(BlockReason::List(list)) => trf!("Blocked by list: {list}", list),
            Some(BlockReason::Other(reason)) => reason,
            None => tr("Blocked by the DNS filter").into(),
        };
        return Some(ActivityEvent {
            timestamp,
            source: ActivitySource::Blocky,
            severity: Severity::Warn,
            summary: trf!("Domain blocked: {domain}", domain),
            detail,
            raw: Some(trimmed.to_string()),
            technical: false,
            sort_key,
        });
    }

    let lower = trimmed.to_lowercase();
    let is_error = lower.contains("level=error")
        || lower.contains(" err ")
        || lower.contains("can't resolve")
        || lower.contains("failed to load")
        || lower.contains("connection refused");
    let is_warn = lower.contains("level=warning")
        || lower.contains("level=warn")
        || lower.contains(" wrn ")
        || lower.contains(" war ");

    if is_error || is_warn {
        let msg = extract_blocky_message(trimmed);
        return Some(ActivityEvent {
            timestamp,
            source: ActivitySource::Blocky,
            severity: if is_error {
                Severity::Critical
            } else {
                Severity::Warn
            },
            summary: if is_error {
                tr("Error in the Blocky DNS proxy").into()
            } else {
                tr("Warning from the Blocky DNS proxy").into()
            },
            detail: msg,
            raw: Some(trimmed.to_string()),
            technical: false,
            sort_key,
        });
    }

    None
}

enum BlockReason {
    /// Name of the list and the rule that matched, such as `strict: ads.example.com`.
    List(String),
    Other(String),
}

fn block_reason(line: &str) -> Option<BlockReason> {
    let reason = extract_kv(line, "response_reason=").filter(|reason| reason != "BLOCKED")?;
    let list = reason
        .strip_prefix("BLOCKED (")
        .and_then(|rest| rest.strip_suffix(')'))
        .map(str::to_owned);
    Some(match list {
        Some(list) => BlockReason::List(list),
        None => BlockReason::Other(reason),
    })
}

/// The domain that a line of the Blocky log says was blocked, and the group of its list.
pub(crate) fn blocked_domain(line: &str) -> Option<(String, Option<String>)> {
    if !line.contains("BLOCKED") {
        return None;
    }
    let domain = extract_kv(line, "question_name=")?;
    let group = match block_reason(line.trim()) {
        Some(BlockReason::List(list)) => list.split(':').next().map(|g| g.trim().to_owned()),
        _ => None,
    };
    Some((
        domain.trim_end_matches('.').to_owned(),
        group.filter(|group| !group.is_empty()),
    ))
}

fn extract_blocky_message(line: &str) -> String {
    if let Some(idx) = line.find("msg=") {
        let rest = &line[idx + 4..];
        if let Some(stripped) = rest.strip_prefix('"')
            && let Some(end) = stripped.find('"')
        {
            return stripped[..end].to_string();
        }
        return rest.trim().to_string();
    }
    if let Some((_, after)) = line.split_once("]: ") {
        return after.trim().to_string();
    }
    line.to_string()
}

pub fn parse_opensnitch_line(line: &str) -> Option<ActivityEvent> {
    let clean = strip_ansi(line);
    let trimmed = clean.trim();
    if trimmed.is_empty() {
        return None;
    }

    let (timestamp, sort_key) = extract_timestamp(trimmed);
    let (level, body) = parse_opensnitch_header(trimmed);
    let body = body.trim();
    if body.is_empty() {
        return None;
    }

    // 1. Rule additions / updates
    if let Some(rest) = body
        .strip_prefix("Added new rule:")
        .or_else(|| body.strip_prefix("Saved new rule:"))
    {
        let (summary, detail, severity) = format_opensnitch_rule(rest.trim());
        return Some(ActivityEvent {
            timestamp,
            source: ActivitySource::OpenSnitch,
            severity,
            summary,
            detail,
            raw: Some(trimmed.to_string()),
            technical: false,
            sort_key,
        });
    }

    // 2. Internal daemon diagnostic noise (hidden by default unless the technical events are shown)
    if body.starts_with("UI connected") {
        let detail = body
            .split_once(':')
            .map(|(_, n)| trf!("Queued alerts sent: {n}", n = n.trim()))
            .unwrap_or_else(|| tr("The OpenSnitch window connected to the service").into());
        return Some(ActivityEvent {
            timestamp,
            source: ActivitySource::OpenSnitch,
            severity: Severity::Ok,
            summary: tr("OpenSnitch window connected").into(),
            detail,
            raw: Some(trimmed.to_string()),
            technical: true,
            sort_key,
        });
    }
    if body.starts_with("Error parsing rule Created date") {
        let rule_name = body
            .rsplit_once('(')
            .and_then(|(_, tail)| tail.strip_suffix(')'))
            .unwrap_or(tr("unnamed rule"));
        return Some(ActivityEvent {
            timestamp,
            source: ActivitySource::OpenSnitch,
            severity: Severity::Ok,
            summary: trf!("Rule “{name}” without a creation date", name = rule_name),
            detail: tr("OpenSnitch used the current time when loading this rule (harmless internal warning)")
                .into(),
            raw: Some(trimmed.to_string()),
            technical: true,
            sort_key,
        });
    }
    if body.starts_with("using current time instead") {
        return Some(ActivityEvent {
            timestamp,
            source: ActivitySource::OpenSnitch,
            severity: Severity::Ok,
            summary: tr("Rule date adjusted automatically").into(),
            detail: tr(
                "OpenSnitch replaced an empty date with the current time (internal warning)",
            )
            .into(),
            raw: Some(trimmed.to_string()),
            technical: true,
            sort_key,
        });
    }

    // 3. Genuine daemon warnings and errors
    match level {
        Some("ERR") => Some(ActivityEvent {
            timestamp,
            source: ActivitySource::OpenSnitch,
            severity: Severity::Critical,
            summary: tr("Error in the OpenSnitch firewall").into(),
            detail: body.to_string(),
            raw: Some(trimmed.to_string()),
            technical: false,
            sort_key,
        }),
        Some("WAR") => Some(ActivityEvent {
            timestamp,
            source: ActivitySource::OpenSnitch,
            severity: Severity::Warn,
            summary: tr("Warning from the OpenSnitch firewall").into(),
            detail: body.to_string(),
            raw: Some(trimmed.to_string()),
            technical: false,
            sort_key,
        }),
        _ => None,
    }
}

fn parse_opensnitch_header(line: &str) -> (Option<&str>, &str) {
    // Expected after ANSI strip: `[YYYY-MM-DD HH:MM:SS]  WAR  message...`
    let after_ts = if line.starts_with('[')
        && let Some((_, rest)) = line.split_once(']')
    {
        rest.trim_start()
    } else {
        line
    };
    for lvl in ["ERR", "WAR", "IMP", "INF", "DBG"] {
        if let Some(rest) = after_ts.strip_prefix(lvl)
            && (rest.is_empty() || rest.starts_with(char::is_whitespace))
        {
            return (Some(lvl), rest.trim_start());
        }
    }
    (None, after_ts)
}

fn format_opensnitch_rule(rule: &str) -> (String, String, Severity) {
    let (action_word, rest) = match rule.split_once(" if ") {
        Some((act, cond)) => (act.trim().to_lowercase(), cond.trim()),
        None => (rule.to_lowercase(), ""),
    };
    let (action_label, severity) = match action_word.as_str() {
        "allow" => (tr("Rule allowed"), Severity::Ok),
        "deny" => (tr("Rule denied"), Severity::Warn),
        "reject" => (tr("Rule rejected"), Severity::Warn),
        _ => (tr("Firewall rule"), Severity::Ok),
    };

    let target = extract_quoted_value(rest);
    let subject = target
        .as_deref()
        .map(short_target_name)
        .filter(|s| !s.is_empty());

    let summary = match subject {
        Some(name) => format!("{action_label}: {name}"),
        None => action_label.to_string(),
    };

    let detail = if rest.is_empty() {
        tr("Condition recorded by OpenSnitch").into()
    } else {
        humanize_condition(rest)
    };
    (summary, detail, severity)
}

fn extract_quoted_value(cond: &str) -> Option<String> {
    let start = cond.find('\'')?;
    let tail = &cond[start + 1..];
    let end = tail.find('\'')?;
    Some(tail[..end].to_string())
}

fn short_target_name(raw: &str) -> String {
    if raw.contains('/') {
        Path::new(raw)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(raw)
            .to_string()
    } else {
        raw.to_string()
    }
}

fn humanize_condition(cond: &str) -> String {
    [
        ("process.path", tr("Process")),
        ("dest.host", tr("Destination")),
        ("dest.ip", tr("Destination IP")),
        ("dest.port", tr("Destination port")),
        ("user.id", tr("User ID")),
    ]
    .into_iter()
    .fold(cond.replace('\'', ""), |text, (operand, label)| {
        text.replace(&format!("{operand} is "), &format!("{label}: "))
    })
}

fn extract_kv(line: &str, prefix: &str) -> Option<String> {
    let idx = line.find(prefix)?;
    let rest = &line[idx + prefix.len()..];
    if rest.starts_with("BLOCKED (")
        && let Some(end) = rest.find(')')
    {
        return Some(rest[..=end].to_string());
    }
    Some(rest.split_whitespace().next()?.to_string())
}

fn extract_timestamp(line: &str) -> (String, i64) {
    // 1. Journalctl short-iso at line start: `2026-12-17T16:38:17+0100 ...`
    if let Some(first) = line.split_whitespace().next()
        && let Ok(dt) = DateTime::parse_from_str(first, "%Y-%m-%dT%H:%M:%S%z")
            .or_else(|_| DateTime::parse_from_rfc3339(first))
    {
        let local = dt.with_timezone(&Local);
        return (format_display_time(&local), local.timestamp());
    }

    // 2. Bracketed `[YYYY-MM-DD HH:MM:SS]` (OpenSnitch / Blocky)
    let mut search = line;
    while let Some(start) = search.find('[') {
        let rest = &search[start + 1..];
        let Some(end) = rest.find(']') else {
            break;
        };
        let inner = rest[..end].trim();
        if let Ok(naive) = NaiveDateTime::parse_from_str(inner, "%Y-%m-%d %H:%M:%S") {
            let local = Local
                .from_local_datetime(&naive)
                .earliest()
                .unwrap_or_else(Local::now);
            return (format_display_time(&local), local.timestamp());
        }
        if inner.contains(':') {
            return (
                inner.split_whitespace().last().unwrap_or(inner).to_string(),
                0,
            );
        }
        search = &rest[end + 1..];
    }

    (tr("recent").into(), 0)
}

fn format_display_time(dt: &DateTime<Local>) -> String {
    let today = Local::now().date_naive();
    if dt.date_naive() == today {
        dt.format("%H:%M:%S").to_string()
    } else {
        dt.format("%d/%m · %H:%M:%S").to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_ansi_and_parses_opensnitch_rules() {
        let allow = "\x1b[2m[2026-12-17 08:55:36]\x1b[0m \x1b[97m\x1b[104m IMP \x1b[0m Added new rule: \x1b[32mallow\x1b[0m if \x1b[1mprocess.path\x1b[0m is '\x1b[33m/usr/bin/unbound-anchor\x1b[0m'";
        let ev = parse_opensnitch_line(allow).unwrap();
        assert_eq!(ev.summary, "Rule allowed: unbound-anchor");
        assert_eq!(ev.detail, "Process: /usr/bin/unbound-anchor");
        assert_eq!(ev.severity, Severity::Ok);
        assert!(!ev.technical);
        assert!(!ev.raw.as_deref().unwrap().contains('\x1b'));
        assert!(ev.sort_key > 0);

        let deny = "\x1b[2m[2026-12-16 09:24:39]\x1b[0m \x1b[97m\x1b[104m IMP \x1b[0m Added new rule: \x1b[31mdeny\x1b[0m if \x1b[1mprocess.path\x1b[0m is '\x1b[33m/usr/bin/podman\x1b[0m'";
        let ev = parse_opensnitch_line(deny).unwrap();
        assert_eq!(ev.summary, "Rule denied: podman");
        assert_eq!(ev.severity, Severity::Warn);
        assert!(!ev.technical);
    }

    #[test]
    fn marks_opensnitch_internal_noise_as_technical() {
        let date_err = "\x1b[2m[2026-12-17 16:38:17]\x1b[0m \x1b[97m\x1b[43m WAR \x1b[0m Error parsing rule Created date (it should be in RFC3339 format): parsing time \"\" as \"2006-01-02T15:04:05Z07:00\": cannot parse \"\" as \"2006\" (allow-chrony)";
        let ev = parse_opensnitch_line(date_err).unwrap();
        assert!(ev.technical);
        assert_eq!(ev.severity, Severity::Ok);
        assert!(ev.summary.contains("allow-chrony"));

        let fallback = "\x1b[2m[2026-12-17 16:38:17]\x1b[0m \x1b[97m\x1b[43m WAR \x1b[0m using current time instead: 0001-01-01 00:00:00 +0000 UTC";
        assert!(parse_opensnitch_line(fallback).unwrap().technical);

        let ui = "\x1b[2m[2026-12-17 16:38:17]\x1b[0m \x1b[97m\x1b[104m IMP \x1b[0m UI connected, dispatching queued alerts: 0";
        assert!(parse_opensnitch_line(ui).unwrap().technical);
    }

    #[test]
    fn parses_blocky_blocked_and_daemon_errors() {
        let blocked = "2026-12-17T16:40:12+0100 host blocky[1234]: question_name=ads.example.com. response_reason=BLOCKED (strict: ads.example.com)";
        let ev = parse_blocky_line(blocked).unwrap();
        assert_eq!(ev.summary, "Domain blocked: ads.example.com");
        assert_eq!(ev.detail, "Blocked by list: strict: ads.example.com");
        assert_eq!(ev.severity, Severity::Warn);
        assert!(ev.sort_key > 0);

        let err = "2026-12-17T16:41:00+0100 host blocky[1234]: level=error msg=\"can't resolve upstream\"";
        let ev = parse_blocky_line(err).unwrap();
        assert_eq!(ev.severity, Severity::Critical);
        assert_eq!(ev.detail, "can't resolve upstream");
    }
}
