use crate::notices;
use crate::pages::edr::read_state;
use crate::posture::notice_matches_edr;
use aegis_core::edr::{EdrAlert, EdrSource};
use aegis_core::history::{Entry as HistoryEntry, Origin};
use aegis_core::model::{ActivityEvent, ActivitySource, Severity};
use aegis_core::notices::Notice;
use aegis_core::{l10n::tr, trf};
use chrono::{Local, TimeZone};
use std::collections::HashSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogSeverity {
    Critical,
    Warn,
    Ok,
    Info,
}

impl LogSeverity {
    pub fn short_label(self) -> &'static str {
        match self {
            Self::Critical => "CRIT",
            Self::Warn => "WARN",
            Self::Ok => "OK",
            Self::Info => "INFO",
        }
    }

    pub fn css_class(self) -> &'static str {
        match self {
            Self::Critical => "aegis-log-sev-crit",
            Self::Warn => "aegis-log-sev-warn",
            Self::Ok => "aegis-log-sev-ok",
            Self::Info => "aegis-log-sev-info",
        }
    }

    pub fn dot_css(self) -> &'static str {
        match self {
            Self::Critical => "aegis-log-dot-crit",
            Self::Warn => "aegis-log-dot-warn",
            Self::Ok | Self::Info => "aegis-log-dot-accent",
        }
    }

    fn rank(self) -> u8 {
        match self {
            Self::Critical => 3,
            Self::Warn => 2,
            Self::Ok => 1,
            Self::Info => 0,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogSource {
    Edr,
    Dns,
    Vpn,
    Firewall,
    Vault,
    System,
    Change,
}

impl LogSource {
    pub fn short_label(self) -> &'static str {
        match self {
            Self::Edr => "EDR",
            Self::Dns => "DNS",
            Self::Vpn => "VPN",
            Self::Firewall => "FW",
            Self::Vault => tr("VLT"),
            Self::System => tr("SYS"),
            Self::Change => "CHG",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Edr => tr("Real-time protection"),
            Self::Dns => "DNS",
            Self::Vpn => "VPN",
            Self::Firewall => tr("Firewall"),
            Self::Vault => tr("Vaults"),
            Self::System => tr("System"),
            Self::Change => tr("Changes"),
        }
    }

    fn from_page(page: &str) -> Self {
        match page {
            "edr" => Self::Edr,
            "dns" => Self::Dns,
            "vpn" => Self::Vpn,
            "opensnitch" => Self::Firewall,
            "vaults" => Self::Vault,
            _ => Self::System,
        }
    }
}

#[derive(Clone, Debug)]
pub struct EdrLiveAction {
    pub read_key: String,
    pub pid: Option<u32>,
    pub process_name: String,
    pub exe_path: String,
    pub is_heuristic: bool,
}

#[derive(Clone, Debug)]
pub struct LogEntry {
    pub id: String,
    pub timestamp_micros: i64,
    pub time_label: String,
    pub full_time_label: String,
    pub severity: LogSeverity,
    pub source: LogSource,
    pub is_live_stream: bool,
    pub unread: bool,
    pub resolved_at: Option<i64>,
    pub code: Option<String>,
    pub title: String,
    pub summary: String,
    pub raw_details: String,
    pub target_page: Option<String>,
    pub notice_time: Option<i64>,
    pub edr_live: Option<EdrLiveAction>,
}

fn format_full_time(micros: i64) -> String {
    chrono::DateTime::from_timestamp_micros(micros)
        .map(|dt| {
            dt.with_timezone(&Local)
                .format(tr("%b %-d, %Y · %H:%M:%S"))
                .to_string()
        })
        .unwrap_or_else(|| "—".into())
}

fn origin_label(origin: Origin) -> &'static str {
    match origin {
        Origin::Gtk => tr("Graphical interface"),
        Origin::Cli => "CLI",
    }
}

fn parse_edr_timestamp_micros(raw: &str) -> i64 {
    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(raw) {
        return dt.timestamp_micros();
    }
    if let Ok(t) = chrono::NaiveTime::parse_from_str(raw.trim(), "%H:%M:%S") {
        let today = Local::now().date_naive().and_time(t);
        if let Some(local) = Local.from_local_datetime(&today).earliest() {
            return local.timestamp_micros();
        }
    }
    Local::now().timestamp_micros()
}

fn build_edr_live_action(alert: &EdrAlert) -> EdrLiveAction {
    EdrLiveAction {
        read_key: read_state::key(alert),
        pid: alert.pid,
        process_name: alert.process_name.clone(),
        exe_path: alert.exe_path.clone(),
        is_heuristic: matches!(alert.source, EdrSource::LiveHeuristic),
    }
}

/// Merges persisted Aegis notices, live EDR alerts (deduplicated against notices),
/// persisted Aegis operation history, and live daemon events into one unified timeline.
pub fn merge_timeline(
    persisted_notices: &[Notice],
    edr_alerts: &[EdrAlert],
    edr_read_marks: &HashSet<String>,
    history_entries: &[HistoryEntry],
    live_events: &[ActivityEvent],
) -> Vec<LogEntry> {
    let mut entries = Vec::with_capacity(
        persisted_notices.len() + edr_alerts.len() + history_entries.len() + live_events.len(),
    );
    let mut matched_edr = vec![false; edr_alerts.len()];

    // 1. Persisted notices (enriched with live EDR actions if a matching live alert exists)
    for n in persisted_notices {
        let mut attached_edr: Option<EdrLiveAction> = None;
        for (idx, alert) in edr_alerts.iter().enumerate() {
            if !matched_edr[idx] && notice_matches_edr(n, alert) {
                matched_edr[idx] = true;
                let action = build_edr_live_action(alert);
                if attached_edr.is_none() || action.is_heuristic {
                    attached_edr = Some(action);
                }
            }
        }

        let severity = if n.critical {
            LogSeverity::Critical
        } else if n.review {
            LogSeverity::Warn
        } else if n.resolved_at.is_some() {
            LogSeverity::Ok
        } else {
            LogSeverity::Info
        };
        let is_recovery = !n.review && n.resolved_at.is_some();
        let unread = n.review && !n.read && n.resolved_at.is_none();
        let code = n.rules.first().cloned().or_else(|| n.check_id.clone());
        let raw_details = if n.details.is_empty() {
            n.body.clone()
        } else {
            n.details.clone()
        };
        let target_page = (!n.page.is_empty() && n.page != "overview").then(|| n.page.clone());

        entries.push(LogEntry {
            id: format!("notice:{}", n.time),
            timestamp_micros: n.time,
            time_label: notices::format_time(n.time),
            full_time_label: format_full_time(n.time),
            severity,
            source: LogSource::from_page(&n.page),
            is_live_stream: false,
            unread,
            resolved_at: if is_recovery { None } else { n.resolved_at },
            code,
            title: n.title.clone(),
            summary: if n.body == n.title {
                String::new()
            } else {
                n.body.clone()
            },
            raw_details,
            target_page,
            notice_time: Some(n.time),
            edr_live: attached_edr,
        });
    }

    // 2. Remaining standalone live EDR alerts not already represented by a watchd notice
    for (idx, alert) in edr_alerts.iter().enumerate() {
        if matched_edr[idx] {
            continue;
        }
        let action = build_edr_live_action(alert);
        let message = alert.message();
        let unread = !edr_read_marks.contains(&action.read_key);
        let ts = parse_edr_timestamp_micros(&alert.timestamp);
        let severity = match alert.severity {
            Severity::Critical => LogSeverity::Critical,
            Severity::Warn => LogSeverity::Warn,
            Severity::Ok => LogSeverity::Ok,
            _ => LogSeverity::Info,
        };
        let mut raw = trf!(
            "Rule: {rule} ({source})\nProcess: {process}",
            rule = alert.rule_id,
            source = alert.source.label(),
            process = alert.process_name
        );
        if let Some(pid) = alert.pid {
            raw.push_str(&trf!(" (PID {pid})", pid));
        }
        if !alert.exe_path.is_empty() {
            raw.push_str(&trf!("\nExecutable: {path}", path = alert.exe_path));
        }
        if !alert.target_path.is_empty() {
            raw.push_str(&trf!("\nTarget: {target}", target = alert.target_path));
        }
        if !alert.detail.is_empty() {
            raw.push_str(&trf!("\nDetail: {detail}", detail = alert.detail));
        }

        entries.push(LogEntry {
            id: format!("edr:{}", action.read_key),
            timestamp_micros: ts,
            time_label: notices::format_time(ts),
            full_time_label: format_full_time(ts),
            severity,
            source: LogSource::Edr,
            is_live_stream: false,
            unread,
            resolved_at: None,
            code: Some(alert.rule_id.clone()),
            title: message.title,
            summary: message.body,
            raw_details: raw,
            target_page: Some("edr".into()),
            notice_time: None,
            edr_live: Some(action),
        });
    }

    // 3. Persisted Aegis operation changes (`history.json`)
    for (idx, h) in history_entries.iter().enumerate() {
        let ts = h.timestamp.timestamp_micros();
        let origin = origin_label(h.origin);
        let status = if h.success {
            tr("Completed")
        } else {
            tr("Error")
        };
        let full_time = format_full_time(ts);
        entries.push(LogEntry {
            id: format!("hist:{ts}:{idx}"),
            timestamp_micros: ts,
            time_label: notices::format_time(ts),
            full_time_label: full_time.clone(),
            severity: if h.success {
                LogSeverity::Ok
            } else {
                LogSeverity::Warn
            },
            source: LogSource::Change,
            is_live_stream: false,
            unread: false,
            resolved_at: None,
            code: Some(match h.origin {
                Origin::Gtk => "GTK".into(),
                Origin::Cli => "CLI".into(),
            }),
            title: h.operation.label().into(),
            summary: format!("{origin} · {status}"),
            raw_details: trf!(
                "Operation: {operation}\nOrigin: {origin}\nResult: {status}\nDate: {time}",
                operation = h.operation.label(),
                origin,
                status,
                time = full_time
            ),
            target_page: None,
            notice_time: None,
            edr_live: None,
        });
    }

    // 4. Live daemon stream events (Blocky DNS, OpenSnitch firewall, active Vaults)
    let fallback_now = Local::now().timestamp_micros();
    for (idx, ev) in live_events.iter().enumerate() {
        let source = match ev.source {
            ActivitySource::Edr => continue, // Already covered above with full deduplication
            ActivitySource::Blocky => LogSource::Dns,
            ActivitySource::OpenSnitch => LogSource::Firewall,
            ActivitySource::Vault => LogSource::Vault,
        };
        let ts = if ev.sort_key > 0 {
            ev.sort_key.saturating_mul(1_000_000) - (idx as i64)
        } else {
            fallback_now - (idx as i64)
        };
        let severity = match ev.severity {
            Severity::Critical => LogSeverity::Critical,
            Severity::Warn | Severity::Error => LogSeverity::Warn,
            Severity::Ok => LogSeverity::Ok,
            _ => LogSeverity::Info,
        };
        let raw_details = ev
            .raw
            .clone()
            .unwrap_or_else(|| format!("{} · {}", ev.summary, ev.detail));

        entries.push(LogEntry {
            id: format!("live:{}:{}:{idx}", source.short_label(), ts),
            timestamp_micros: ts,
            time_label: if ev.timestamp.is_empty() {
                notices::format_time(ts)
            } else {
                ev.timestamp.clone()
            },
            full_time_label: format_full_time(ts),
            severity,
            source,
            is_live_stream: true,
            unread: false,
            resolved_at: None,
            code: ev.technical.then(|| tr("TECHNICAL").into()),
            title: ev.summary.clone(),
            summary: ev.detail.clone(),
            raw_details,
            target_page: None,
            notice_time: None,
            edr_live: None,
        });
    }

    entries.sort_by(|a, b| {
        b.timestamp_micros
            .cmp(&a.timestamp_micros)
            .then_with(|| b.severity.rank().cmp(&a.severity.rank()))
    });

    entries
}

pub fn format_resolved(resolved_at: i64) -> String {
    trf!(
        "Resolved · {time}",
        time = notices::format_clock(resolved_at)
    )
}

#[cfg(test)]
mod tests {
    use super::super::filter::{FilterKind, filter_entries};
    use super::*;
    use aegis_core::history::Operation;

    fn sample_notice(time: i64, page: &str, edr_ids: Vec<&str>) -> Notice {
        Notice {
            title: "Acceso a bóveda".into(),
            body: "helper abrió datos".into(),
            page: page.into(),
            critical: true,
            review: true,
            rules: vec!["AEGIS-EDR-001".into()],
            details: "raw edr details".into(),
            time,
            check_id: None,
            resolved_at: None,
            read: false,
            edr_ids: edr_ids.into_iter().map(String::from).collect(),
        }
    }

    fn sample_edr(id: &str) -> EdrAlert {
        EdrAlert {
            id: id.into(),
            timestamp: "12:00:00".into(),
            source: EdrSource::LiveHeuristic,
            severity: Severity::Critical,
            rule_id: "AEGIS-EDR-001".into(),
            summary: "Acceso cruzado a bóveda".into(),
            detail: "PID 4242 abrió archivo".into(),
            pid: Some(4242),
            process_name: "helper".into(),
            exe_path: "/usr/bin/helper".into(),
            target_path: "/home/me/.var/app/org.example.App/data".into(),
            recommended_action: "Review".into(),
        }
    }

    #[test]
    fn deduplicates_live_edr_alerts_into_persisted_notice_with_live_actions() {
        let notices = vec![sample_notice(2_000_000, "edr", vec!["alert-1"])];
        let alerts = vec![sample_edr("alert-1"), sample_edr("alert-2")];
        let timeline = merge_timeline(&notices, &alerts, &HashSet::new(), &[], &[]);

        assert_eq!(timeline.len(), 2);
        let merged = timeline
            .iter()
            .find(|e| e.notice_time == Some(2_000_000))
            .unwrap();
        assert_eq!(merged.edr_live.as_ref().and_then(|a| a.pid), Some(4242));
        assert!(merged.unread);
    }

    #[test]
    fn relevant_filter_hides_live_dns_chatter_while_all_and_dns_show_it() {
        let notices = vec![sample_notice(3_000_000, "dns", vec![])];
        let history = vec![HistoryEntry {
            timestamp: chrono::Utc::now(),
            origin: Origin::Gtk,
            operation: Operation::Dns,
            success: true,
        }];
        let live = vec![ActivityEvent {
            timestamp: "12:01:00".into(),
            source: ActivitySource::Blocky,
            severity: Severity::Ok,
            summary: "Dominio bloqueado".into(),
            detail: "ads.example.com".into(),
            raw: Some("ads.example.com".into()),
            technical: false,
            sort_key: 1_700_000_000,
        }];

        let timeline = merge_timeline(&notices, &[], &HashSet::new(), &history, &live);
        assert_eq!(timeline.len(), 3);

        let rel = filter_entries(&timeline, FilterKind::Relevant, None, "", None);
        assert_eq!(rel.len(), 2);
        assert!(rel.iter().all(|e| !e.is_live_stream));

        let all = filter_entries(&timeline, FilterKind::All, None, "", None);
        assert_eq!(all.len(), 3);

        let dns = filter_entries(&timeline, FilterKind::Dns, None, "", None);
        assert_eq!(dns.len(), 2);
    }

    #[test]
    fn unread_filter_keeps_only_unread_entries_and_the_open_one() {
        let mut read = sample_notice(1_000_000, "vaults", vec![]);
        read.read = true;
        let mut resolved = sample_notice(2_000_000, "dns", vec![]);
        resolved.resolved_at = Some(2_500_000);
        let notices = vec![read, resolved, sample_notice(3_000_000, "vaults", vec![])];
        let alerts = vec![sample_edr("alert-1"), sample_edr("alert-2")];
        let marks = HashSet::from([read_state::key(&alerts[0])]);
        let timeline = merge_timeline(&notices, &alerts, &marks, &[], &[]);
        assert_eq!(timeline.len(), 5);

        let unread_ids = |query: &str, open: Option<&str>| -> HashSet<String> {
            filter_entries(&timeline, FilterKind::Unread, None, query, open)
                .into_iter()
                .map(|e| e.id.clone())
                .collect()
        };
        let edr_id = format!("edr:{}", read_state::key(&alerts[1]));
        let pending = HashSet::from(["notice:3000000".to_string(), edr_id]);
        assert_eq!(unread_ids("", None), pending);

        // Opening an entry marks it read, but it stays listed while its detail is open.
        let with_open = unread_ids("", Some("notice:1000000"));
        assert_eq!(with_open.len(), 3);
        assert!(with_open.contains("notice:1000000"));

        // Search still applies to the open entry, and other filters ignore it.
        assert!(unread_ids("inexistente", Some("notice:1000000")).is_empty());
        let edr = filter_entries(&timeline, FilterKind::Edr, None, "", Some("notice:1000000"));
        assert_eq!(edr.len(), 2);
    }
}
