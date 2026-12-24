//! Single source of truth for global security posture across Overview, Sensors & EDR,
//! Activity & Alerts, and Sidebar badges.
//!
//! Guarantees that the top hero status, counters ("Alertas sin leer", "Escudos y sensores",
//! "Sin verificar"), "Requiere tu atención", and sidebar badges never contradict each other.
use crate::diagnostics::{check_target_page, severity_priority};
use crate::notices;
use crate::pages::edr::read_state;
use aegis_core::edr::{EdrAlert, EdrStatus, EventLogStatus};
use aegis_core::kernel_lsm::LsmBootState;
use aegis_core::model::{CheckResult, ReviewCounts, Severity, SystemSnapshot};
use aegis_core::notices::Notice;
use chrono::{Local, TimeZone};
use std::collections::HashSet;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SensorAction {
    StartMonitor,
    Rules,
    Processes,
    Audit,
    Restart,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SensorIssue {
    pub action: SensorAction,
    pub title: String,
    pub detail: String,
    pub severity: Severity,
}

#[derive(Clone, Debug)]
pub struct ShieldIssue {
    pub target_page: &'static str,
    pub check: CheckResult,
}

#[derive(Clone, Debug)]
pub struct UnreadAlertItem {
    pub severity: Severity,
    pub is_edr: bool,
    pub source_tag: &'static str,
    pub title: String,
    pub detail: String,
    pub time_label: String,
    pub notice_time: Option<i64>,
    pub target_route: &'static str,
    pub sort_key: i64,
}

#[derive(Clone, Debug)]
pub struct PostureReport {
    pub unread_alerts: Vec<UnreadAlertItem>,
    pub sensor_issues: Vec<SensorIssue>,
    pub shield_issues: Vec<ShieldIssue>,
    pub unverified_count: usize,
    pub overall_severity: Severity,
    pub hero_title: String,
    pub alerts_route: &'static str,
    pub first_posture_target: &'static str,
}

impl PostureReport {
    pub fn posture_issues_count(&self) -> usize {
        self.sensor_issues.len() + self.shield_issues.len()
    }

    pub fn has_attention_items(&self) -> bool {
        !self.unread_alerts.is_empty()
            || !self.sensor_issues.is_empty()
            || !self.shield_issues.is_empty()
    }

    pub fn unread_alerts_critical(&self) -> bool {
        self.unread_alerts
            .iter()
            .any(|a| a.severity == Severity::Critical)
    }

    pub fn posture_issues_critical(&self) -> bool {
        self.sensor_issues
            .iter()
            .any(|s| s.severity == Severity::Critical)
            || self
                .shield_issues
                .iter()
                .any(|s| s.check.status == Severity::Critical)
    }
}

/// Shared EDR-to-Notice deduplication rule used by both Posture and Activity timeline.
pub fn notice_matches_edr(notice: &Notice, alert: &EdrAlert) -> bool {
    if notice.page != "edr" {
        return false;
    }
    if notice.edr_ids.iter().any(|id| id == &alert.id) {
        return true;
    }
    if !notice.rules.iter().any(|r| r == &alert.rule_id) {
        return false;
    }
    // Another process can touch the same file, so one event of the notice must have both.
    let has = |event: &str, value: &str| !value.is_empty() && event.contains(value);
    let same_event = |event: &str| {
        (alert.target_path.is_empty() || has(event, &alert.target_path))
            && (has(event, &alert.exe_path) || has(event, &alert.process_name))
    };
    notice.details.split("\n\n").any(same_event)
}

/// Evaluates real health problems on active/deployed EDR sensors (never nags for optional
/// sensors that are simply not installed).
pub fn sensor_issues(edr: &EdrStatus) -> Vec<SensorIssue> {
    use SensorAction::*;
    let mut issues = Vec::new();
    let mut add = |action, title: &str, detail: &str| {
        issues.push(SensorIssue {
            action,
            title: title.into(),
            detail: detail.into(),
            severity: Severity::Warn,
        })
    };
    if !edr.watchd_active {
        add(
            StartMonitor,
            "Monitor detenido",
            "Inicia el monitor para recibir avisos en segundo plano.",
        );
    }
    if edr.config.enabled_rule_count() == 0 {
        add(
            Rules,
            "Detecciones desactivadas",
            "Selecciona la actividad que quieres vigilar.",
        );
    }
    if edr.tetragon_active && !edr.tetragon_policy_installed {
        add(
            Processes,
            "Vigilancia sin configurar",
            "Aplica la configuración para detectar accesos sospechosos.",
        );
    } else if edr.tetragon_active && edr.tetragon_log != EventLogStatus::Readable {
        add(
            Processes,
            "Faltan eventos de procesos",
            match edr.tetragon_log {
                EventLogStatus::Missing => {
                    "El sensor está activo, pero aún no ha generado su registro."
                }
                _ => {
                    "Aegis no puede leer los eventos. Vuelve a aplicar la configuración del sensor."
                }
            },
        );
    } else if !edr.tetragon_active && edr.tetragon_policy_installed {
        add(
            Processes,
            "Vigilancia de procesos detenida",
            "Inicia el sensor para volver a recibir eventos.",
        );
    }
    if edr.auditd_active && edr.auditd_rules_verifiable && !edr.auditd_rules_installed {
        add(
            Audit,
            "Registro de actividad incompleto",
            "Instala las reglas de Aegis para registrar los accesos.",
        );
    }
    if edr.lsm_boot.state == LsmBootState::PendingReboot {
        add(
            Restart,
            "Reinicio pendiente",
            "Guarda tu trabajo y reinicia el equipo para activar los controles de acceso.",
        );
    }

    issues
}

fn page_tag(page: &str) -> &'static str {
    match page {
        "edr" => "EDR",
        "dns" => "DNS",
        "vpn" => "VPN",
        "opensnitch" => "FW",
        "vaults" => "BÓV",
        _ => "SIS",
    }
}

fn parse_edr_sort_key(raw: &str) -> i64 {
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

/// Collects deduplicated unread alerts (persisted unresolved review notices + standalone
/// unread live EDR alerts). Once an alert is marked read, it leaves this list immediately.
pub fn collect_unread_alerts(
    persisted_notices: &[Notice],
    edr_alerts: &[EdrAlert],
    edr_read_marks: &HashSet<String>,
) -> Vec<UnreadAlertItem> {
    let mut matched_edr = vec![false; edr_alerts.len()];
    let mut items = Vec::new();

    for n in persisted_notices {
        for (idx, alert) in edr_alerts.iter().enumerate() {
            if !matched_edr[idx] && notice_matches_edr(n, alert) {
                matched_edr[idx] = true;
            }
        }

        if n.review && !n.read && n.resolved_at.is_none() {
            let is_edr = n.page == "edr";
            let sev = if n.critical {
                Severity::Critical
            } else {
                Severity::Warn
            };
            items.push(UnreadAlertItem {
                severity: sev,
                is_edr,
                source_tag: page_tag(&n.page),
                title: n.title.clone(),
                detail: if n.body == n.title {
                    String::new()
                } else {
                    n.body.clone()
                },
                time_label: notices::format_time(n.time),
                notice_time: Some(n.time),
                target_route: if is_edr {
                    "activity-edr"
                } else {
                    "activity-alerts"
                },
                sort_key: n.time,
            });
        }
    }

    for (idx, alert) in edr_alerts.iter().enumerate() {
        if matched_edr[idx] {
            continue;
        }
        let key = read_state::key(alert);
        if edr_read_marks.contains(&key) {
            continue;
        }
        let sev = match alert.severity {
            Severity::Critical => Severity::Critical,
            _ => Severity::Warn,
        };
        let message = alert.message();
        let ts = parse_edr_sort_key(&alert.timestamp);
        items.push(UnreadAlertItem {
            severity: sev,
            is_edr: true,
            source_tag: "EDR",
            title: message.title,
            detail: message.body,
            time_label: if alert.timestamp.is_empty() {
                notices::format_time(ts)
            } else {
                alert.timestamp.clone()
            },
            notice_time: None,
            target_route: "activity-edr",
            sort_key: ts,
        });
    }

    items.sort_by(|a, b| {
        severity_priority(a.severity)
            .cmp(&severity_priority(b.severity))
            .then_with(|| b.sort_key.cmp(&a.sort_key))
    });
    items
}

pub fn count_unread_edr(
    persisted_notices: &[Notice],
    edr_alerts: &[EdrAlert],
    edr_read_marks: &HashSet<String>,
) -> usize {
    collect_unread_alerts(persisted_notices, edr_alerts, edr_read_marks)
        .into_iter()
        .filter(|a| a.is_edr)
        .count()
}

/// Computes the complete unified posture from the latest shield snapshot, EDR status,
/// persisted notices, and EDR read marks.
pub fn compute_posture(
    snap: Option<&SystemSnapshot>,
    edr: Option<&EdrStatus>,
    persisted_notices: &[Notice],
    edr_read_marks: &HashSet<String>,
) -> PostureReport {
    let edr_alerts = edr.map(|s| s.recent_alerts.as_slice()).unwrap_or(&[]);
    let unread_alerts = collect_unread_alerts(persisted_notices, edr_alerts, edr_read_marks);

    let sensor_issues = edr.map(sensor_issues).unwrap_or_default();

    let (mut shield_issues, unverified_count) = match snap {
        Some(s) => {
            let reviews = ReviewCounts::from_reports(&s.shields);
            let issues: Vec<ShieldIssue> = s
                .shields
                .iter()
                .filter(|sh| sh.applicable)
                .flat_map(|sh| {
                    sh.checks
                        .iter()
                        .filter(|chk| matches!(chk.status, Severity::Critical | Severity::Warn))
                        .map(move |chk| ShieldIssue {
                            target_page: check_target_page(&sh.id, &chk.id),
                            check: chk.clone(),
                        })
                })
                .collect();
            (issues, reviews.incomplete)
        }
        None => (Vec::new(), 0),
    };
    shield_issues.sort_by_key(|item| severity_priority(item.check.status));

    let alerts_count = unread_alerts.len();
    let posture_count = sensor_issues.len() + shield_issues.len();

    let any_critical = unread_alerts
        .iter()
        .any(|a| a.severity == Severity::Critical)
        || sensor_issues
            .iter()
            .any(|s| s.severity == Severity::Critical)
        || shield_issues
            .iter()
            .any(|s| s.check.status == Severity::Critical);

    let overall_severity = if any_critical {
        Severity::Critical
    } else if alerts_count > 0 || posture_count > 0 {
        Severity::Warn
    } else if unverified_count > 0 {
        Severity::Unknown
    } else {
        Severity::Ok
    };

    let hero_title = format_hero_title(
        alerts_count,
        shield_issues.len(),
        sensor_issues.len(),
        unverified_count,
    );

    let alerts_route = if alerts_count > 0 {
        "activity-unread"
    } else {
        "activity-alerts"
    };

    let first_posture_target = if let Some(first_shield) = shield_issues.first() {
        if first_shield.check.status == Severity::Critical || sensor_issues.is_empty() {
            first_shield.target_page
        } else {
            "edr"
        }
    } else if !sensor_issues.is_empty() {
        "edr"
    } else {
        "edr"
    };

    PostureReport {
        unread_alerts,
        sensor_issues,
        shield_issues,
        unverified_count,
        overall_severity,
        hero_title,
        alerts_route,
        first_posture_target,
    }
}

fn format_hero_title(alerts: usize, shields: usize, sensors: usize, unverified: usize) -> String {
    if alerts == 0 && shields == 0 && sensors == 0 {
        return if unverified > 0 {
            "Evaluación incompleta".into()
        } else {
            "Todo protegido".into()
        };
    }

    let mut parts = Vec::new();
    if alerts == 1 {
        parts.push("1 alerta sin leer".to_string());
    } else if alerts > 1 {
        parts.push(format!("{alerts} alertas sin leer"));
    }
    match (shields, sensors) {
        (0, 1) => parts.push("1 sensor por revisar".into()),
        (0, n) if n > 1 => parts.push(format!("{n} sensores por revisar")),
        (1, 0) => parts.push("1 escudo por revisar".into()),
        (n, 0) if n > 1 => parts.push(format!("{n} escudos por revisar")),
        (a, b) if a > 0 && b > 0 => parts.push(format!("{} escudos y sensores por revisar", a + b)),
        _ => {}
    }
    parts.join(" · ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_core::edr::{EdrConfig, EdrSource};
    use aegis_core::kernel_lsm::LsmBootStatus;

    fn healthy_edr() -> EdrStatus {
        EdrStatus {
            live_heuristics_active: true,
            watchd_active: true,
            auditd_active: false,
            auditd_rules_installed: false,
            auditd_rules_verifiable: true,
            tetragon_active: false,
            tetragon_log: EventLogStatus::Missing,
            browser_shield: Some(Default::default()),
            tetragon_policy_installed: false,
            tetragon_enforce_sigkill: false,
            selinux_enforcing: true,
            yama_ptrace_scope: Some(1),
            bpf_lsm_available: true,
            landlock_available: true,
            lsm_boot: LsmBootStatus::default(),
            config: EdrConfig::default(),
            recent_alerts: Vec::new(),
        }
    }

    fn sample_edr_alert(id: &str) -> EdrAlert {
        EdrAlert {
            id: id.into(),
            timestamp: "12:00:00".into(),
            source: EdrSource::TetragonEbpf,
            severity: Severity::Critical,
            rule_id: "TETRAGON:aegis-vault-edr".into(),
            pid: Some(1234),
            process_name: "cat".into(),
            exe_path: "/usr/bin/cat".into(),
            target_path: "/var/home/alberto/.ssh/id_ed25519".into(),
            summary: "Acceso detectado por Tetragon".into(),
            detail: "security_file_open".into(),
            recommended_action: "Revisar".into(),
        }
    }

    #[test]
    fn hero_and_counters_never_say_ok_while_unread_edr_or_sensor_issue_exists() {
        let mut edr = healthy_edr();
        edr.tetragon_active = true;
        edr.tetragon_policy_installed = true;
        edr.tetragon_log = EventLogStatus::Unreadable;
        edr.recent_alerts = vec![sample_edr_alert("t-1")];

        let report = compute_posture(None, Some(&edr), &[], &HashSet::new());
        assert_eq!(report.unread_alerts.len(), 1);
        assert_eq!(report.sensor_issues.len(), 1);
        assert_eq!(report.posture_issues_count(), 1);
        assert_eq!(report.overall_severity, Severity::Critical);
        assert!(report.hero_title.contains("1 alerta sin leer"));
        assert!(report.hero_title.contains("1 sensor por revisar"));
        assert_eq!(report.alerts_route, "activity-unread");
        assert_eq!(report.first_posture_target, "edr");
    }

    #[test]
    fn marking_edr_alert_read_clears_unread_and_attention_immediately() {
        let mut edr = healthy_edr();
        let alert = sample_edr_alert("t-2");
        let key = read_state::key(&alert);
        edr.recent_alerts = vec![alert];

        let mut marks = HashSet::new();
        marks.insert(key);

        let report = compute_posture(None, Some(&edr), &[], &marks);
        assert_eq!(report.unread_alerts.len(), 0);
        assert_eq!(report.alerts_route, "activity-alerts");
        assert_eq!(report.posture_issues_count(), 0);
        assert!(!report.has_attention_items());
        assert_eq!(report.overall_severity, Severity::Ok);
        assert_eq!(report.hero_title, "Todo protegido");
    }

    #[test]
    fn read_notice_deduplicates_matching_live_edr_alert() {
        let mut edr = healthy_edr();
        edr.recent_alerts = vec![sample_edr_alert("t-3")];

        let read_notice = Notice {
            title: "Acceso a credenciales".into(),
            body: "cat abrió id_ed25519".into(),
            page: "edr".into(),
            critical: true,
            review: true,
            rules: vec!["TETRAGON:aegis-vault-edr".into()],
            details: "raw".into(),
            time: 1000,
            check_id: None,
            resolved_at: None,
            read: true,
            edr_ids: vec!["t-3".into()],
        };

        let report = compute_posture(None, Some(&edr), &[read_notice], &HashSet::new());
        assert!(report.unread_alerts.is_empty());
        assert_eq!(report.overall_severity, Severity::Ok);
    }

    #[test]
    fn a_notice_does_not_take_the_alert_of_another_process() {
        let event = |name: &str, exe: &str| {
            format!(
                "Archivos SSH · TETRAGON:aegis-vault-edr · PID 9\n{name} solicitó acceso.\n{exe}\n/home/u/.ssh/id"
            )
        };
        let mut notice = Notice {
            title: "Archivos SSH".into(),
            body: "find solicitó acceso.".into(),
            page: "edr".into(),
            critical: true,
            review: true,
            rules: vec!["TETRAGON:aegis-vault-edr".into()],
            details: event("find", "/usr/bin/find"),
            time: 1000,
            check_id: None,
            resolved_at: None,
            read: true,
            edr_ids: vec!["t-4".into()],
        };
        let mut alert = sample_edr_alert("t-5");
        alert.target_path = "/home/u/.ssh/id".into();
        assert!(!notice_matches_edr(&notice, &alert));
        // The same process again is the same matter.
        alert.process_name = "find".into();
        alert.exe_path = "/usr/bin/find".into();
        assert!(notice_matches_edr(&notice, &alert));
        // Both values are there, but in different events of the group.
        notice.details = [
            event("find", "/usr/bin/find").replace("/home/u/.ssh/id", "/home/u/.aws/key"),
            event("cat", "/usr/bin/cat"),
        ]
        .join("\n\n");
        assert!(!notice_matches_edr(&notice, &alert));
    }

    #[test]
    fn configured_sensor_stopped_and_verified_missing_rules_offer_distinct_actions() {
        let mut st = healthy_edr();
        st.tetragon_policy_installed = true;
        st.auditd_active = true;
        st.auditd_rules_verifiable = false;
        let actions = |st: &EdrStatus| {
            sensor_issues(st)
                .into_iter()
                .map(|i| i.action)
                .collect::<Vec<_>>()
        };
        assert_eq!(actions(&st), vec![SensorAction::Processes]);
        st.auditd_rules_verifiable = true;
        assert_eq!(
            actions(&st),
            vec![SensorAction::Processes, SensorAction::Audit]
        );
        st.watchd_active = false;
        assert_eq!(actions(&st)[0], SensorAction::StartMonitor);
    }

    #[test]
    fn optional_uninstalled_sensors_do_not_trigger_warnings() {
        let edr = healthy_edr();
        let report = compute_posture(None, Some(&edr), &[], &HashSet::new());
        assert!(report.sensor_issues.is_empty());
        assert_eq!(report.overall_severity, Severity::Ok);
    }
}
