//! Which alerts were already announced.
use aegis_core::edr::EdrAlert;
use std::collections::BTreeSet;

/// Alerts that one notice covers.
pub(super) const LIVE_WINDOW: usize = 10;
/// Kernel events remembered after they leave the collected list.
const MAX_REMEMBERED: usize = 500;
const KERNEL_EVENT: &str = "edr-tetra-";

/// Time at the end of a kernel event ID.
fn event_time(id: &str) -> &str {
    id.rfind('T')
        .and_then(|t| id.get(t.checked_sub(10)?..))
        .unwrap_or_default()
}

/// Returns the alerts that were not seen yet and marks all of them as seen.
///
/// A kernel event happens once, but it can leave the collected list while other alerts are active
/// and come back when they end. So these are remembered on their own.
pub(super) fn take_new(
    alerts: &[EdrAlert],
    seen: &mut BTreeSet<String>,
    complete: bool,
) -> Vec<EdrAlert> {
    if complete {
        let current: BTreeSet<&str> = alerts.iter().map(|a| a.id.as_str()).collect();
        seen.retain(|id| id.starts_with(KERNEL_EVENT) || current.contains(id.as_str()));
    }
    let new = alerts
        .iter()
        .filter(|a| seen.insert(a.id.clone()))
        .cloned()
        .collect();
    let mut events: Vec<String> = seen
        .iter()
        .filter(|id| id.starts_with(KERNEL_EVENT))
        .cloned()
        .collect();
    if events.len() > MAX_REMEMBERED {
        events.sort_by(|a, b| event_time(b).cmp(event_time(a)));
        for id in &events[MAX_REMEMBERED..] {
            seen.remove(id);
        }
    }
    new
}

/// Keeps the normal live window and every block, even amid a burst of opens. Blocks go first.
pub(super) fn prioritize(alerts: &mut Vec<EdrAlert>) {
    let mut index = 0;
    alerts.retain(|a| {
        index += 1;
        index <= LIVE_WINDOW || a.tetragon_killed()
    });
    alerts.sort_by_key(|a| {
        (
            !a.tetragon_killed(),
            a.severity != aegis_core::model::Severity::Critical,
        )
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_core::edr::EdrSource;
    use aegis_core::model::Severity;

    fn event(second: usize) -> EdrAlert {
        let mut alert = heuristic(&format!(
            "edr-tetra-p-1-/T/f-2026-12-23T19:58:{second:02}.5Z"
        ));
        alert.source = EdrSource::TetragonEbpf;
        alert.detail = "action=KPROBE_ACTION_POST ".into();
        alert
    }

    fn heuristic(id: &str) -> EdrAlert {
        EdrAlert {
            id: id.into(),
            timestamp: "19:58:08".into(),
            severity: Severity::Critical,
            source: EdrSource::LiveHeuristic,
            rule_id: "R".into(),
            pid: Some(1),
            process_name: "p".into(),
            exe_path: "/p".into(),
            target_path: "/T/f".into(),
            summary: String::new(),
            detail: String::new(),
            recommended_action: String::new(),
        }
    }

    fn ids(alerts: &[EdrAlert]) -> Vec<&str> {
        alerts.iter().map(|a| a.id.as_str()).collect()
    }

    #[test]
    fn an_event_that_returns_to_the_list_is_not_new() {
        let mut seen = BTreeSet::new();
        let all: Vec<_> = (0..10).map(event).collect();
        assert_eq!(take_new(&all, &mut seen, true).len(), 10);
        // Another alert pushes the last one out, ends, and the event comes back.
        let mut pushed = vec![heuristic("edr-dnsexfil-x.test")];
        pushed.extend_from_slice(&all[..9]);
        assert_eq!(
            ids(&take_new(&pushed, &mut seen, true)),
            ["edr-dnsexfil-x.test"]
        );
        assert!(take_new(&all, &mut seen, true).is_empty());
        // The state that ended is new if it happens again.
        assert_eq!(take_new(&pushed, &mut seen, true).len(), 1);
    }

    #[test]
    fn a_failed_read_does_not_forget_alerts() {
        let mut seen = BTreeSet::new();
        let alerts = [heuristic("edr-a")];
        take_new(&alerts, &mut seen, true);
        assert!(take_new(&[], &mut seen, false).is_empty());
        assert!(take_new(&alerts, &mut seen, true).is_empty());
    }

    #[test]
    fn standing_alerts_do_not_hide_a_new_event() {
        let mut seen = BTreeSet::new();
        let mut alerts: Vec<_> = (0..12).map(|n| heuristic(&format!("edr-{n}"))).collect();
        take_new(&alerts, &mut seen, true);
        alerts.push(event(1));
        let mut new = take_new(&alerts, &mut seen, true);
        prioritize(&mut new);
        assert_eq!(new.len(), 1);
    }

    #[test]
    fn blocks_are_kept_beyond_the_window_and_go_first() {
        let mut alerts: Vec<_> = (0..20).map(event).collect();
        alerts[19].detail = "action=KPROBE_ACTION_SIGKILL ".into();
        prioritize(&mut alerts);
        assert_eq!(alerts.len(), LIVE_WINDOW + 1);
        assert!(alerts[0].tetragon_killed());
    }

    #[test]
    fn remembered_events_have_a_limit_and_the_oldest_go_first() {
        let old = "edr-tetra-z-1-/f-2026-12-01T00:00:00Z";
        let mut seen = BTreeSet::from([old.to_string()]);
        seen.extend(
            (0..MAX_REMEMBERED).map(|n| format!("edr-tetra-a-{n}-/f-2026-12-23T19:58:08Z")),
        );
        take_new(&[], &mut seen, true);
        assert_eq!(seen.len(), MAX_REMEMBERED);
        assert!(!seen.contains(old));
        assert_eq!(event_time(old), "2026-12-01T00:00:00Z");
        assert_eq!(event_time("sin fecha"), "");
    }
}
