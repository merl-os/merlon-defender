use super::model::{LogEntry, LogSeverity, LogSource};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FilterKind {
    Relevant,
    All,
    Alerts,
    Changes,
    Dns,
    Firewall,
    Vaults,
    Edr,
}

impl FilterKind {
    pub const ALL_CHIPS: &'static [(Self, &'static str)] = &[
        (Self::Relevant, "Relevantes"),
        (Self::All, "Todo"),
        (Self::Alerts, "Alertas"),
        (Self::Changes, "Cambios"),
        (Self::Dns, "DNS"),
        (Self::Firewall, "Cortafuegos"),
        (Self::Vaults, "Bóvedas"),
        (Self::Edr, "EDR"),
    ];

    pub fn includes_live_stream(self) -> bool {
        matches!(self, Self::All | Self::Dns | Self::Firewall | Self::Vaults)
    }

    pub fn matches(self, entry: &LogEntry) -> bool {
        match self {
            Self::Relevant => !entry.is_live_stream,
            Self::All => true,
            Self::Alerts => {
                matches!(entry.severity, LogSeverity::Critical | LogSeverity::Warn)
                    && (!entry.is_live_stream || entry.source == LogSource::Edr)
            }
            Self::Changes => entry.source == LogSource::Change,
            Self::Dns => entry.source == LogSource::Dns,
            Self::Firewall => entry.source == LogSource::Firewall,
            Self::Vaults => entry.source == LogSource::Vault,
            Self::Edr => entry.source == LogSource::Edr,
        }
    }
}

pub struct FilterResult<'a> {
    pub items: Vec<&'a LogEntry>,
    pub hidden_technical: usize,
}

pub fn filter_entries<'a>(
    entries: &'a [LogEntry],
    kind: FilterKind,
    severity: Option<LogSeverity>,
    query: &str,
    show_technical: bool,
) -> FilterResult<'a> {
    let q = query.trim().to_lowercase();
    let mut hidden_technical = 0usize;
    let mut items = Vec::new();

    for entry in entries {
        if !kind.matches(entry) {
            continue;
        }
        if entry.technical && !show_technical {
            hidden_technical += 1;
            continue;
        }
        if let Some(sev) = severity
            && entry.severity != sev
        {
            continue;
        }
        if !q.is_empty() {
            let hay = format!(
                "{} {} {} {} {}",
                entry.title.to_lowercase(),
                entry.summary.to_lowercase(),
                entry.raw_details.to_lowercase(),
                entry.code.as_deref().unwrap_or("").to_lowercase(),
                entry.source.label().to_lowercase(),
            );
            if !q.split_whitespace().all(|w| hay.contains(w)) {
                continue;
            }
        }
        items.push(entry);
    }

    FilterResult {
        items,
        hidden_technical,
    }
}
