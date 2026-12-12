use serde::{Deserialize, Serialize};

/// Blocky HaGeZi blocklist strictness level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FilterLevel {
    Off,
    SecurityOnly,
    Light,
    Normal,
    Pro,
    ProPlus,
    Ultimate,
}

impl FilterLevel {
    pub const ALL: &'static [FilterLevel] = &[
        FilterLevel::Off,
        FilterLevel::SecurityOnly,
        FilterLevel::Light,
        FilterLevel::Normal,
        FilterLevel::Pro,
        FilterLevel::ProPlus,
        FilterLevel::Ultimate,
    ];

    pub fn id(self) -> &'static str {
        match self {
            FilterLevel::Off => "off",
            FilterLevel::SecurityOnly => "security",
            FilterLevel::Light => "light",
            FilterLevel::Normal => "normal",
            FilterLevel::Pro => "pro",
            FilterLevel::ProPlus => "pro-plus",
            FilterLevel::Ultimate => "ultimate",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            FilterLevel::Off => "Off (No Blocklists)",
            FilterLevel::SecurityOnly => "Security Only (TIF)",
            FilterLevel::Light => "Light + TIF",
            FilterLevel::Normal => "Balanced (Normal + TIF)",
            FilterLevel::Pro => "Strict (PRO + TIF)",
            FilterLevel::ProPlus => "Very Strict (PRO++ + TIF)",
            FilterLevel::Ultimate => "Maximum (Ultimate + TIF)",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            FilterLevel::Off => "Encrypted DNS + caching only, zero domain blocking",
            FilterLevel::SecurityOnly => {
                "Blocks malware, phishing, C2 & scams only (zero web breakage)"
            }
            FilterLevel::Light => "Basic ads & trackers + malware protection",
            FilterLevel::Normal => "Recommended daily balance: ads, trackers, telemetry + malware",
            FilterLevel::Pro => "Strong privacy blocking of ads, trackers & OS telemetry",
            FilterLevel::ProPlus => {
                "Aggressive privacy (HaGeZi PRO++ + TIF) — minimal false positives"
            }
            FilterLevel::Ultimate => {
                "Extreme blocking (HaGeZi Ultimate + TIF) — may need allowlist entries"
            }
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_lowercase().as_str() {
            "off" | "none" => Some(FilterLevel::Off),
            "security" | "security-only" | "tif" => Some(FilterLevel::SecurityOnly),
            "light" => Some(FilterLevel::Light),
            "normal" | "balanced" => Some(FilterLevel::Normal),
            "pro" => Some(FilterLevel::Pro),
            "pro-plus" | "pro++" | "proplus" | "strict" => Some(FilterLevel::ProPlus),
            "ultimate" | "max" | "maximum" => Some(FilterLevel::Ultimate),
            _ => None,
        }
    }

    /// Returns `(main_list_url_opt, include_tif_security)`.
    pub fn hagezi_lists(self) -> (Option<&'static str>, bool) {
        match self {
            FilterLevel::Off => (None, false),
            FilterLevel::SecurityOnly => (None, true),
            FilterLevel::Light => (Some(concat_light!()), true),
            FilterLevel::Normal => (Some(concat_normal!()), true),
            FilterLevel::Pro => (Some(concat_pro!()), true),
            FilterLevel::ProPlus => (Some(concat_pro_plus!()), true),
            FilterLevel::Ultimate => (Some(concat_ultimate!()), true),
        }
    }

    pub fn tif_url() -> &'static str {
        "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif-onlydomains.txt"
    }
}

macro_rules! concat_light {
    () => {
        "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/light-onlydomains.txt"
    };
}
macro_rules! concat_normal {
    () => {
        "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/multi-onlydomains.txt"
    };
}
macro_rules! concat_pro {
    () => {
        "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro-onlydomains.txt"
    };
}
macro_rules! concat_pro_plus {
    () => {
        "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro.plus-onlydomains.txt"
    };
}
macro_rules! concat_ultimate {
    () => {
        "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/ultimate-onlydomains.txt"
    };
}
use {concat_light, concat_normal, concat_pro, concat_pro_plus, concat_ultimate};
