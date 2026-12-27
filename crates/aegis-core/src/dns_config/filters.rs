use crate::{l10n::tr, trn};
use serde::{Deserialize, Serialize};

pub const THREAT_INTEL_TIF_URL: &str =
    "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.txt";

/// The one that is used instead of a list without wildcards. Blocky only blocks the exact names of
/// those, and the ads come from their subdomains. Earlier versions wrote them.
pub(super) fn with_wildcards(url: &str) -> String {
    let url = url.trim();
    if url.starts_with("https://raw.githubusercontent.com/hagezi/dns-blocklists/") {
        url.replace("-onlydomains.txt", ".txt")
    } else if url.ends_with(".oisd.nl/domainswild2") {
        url.trim_end_matches('2').into()
    } else if url.starts_with("https://raw.githubusercontent.com/badmojr/1Hosts/") {
        url.replace("/domains.txt", "/wildcards.txt")
    } else {
        url.into()
    }
}

/// Curated DNS blocklist provider family (HaGeZi is optional, not mandatory).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FilterProvider {
    None,
    HaGeZi,
    Oisd,
    OneHosts,
    StevenBlack,
    AdGuard,
}

impl FilterProvider {
    pub const ALL: &'static [FilterProvider] = &[
        FilterProvider::None,
        FilterProvider::HaGeZi,
        FilterProvider::Oisd,
        FilterProvider::OneHosts,
        FilterProvider::StevenBlack,
        FilterProvider::AdGuard,
    ];

    pub fn id(self) -> &'static str {
        match self {
            FilterProvider::None => "none",
            FilterProvider::HaGeZi => "hagezi",
            FilterProvider::Oisd => "oisd",
            FilterProvider::OneHosts => "1hosts",
            FilterProvider::StevenBlack => "stevenblack",
            FilterProvider::AdGuard => "adguard",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            FilterProvider::None => tr("None (no curated list)"),
            FilterProvider::HaGeZi => "HaGeZi",
            FilterProvider::Oisd => "OISD",
            FilterProvider::OneHosts => "1Hosts (badmojr)",
            FilterProvider::StevenBlack => "StevenBlack",
            FilterProvider::AdGuard => "AdGuard DNS",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            FilterProvider::None => tr(
                "Uses no curated ad lists; you can combine it with malware protection or lists of your own",
            ),
            FilterProvider::HaGeZi => {
                tr("Well-maintained modular lists against ads, trackers and telemetry")
            }
            FilterProvider::Oisd => {
                tr("Aims for minimal false positives, for daily use without breaking websites")
            }
            FilterProvider::OneHosts => {
                tr("Blocks by domain, from balanced (Lite) to very aggressive (Xtra)")
            }
            FilterProvider::StevenBlack => {
                tr("Classic unified list in hosts format against adware and malware")
            }
            FilterProvider::AdGuard => {
                tr("Official DNS filter of AdGuard against ads, trackers and telemetry")
            }
        }
    }

    pub fn lists(self) -> &'static [CuratedBlocklist] {
        match self {
            FilterProvider::None => &[],
            FilterProvider::HaGeZi => &[
                CuratedBlocklist::HageziLight,
                CuratedBlocklist::HageziNormal,
                CuratedBlocklist::HageziPro,
                CuratedBlocklist::HageziProPlus,
                CuratedBlocklist::HageziUltimate,
            ],
            FilterProvider::Oisd => &[CuratedBlocklist::OisdSmall, CuratedBlocklist::OisdBig],
            FilterProvider::OneHosts => &[
                CuratedBlocklist::OneHostsLite,
                CuratedBlocklist::OneHostsXtra,
            ],
            FilterProvider::StevenBlack => &[CuratedBlocklist::StevenBlackUnified],
            FilterProvider::AdGuard => &[CuratedBlocklist::AdGuardDnsFilter],
        }
    }

    pub fn default_list(self) -> Option<CuratedBlocklist> {
        match self {
            FilterProvider::None => None,
            FilterProvider::HaGeZi => Some(CuratedBlocklist::HageziNormal),
            FilterProvider::Oisd => Some(CuratedBlocklist::OisdBig),
            FilterProvider::OneHosts => Some(CuratedBlocklist::OneHostsLite),
            FilterProvider::StevenBlack => Some(CuratedBlocklist::StevenBlackUnified),
            FilterProvider::AdGuard => Some(CuratedBlocklist::AdGuardDnsFilter),
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_lowercase().as_str() {
            "none" | "off" | "ninguno" => Some(FilterProvider::None),
            "hagezi" => Some(FilterProvider::HaGeZi),
            "oisd" => Some(FilterProvider::Oisd),
            "1hosts" | "onehosts" | "badmojr" => Some(FilterProvider::OneHosts),
            "stevenblack" | "steven-black" => Some(FilterProvider::StevenBlack),
            "adguard" | "adguard-dns" => Some(FilterProvider::AdGuard),
            _ => None,
        }
    }
}

/// Specific curated blocklist profile across supported filtering providers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CuratedBlocklist {
    HageziLight,
    HageziNormal,
    HageziPro,
    HageziProPlus,
    HageziUltimate,
    OisdSmall,
    OisdBig,
    OneHostsLite,
    OneHostsXtra,
    StevenBlackUnified,
    AdGuardDnsFilter,
}

impl CuratedBlocklist {
    pub const ALL: &'static [CuratedBlocklist] = &[
        CuratedBlocklist::HageziLight,
        CuratedBlocklist::HageziNormal,
        CuratedBlocklist::HageziPro,
        CuratedBlocklist::HageziProPlus,
        CuratedBlocklist::HageziUltimate,
        CuratedBlocklist::OisdSmall,
        CuratedBlocklist::OisdBig,
        CuratedBlocklist::OneHostsLite,
        CuratedBlocklist::OneHostsXtra,
        CuratedBlocklist::StevenBlackUnified,
        CuratedBlocklist::AdGuardDnsFilter,
    ];

    pub fn id(self) -> &'static str {
        match self {
            CuratedBlocklist::HageziLight => "hagezi-light",
            CuratedBlocklist::HageziNormal => "hagezi-normal",
            CuratedBlocklist::HageziPro => "hagezi-pro",
            CuratedBlocklist::HageziProPlus => "hagezi-pro-plus",
            CuratedBlocklist::HageziUltimate => "hagezi-ultimate",
            CuratedBlocklist::OisdSmall => "oisd-small",
            CuratedBlocklist::OisdBig => "oisd-big",
            CuratedBlocklist::OneHostsLite => "1hosts-lite",
            CuratedBlocklist::OneHostsXtra => "1hosts-xtra",
            CuratedBlocklist::StevenBlackUnified => "stevenblack-unified",
            CuratedBlocklist::AdGuardDnsFilter => "adguard-dns",
        }
    }

    pub fn provider(self) -> FilterProvider {
        match self {
            CuratedBlocklist::HageziLight
            | CuratedBlocklist::HageziNormal
            | CuratedBlocklist::HageziPro
            | CuratedBlocklist::HageziProPlus
            | CuratedBlocklist::HageziUltimate => FilterProvider::HaGeZi,
            CuratedBlocklist::OisdSmall | CuratedBlocklist::OisdBig => FilterProvider::Oisd,
            CuratedBlocklist::OneHostsLite | CuratedBlocklist::OneHostsXtra => {
                FilterProvider::OneHosts
            }
            CuratedBlocklist::StevenBlackUnified => FilterProvider::StevenBlack,
            CuratedBlocklist::AdGuardDnsFilter => FilterProvider::AdGuard,
        }
    }

    pub fn level_label(self) -> &'static str {
        match self {
            CuratedBlocklist::HageziLight => tr("Light"),
            CuratedBlocklist::HageziNormal => tr("Balanced (Normal)"),
            CuratedBlocklist::HageziPro => tr("Strict (PRO)"),
            CuratedBlocklist::HageziProPlus => tr("Very strict (PRO++)"),
            CuratedBlocklist::HageziUltimate => tr("Maximum (Ultimate)"),
            CuratedBlocklist::OisdSmall => tr("Small (basic ads)"),
            CuratedBlocklist::OisdBig => tr("Big (full protection)"),
            CuratedBlocklist::OneHostsLite => tr("Lite (balanced)"),
            CuratedBlocklist::OneHostsXtra => tr("Xtra (aggressive)"),
            CuratedBlocklist::StevenBlackUnified => tr("Unified (Adware + Malware)"),
            CuratedBlocklist::AdGuardDnsFilter => tr("Official DNS filter"),
        }
    }

    pub fn full_label(self) -> &'static str {
        match self {
            CuratedBlocklist::HageziLight => tr("HaGeZi Light"),
            CuratedBlocklist::HageziNormal => "HaGeZi Normal",
            CuratedBlocklist::HageziPro => "HaGeZi PRO",
            CuratedBlocklist::HageziProPlus => "HaGeZi PRO++",
            CuratedBlocklist::HageziUltimate => "HaGeZi Ultimate",
            CuratedBlocklist::OisdSmall => "OISD Small",
            CuratedBlocklist::OisdBig => "OISD Big",
            CuratedBlocklist::OneHostsLite => "1Hosts Lite",
            CuratedBlocklist::OneHostsXtra => "1Hosts Xtra",
            CuratedBlocklist::StevenBlackUnified => tr("StevenBlack Unified"),
            CuratedBlocklist::AdGuardDnsFilter => "AdGuard DNS",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            CuratedBlocklist::HageziLight => {
                tr("Basic ads and trackers without affecting websites")
            }
            CuratedBlocklist::HageziNormal => {
                tr("Recommended balance for daily use: ads, trackers and telemetry")
            }
            CuratedBlocklist::HageziPro => {
                tr("Strong privacy against ads, trackers and system telemetry")
            }
            CuratedBlocklist::HageziProPlus => {
                tr("Aggressive privacy blocking with very few false positives")
            }
            CuratedBlocklist::HageziUltimate => {
                tr("Extreme blocking; you may have to add domains to the allowlist")
            }
            CuratedBlocklist::OisdSmall => tr("Light list focused on the main ads"),
            CuratedBlocklist::OisdBig => {
                tr("Ads, trackers, telemetry and phishing with minimal false positives")
            }
            CuratedBlocklist::OneHostsLite => {
                tr("Balanced blocking of ads and trackers, ready to use")
            }
            CuratedBlocklist::OneHostsXtra => {
                tr("Very strict blocking; it may need manual exceptions")
            }
            CuratedBlocklist::StevenBlackUnified => {
                tr("Classic consolidated hosts list against adware and malware")
            }
            CuratedBlocklist::AdGuardDnsFilter => {
                tr("Simplified official AdGuard list against ads and trackers")
            }
        }
    }

    pub fn url(self) -> &'static str {
        match self {
            CuratedBlocklist::HageziLight => {
                "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/light.txt"
            }
            CuratedBlocklist::HageziNormal => {
                "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/multi.txt"
            }
            CuratedBlocklist::HageziPro => {
                "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro.txt"
            }
            CuratedBlocklist::HageziProPlus => {
                "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro.plus.txt"
            }
            CuratedBlocklist::HageziUltimate => {
                "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/ultimate.txt"
            }
            CuratedBlocklist::OisdSmall => "https://small.oisd.nl/domainswild",
            CuratedBlocklist::OisdBig => "https://big.oisd.nl/domainswild",
            CuratedBlocklist::OneHostsLite => {
                "https://raw.githubusercontent.com/badmojr/1Hosts/master/Lite/wildcards.txt"
            }
            CuratedBlocklist::OneHostsXtra => {
                "https://raw.githubusercontent.com/badmojr/1Hosts/master/Xtra/wildcards.txt"
            }
            CuratedBlocklist::StevenBlackUnified => {
                "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"
            }
            CuratedBlocklist::AdGuardDnsFilter => {
                "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt"
            }
        }
    }

    pub fn from_url(url: &str) -> Option<Self> {
        let url = with_wildcards(url);
        Self::ALL.iter().copied().find(|item| item.url() == url)
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_lowercase().as_str() {
            "hagezi-light" | "light" => Some(CuratedBlocklist::HageziLight),
            "hagezi-normal" | "normal" | "balanced" | "multi" => {
                Some(CuratedBlocklist::HageziNormal)
            }
            "hagezi-pro" | "pro" => Some(CuratedBlocklist::HageziPro),
            "hagezi-pro-plus" | "pro-plus" | "pro++" | "proplus" | "strict" => {
                Some(CuratedBlocklist::HageziProPlus)
            }
            "hagezi-ultimate" | "ultimate" | "max" | "maximum" => {
                Some(CuratedBlocklist::HageziUltimate)
            }
            "oisd-small" | "small" => Some(CuratedBlocklist::OisdSmall),
            "oisd-big" | "oisd" | "big" => Some(CuratedBlocklist::OisdBig),
            "1hosts-lite" | "onehosts-lite" | "1hosts" => Some(CuratedBlocklist::OneHostsLite),
            "1hosts-xtra" | "onehosts-xtra" | "xtra" => Some(CuratedBlocklist::OneHostsXtra),
            "stevenblack" | "stevenblack-unified" => Some(CuratedBlocklist::StevenBlackUnified),
            "adguard" | "adguard-dns" | "adguard-filter" => {
                Some(CuratedBlocklist::AdGuardDnsFilter)
            }
            _ => None,
        }
    }
}

/// Independent DNS filtering & domain-exception settings (optional on top of Blocky).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsFilteringSettings {
    pub enabled: bool,
    pub curated: Option<CuratedBlocklist>,
    pub threat_intel: bool,
    pub custom_lists: Vec<String>,
    pub allowlist: Vec<String>,
    pub manual_denylist: Vec<String>,
}

impl Default for DnsFilteringSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            curated: Some(CuratedBlocklist::HageziProPlus),
            threat_intel: true,
            custom_lists: Vec::new(),
            allowlist: Vec::new(),
            manual_denylist: Vec::new(),
        }
    }
}

impl DnsFilteringSettings {
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            curated: None,
            threat_intel: false,
            custom_lists: Vec::new(),
            allowlist: Vec::new(),
            manual_denylist: Vec::new(),
        }
    }

    pub fn has_active_sources(&self) -> bool {
        self.enabled
            && (self.curated.is_some()
                || self.threat_intel
                || !self.custom_lists.is_empty()
                || !self.manual_denylist.is_empty())
    }

    pub fn provider(&self) -> FilterProvider {
        self.curated
            .map(CuratedBlocklist::provider)
            .unwrap_or(FilterProvider::None)
    }

    pub fn summary_label(&self) -> String {
        if !self.enabled {
            return tr("Off").to_string();
        }
        let mut parts = Vec::new();
        if let Some(list) = self.curated {
            parts.push(list.full_label().to_string());
        }
        if self.threat_intel {
            parts.push(tr("Anti-malware (TIF)").to_string());
        }
        if !self.custom_lists.is_empty() {
            parts.push(trn!(
                self.custom_lists.len(),
                "1 custom list",
                "{n} custom lists"
            ));
        }
        if !self.manual_denylist.is_empty() {
            parts.push(trn!(
                self.manual_denylist.len(),
                "1 manual block",
                "{n} manual blocks"
            ));
        }
        if parts.is_empty() {
            tr("On without sources").to_string()
        } else {
            parts.join(" + ")
        }
    }

    /// Applies a legacy `--filter` preset (`off`, `security`, `light`, `normal`, `pro`, `pro-plus`,
    /// `ultimate`) or a direct curated list ID (`oisd-big`, `1hosts-lite`, `stevenblack`, `adguard`).
    pub fn apply_legacy_preset(&mut self, value: &str) -> bool {
        match value.trim().to_lowercase().as_str() {
            "off" | "none" => {
                self.enabled = false;
                true
            }
            "security" | "security-only" | "tif" => {
                self.enabled = true;
                self.curated = None;
                self.threat_intel = true;
                true
            }
            other => {
                let Some(list) = CuratedBlocklist::parse(other) else {
                    return false;
                };
                self.enabled = true;
                self.curated = Some(list);
                if list.provider() == FilterProvider::HaGeZi {
                    self.threat_intel = true;
                }
                true
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_lists_without_wildcards_of_earlier_versions_are_recognised() {
        let hagezi = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard";
        for (url, list) in [
            (
                format!("{hagezi}/pro.plus-onlydomains.txt"),
                CuratedBlocklist::HageziProPlus,
            ),
            (
                "https://big.oisd.nl/domainswild2".into(),
                CuratedBlocklist::OisdBig,
            ),
            (
                "https://raw.githubusercontent.com/badmojr/1Hosts/master/Lite/domains.txt".into(),
                CuratedBlocklist::OneHostsLite,
            ),
        ] {
            assert_eq!(CuratedBlocklist::from_url(&url), Some(list), "{url}");
            assert_ne!(list.url(), url);
        }
        for list in CuratedBlocklist::ALL {
            assert_eq!(CuratedBlocklist::from_url(list.url()), Some(*list));
        }
        let threats = format!("{hagezi}/tif-onlydomains.txt");
        assert_eq!(with_wildcards(&threats), THREAT_INTEL_TIF_URL);
    }
}
