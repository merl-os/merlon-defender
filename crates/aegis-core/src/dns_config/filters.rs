use serde::{Deserialize, Serialize};

pub const THREAT_INTEL_TIF_URL: &str =
    "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif-onlydomains.txt";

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
            FilterProvider::None => "Ninguno (sin lista curada)",
            FilterProvider::HaGeZi => "HaGeZi",
            FilterProvider::Oisd => "OISD",
            FilterProvider::OneHosts => "1Hosts (badmojr)",
            FilterProvider::StevenBlack => "StevenBlack",
            FilterProvider::AdGuard => "AdGuard DNS",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            FilterProvider::None => {
                "No usa listas curadas de anuncios; puedes combinarlo con antimalware o listas propias"
            }
            FilterProvider::HaGeZi => {
                "Listas modulares muy mantenidas contra anuncios, rastreadores y telemetría"
            }
            FilterProvider::Oisd => {
                "Enfoque de mínimos falsos positivos pensado para uso diario sin romper webs"
            }
            FilterProvider::OneHosts => {
                "Bloqueo por dominios desde equilibrado (Lite) hasta muy agresivo (Xtra)"
            }
            FilterProvider::StevenBlack => {
                "Lista clásica unificada en formato hosts contra adware y malware"
            }
            FilterProvider::AdGuard => {
                "Filtro DNS oficial de AdGuard contra anuncios, rastreadores y telemetría"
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
            CuratedBlocklist::HageziLight => "Ligero (Light)",
            CuratedBlocklist::HageziNormal => "Equilibrado (Normal)",
            CuratedBlocklist::HageziPro => "Estricto (PRO)",
            CuratedBlocklist::HageziProPlus => "Muy estricto (PRO++)",
            CuratedBlocklist::HageziUltimate => "Máximo (Ultimate)",
            CuratedBlocklist::OisdSmall => "Small (anuncios básicos)",
            CuratedBlocklist::OisdBig => "Big (protección completa)",
            CuratedBlocklist::OneHostsLite => "Lite (equilibrado)",
            CuratedBlocklist::OneHostsXtra => "Xtra (agresivo)",
            CuratedBlocklist::StevenBlackUnified => "Unificado (Adware + Malware)",
            CuratedBlocklist::AdGuardDnsFilter => "Filtro DNS oficial",
        }
    }

    pub fn full_label(self) -> &'static str {
        match self {
            CuratedBlocklist::HageziLight => "HaGeZi Ligero",
            CuratedBlocklist::HageziNormal => "HaGeZi Normal",
            CuratedBlocklist::HageziPro => "HaGeZi PRO",
            CuratedBlocklist::HageziProPlus => "HaGeZi PRO++",
            CuratedBlocklist::HageziUltimate => "HaGeZi Ultimate",
            CuratedBlocklist::OisdSmall => "OISD Small",
            CuratedBlocklist::OisdBig => "OISD Big",
            CuratedBlocklist::OneHostsLite => "1Hosts Lite",
            CuratedBlocklist::OneHostsXtra => "1Hosts Xtra",
            CuratedBlocklist::StevenBlackUnified => "StevenBlack Unificado",
            CuratedBlocklist::AdGuardDnsFilter => "AdGuard DNS",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            CuratedBlocklist::HageziLight => "Anuncios y rastreadores básicos sin afectar a webs",
            CuratedBlocklist::HageziNormal => {
                "Equilibrio recomendado para uso diario: anuncios, rastreadores y telemetría"
            }
            CuratedBlocklist::HageziPro => {
                "Privacidad fuerte contra anuncios, rastreadores y telemetría del sistema"
            }
            CuratedBlocklist::HageziProPlus => {
                "Bloqueo agresivo de privacidad con muy pocos falsos positivos"
            }
            CuratedBlocklist::HageziUltimate => {
                "Bloqueo extremo; puede requerir añadir dominios a la lista de permitidos"
            }
            CuratedBlocklist::OisdSmall => "Lista ligera centrada en anuncios principales",
            CuratedBlocklist::OisdBig => {
                "Anuncios, rastreadores, telemetría y phishing con mínimos falsos positivos"
            }
            CuratedBlocklist::OneHostsLite => {
                "Bloqueo equilibrado de anuncios y rastreadores listo para usar"
            }
            CuratedBlocklist::OneHostsXtra => {
                "Bloqueo muy estricto; puede requerir excepciones manuales"
            }
            CuratedBlocklist::StevenBlackUnified => {
                "Lista hosts clásica consolidada contra adware y malware"
            }
            CuratedBlocklist::AdGuardDnsFilter => {
                "Lista oficial simplificada de AdGuard contra anuncios y rastreadores"
            }
        }
    }

    pub fn url(self) -> &'static str {
        match self {
            CuratedBlocklist::HageziLight => {
                "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/light-onlydomains.txt"
            }
            CuratedBlocklist::HageziNormal => {
                "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/multi-onlydomains.txt"
            }
            CuratedBlocklist::HageziPro => {
                "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro-onlydomains.txt"
            }
            CuratedBlocklist::HageziProPlus => {
                "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro.plus-onlydomains.txt"
            }
            CuratedBlocklist::HageziUltimate => {
                "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/ultimate-onlydomains.txt"
            }
            CuratedBlocklist::OisdSmall => "https://small.oisd.nl/domainswild2",
            CuratedBlocklist::OisdBig => "https://big.oisd.nl/domainswild2",
            CuratedBlocklist::OneHostsLite => {
                "https://raw.githubusercontent.com/badmojr/1Hosts/master/Lite/domains.txt"
            }
            CuratedBlocklist::OneHostsXtra => {
                "https://raw.githubusercontent.com/badmojr/1Hosts/master/Xtra/domains.txt"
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
        let trimmed = url.trim();
        Self::ALL.iter().copied().find(|item| item.url() == trimmed)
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
            return "Desactivado".to_string();
        }
        let mut parts = Vec::new();
        if let Some(list) = self.curated {
            parts.push(list.full_label().to_string());
        }
        if self.threat_intel {
            parts.push("Antimalware (TIF)".to_string());
        }
        if !self.custom_lists.is_empty() {
            let n = self.custom_lists.len();
            parts.push(if n == 1 {
                "1 lista personalizada".to_string()
            } else {
                format!("{n} listas personalizadas")
            });
        }
        if !self.manual_denylist.is_empty() {
            let n = self.manual_denylist.len();
            parts.push(if n == 1 {
                "1 bloqueo manual".to_string()
            } else {
                format!("{n} bloqueos manuales")
            });
        }
        if parts.is_empty() {
            "Activado sin fuentes".to_string()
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
