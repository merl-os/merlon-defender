use crate::config::AegisConfig;
use crate::env::{RealEnv, SystemEnv};
use crate::model::ActionOutcome;
use serde::{Deserialize, Serialize};
use std::path::Path;

/// High-level DNS operating mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DnsMode {
    /// Local Blocky DNS container (127.0.0.1:5354) with encrypted upstreams + HaGeZi filtering + cache.
    Blocky,
    /// Blocky disabled: `systemd-resolved` sends DNS-over-TLS (port 853) directly to the selected provider.
    DirectDot,
    /// Blocky disabled: standard router/ISP DHCP DNS (for captive portals or troubleshooting).
    SystemDhcp,
}

impl DnsMode {
    pub const ALL: &'static [DnsMode] = &[DnsMode::Blocky, DnsMode::DirectDot, DnsMode::SystemDhcp];

    pub fn id(self) -> &'static str {
        match self {
            DnsMode::Blocky => "blocky",
            DnsMode::DirectDot => "direct-dot",
            DnsMode::SystemDhcp => "dhcp",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            DnsMode::Blocky => "Blocky Local Proxy",
            DnsMode::DirectDot => "Direct DoT (No Blocky)",
            DnsMode::SystemDhcp => "System DHCP (ISP)",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            DnsMode::Blocky => {
                "Encrypted DNS + HaGeZi ad/tracker/malware filtering + local caching"
            }
            DnsMode::DirectDot => {
                "Disables Blocky cleanly and routes encrypted DoT via systemd-resolved (never breaks internet)"
            }
            DnsMode::SystemDhcp => {
                "Disables Blocky and uses router/ISP DNS automatically (useful for captive portals)"
            }
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_lowercase().as_str() {
            "blocky" | "on" | "enabled" => Some(DnsMode::Blocky),
            "direct-dot" | "dot" | "direct" | "resolved" => Some(DnsMode::DirectDot),
            "dhcp" | "system" | "system-dhcp" | "isp" => Some(DnsMode::SystemDhcp),
            _ => None,
        }
    }
}

/// Encrypted transport protocol used by Blocky for upstream queries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DnsProtocol {
    /// Both DNS-over-HTTPS (443) and DNS-over-TLS (853) with `parallel_best`.
    DohAndDot,
    /// DNS-over-HTTPS (443) only — works even when networks block port 853.
    DohOnly,
    /// DNS-over-TLS (853) only.
    DotOnly,
}

impl DnsProtocol {
    pub const ALL: &'static [DnsProtocol] = &[
        DnsProtocol::DohAndDot,
        DnsProtocol::DohOnly,
        DnsProtocol::DotOnly,
    ];

    pub fn id(self) -> &'static str {
        match self {
            DnsProtocol::DohAndDot => "doh-dot",
            DnsProtocol::DohOnly => "doh",
            DnsProtocol::DotOnly => "dot",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            DnsProtocol::DohAndDot => "DoH + DoT (Parallel Best)",
            DnsProtocol::DohOnly => "DoH Only (HTTPS 443)",
            DnsProtocol::DotOnly => "DoT Only (TLS 853)",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_lowercase().as_str() {
            "doh-dot" | "doh+dot" | "both" | "auto" => Some(DnsProtocol::DohAndDot),
            "doh" | "https" | "doh-only" => Some(DnsProtocol::DohOnly),
            "dot" | "tls" | "dot-only" => Some(DnsProtocol::DotOnly),
            _ => None,
        }
    }
}

/// Curated encrypted DNS upstream providers (all verified active, zero defunct endpoints).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DnsProvider {
    Quad9AndDns4Eu,
    Quad9,
    Dns4EuProtective,
    CloudflareSecurity,
    Cloudflare,
    DigitaleGesellschaft,
    AdGuardDns,
}

#[derive(Debug, Clone, Copy)]
pub struct ProviderEndpoint {
    pub hostname: &'static str,
    pub doh_url: &'static str,
    pub dot_host: &'static str,
    pub ips: &'static [&'static str],
}

impl DnsProvider {
    pub const ALL: &'static [DnsProvider] = &[
        DnsProvider::Quad9AndDns4Eu,
        DnsProvider::Quad9,
        DnsProvider::Dns4EuProtective,
        DnsProvider::CloudflareSecurity,
        DnsProvider::Cloudflare,
        DnsProvider::DigitaleGesellschaft,
        DnsProvider::AdGuardDns,
    ];

    pub fn id(self) -> &'static str {
        match self {
            DnsProvider::Quad9AndDns4Eu => "quad9-dns4eu",
            DnsProvider::Quad9 => "quad9",
            DnsProvider::Dns4EuProtective => "dns4eu",
            DnsProvider::CloudflareSecurity => "cloudflare-security",
            DnsProvider::Cloudflare => "cloudflare",
            DnsProvider::DigitaleGesellschaft => "digitale-gesellschaft",
            DnsProvider::AdGuardDns => "adguard",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            DnsProvider::Quad9AndDns4Eu => "Quad9 + DNS4EU (Recommended)",
            DnsProvider::Quad9 => "Quad9 Protective",
            DnsProvider::Dns4EuProtective => "DNS4EU Protective",
            DnsProvider::CloudflareSecurity => "Cloudflare Security (1.1.1.2)",
            DnsProvider::Cloudflare => "Cloudflare Standard (1.1.1.1)",
            DnsProvider::DigitaleGesellschaft => "Digitale Gesellschaft (CH)",
            DnsProvider::AdGuardDns => "AdGuard DNS",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            DnsProvider::Quad9AndDns4Eu => {
                "Switzerland + EU/GDPR redundancy · No logs · DNSSEC + malware/phishing"
            }
            DnsProvider::Quad9 => {
                "Swiss non-profit · Zero logs · DNSSEC + threat intelligence blocking"
            }
            DnsProvider::Dns4EuProtective => {
                "European Union GDPR-compliant resolver · Malware & phishing filter"
            }
            DnsProvider::CloudflareSecurity => {
                "Ultra-low latency global anycast · Blocks malware & phishing"
            }
            DnsProvider::Cloudflare => {
                "Ultra-low latency global anycast · Unfiltered (relies on Blocky lists)"
            }
            DnsProvider::DigitaleGesellschaft => {
                "Swiss privacy NGO · Zero logs · Unfiltered DNSSEC resolver"
            }
            DnsProvider::AdGuardDns => "Built-in upstream ad, tracker & malware filtering",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_lowercase().as_str() {
            "quad9-dns4eu" | "quad9+dns4eu" | "default" => Some(DnsProvider::Quad9AndDns4Eu),
            "quad9" => Some(DnsProvider::Quad9),
            "dns4eu" | "dns4eu-protective" => Some(DnsProvider::Dns4EuProtective),
            "cloudflare-security" | "cf-security" | "1.1.1.2" => {
                Some(DnsProvider::CloudflareSecurity)
            }
            "cloudflare" | "cf" | "1.1.1.1" => Some(DnsProvider::Cloudflare),
            "digitale-gesellschaft" | "dg" | "swiss" => Some(DnsProvider::DigitaleGesellschaft),
            "adguard" | "adguard-dns" => Some(DnsProvider::AdGuardDns),
            _ => None,
        }
    }

    pub fn endpoints(self) -> Vec<ProviderEndpoint> {
        const QUAD9: ProviderEndpoint = ProviderEndpoint {
            hostname: "dns.quad9.net",
            doh_url: "https://dns.quad9.net/dns-query",
            dot_host: "tcp-tls:dns.quad9.net:853",
            ips: &["9.9.9.9", "149.112.112.112"],
        };
        const DNS4EU: ProviderEndpoint = ProviderEndpoint {
            hostname: "protective.joindns4.eu",
            doh_url: "https://protective.joindns4.eu/dns-query",
            dot_host: "tcp-tls:protective.joindns4.eu:853",
            ips: &["86.54.11.1", "86.54.11.201"],
        };
        const CF_SEC: ProviderEndpoint = ProviderEndpoint {
            hostname: "security.cloudflare-dns.com",
            doh_url: "https://security.cloudflare-dns.com/dns-query",
            dot_host: "tcp-tls:security.cloudflare-dns.com:853",
            ips: &["1.1.1.2", "1.0.0.2"],
        };
        const CF_STD: ProviderEndpoint = ProviderEndpoint {
            hostname: "cloudflare-dns.com",
            doh_url: "https://cloudflare-dns.com/dns-query",
            dot_host: "tcp-tls:cloudflare-dns.com:853",
            ips: &["1.1.1.1", "1.0.0.1"],
        };
        const DG: ProviderEndpoint = ProviderEndpoint {
            hostname: "dns.digitale-gesellschaft.ch",
            doh_url: "https://dns.digitale-gesellschaft.ch/dns-query",
            dot_host: "tcp-tls:dns.digitale-gesellschaft.ch:853",
            ips: &["185.95.218.42", "185.95.218.43"],
        };
        const ADGUARD: ProviderEndpoint = ProviderEndpoint {
            hostname: "dns.adguard-dns.com",
            doh_url: "https://dns.adguard-dns.com/dns-query",
            dot_host: "tcp-tls:dns.adguard-dns.com:853",
            ips: &["94.140.14.14", "94.140.15.15"],
        };

        match self {
            DnsProvider::Quad9AndDns4Eu => vec![QUAD9, DNS4EU],
            DnsProvider::Quad9 => vec![QUAD9],
            DnsProvider::Dns4EuProtective => vec![DNS4EU],
            DnsProvider::CloudflareSecurity => vec![CF_SEC],
            DnsProvider::Cloudflare => vec![CF_STD],
            DnsProvider::DigitaleGesellschaft => vec![DG],
            DnsProvider::AdGuardDns => vec![ADGUARD],
        }
    }
}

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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsSettings {
    pub mode: DnsMode,
    pub protocol: DnsProtocol,
    pub provider: DnsProvider,
    pub filter_level: FilterLevel,
    pub log_privacy: bool,
    pub ede_enabled: bool,
}

impl Default for DnsSettings {
    fn default() -> Self {
        Self {
            mode: DnsMode::Blocky,
            protocol: DnsProtocol::DohAndDot,
            provider: DnsProvider::Quad9AndDns4Eu,
            filter_level: FilterLevel::ProPlus,
            log_privacy: false,
            ede_enabled: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsLiveState {
    pub settings: DnsSettings,
    pub blocky_service_active: bool,
    pub blocky_blocking_enabled: Option<bool>,
    pub resolved_active: bool,
    pub active_resolved_dns: String,
    pub blocky_config_present: bool,
}

/// Renders a complete, production-ready `/etc/blocky/config.yml` for the chosen settings.
pub fn render_blocky_config(settings: &DnsSettings, cfg: &AegisConfig) -> String {
    let dns_port = cfg.blocky_dns_server.rsplit(':').next().unwrap_or("5354");
    let http_port = cfg.blocky_api_addr.rsplit(':').next().unwrap_or("4000");

    let endpoints = settings.provider.endpoints();
    let mut upstream_lines = String::new();
    for ep in &endpoints {
        match settings.protocol {
            DnsProtocol::DohAndDot => {
                upstream_lines.push_str(&format!("      - {}\n", ep.doh_url));
                upstream_lines.push_str(&format!("      - {}\n", ep.dot_host));
            }
            DnsProtocol::DohOnly => {
                upstream_lines.push_str(&format!("      - {}\n", ep.doh_url));
            }
            DnsProtocol::DotOnly => {
                upstream_lines.push_str(&format!("      - {}\n", ep.dot_host));
            }
        }
    }

    let mut bootstrap_lines = String::new();
    for ep in &endpoints {
        bootstrap_lines.push_str(&format!("  - upstream: {}\n    ips:\n", ep.dot_host));
        for ip in ep.ips {
            bootstrap_lines.push_str(&format!("      - {ip}\n"));
        }
    }

    let (main_list, include_tif) = settings.filter_level.hagezi_lists();
    let blocking_section = if main_list.is_none() && !include_tif {
        String::from(
            "# Filtering disabled by Aegis DNS Manager\nblocking:\n  blockType: zeroIp\n  blockTTL: 1m\n",
        )
    } else {
        let mut deny = String::new();
        let mut allow = String::new();
        let mut groups = String::new();
        if let Some(url) = main_list {
            deny.push_str(&format!("    strict:\n      - {url}\n"));
            allow.push_str("    strict:\n      - /app/allowlist.txt\n");
            groups.push_str("      - strict\n");
        }
        if include_tif {
            deny.push_str(&format!(
                "    security:\n      - {}\n",
                FilterLevel::tif_url()
            ));
            allow.push_str("    security:\n      - /app/allowlist.txt\n");
            groups.push_str("      - security\n");
        }
        format!(
            "blocking:\n  blockType: zeroIp\n  blockTTL: 1m\n  loading:\n    strategy: fast\n    refreshPeriod: 6h\n    downloads:\n      timeout: 60s\n      attempts: 5\n      cooldown: 10s\n  denylists:\n{deny}  allowlists:\n{allow}  clientGroupsBlock:\n    default:\n{groups}"
        )
    };

    let ede_enabled = settings.ede_enabled;
    let log_privacy = settings.log_privacy;
    let provider_id = settings.provider.id();
    let protocol_id = settings.protocol.id();
    let filter_id = settings.filter_level.id();

    format!(
        r#"# Managed by Aegis DNS Manager (provider={provider_id} protocol={protocol_id} filter={filter_id})
ports:
  dns: {dns_port}
  http: {http_port}

connectIPVersion: v4

upstreams:
  init:
    strategy: fast
  strategy: parallel_best
  timeout: 2s
  groups:
    default:
{upstream_lines}
bootstrapDns:
{bootstrap_lines}
{blocking_section}
caching:
  minTime: 5m
  maxTime: 30m
  prefetching: true
  prefetchExpires: 2h
  prefetchThreshold: 5
  cacheTimeNegative: 30m

ede:
  enable: {ede_enabled}

log:
  level: info
  format: text
  timestamp: true
  privacy: {log_privacy}
"#
    )
}

/// Renders `/etc/systemd/resolved.conf.d/10-blocky.conf` for `Blocky` or `DirectDot` mode.
/// Returns `None` for `SystemDhcp` (file should be removed).
pub fn render_resolved_dropin(settings: &DnsSettings, cfg: &AegisConfig) -> Option<String> {
    match settings.mode {
        DnsMode::Blocky => Some(format!(
            "# Managed by Aegis DNS Manager (mode=blocky)\n\
[Resolve]\n\
DNS={}\n\
FallbackDNS=\n\
Domains=~.\n\
DNSStubListener=yes\n\
DNSSEC=no\n\
Cache=no-negative\n",
            cfg.blocky_dns_server
        )),
        DnsMode::DirectDot => {
            let mut entries = Vec::new();
            for ep in settings.provider.endpoints() {
                for ip in ep.ips {
                    entries.push(format!("{ip}#{}", ep.hostname));
                }
            }
            Some(format!(
                "# Managed by Aegis DNS Manager (mode=direct-dot provider={})\n\
[Resolve]\n\
DNS={}\n\
FallbackDNS=\n\
Domains=~.\n\
DNSStubListener=yes\n\
DNSOverTLS=yes\n\
DNSSEC=allow-downgrade\n",
                settings.provider.id(),
                entries.join(" ")
            ))
        }
        DnsMode::SystemDhcp => None,
    }
}

pub const NM_BLOCKY_DNS_CONF: &str = "\
# Managed by Aegis DNS Manager — prevent ISP DHCP DNS leaks
[main]
dns=none
systemd-resolved=false
";

fn parse_provider_from_text(text: &str) -> DnsProvider {
    let has_q9 = text.contains("dns.quad9.net") || text.contains("9.9.9.9");
    let has_eu = text.contains("protective.joindns4.eu") || text.contains("86.54.11.1");
    if has_q9 && has_eu {
        DnsProvider::Quad9AndDns4Eu
    } else if has_q9 {
        DnsProvider::Quad9
    } else if has_eu {
        DnsProvider::Dns4EuProtective
    } else if text.contains("security.cloudflare-dns.com") || text.contains("1.1.1.2") {
        DnsProvider::CloudflareSecurity
    } else if text.contains("cloudflare-dns.com") || text.contains("1.1.1.1") {
        DnsProvider::Cloudflare
    } else if text.contains("dns.digitale-gesellschaft.ch") || text.contains("185.95.218.42") {
        DnsProvider::DigitaleGesellschaft
    } else if text.contains("dns.adguard-dns.com") || text.contains("94.140.14.14") {
        DnsProvider::AdGuardDns
    } else {
        DnsProvider::Quad9AndDns4Eu
    }
}

fn parse_protocol_from_blocky(yaml: &str) -> DnsProtocol {
    // Only inspect upstreams block before bootstrapDns (bootstrapDns always uses tcp-tls)
    let upstreams_slice = yaml.split("bootstrapDns:").next().unwrap_or(yaml);
    let has_doh = upstreams_slice.contains("https://");
    let has_dot = upstreams_slice.contains("tcp-tls:");
    match (has_doh, has_dot) {
        (true, true) => DnsProtocol::DohAndDot,
        (true, false) => DnsProtocol::DohOnly,
        (false, true) => DnsProtocol::DotOnly,
        (false, false) => DnsProtocol::DohAndDot,
    }
}

fn parse_filter_from_blocky(yaml: &str) -> FilterLevel {
    if yaml.contains("ultimate-onlydomains.txt") {
        FilterLevel::Ultimate
    } else if yaml.contains("pro.plus-onlydomains.txt") {
        FilterLevel::ProPlus
    } else if yaml.contains("pro-onlydomains.txt") {
        FilterLevel::Pro
    } else if yaml.contains("multi-onlydomains.txt") {
        FilterLevel::Normal
    } else if yaml.contains("light-onlydomains.txt") {
        FilterLevel::Light
    } else if yaml.contains("tif-onlydomains.txt") {
        FilterLevel::SecurityOnly
    } else {
        FilterLevel::Off
    }
}

/// Inspects current live Blocky & `systemd-resolved` configuration on the host.
pub fn inspect_dns_state(cfg: &AegisConfig) -> DnsLiveState {
    inspect_dns_state_with_env(cfg, &RealEnv)
}

pub fn inspect_dns_state_with_env(cfg: &AegisConfig, env: &dyn SystemEnv) -> DnsLiveState {
    let blocky_service_active = env.service_is_active("blocky.service", false);
    let resolved_active = env.service_is_active("systemd-resolved.service", false);

    let blocky_yaml = env
        .read_file(Path::new("/etc/blocky/config.yml"))
        .unwrap_or_default();
    let blocky_config_present = !blocky_yaml.trim().is_empty();

    let resolved_conf = env
        .read_file(Path::new("/etc/systemd/resolved.conf.d/10-blocky.conf"))
        .unwrap_or_default();

    let mode = if resolved_conf.contains(&cfg.blocky_dns_server)
        || (blocky_service_active && resolved_conf.contains("127.0.0.1"))
    {
        DnsMode::Blocky
    } else if resolved_conf.contains("DNSOverTLS=yes") {
        DnsMode::DirectDot
    } else if resolved_conf.trim().is_empty() && !blocky_service_active {
        DnsMode::SystemDhcp
    } else if blocky_service_active {
        DnsMode::Blocky
    } else {
        DnsMode::SystemDhcp
    };

    let provider = match mode {
        DnsMode::DirectDot => parse_provider_from_text(&resolved_conf),
        _ if blocky_config_present => parse_provider_from_text(&blocky_yaml),
        _ => DnsProvider::Quad9AndDns4Eu,
    };

    let protocol = if blocky_config_present {
        parse_protocol_from_blocky(&blocky_yaml)
    } else {
        DnsProtocol::DohAndDot
    };

    let filter_level = if blocky_config_present {
        parse_filter_from_blocky(&blocky_yaml)
    } else {
        FilterLevel::ProPlus
    };

    let log_privacy = blocky_yaml.lines().any(|l| l.trim() == "privacy: true");
    let ede_enabled = !blocky_yaml.lines().any(|l| l.trim() == "enable: false");

    let blocky_blocking_enabled = if blocky_service_active {
        env.http_request(&cfg.blocky_api_addr, "GET", "/api/blocking/status")
            .ok()
            .and_then(|(code, body)| {
                if code == 200 {
                    serde_json::from_str::<serde_json::Value>(&body)
                        .ok()
                        .and_then(|v| v.get("enabled").and_then(|e| e.as_bool()))
                } else {
                    None
                }
            })
    } else {
        None
    };

    let active_resolved_dns = resolved_conf
        .lines()
        .find_map(|l| l.trim().strip_prefix("DNS=").map(|v| v.to_string()))
        .unwrap_or_else(|| "DHCP / Automatic".into());

    DnsLiveState {
        settings: DnsSettings {
            mode,
            protocol,
            provider,
            filter_level,
            log_privacy,
            ede_enabled,
        },
        blocky_service_active,
        blocky_blocking_enabled,
        resolved_active,
        active_resolved_dns,
        blocky_config_present,
    }
}

/// Applies the requested `DnsSettings` atomically in a SINGLE privileged Polkit/sudo call,
/// ensuring disabling Blocky cleanly transitions DNS to Direct DoT or DHCP without ever breaking internet!
pub fn apply_dns_settings(
    settings: &DnsSettings,
    cfg: &AegisConfig,
    prefer_pkexec: bool,
) -> ActionOutcome {
    apply_dns_settings_with_env(settings, cfg, prefer_pkexec, &RealEnv)
}

pub fn apply_dns_settings_with_env(
    settings: &DnsSettings,
    cfg: &AegisConfig,
    prefer_pkexec: bool,
    env: &dyn SystemEnv,
) -> ActionOutcome {
    crate::watch_guard::begin_maintenance_window_with_env(
        30,
        &format!("Aplicando configuración DNS ({})", settings.mode.label()),
        env,
    );
    let action_id = format!("dns-apply-{}", settings.mode.id());

    let blocky_yaml = render_blocky_config(settings, cfg);
    let resolved_dropin = render_resolved_dropin(settings, cfg);

    // If running in non-root sysroot/test mode (`env.root() != "/"`), write directly through `env`
    if env.root() != Path::new("/") {
        if let Err(e) = env.write_file(Path::new("/etc/blocky/config.yml"), &blocky_yaml, 0o644) {
            return ActionOutcome {
                action_id,
                success: false,
                message: format!("Failed writing /etc/blocky/config.yml: {e}"),
            };
        }
        match resolved_dropin {
            Some(ref content) => {
                if let Err(e) = env.write_file(
                    Path::new("/etc/systemd/resolved.conf.d/10-blocky.conf"),
                    content,
                    0o644,
                ) {
                    return ActionOutcome {
                        action_id,
                        success: false,
                        message: format!("Failed writing resolved drop-in: {e}"),
                    };
                }
                let _ = env.write_file(
                    Path::new("/etc/NetworkManager/conf.d/10-blocky-dns.conf"),
                    NM_BLOCKY_DNS_CONF,
                    0o644,
                );
            }
            None => {
                let _ = env.remove_path(Path::new("/etc/systemd/resolved.conf.d/10-blocky.conf"));
                let _ = env.remove_path(Path::new("/etc/NetworkManager/conf.d/10-blocky-dns.conf"));
            }
        }
        return ActionOutcome {
            action_id,
            success: true,
            message: format!(
                "Applied DNS configuration: {} · {} · {} · filter={}.",
                settings.mode.label(),
                settings.provider.label(),
                settings.protocol.label(),
                settings.filter_level.label()
            ),
        };
    }

    // Live host: build one clean atomic bash script executed in a SINGLE pkexec/sudo prompt!
    let mut script = String::from("set -euo pipefail\n");
    script
        .push_str("mkdir -p /etc/blocky /etc/systemd/resolved.conf.d /etc/NetworkManager/conf.d\n");
    script.push_str("touch /etc/blocky/allowlist.txt\n");
    script.push_str("cat <<'AEGIS_BLOCKY_EOF' > /etc/blocky/config.yml\n");
    script.push_str(&blocky_yaml);
    if !blocky_yaml.ends_with('\n') {
        script.push('\n');
    }
    script.push_str("AEGIS_BLOCKY_EOF\n");
    script.push_str("chmod 0644 /etc/blocky/config.yml\n");

    match resolved_dropin {
        Some(ref content) => {
            script.push_str(
                "cat <<'AEGIS_RESOLVED_EOF' > /etc/systemd/resolved.conf.d/10-blocky.conf\n",
            );
            script.push_str(content);
            if !content.ends_with('\n') {
                script.push('\n');
            }
            script.push_str("AEGIS_RESOLVED_EOF\n");
            script.push_str("chmod 0644 /etc/systemd/resolved.conf.d/10-blocky.conf\n");

            script
                .push_str("cat <<'AEGIS_NM_EOF' > /etc/NetworkManager/conf.d/10-blocky-dns.conf\n");
            script.push_str(NM_BLOCKY_DNS_CONF);
            script.push_str("AEGIS_NM_EOF\n");
            script.push_str("chmod 0644 /etc/NetworkManager/conf.d/10-blocky-dns.conf\n");
        }
        None => {
            script.push_str("rm -f /etc/systemd/resolved.conf.d/10-blocky.conf /etc/NetworkManager/conf.d/10-blocky-dns.conf\n");
        }
    }

    match settings.mode {
        DnsMode::Blocky => {
            script.push_str("systemctl restart blocky.service\n");
            script.push_str("systemctl restart systemd-resolved.service\n");
            script.push_str("systemctl reload NetworkManager.service || true\n");
            // Revert any stale per-interface ISP DNS so all traffic flows through Blocky
            script.push_str("for dev in $(ip -o link show up | awk -F': ' '{print $2}' | grep -vE '^(lo|podman|docker|warp)'); do resolvectl revert \"$dev\" 2>/dev/null || true; done\n");
        }
        DnsMode::DirectDot => {
            script.push_str("systemctl stop blocky.service 2>/dev/null || true\n");
            script.push_str("systemctl restart systemd-resolved.service\n");
            script.push_str("systemctl reload NetworkManager.service || true\n");
            script.push_str("for dev in $(ip -o link show up | awk -F': ' '{print $2}' | grep -vE '^(lo|podman|docker|warp)'); do resolvectl revert \"$dev\" 2>/dev/null || true; done\n");
        }
        DnsMode::SystemDhcp => {
            script.push_str("systemctl stop blocky.service 2>/dev/null || true\n");
            script.push_str("systemctl restart systemd-resolved.service\n");
            script.push_str("systemctl reload NetworkManager.service || true\n");
        }
    }

    match env.run_privileged("bash", &["-c", &script], prefer_pkexec) {
        Ok(o) if o.success => ActionOutcome {
            action_id,
            success: true,
            message: format!(
                "DNS updated: {} · {} · {} · filter={}.",
                settings.mode.label(),
                settings.provider.label(),
                settings.protocol.label(),
                settings.filter_level.label()
            ),
        },
        Ok(o) => ActionOutcome {
            action_id,
            success: false,
            message: format!(
                "Failed applying DNS config: {}",
                if o.stderr.trim().is_empty() {
                    format!("exit code {}", o.code)
                } else {
                    o.stderr.trim().to_string()
                }
            ),
        },
        Err(e) => ActionOutcome {
            action_id,
            success: false,
            message: format!("Privilege elevation failed: {e}"),
        },
    }
}
