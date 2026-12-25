use crate::{l10n::tr, trf};
use serde::{Deserialize, Serialize};

/// Verified active encrypted DNS upstream providers (zero defunct endpoints).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CuratedDnsProvider {
    Quad9,
    Dns4EuProtective,
    CloudflareSecurity,
    Cloudflare,
    DigitaleGesellschaft,
    AdGuardDns,
    ControlDUnfiltered,
    ControlDMalware,
    ControlDAds,
}

#[derive(Debug, Clone, Copy)]
pub struct ProviderEndpoint {
    pub hostname: &'static str,
    pub doh_url: &'static str,
    pub dot_host: &'static str,
    pub ips: &'static [&'static str],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedEndpoint {
    pub hostname: Option<String>,
    pub doh_url: Option<String>,
    pub dot_host: Option<String>,
    pub ips: Vec<String>,
}

impl From<ProviderEndpoint> for ResolvedEndpoint {
    fn from(ep: ProviderEndpoint) -> Self {
        Self {
            hostname: Some(ep.hostname.to_string()),
            doh_url: Some(ep.doh_url.to_string()),
            dot_host: Some(ep.dot_host.to_string()),
            ips: ep.ips.iter().map(|ip| (*ip).to_string()).collect(),
        }
    }
}

impl CuratedDnsProvider {
    pub const ALL: &'static [CuratedDnsProvider] = &[
        CuratedDnsProvider::Quad9,
        CuratedDnsProvider::Dns4EuProtective,
        CuratedDnsProvider::CloudflareSecurity,
        CuratedDnsProvider::Cloudflare,
        CuratedDnsProvider::DigitaleGesellschaft,
        CuratedDnsProvider::AdGuardDns,
        CuratedDnsProvider::ControlDUnfiltered,
        CuratedDnsProvider::ControlDMalware,
        CuratedDnsProvider::ControlDAds,
    ];

    pub fn id(self) -> &'static str {
        match self {
            CuratedDnsProvider::Quad9 => "quad9",
            CuratedDnsProvider::Dns4EuProtective => "dns4eu",
            CuratedDnsProvider::CloudflareSecurity => "cloudflare-security",
            CuratedDnsProvider::Cloudflare => "cloudflare",
            CuratedDnsProvider::DigitaleGesellschaft => "digitale-gesellschaft",
            CuratedDnsProvider::AdGuardDns => "adguard",
            CuratedDnsProvider::ControlDUnfiltered => "controld-p0",
            CuratedDnsProvider::ControlDMalware => "controld-p1",
            CuratedDnsProvider::ControlDAds => "controld-p2",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            CuratedDnsProvider::Quad9 => "Quad9 Protective",
            CuratedDnsProvider::Dns4EuProtective => "DNS4EU Protective",
            CuratedDnsProvider::CloudflareSecurity => "Cloudflare Security (1.1.1.2)",
            CuratedDnsProvider::Cloudflare => tr("Cloudflare Standard (1.1.1.1)"),
            CuratedDnsProvider::DigitaleGesellschaft => "Digitale Gesellschaft (CH)",
            CuratedDnsProvider::AdGuardDns => "AdGuard DNS",
            CuratedDnsProvider::ControlDUnfiltered => tr("Control D Unfiltered (p0)"),
            CuratedDnsProvider::ControlDMalware => tr("Control D Anti-malware (p1)"),
            CuratedDnsProvider::ControlDAds => tr("Control D Ads + Malware (p2)"),
        }
    }

    pub fn filter_badge(self) -> &'static str {
        match self {
            CuratedDnsProvider::Quad9 => tr("Anti-malware · Switzerland"),
            CuratedDnsProvider::Dns4EuProtective => tr("Anti-malware · EU"),
            CuratedDnsProvider::CloudflareSecurity => tr("Malware protection"),
            CuratedDnsProvider::Cloudflare => tr("No filtering"),
            CuratedDnsProvider::DigitaleGesellschaft => tr("No filtering · Switzerland"),
            CuratedDnsProvider::AdGuardDns => tr("Ads + malware"),
            CuratedDnsProvider::ControlDUnfiltered => tr("No filtering"),
            CuratedDnsProvider::ControlDMalware => tr("Malware protection"),
            CuratedDnsProvider::ControlDAds => tr("Ads + malware"),
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            CuratedDnsProvider::Quad9 => {
                tr("Swiss foundation without logs · DNSSEC and blocking of malware/phishing")
            }
            CuratedDnsProvider::Dns4EuProtective => tr(
                "European resolver that complies with the GDPR · Protection against malware and phishing",
            ),
            CuratedDnsProvider::CloudflareSecurity => {
                tr("Low latency worldwide · Blocks malware and phishing at the source")
            }
            CuratedDnsProvider::Cloudflare => {
                tr("Low latency worldwide · No filtering at the source (ideal with local lists)")
            }
            CuratedDnsProvider::DigitaleGesellschaft => {
                tr("Swiss privacy NGO · No logs or filtering at the source · DNSSEC")
            }
            CuratedDnsProvider::AdGuardDns => {
                tr("Built-in remote filtering against ads, trackers and malware")
            }
            CuratedDnsProvider::ControlDUnfiltered => {
                tr("Free public resolver without filtering at the source")
            }
            CuratedDnsProvider::ControlDMalware => {
                tr("Free public resolver that blocks malware at the source")
            }
            CuratedDnsProvider::ControlDAds => {
                tr("Free public resolver that blocks ads, trackers and malware")
            }
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_lowercase().as_str() {
            "quad9" | "9.9.9.9" => Some(CuratedDnsProvider::Quad9),
            "dns4eu" | "dns4eu-protective" => Some(CuratedDnsProvider::Dns4EuProtective),
            "cloudflare-security" | "cf-security" | "1.1.1.2" => {
                Some(CuratedDnsProvider::CloudflareSecurity)
            }
            "cloudflare" | "cf" | "1.1.1.1" => Some(CuratedDnsProvider::Cloudflare),
            "digitale-gesellschaft" | "dg" | "swiss" => {
                Some(CuratedDnsProvider::DigitaleGesellschaft)
            }
            "adguard" | "adguard-dns" => Some(CuratedDnsProvider::AdGuardDns),
            "controld-p0" | "controld-unfiltered" | "controld" => {
                Some(CuratedDnsProvider::ControlDUnfiltered)
            }
            "controld-p1" | "controld-malware" => Some(CuratedDnsProvider::ControlDMalware),
            "controld-p2" | "controld-ads" => Some(CuratedDnsProvider::ControlDAds),
            _ => None,
        }
    }

    pub fn endpoint(self) -> ProviderEndpoint {
        match self {
            CuratedDnsProvider::Quad9 => ProviderEndpoint {
                hostname: "dns.quad9.net",
                doh_url: "https://dns.quad9.net/dns-query",
                dot_host: "tcp-tls:dns.quad9.net:853",
                ips: &["9.9.9.9", "149.112.112.112"],
            },
            CuratedDnsProvider::Dns4EuProtective => ProviderEndpoint {
                hostname: "protective.joindns4.eu",
                doh_url: "https://protective.joindns4.eu/dns-query",
                dot_host: "tcp-tls:protective.joindns4.eu:853",
                ips: &["86.54.11.1", "86.54.11.201"],
            },
            CuratedDnsProvider::CloudflareSecurity => ProviderEndpoint {
                hostname: "security.cloudflare-dns.com",
                doh_url: "https://security.cloudflare-dns.com/dns-query",
                dot_host: "tcp-tls:security.cloudflare-dns.com:853",
                ips: &["1.1.1.2", "1.0.0.2"],
            },
            CuratedDnsProvider::Cloudflare => ProviderEndpoint {
                hostname: "cloudflare-dns.com",
                doh_url: "https://cloudflare-dns.com/dns-query",
                dot_host: "tcp-tls:cloudflare-dns.com:853",
                ips: &["1.1.1.1", "1.0.0.1"],
            },
            CuratedDnsProvider::DigitaleGesellschaft => ProviderEndpoint {
                hostname: "dns.digitale-gesellschaft.ch",
                doh_url: "https://dns.digitale-gesellschaft.ch/dns-query",
                dot_host: "tcp-tls:dns.digitale-gesellschaft.ch:853",
                ips: &["185.95.218.42", "185.95.218.43"],
            },
            CuratedDnsProvider::AdGuardDns => ProviderEndpoint {
                hostname: "dns.adguard-dns.com",
                doh_url: "https://dns.adguard-dns.com/dns-query",
                dot_host: "tcp-tls:dns.adguard-dns.com:853",
                ips: &["94.140.14.14", "94.140.15.15"],
            },
            CuratedDnsProvider::ControlDUnfiltered => ProviderEndpoint {
                hostname: "p0.freedns.controld.com",
                doh_url: "https://freedns.controld.com/p0",
                dot_host: "tcp-tls:p0.freedns.controld.com:853",
                ips: &["76.76.2.0", "76.76.10.0"],
            },
            CuratedDnsProvider::ControlDMalware => ProviderEndpoint {
                hostname: "p1.freedns.controld.com",
                doh_url: "https://freedns.controld.com/p1",
                dot_host: "tcp-tls:p1.freedns.controld.com:853",
                ips: &["76.76.2.1", "76.76.10.1"],
            },
            CuratedDnsProvider::ControlDAds => ProviderEndpoint {
                hostname: "p2.freedns.controld.com",
                doh_url: "https://freedns.controld.com/p2",
                dot_host: "tcp-tls:p2.freedns.controld.com:853",
                ips: &["76.76.2.2", "76.76.10.2"],
            },
        }
    }
}

/// User-supplied encrypted DNS upstream (strictly validated in `validate.rs` and `aegis-admin`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomUpstream {
    pub doh_url: Option<String>,
    pub dot_hostname: Option<String>,
    pub ipv4_addrs: Vec<String>,
}

/// Upstream DNS selection: 1 or 2 curated providers in parallel, or a custom encrypted server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum DnsUpstream {
    Curated {
        primary: CuratedDnsProvider,
        secondary: Option<CuratedDnsProvider>,
    },
    Custom(CustomUpstream),
}

impl Default for DnsUpstream {
    fn default() -> Self {
        Self::Curated {
            primary: CuratedDnsProvider::Quad9,
            secondary: Some(CuratedDnsProvider::Dns4EuProtective),
        }
    }
}

impl DnsUpstream {
    pub fn single(provider: CuratedDnsProvider) -> Self {
        Self::Curated {
            primary: provider,
            secondary: None,
        }
    }

    pub fn pair(primary: CuratedDnsProvider, secondary: CuratedDnsProvider) -> Self {
        if primary == secondary {
            Self::single(primary)
        } else {
            Self::Curated {
                primary,
                secondary: Some(secondary),
            }
        }
    }

    /// Parses legacy preset names (e.g. `quad9-dns4eu`) as well as individual provider IDs.
    pub fn parse_preset(s: &str) -> Option<Self> {
        let lower = s.trim().to_lowercase();
        if matches!(lower.as_str(), "quad9-dns4eu" | "quad9+dns4eu" | "default") {
            return Some(Self::default());
        }
        if let Some((a, b)) = lower.split_once('+') {
            let p1 = CuratedDnsProvider::parse(a)?;
            let p2 = CuratedDnsProvider::parse(b)?;
            return Some(Self::pair(p1, p2));
        }
        CuratedDnsProvider::parse(&lower).map(Self::single)
    }

    pub fn summary_label(&self) -> String {
        match self {
            DnsUpstream::Curated {
                primary,
                secondary: Some(sec),
            } if sec != primary => format!("{} + {}", primary.label(), sec.label()),
            DnsUpstream::Curated { primary, .. } => primary.label().to_string(),
            DnsUpstream::Custom(c) => {
                if let Some(ref host) = c.dot_hostname {
                    trf!("Custom ({host})", host)
                } else if let Some(ref url) = c.doh_url {
                    let host = url
                        .strip_prefix("https://")
                        .and_then(|rest| rest.split('/').next())
                        .unwrap_or(url.as_str());
                    trf!("Custom ({host})", host)
                } else {
                    tr("Custom server").to_string()
                }
            }
        }
    }

    pub fn endpoints(&self) -> Vec<ResolvedEndpoint> {
        match self {
            DnsUpstream::Curated { primary, secondary } => {
                let mut list = vec![primary.endpoint().into()];
                if let Some(sec) = secondary
                    && sec != primary
                {
                    list.push(sec.endpoint().into());
                }
                list
            }
            DnsUpstream::Custom(c) => vec![ResolvedEndpoint {
                hostname: c.dot_hostname.clone(),
                doh_url: c.doh_url.clone(),
                dot_host: c.dot_hostname.as_ref().map(|h| format!("tcp-tls:{h}:853")),
                ips: c.ipv4_addrs.clone(),
            }],
        }
    }
}
