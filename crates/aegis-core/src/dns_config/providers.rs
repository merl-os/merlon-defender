use serde::{Deserialize, Serialize};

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
