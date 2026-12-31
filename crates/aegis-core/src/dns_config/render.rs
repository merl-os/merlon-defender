use super::{
    CuratedBlocklist, DnsMode, DnsProtocol, DnsSettings, DnsUpstream, THREAT_INTEL_TIF_URL,
};
use crate::config::AegisConfig;
use serde::{Deserialize, Serialize};

pub(crate) const META_PREFIX: &str = "# aegis-dns-meta: ";

/// Compact single-line metadata comment embedded in `/etc/blocky/config.yml` so
/// disabled filtering preferences and custom upstream fields survive round-trips.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct BlockyMeta {
    pub upstream: DnsUpstream,
    pub filtering_enabled: bool,
    pub curated: Option<CuratedBlocklist>,
    pub threat_intel: bool,
    pub custom_lists: Vec<String>,
    pub manual_denylist: Vec<String>,
}

impl BlockyMeta {
    pub(crate) fn from_settings(settings: &DnsSettings) -> Self {
        Self {
            upstream: settings.resolution.upstream.clone(),
            filtering_enabled: settings.filtering.enabled,
            curated: settings.filtering.curated,
            threat_intel: settings.filtering.threat_intel,
            custom_lists: settings.filtering.custom_lists.clone(),
            manual_denylist: settings.filtering.manual_denylist.clone(),
        }
    }
}

/// Renders `/etc/blocky/allowlist.txt` cleanly from validated domain entries.
pub fn render_allowlist_file(domains: &[String]) -> String {
    let mut out = String::from("# Local Blocky allowlist (one domain per line)\n");
    // With what is inside it: Blocky takes a name on its own as only that one.
    for domain in domains {
        let clean = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if !clean.is_empty() {
            out.push_str(&format!("*.{clean}\n"));
        }
    }
    out
}

/// Renders a complete, production-ready `/etc/blocky/config.yml` for the chosen settings.
pub fn render_blocky_config(settings: &DnsSettings, cfg: &AegisConfig) -> String {
    let dns_port = cfg.blocky_dns_server.rsplit(':').next().unwrap_or("5354");
    let http_port = cfg.blocky_api_addr.rsplit(':').next().unwrap_or("4000");

    let endpoints = settings.resolution.upstream.endpoints();
    let mut upstream_lines = String::new();
    for ep in &endpoints {
        match settings.resolution.protocol {
            DnsProtocol::DohAndDot => {
                if let Some(ref doh) = ep.doh_url {
                    upstream_lines.push_str(&format!("      - {doh}\n"));
                }
                if let Some(ref dot) = ep.dot_host {
                    upstream_lines.push_str(&format!("      - {dot}\n"));
                }
            }
            DnsProtocol::DohOnly => {
                if let Some(ref doh) = ep.doh_url {
                    upstream_lines.push_str(&format!("      - {doh}\n"));
                }
            }
            DnsProtocol::DotOnly => {
                if let Some(ref dot) = ep.dot_host {
                    upstream_lines.push_str(&format!("      - {dot}\n"));
                }
            }
        }
    }
    if upstream_lines.is_empty() {
        // Safe fallback when config is rendered in DirectDot/DHCP with incomplete custom DoH/DoT.
        upstream_lines.push_str("      - https://dns.quad9.net/dns-query\n");
        upstream_lines.push_str("      - tcp-tls:dns.quad9.net:853\n");
    }

    let mut bootstrap_lines = String::new();
    for ep in &endpoints {
        if !ep.ips.is_empty() {
            let target = ep
                .dot_host
                .as_deref()
                .or(ep.doh_url.as_deref())
                .unwrap_or("tcp-tls:dns.quad9.net:853");
            bootstrap_lines.push_str(&format!("  - upstream: {target}\n    ips:\n"));
            for ip in &ep.ips {
                bootstrap_lines.push_str(&format!("      - {ip}\n"));
            }
        }
    }
    if bootstrap_lines.is_empty() {
        bootstrap_lines.push_str(
            "  - upstream: tcp-tls:dns.quad9.net:853\n    ips:\n      - 9.9.9.9\n      - 149.112.112.112\n",
        );
    }

    let filtering = &settings.filtering;
    let blocking_section = if !filtering.has_active_sources() {
        String::from(
            "# Filtering disabled by Aegis DNS Manager\nblocking:\n  blockType: zeroIp\n  blockTTL: 1m\n",
        )
    } else {
        let mut deny = String::new();
        let mut allow = String::new();
        let mut groups = String::new();

        if let Some(curated) = filtering.curated {
            deny.push_str(&format!("    curated:\n      - {}\n", curated.url()));
            allow.push_str("    curated:\n      - /app/allowlist.txt\n");
            groups.push_str("      - curated\n");
        }
        if filtering.threat_intel {
            deny.push_str(&format!("    security:\n      - {THREAT_INTEL_TIF_URL}\n"));
            allow.push_str("    security:\n      - /app/allowlist.txt\n");
            groups.push_str("      - security\n");
        }
        if !filtering.custom_lists.is_empty() {
            deny.push_str("    custom:\n");
            for url in &filtering.custom_lists {
                deny.push_str(&format!("      - {url}\n"));
            }
            allow.push_str("    custom:\n      - /app/allowlist.txt\n");
            groups.push_str("      - custom\n");
        }
        if !filtering.manual_denylist.is_empty() {
            deny.push_str("    manual:\n      - |\n");
            for domain in &filtering.manual_denylist {
                deny.push_str(&format!("        *.{domain}\n"));
            }
            allow.push_str("    manual:\n      - /app/allowlist.txt\n");
            groups.push_str("      - manual\n");
        }

        // By default, a list with more than five lines that it does not understand, such as that of
        // AdGuard, is left half read. The copy on disk is the filter of a start without internet.
        format!(
            "blocking:\n  blockType: zeroIp\n  blockTTL: 1m\n  loading:\n    strategy: fast\n    maxErrorsPerSource: -1\n    refreshPeriod: 6h\n    downloads:\n      timeout: 60s\n      attempts: 5\n      cooldown: 10s\n      cachePath: /app/cache\n  denylists:\n{deny}  allowlists:\n{allow}  clientGroupsBlock:\n    default:\n{groups}"
        )
    };

    let ede_enabled = settings.resolution.ede_enabled;
    let log_privacy = settings.resolution.log_privacy;
    let protocol_id = settings.resolution.protocol.id();
    let meta_json = serde_json::to_string(&BlockyMeta::from_settings(settings))
        .unwrap_or_else(|_| "{}".to_string());

    format!(
        r#"# Managed by Aegis DNS Manager (protocol={protocol_id})
{META_PREFIX}{meta_json}
ports:
  dns: {dns_port}
  http: 127.0.0.1:{http_port}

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
    match settings.resolution.mode {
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
            for ep in settings.resolution.upstream.endpoints() {
                if let Some(ref host) = ep.hostname {
                    for ip in &ep.ips {
                        entries.push(format!("{ip}#{host}"));
                    }
                }
            }
            Some(format!(
                "# Managed by Aegis DNS Manager (mode=direct-dot)\n\
[Resolve]\n\
DNS={}\n\
FallbackDNS=\n\
Domains=~.\n\
DNSStubListener=yes\n\
DNSOverTLS=yes\n\
DNSSEC=allow-downgrade\n",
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
