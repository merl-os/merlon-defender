use super::{DnsMode, DnsProtocol, DnsSettings, FilterLevel};
use crate::config::AegisConfig;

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
