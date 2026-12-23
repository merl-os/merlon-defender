use super::render::{BlockyMeta, META_PREFIX};
use super::{
    BlockingRuntimeInfo, CuratedBlocklist, CuratedDnsProvider, CustomUpstream,
    DnsFilteringSettings, DnsLiveState, DnsMode, DnsProtocol, DnsResolutionSettings, DnsSettings,
    DnsUpstream, RecentBlockedDomain, ResolvedRuntimeInfo, THREAT_INTEL_TIF_URL,
};
use crate::config::AegisConfig;
use crate::env::{RealEnv, SystemEnv};
use std::path::Path;

fn parse_meta(yaml: &str) -> Option<BlockyMeta> {
    let line = yaml.lines().find_map(|l| l.strip_prefix(META_PREFIX))?;
    serde_json::from_str::<BlockyMeta>(line.trim()).ok()
}

fn match_curated_providers_in_text(text: &str) -> Vec<CuratedDnsProvider> {
    let mut found = Vec::new();
    for raw_token in text.split_whitespace() {
        let token = raw_token.trim_start_matches('-').trim();
        if token.is_empty() {
            continue;
        }
        let host_from_dot = token
            .strip_prefix("tcp-tls:")
            .and_then(|rest| rest.split(':').next());
        let (ip_from_resolved, host_from_resolved) = match token.split_once('#') {
            Some((ip, host)) => (Some(ip), Some(host)),
            None => (None, None),
        };
        for &prov in CuratedDnsProvider::ALL {
            let ep = prov.endpoint();
            let matched = token == ep.doh_url
                || token == ep.dot_host
                || token == ep.hostname
                || host_from_dot == Some(ep.hostname)
                || host_from_resolved == Some(ep.hostname)
                || ip_from_resolved.is_some_and(|ip| ep.ips.contains(&ip))
                || ep.ips.contains(&token);
            if matched && !found.contains(&prov) {
                found.push(prov);
            }
        }
    }
    found
}

fn parse_upstream_from_resolved(resolved_conf: &str, meta: Option<&BlockyMeta>) -> DnsUpstream {
    let dns_line = resolved_conf
        .lines()
        .find_map(|l| l.trim().strip_prefix("DNS="))
        .unwrap_or("");
    let matched = match_curated_providers_in_text(dns_line);
    if !matched.is_empty() {
        return DnsUpstream::Curated {
            primary: matched[0],
            secondary: matched.get(1).copied(),
        };
    }
    let mut dot_hostname = None;
    let mut ipv4_addrs = Vec::new();
    for token in dns_line.split_whitespace() {
        if let Some((ip, host)) = token.split_once('#') {
            if dot_hostname.is_none() && !host.is_empty() {
                dot_hostname = Some(host.to_string());
            }
            if !ip.is_empty() && !ipv4_addrs.contains(&ip.to_string()) {
                ipv4_addrs.push(ip.to_string());
            }
        }
    }
    if dot_hostname.is_some() && !ipv4_addrs.is_empty() {
        let doh_url = meta.and_then(|m| match &m.upstream {
            DnsUpstream::Custom(c) => c.doh_url.clone(),
            _ => None,
        });
        return DnsUpstream::Custom(CustomUpstream {
            doh_url,
            dot_hostname,
            ipv4_addrs,
        });
    }
    meta.map(|m| m.upstream.clone()).unwrap_or_default()
}

fn parse_upstream_from_blocky(yaml: &str, meta: Option<&BlockyMeta>) -> DnsUpstream {
    let upstreams_slice = yaml.split("bootstrapDns:").next().unwrap_or(yaml);
    let matched = match_curated_providers_in_text(upstreams_slice);
    if !matched.is_empty() {
        return DnsUpstream::Curated {
            primary: matched[0],
            secondary: matched.get(1).copied(),
        };
    }
    if let Some(m) = meta {
        return m.upstream.clone();
    }
    let mut doh_url = None;
    let mut dot_hostname = None;
    for line in upstreams_slice.lines() {
        let item = line.trim().strip_prefix("- ").unwrap_or("").trim();
        if item.starts_with("https://") && doh_url.is_none() {
            doh_url = Some(item.to_string());
        } else if let Some(rest) = item.strip_prefix("tcp-tls:") {
            let host = rest.split(':').next().unwrap_or("").trim();
            if !host.is_empty() && dot_hostname.is_none() {
                dot_hostname = Some(host.to_string());
            }
        }
    }
    let mut ipv4_addrs = Vec::new();
    if let Some(boot) = yaml
        .split("bootstrapDns:")
        .nth(1)
        .and_then(|s| s.split("blocking:").next())
    {
        for line in boot.lines() {
            let item = line.trim().strip_prefix("- ").unwrap_or("").trim();
            if item.parse::<std::net::Ipv4Addr>().is_ok() && !ipv4_addrs.contains(&item.to_string())
            {
                ipv4_addrs.push(item.to_string());
            }
        }
    }
    if doh_url.is_some() || dot_hostname.is_some() {
        DnsUpstream::Custom(CustomUpstream {
            doh_url,
            dot_hostname,
            ipv4_addrs,
        })
    } else {
        DnsUpstream::default()
    }
}

fn parse_protocol_from_blocky(yaml: &str) -> DnsProtocol {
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

fn parse_allowlist(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let clean = trimmed.trim_end_matches('.').to_ascii_lowercase();
        if !out.contains(&clean) {
            out.push(clean);
        }
    }
    out
}

fn parse_filtering_from_blocky(
    yaml: &str,
    meta: Option<&BlockyMeta>,
    allowlist: Vec<String>,
) -> DnsFilteringSettings {
    let has_denylists = yaml.lines().any(|l| l.trim() == "denylists:");
    if !has_denylists {
        if let Some(m) = meta {
            return DnsFilteringSettings {
                enabled: false,
                curated: m.curated,
                threat_intel: m.threat_intel,
                custom_lists: m.custom_lists.clone(),
                allowlist,
                manual_denylist: m.manual_denylist.clone(),
            };
        }
        return DnsFilteringSettings {
            allowlist,
            ..DnsFilteringSettings::disabled()
        };
    }

    let mut curated = None;
    let mut threat_intel = false;
    let mut custom_lists = Vec::new();
    let mut manual_denylist = Vec::new();

    let mut in_denylists = false;
    let mut current_group = String::new();
    let mut in_inline_block = false;

    for line in yaml.lines() {
        let trimmed = line.trim();
        let indent = line.len() - line.trim_start().len();
        if trimmed == "denylists:" {
            in_denylists = true;
            current_group.clear();
            in_inline_block = false;
            continue;
        }
        if !in_denylists {
            continue;
        }
        if !trimmed.is_empty() && indent <= 2 {
            break;
        }
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if indent == 4 && trimmed.ends_with(':') {
            current_group = trimmed.trim_end_matches(':').to_string();
            in_inline_block = false;
            continue;
        }
        if in_inline_block {
            if indent >= 8 {
                let dom = trimmed.trim_end_matches('.').to_ascii_lowercase();
                if !manual_denylist.contains(&dom) {
                    manual_denylist.push(dom);
                }
                continue;
            }
            in_inline_block = false;
        }
        if let Some(val) = trimmed.strip_prefix("- ") {
            let val = val.trim();
            if val == "|" {
                in_inline_block = true;
                continue;
            }
            if val == THREAT_INTEL_TIF_URL {
                threat_intel = true;
            } else if let Some(list) = CuratedBlocklist::from_url(val) {
                curated = Some(list);
            } else if val.starts_with("https://") && !custom_lists.contains(&val.to_string()) {
                custom_lists.push(val.to_string());
            } else if current_group == "manual" && !val.is_empty() {
                let dom = val.trim_end_matches('.').to_ascii_lowercase();
                if !manual_denylist.contains(&dom) {
                    manual_denylist.push(dom);
                }
            }
        }
    }

    DnsFilteringSettings {
        enabled: true,
        curated,
        threat_intel,
        custom_lists,
        allowlist,
        manual_denylist,
    }
}

pub(crate) fn inspect_resolved_runtime(env: &dyn SystemEnv) -> ResolvedRuntimeInfo {
    let nm = env
        .read_file(Path::new("/etc/NetworkManager/conf.d/10-blocky-dns.conf"))
        .unwrap_or_default();
    let nm_leak_protection = nm.contains("dns=none") && nm.contains("systemd-resolved=false");

    let mut info = ResolvedRuntimeInfo {
        nm_leak_protection,
        ..Default::default()
    };

    if let Ok(out) = env.run_cmd("resolvectl", &["dns"])
        && out.success
    {
        info.query_ok = true;
        for line in out.stdout.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("Global:") {
                info.global_dns = rest.split_whitespace().map(ToString::to_string).collect();
            } else if trimmed.starts_with("Link ")
                && let Some((link_name, servers)) = trimmed.split_once(':')
            {
                let s = servers.trim();
                if !s.is_empty() {
                    info.leaked_links.push(format!("{link_name}: {s}"));
                }
            }
        }
    }
    info
}

fn collect_recent_blocked(env: &dyn SystemEnv, limit: usize) -> Vec<RecentBlockedDomain> {
    let Ok(out) = env.run_cmd(
        "journalctl",
        &[
            "-u",
            "blocky.service",
            "-n",
            "120",
            "--no-pager",
            "-o",
            "short-iso",
        ],
    ) else {
        return Vec::new();
    };
    if !out.success {
        return Vec::new();
    }
    let mut results = Vec::new();
    for line in out.stdout.lines().rev() {
        let Some(ev) = crate::activity::parse_blocky_line(line) else {
            continue;
        };
        let Some(domain) = ev.summary.strip_prefix("Dominio bloqueado: ") else {
            continue;
        };
        let group = ev
            .detail
            .strip_prefix("Bloqueado por lista: ")
            .and_then(|rest| rest.split(':').next())
            .map(|g| g.trim().to_string())
            .filter(|g| !g.is_empty());
        results.push(RecentBlockedDomain {
            timestamp: ev.timestamp,
            domain: domain.to_string(),
            reason: ev.detail,
            group,
        });
        if results.len() >= limit {
            break;
        }
    }
    results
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
    let meta = parse_meta(&blocky_yaml);

    let allowlist_raw = env
        .read_file(Path::new("/etc/blocky/allowlist.txt"))
        .unwrap_or_default();
    let allowlist = parse_allowlist(&allowlist_raw);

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

    let upstream = match mode {
        DnsMode::DirectDot => parse_upstream_from_resolved(&resolved_conf, meta.as_ref()),
        _ if blocky_config_present => parse_upstream_from_blocky(&blocky_yaml, meta.as_ref()),
        _ => DnsUpstream::default(),
    };

    let protocol = if blocky_config_present {
        parse_protocol_from_blocky(&blocky_yaml)
    } else {
        DnsProtocol::DohAndDot
    };

    let filtering = if blocky_config_present {
        parse_filtering_from_blocky(&blocky_yaml, meta.as_ref(), allowlist)
    } else {
        DnsFilteringSettings {
            allowlist,
            ..DnsFilteringSettings::default()
        }
    };

    let log_privacy = blocky_yaml.lines().any(|l| l.trim() == "privacy: true");
    let ede_enabled = !blocky_yaml.lines().any(|l| l.trim() == "enable: false");

    let blocky_runtime = if blocky_service_active {
        env.http_request(&cfg.blocky_api_addr, "GET", "/api/blocking/status")
            .ok()
            .and_then(|(code, body)| {
                if code != 200 {
                    return None;
                }
                let v = serde_json::from_str::<serde_json::Value>(&body).ok()?;
                let enabled = v.get("enabled")?.as_bool()?;
                let auto_enable_in_secs = v
                    .get("autoEnableInSec")
                    .and_then(|n| n.as_u64())
                    .filter(|&n| n > 0);
                let disabled_groups = v
                    .get("disabledGroups")
                    .and_then(|arr| arr.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|x| x.as_str().map(ToString::to_string))
                            .collect()
                    })
                    .unwrap_or_default();
                Some(BlockingRuntimeInfo {
                    enabled,
                    auto_enable_in_secs,
                    disabled_groups,
                })
            })
    } else {
        None
    };

    let blocky_blocking_enabled = blocky_runtime.as_ref().map(|r| r.enabled);
    let resolved_runtime = inspect_resolved_runtime(env);

    let active_resolved_dns = if !resolved_runtime.global_dns.is_empty() {
        resolved_runtime.global_dns.join(" ")
    } else {
        resolved_conf
            .lines()
            .find_map(|l| l.trim().strip_prefix("DNS=").map(|v| v.to_string()))
            .unwrap_or_else(|| "DHCP / Automático".into())
    };

    let recent_blocked = if blocky_service_active && !log_privacy {
        collect_recent_blocked(env, 8)
    } else {
        Vec::new()
    };

    DnsLiveState {
        settings: DnsSettings {
            resolution: DnsResolutionSettings {
                mode,
                protocol,
                upstream,
                log_privacy,
                ede_enabled,
            },
            filtering,
        },
        blocky_service_active,
        blocky_blocking_enabled,
        blocky_runtime,
        resolved_active,
        active_resolved_dns,
        resolved_runtime,
        blocky_config_present,
        recent_blocked,
    }
}
