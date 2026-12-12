use super::{DnsLiveState, DnsMode, DnsProtocol, DnsProvider, DnsSettings, FilterLevel};
use crate::config::AegisConfig;
use crate::env::{RealEnv, SystemEnv};
use std::path::Path;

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
