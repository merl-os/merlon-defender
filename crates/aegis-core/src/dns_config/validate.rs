use super::{DnsMode, DnsProtocol, DnsSettings, DnsUpstream};
use crate::{l10n::tr, trf};
use std::collections::BTreeSet;
use std::net::Ipv4Addr;

pub const MAX_CUSTOM_LISTS: usize = 10;
pub const MAX_DOMAIN_ENTRIES: usize = 500;
const MAX_URL_LEN: usize = 512;
const MAX_DOMAIN_LEN: usize = 253;

const FORBIDDEN_URL_CHARS: &[char] = &[
    '\'', '"', '`', '\\', '#', '{', '}', '[', ']', '<', '>', '|', ';', '*', '!',
];

const LOCAL_SUFFIXES: &[&str] = &[
    ".localhost",
    ".local",
    ".localdomain",
    ".internal",
    ".lan",
    ".home",
    ".home.arpa",
    ".arpa",
];

/// Validates a public IPv4 address suitable for external DNS-over-TLS / bootstrap servers.
pub fn validate_public_ipv4(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let ip: Ipv4Addr = trimmed.parse().map_err(|_| {
        trf!(
            "“{address}” is not a valid IPv4 address.",
            address = trimmed
        )
    })?;
    let octets = ip.octets();
    let is_cgnat = octets[0] == 100 && (octets[1] & 0xc0) == 64;
    let is_benchmark = octets[0] == 198 && (octets[1] == 18 || octets[1] == 19);
    let is_ietf = octets[0] == 192 && octets[1] == 0 && octets[2] == 0;
    if ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_documentation()
        || octets[0] == 0
        || octets[0] >= 240
        || is_cgnat
        || is_benchmark
        || is_ietf
    {
        return Err(trf!(
            "The IP address {ip} is local or reserved; only public IPv4 addresses are allowed.",
            ip
        ));
    }
    Ok(ip.to_string())
}

/// Validates a public DNS/TLS hostname (no IP literals, no local/internal domains).
pub fn validate_tls_hostname(raw: &str) -> Result<String, String> {
    let host = raw.trim().to_ascii_lowercase();
    if host.len() < 3 || host.len() > MAX_DOMAIN_LEN {
        return Err(tr("The TLS hostname must have between 3 and 253 characters.").into());
    }
    if host.parse::<Ipv4Addr>().is_ok() || host.contains(':') {
        return Err(tr("Enter a TLS hostname, not a literal IP address.").into());
    }
    if !host.contains('.') || host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return Err(trf!("“{host}” is not a valid TLS hostname.", host));
    }
    if host == "localhost" || LOCAL_SUFFIXES.iter().any(|suf| host.ends_with(suf)) {
        return Err(trf!(
            "The host “{host}” is local or internal; only public servers are allowed.",
            host
        ));
    }
    let labels: Vec<&str> = host.split('.').collect();
    for label in &labels {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(trf!(
                "The TLS host “{host}” contains invalid characters.",
                host
            ));
        }
    }
    let tld = labels.last().copied().unwrap_or_default();
    if tld.len() < 2 || !tld.bytes().all(|b| b.is_ascii_lowercase()) {
        return Err(trf!("The TLD of “{host}” is not valid.", host));
    }
    Ok(host)
}

/// Validates a public HTTPS URL (port 443 only, no IP literals, no credentials, no YAML injection).
pub fn validate_public_https_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(tr("The URL cannot be empty.").into());
    }
    if trimmed.len() > MAX_URL_LEN {
        return Err(trf!(
            "The URL exceeds the maximum of {max} characters.",
            max = MAX_URL_LEN
        ));
    }
    if !trimmed.is_ascii()
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
        || trimmed.chars().any(|c| FORBIDDEN_URL_CHARS.contains(&c))
    {
        return Err(
            tr("The URL contains spaces or characters not allowed in the configuration.").into(),
        );
    }
    let Some(rest) = trimmed.strip_prefix("https://") else {
        return Err(tr("Only secure URLs that start with https:// are allowed.").into());
    };
    let (authority, tail) = match rest.find(['/', '?']) {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if authority.contains('@') {
        return Err(tr("The URL cannot include credentials.").into());
    }
    if authority.contains(':') {
        return Err(
            tr("Custom ports and literal IP addresses are not allowed in the HTTPS URL.").into(),
        );
    }
    let host = validate_tls_hostname(authority)?;
    if tail.starts_with('?') {
        return Err(tr("Include a valid path after the domain (e.g. /list.txt).").into());
    }
    Ok(format!("https://{host}{tail}"))
}

/// Validates a plain domain entry for Blocky allowlist or manual denylist.
pub fn validate_domain_entry(raw: &str) -> Result<String, String> {
    let domain = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if domain.len() < 3 || domain.len() > MAX_DOMAIN_LEN {
        return Err(tr("The domain must have between 3 and 253 characters.").into());
    }
    if !domain.is_ascii()
        || domain
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || FORBIDDEN_URL_CHARS.contains(&c))
        || domain.contains('/')
        || domain.contains(':')
    {
        return Err(trf!(
            "“{domain}” contains characters that are not allowed.",
            domain
        ));
    }
    if domain.parse::<Ipv4Addr>().is_ok() {
        return Err(tr("Enter a domain name, not an IP address.").into());
    }
    if !domain.contains('.') || domain.starts_with('.') || domain.contains("..") {
        return Err(trf!("“{domain}” is not a valid domain name.", domain));
    }
    let labels: Vec<&str> = domain.split('.').collect();
    for label in &labels {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        {
            return Err(trf!("The domain “{domain}” is not valid.", domain));
        }
    }
    let tld = labels.last().copied().unwrap_or_default();
    if tld.len() < 2 || !tld.bytes().all(|b| b.is_ascii_lowercase()) {
        return Err(trf!(
            "The TLD of the domain “{domain}” is not valid.",
            domain
        ));
    }
    Ok(domain)
}

/// Validates a full `DnsSettings` structure before writing files or invoking `aegis-admin`.
pub fn validate_dns_settings(settings: &DnsSettings) -> Result<(), String> {
    match &settings.resolution.upstream {
        DnsUpstream::Curated { primary, secondary } => {
            if secondary == &Some(*primary) {
                return Err(
                    tr("The second DNS provider cannot be the same as the main one.").into(),
                );
            }
        }
        DnsUpstream::Custom(custom) => {
            if let Some(ref url) = custom.doh_url {
                validate_public_https_url(url)?;
            }
            if let Some(ref host) = custom.dot_hostname {
                validate_tls_hostname(host)?;
            }
            if custom.ipv4_addrs.len() > 2 {
                return Err(tr("Give at most 2 public IPv4 addresses.").into());
            }
            let mut seen_ips = BTreeSet::new();
            for ip in &custom.ipv4_addrs {
                let norm = validate_public_ipv4(ip)?;
                if !seen_ips.insert(norm) {
                    return Err(tr("The IPv4 addresses of the custom server are repeated.").into());
                }
            }
            let has_doh = custom.doh_url.is_some();
            let has_dot = custom.dot_hostname.is_some() && !custom.ipv4_addrs.is_empty();
            match (settings.resolution.mode, settings.resolution.protocol) {
                (DnsMode::DirectDot, _) => {
                    if !has_dot {
                        return Err(
                            tr("Direct DoT mode with a custom server requires a TLS hostname and at least one public IPv4 address.")
                                .into(),
                        );
                    }
                }
                (DnsMode::Blocky, DnsProtocol::DohAndDot) => {
                    if !has_doh || !has_dot {
                        return Err(
                            tr("With DoH + DoT and a custom server you must give an HTTPS DoH URL, a TLS hostname and at least one public IPv4 address.")
                                .into(),
                        );
                    }
                }
                (DnsMode::Blocky, DnsProtocol::DohOnly) => {
                    if !has_doh {
                        return Err(
                            tr("With DoH only and a custom server you must give a public HTTPS DoH URL.")
                                .into(),
                        );
                    }
                }
                (DnsMode::Blocky, DnsProtocol::DotOnly) => {
                    if !has_dot {
                        return Err(
                            tr("With DoT only and a custom server you must give a TLS hostname and at least one public IPv4 address.")
                                .into(),
                        );
                    }
                }
                (DnsMode::SystemDhcp, _) => {}
            }
        }
    }

    if settings.filtering.custom_lists.len() > MAX_CUSTOM_LISTS {
        return Err(trf!(
            "You can set up at most {max} custom HTTPS lists.",
            max = MAX_CUSTOM_LISTS
        ));
    }
    let mut seen_urls = BTreeSet::new();
    for url in &settings.filtering.custom_lists {
        let norm = validate_public_https_url(url)?;
        if !seen_urls.insert(norm) {
            return Err(trf!("The custom list “{url}” is repeated.", url));
        }
    }

    if settings.filtering.allowlist.len() > MAX_DOMAIN_ENTRIES {
        return Err(trf!(
            "The list of allowed domains cannot exceed {max} entries.",
            max = MAX_DOMAIN_ENTRIES
        ));
    }
    let mut seen_allow = BTreeSet::new();
    for dom in &settings.filtering.allowlist {
        let norm = validate_domain_entry(dom)?;
        if !seen_allow.insert(norm) {
            return Err(trf!(
                "The allowed domain “{domain}” is repeated.",
                domain = dom
            ));
        }
    }

    if settings.filtering.manual_denylist.len() > MAX_DOMAIN_ENTRIES {
        return Err(trf!(
            "The list of manual blocks cannot exceed {max} entries.",
            max = MAX_DOMAIN_ENTRIES
        ));
    }
    let mut seen_deny = BTreeSet::new();
    for dom in &settings.filtering.manual_denylist {
        let norm = validate_domain_entry(dom)?;
        if !seen_deny.insert(norm) {
            return Err(trf!(
                "The blocked domain “{domain}” is repeated.",
                domain = dom
            ));
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_private_ips_plain_http_and_yaml_injection() {
        assert!(validate_public_ipv4("9.9.9.9").is_ok());
        assert!(validate_public_ipv4("127.0.0.1").is_err());
        assert!(validate_public_ipv4("192.168.1.1").is_err());
        assert!(validate_public_ipv4("10.0.0.1").is_err());
        assert!(validate_public_ipv4("100.64.0.1").is_err());
        assert!(validate_public_ipv4("169.254.1.1").is_err());

        assert!(validate_public_https_url("https://big.oisd.nl/domainswild2").is_ok());
        assert!(validate_public_https_url("http://big.oisd.nl/domainswild2").is_err());
        assert!(validate_public_https_url("https://127.0.0.1/list.txt").is_err());
        assert!(validate_public_https_url("https://localhost/list.txt").is_err());
        assert!(validate_public_https_url("https://user@example.com/list.txt").is_err());
        assert!(validate_public_https_url("https://example.com:8443/list.txt").is_err());
        assert!(validate_public_https_url("https://example.com/list.txt\n  - bad").is_err());

        assert_eq!(
            validate_domain_entry(" Ads.Example.COM. ").unwrap(),
            "ads.example.com"
        );
        assert!(validate_domain_entry("*.example.com").is_err());
        assert!(validate_domain_entry("1.2.3.4").is_err());
        assert!(validate_domain_entry("evil.com\nallow: true").is_err());
    }
}
