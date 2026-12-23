use super::{DnsMode, DnsProtocol, DnsSettings, DnsUpstream};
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
    let ip: Ipv4Addr = trimmed
        .parse()
        .map_err(|_| format!("«{trimmed}» no es una dirección IPv4 válida."))?;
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
        return Err(format!(
            "La IP {ip} es local o reservada; solo se permiten direcciones IPv4 públicas."
        ));
    }
    Ok(ip.to_string())
}

/// Validates a public DNS/TLS hostname (no IP literals, no local/internal domains).
pub fn validate_tls_hostname(raw: &str) -> Result<String, String> {
    let host = raw.trim().to_ascii_lowercase();
    if host.len() < 3 || host.len() > MAX_DOMAIN_LEN {
        return Err("El nombre de host TLS debe tener entre 3 y 253 caracteres.".into());
    }
    if host.parse::<Ipv4Addr>().is_ok() || host.contains(':') {
        return Err("Introduce un nombre de host TLS, no una dirección IP literal.".into());
    }
    if !host.contains('.') || host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return Err(format!("«{host}» no es un nombre de host TLS válido."));
    }
    if host == "localhost" || LOCAL_SUFFIXES.iter().any(|suf| host.ends_with(suf)) {
        return Err(format!(
            "El host «{host}» es local o interno; solo se permiten servidores públicos."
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
            return Err(format!(
                "El host TLS «{host}» contiene caracteres no válidos."
            ));
        }
    }
    let tld = labels.last().copied().unwrap_or_default();
    if tld.len() < 2 || !tld.bytes().all(|b| b.is_ascii_lowercase()) {
        return Err(format!("El TLD de «{host}» no es válido."));
    }
    Ok(host)
}

/// Validates a public HTTPS URL (port 443 only, no IP literals, no credentials, no YAML injection).
pub fn validate_public_https_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("La URL no puede estar vacía.".into());
    }
    if trimmed.len() > MAX_URL_LEN {
        return Err(format!(
            "La URL supera el límite máximo de {MAX_URL_LEN} caracteres."
        ));
    }
    if !trimmed.is_ascii()
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
        || trimmed.chars().any(|c| FORBIDDEN_URL_CHARS.contains(&c))
    {
        return Err(
            "La URL contiene espacios o caracteres no permitidos para la configuración.".into(),
        );
    }
    let Some(rest) = trimmed.strip_prefix("https://") else {
        return Err("Solo se permiten URLs seguras que empiecen por https://.".into());
    };
    let (authority, tail) = match rest.find(['/', '?']) {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if authority.contains('@') {
        return Err("La URL no puede incluir credenciales de acceso.".into());
    }
    if authority.contains(':') {
        return Err(
            "No se permiten puertos personalizados ni IPs literales en la URL HTTPS.".into(),
        );
    }
    let host = validate_tls_hostname(authority)?;
    if tail.starts_with('?') {
        return Err("Incluye una ruta válida después del dominio (ej. /lista.txt).".into());
    }
    Ok(format!("https://{host}{tail}"))
}

/// Validates a plain domain entry for Blocky allowlist or manual denylist.
pub fn validate_domain_entry(raw: &str) -> Result<String, String> {
    let domain = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if domain.len() < 3 || domain.len() > MAX_DOMAIN_LEN {
        return Err("El dominio debe tener entre 3 y 253 caracteres.".into());
    }
    if !domain.is_ascii()
        || domain
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || FORBIDDEN_URL_CHARS.contains(&c))
        || domain.contains('/')
        || domain.contains(':')
    {
        return Err(format!("«{domain}» contiene caracteres no permitidos."));
    }
    if domain.parse::<Ipv4Addr>().is_ok() {
        return Err("Introduce un nombre de dominio, no una dirección IP.".into());
    }
    if !domain.contains('.') || domain.starts_with('.') || domain.contains("..") {
        return Err(format!("«{domain}» no es un nombre de dominio válido."));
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
            return Err(format!("El dominio «{domain}» no es válido."));
        }
    }
    let tld = labels.last().copied().unwrap_or_default();
    if tld.len() < 2 || !tld.bytes().all(|b| b.is_ascii_lowercase()) {
        return Err(format!("El TLD del dominio «{domain}» no es válido."));
    }
    Ok(domain)
}

/// Validates a full `DnsSettings` structure before writing files or invoking `aegis-admin`.
pub fn validate_dns_settings(settings: &DnsSettings) -> Result<(), String> {
    match &settings.resolution.upstream {
        DnsUpstream::Curated { primary, secondary } => {
            if secondary == &Some(*primary) {
                return Err(
                    "El proveedor DNS secundario no puede ser el mismo que el principal.".into(),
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
                return Err("Indica como máximo 2 direcciones IPv4 públicas.".into());
            }
            let mut seen_ips = BTreeSet::new();
            for ip in &custom.ipv4_addrs {
                let norm = validate_public_ipv4(ip)?;
                if !seen_ips.insert(norm) {
                    return Err(
                        "Las direcciones IPv4 del servidor personalizado están repetidas.".into(),
                    );
                }
            }
            let has_doh = custom.doh_url.is_some();
            let has_dot = custom.dot_hostname.is_some() && !custom.ipv4_addrs.is_empty();
            match (settings.resolution.mode, settings.resolution.protocol) {
                (DnsMode::DirectDot, _) => {
                    if !has_dot {
                        return Err(
                            "El modo DoT directo con servidor personalizado requiere hostname TLS y al menos una IPv4 pública."
                                .into(),
                        );
                    }
                }
                (DnsMode::Blocky, DnsProtocol::DohAndDot) => {
                    if !has_doh || !has_dot {
                        return Err(
                            "Con DoH + DoT y servidor personalizado debes indicar URL DoH HTTPS, hostname TLS y al menos una IPv4 pública."
                                .into(),
                        );
                    }
                }
                (DnsMode::Blocky, DnsProtocol::DohOnly) => {
                    if !has_doh {
                        return Err(
                            "Con Solo DoH y servidor personalizado debes indicar una URL DoH HTTPS pública."
                                .into(),
                        );
                    }
                }
                (DnsMode::Blocky, DnsProtocol::DotOnly) => {
                    if !has_dot {
                        return Err(
                            "Con Solo DoT y servidor personalizado debes indicar hostname TLS y al menos una IPv4 pública."
                                .into(),
                        );
                    }
                }
                (DnsMode::SystemDhcp, _) => {}
            }
        }
    }

    if settings.filtering.custom_lists.len() > MAX_CUSTOM_LISTS {
        return Err(format!(
            "Puedes configurar como máximo {MAX_CUSTOM_LISTS} listas HTTPS personalizadas."
        ));
    }
    let mut seen_urls = BTreeSet::new();
    for url in &settings.filtering.custom_lists {
        let norm = validate_public_https_url(url)?;
        if !seen_urls.insert(norm) {
            return Err(format!("La lista personalizada «{url}» está duplicada."));
        }
    }

    if settings.filtering.allowlist.len() > MAX_DOMAIN_ENTRIES {
        return Err(format!(
            "La lista de dominios permitidos no puede superar {MAX_DOMAIN_ENTRIES} entradas."
        ));
    }
    let mut seen_allow = BTreeSet::new();
    for dom in &settings.filtering.allowlist {
        let norm = validate_domain_entry(dom)?;
        if !seen_allow.insert(norm) {
            return Err(format!("El dominio permitido «{dom}» está duplicado."));
        }
    }

    if settings.filtering.manual_denylist.len() > MAX_DOMAIN_ENTRIES {
        return Err(format!(
            "La lista de bloqueos manuales no puede superar {MAX_DOMAIN_ENTRIES} entradas."
        ));
    }
    let mut seen_deny = BTreeSet::new();
    for dom in &settings.filtering.manual_denylist {
        let norm = validate_domain_entry(dom)?;
        if !seen_deny.insert(norm) {
            return Err(format!("El dominio bloqueado «{dom}» está duplicado."));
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
