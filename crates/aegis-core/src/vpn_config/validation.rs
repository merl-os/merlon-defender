use std::net::Ipv4Addr;

/// Validates a Flatpak application ID (reverse-DNS format, safe path segment).
pub fn validate_flatpak_id(app_id: &str) -> Result<(), String> {
    let trimmed = app_id.trim();
    if trimmed.is_empty()
        || !trimmed.contains('.')
        || trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.starts_with('.')
        || trimmed.ends_with('.')
    {
        return Err(format!("Invalid Flatpak app ID: `{app_id}`"));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        return Err(format!(
            "Flatpak app ID contains invalid characters: `{app_id}`"
        ));
    }
    Ok(())
}

/// Validates a `.desktop` filename (no directory traversal).
pub fn validate_desktop_filename(name: &str) -> Result<String, String> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains("..")
        || !trimmed.ends_with(".desktop")
    {
        return Err(format!(
            "Invalid desktop filename `{name}` (expected e.g. `myapp.desktop`)"
        ));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        return Err(format!(
            "Desktop filename contains invalid characters: `{name}`"
        ));
    }
    Ok(trimmed.to_string())
}

/// Validates and normalizes an IPv4 address or CIDR (e.g. `1.2.3.4` -> `1.2.3.4/32`).
pub fn normalize_ipv4_cidr(input: &str) -> Result<String, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("IP or CIDR cannot be empty".into());
    }
    if let Some((ip_part, prefix_part)) = trimmed.split_once('/') {
        let addr: Ipv4Addr = ip_part
            .parse()
            .map_err(|_| format!("Invalid IPv4 address `{ip_part}`"))?;
        let prefix: u8 = prefix_part
            .parse()
            .map_err(|_| format!("Invalid CIDR prefix `/{prefix_part}`"))?;
        if prefix > 32 {
            return Err(format!("CIDR prefix `/{prefix}` must be between 0 and 32"));
        }
        let mask = if prefix == 0 {
            0u32
        } else {
            !0u32 << (32 - prefix)
        };
        let network = Ipv4Addr::from(u32::from(addr) & mask);
        Ok(format!("{network}/{prefix}"))
    } else {
        let addr: Ipv4Addr = trimmed.parse().map_err(|_| {
            format!("Invalid IPv4 address `{trimmed}` (expected e.g. 1.2.3.4 or 10.20.0.0/16)")
        })?;
        Ok(format!("{addr}/32"))
    }
}

pub(super) fn sanitize_label(label: &str) -> String {
    label
        .chars()
        .filter(|c| !matches!(c, '\n' | '\r' | '\0'))
        .collect::<String>()
        .trim()
        .to_string()
}
