use super::validation::{normalize_ipv4_cidr, sanitize_label};
use super::{VPN_BYPASS_FWMARK, VPN_CIDRS_CONF_PATH, VPN_CIDRS_NFT_PATH, VpnCidrException};
use crate::config::AegisConfig;
use crate::env::{RealEnv, SystemEnv};
use crate::model::ActionOutcome;
use crate::trf;
use std::collections::BTreeSet;
use std::path::Path;

/// Parses `/etc/aegis/vpn-bypass-cidrs.conf` (`<cidr> [# label]` per line).
pub fn parse_cidr_exceptions(content: &str) -> Vec<VpnCidrException> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let (cidr_raw, label) = match trimmed.split_once('#') {
            Some((c, l)) => (c.trim(), l.trim().to_string()),
            None => (trimmed, String::new()),
        };
        if let Ok(norm) = normalize_ipv4_cidr(cidr_raw)
            && seen.insert(norm.clone())
        {
            out.push(VpnCidrException { cidr: norm, label });
        }
    }
    out
}

/// Renders `/etc/aegis/vpn-bypass-cidrs.conf`.
pub fn render_cidr_conf(entries: &[VpnCidrException]) -> String {
    let mut s = String::from(
        "# Managed by Aegis VPN Manager — destination IPv4/CIDR bypasses (fwmark 0xca6c)\n",
    );
    for entry in entries {
        if entry.label.is_empty() {
            s.push_str(&format!("{}\n", entry.cidr));
        } else {
            s.push_str(&format!(
                "{} # {}\n",
                entry.cidr,
                sanitize_label(&entry.label)
            ));
        }
    }
    s
}

/// Renders `/etc/nftables.d/aegis-vpn-cidrs.nft`. Returns `None` when no CIDRs are configured.
/// Uses a named `interval` + `auto-merge` set and self-flushing table so overlapping CIDRs
/// never fail validation and reloads stay atomic without dropping the table beforehand.
pub fn render_cidr_nft_table(entries: &[VpnCidrException]) -> Option<String> {
    if entries.is_empty() {
        return None;
    }
    let cidrs: Vec<&str> = entries.iter().map(|e| e.cidr.as_str()).collect();
    let set_body = cidrs.join(", ");
    Some(format!(
        r#"#!/usr/sbin/nft -f
# Managed by Aegis VPN Manager — bypass global WireGuard/WARP for specific destination IPs/CIDRs
table inet aegis_vpn_cidrs
flush table inet aegis_vpn_cidrs
table inet aegis_vpn_cidrs {{
  set bypass_cidrs {{
    type ipv4_addr
    flags interval
    auto-merge
    elements = {{ {set_body} }}
  }}
  chain output {{
    type route hook output priority mangle; policy accept;
    ip daddr @bypass_cidrs meta mark set {VPN_BYPASS_FWMARK}
  }}
}}
"#
    ))
}

pub(crate) fn render_cidr_systemd_service(warp_unit: &str) -> String {
    format!(
        r#"[Unit]
Description=Aegis VPN Destination IP/CIDR Bypass Rules (nftables)
After=network-online.target {warp_unit}
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f {VPN_CIDRS_NFT_PATH}
ExecStop=/usr/sbin/nft delete table inet aegis_vpn_cidrs

[Install]
WantedBy=multi-user.target
"#
    )
}

fn apply_cidr_list_with_env(
    entries: &[VpnCidrException],
    action_id: String,
    success_msg: String,
    cfg: &AegisConfig,
    prefer_pkexec: bool,
    env: &dyn SystemEnv,
) -> ActionOutcome {
    match (crate::system::Request::Cidr {
        entries: entries.to_vec(),
        interface: cfg.warp_interface.clone(),
    })
    .submit(prefer_pkexec, env)
    {
        Ok(o) if o.success => ActionOutcome {
            action_id,
            success: true,
            message: success_msg,
        },
        Ok(o) => ActionOutcome {
            action_id,
            success: false,
            message: trf!(
                "The update of the CIDR exceptions failed. {error}",
                error = if o.stderr.trim().is_empty() {
                    trf!("exit code {code}", code = o.code)
                } else {
                    o.stderr.trim().to_string()
                }
            ),
        },
        Err(e) => ActionOutcome {
            action_id,
            success: false,
            message: trf!("The change could not be authorized. {error}", error = e),
        },
    }
}

/// Adds a destination IPv4 / CIDR subnet to the VPN bypass table (`fwmark 0xca6c`).
pub fn add_cidr_vpn_bypass(
    cidr: &str,
    label: &str,
    cfg: &AegisConfig,
    prefer_pkexec: bool,
) -> ActionOutcome {
    add_cidr_vpn_bypass_with_env(cidr, label, cfg, prefer_pkexec, &RealEnv)
}

pub fn add_cidr_vpn_bypass_with_env(
    cidr: &str,
    label: &str,
    cfg: &AegisConfig,
    prefer_pkexec: bool,
    env: &dyn SystemEnv,
) -> ActionOutcome {
    let action_id = format!("vpn-cidr-add-{cidr}");
    let normalized = match normalize_ipv4_cidr(cidr) {
        Ok(n) => n,
        Err(msg) => {
            return ActionOutcome {
                action_id,
                success: false,
                message: msg,
            };
        }
    };

    let existing = env
        .read_file(Path::new(VPN_CIDRS_CONF_PATH))
        .unwrap_or_default();
    let mut entries = parse_cidr_exceptions(&existing);
    let clean_label = sanitize_label(label);

    if let Some(pos) = entries.iter().position(|e| e.cidr == normalized) {
        entries[pos].label = clean_label;
    } else {
        entries.push(VpnCidrException {
            cidr: normalized.clone(),
            label: clean_label,
        });
    }

    apply_cidr_list_with_env(
        &entries,
        action_id,
        format!("Added VPN bypass for destination `{normalized}` (active immediately)."),
        cfg,
        prefer_pkexec,
        env,
    )
}

/// Removes a destination IPv4 / CIDR subnet from the VPN bypass table.
pub fn remove_cidr_vpn_bypass(cidr: &str, cfg: &AegisConfig, prefer_pkexec: bool) -> ActionOutcome {
    remove_cidr_vpn_bypass_with_env(cidr, cfg, prefer_pkexec, &RealEnv)
}

pub fn remove_cidr_vpn_bypass_with_env(
    cidr: &str,
    cfg: &AegisConfig,
    prefer_pkexec: bool,
    env: &dyn SystemEnv,
) -> ActionOutcome {
    let action_id = format!("vpn-cidr-remove-{cidr}");
    let normalized = match normalize_ipv4_cidr(cidr) {
        Ok(n) => n,
        Err(msg) => {
            return ActionOutcome {
                action_id,
                success: false,
                message: msg,
            };
        }
    };

    let existing = env
        .read_file(Path::new(VPN_CIDRS_CONF_PATH))
        .unwrap_or_default();
    let mut entries = parse_cidr_exceptions(&existing);
    let before = entries.len();
    entries.retain(|e| e.cidr != normalized);

    if entries.len() == before {
        return ActionOutcome {
            action_id,
            success: false,
            message: format!("Destination `{normalized}` was not in the VPN bypass list."),
        };
    }

    apply_cidr_list_with_env(
        &entries,
        action_id,
        format!("Removed VPN bypass for `{normalized}` — traffic now routes through global VPN."),
        cfg,
        prefer_pkexec,
        env,
    )
}
