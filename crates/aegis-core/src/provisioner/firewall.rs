use super::files::write_managed;
use super::{ExecutedStep, ProvisionOptions};
use crate::config::AegisConfig;
use crate::distro::DistroProfile;
use crate::env::SystemEnv;
use crate::model::InboundFirewall;
use anyhow::Result;
use std::path::Path;

pub(super) fn step_inbound_firewall(
    cfg: &AegisConfig,
    profile: &DistroProfile,
    env: &dyn SystemEnv,
    opts: &ProvisionOptions,
) -> Result<ExecutedStep> {
    let mut changed = false;

    match profile.inbound_firewall {
        InboundFirewall::Firewalld => {
            if !opts.dry_run {
                let _ = env.run_privileged(
                    "systemctl",
                    &["enable", "--now", "firewalld.service"],
                    false,
                )?;
                let _ = env.run_privileged(
                    "firewall-cmd",
                    &["--set-default-zone", &cfg.expected_firewall_zone],
                    false,
                )?;
                // CRITICAL: add 10.88.0.0/16 permanently BEFORE --reload so Blocky container keeps egress!
                for src in &cfg.expected_trusted_sources {
                    let arg = format!("--add-source={src}");
                    let _ = env.run_privileged(
                        "firewall-cmd",
                        &["--permanent", "--zone=trusted", &arg],
                        false,
                    )?;
                }
                for iface in physical_interfaces(env) {
                    let ch = format!("--change-interface={iface}");
                    let z = format!("--zone={}", cfg.expected_firewall_zone);
                    let _ = env.run_privileged("firewall-cmd", &["--permanent", &z, &ch], false);
                }
                let zone_flag = format!("--zone={}", cfg.expected_firewall_zone);
                let _ = env.run_privileged(
                    "firewall-cmd",
                    &["--permanent", &zone_flag, "--add-port=18730/tcp"],
                    false,
                )?;
                let _ = env.run_privileged(
                    "firewall-cmd",
                    &["--permanent", &zone_flag, "--add-port=18730/udp"],
                    false,
                )?;
                let _ = env.run_privileged(
                    "firewall-cmd",
                    &[
                        "--permanent",
                        &zone_flag,
                        "--add-rich-rule=rule family=\"ipv4\" source address=\"192.168.0.0/16\" port port=\"1714-1764\" protocol=\"tcp\" accept",
                    ],
                    false,
                )?;
                let _ = env.run_privileged(
                    "firewall-cmd",
                    &[
                        "--permanent",
                        &zone_flag,
                        "--add-rich-rule=rule family=\"ipv4\" source address=\"192.168.0.0/16\" port port=\"1714-1764\" protocol=\"udp\" accept",
                    ],
                    false,
                )?;
                let _ = env.run_privileged("firewall-cmd", &["--reload"], false)?;
                let _ = env.run_privileged("systemctl", &["restart", "blocky.service"], false)?;
                changed = true;
            }
        }
        InboundFirewall::Ufw => {
            if !opts.dry_run {
                let _ = env.run_privileged("ufw", &["default", "deny", "incoming"], false)?;
                let _ = env.run_privileged("ufw", &["default", "allow", "outgoing"], false)?;
                for src in &cfg.expected_trusted_sources {
                    let _ = env.run_privileged("ufw", &["allow", "from", src], false)?;
                }
                let _ = env.run_privileged("ufw", &["allow", "18730/tcp"], false)?;
                let _ = env.run_privileged("ufw", &["allow", "18730/udp"], false)?;
                let _ = env.run_privileged(
                    "ufw",
                    &[
                        "allow",
                        "from",
                        "192.168.0.0/16",
                        "to",
                        "any",
                        "port",
                        "1714:1764",
                        "proto",
                        "tcp",
                    ],
                    false,
                )?;
                let _ = env.run_privileged(
                    "ufw",
                    &[
                        "allow",
                        "from",
                        "192.168.0.0/16",
                        "to",
                        "any",
                        "port",
                        "1714:1764",
                        "proto",
                        "udp",
                    ],
                    false,
                )?;
                let _ = env.run_privileged("ufw", &["--force", "enable"], false)?;
                let _ =
                    env.run_privileged("systemctl", &["enable", "--now", "ufw.service"], false)?;
                let _ = env.run_privileged("systemctl", &["restart", "blocky.service"], false)?;
                changed = true;
            }
        }
        InboundFirewall::Nftables | InboundFirewall::None => {
            changed |= write_managed(
                env,
                Path::new("/etc/nftables.d/aegis-inbound.nft"),
                NFTABLES_INBOUND_CONF,
                0o644,
                opts.dry_run,
            )?;
            if !opts.dry_run {
                let _ =
                    env.run_privileged("nft", &["-f", "/etc/nftables.d/aegis-inbound.nft"], false);
                let _ = env.run_privileged(
                    "systemctl",
                    &["enable", "--now", "nftables.service"],
                    false,
                );
                let _ = env.run_privileged("systemctl", &["restart", "blocky.service"], false);
            }
        }
    }

    Ok(ExecutedStep {
        id: "inbound-firewall".into(),
        module: "firewalls".into(),
        description: format!(
            "Configure inbound drop policy via {} with trusted Podman subnet",
            profile.inbound_firewall.label()
        ),
        changed: changed || opts.dry_run,
        skipped: false,
        note: None,
    })
}

pub(super) fn physical_interfaces(env: &dyn SystemEnv) -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(entries) = env.list_dir(Path::new("/sys/class/net")) {
        for p in entries {
            if let Some(name) = p.file_name().and_then(|n| n.to_str())
                && !matches!(name, "lo" | "warp")
                && !name.starts_with("podman")
                && !name.starts_with("veth")
                && !name.starts_with("virbr")
                && !name.starts_with("docker")
                && !name.starts_with("br-")
            {
                out.push(name.to_string());
            }
        }
    }
    out.sort();
    out
}

const NFTABLES_INBOUND_CONF: &str = r#"#!/usr/sbin/nft -f
table inet aegis_inbound {
  chain input {
    type filter hook input priority filter; policy drop;
    iifname "lo" accept
    ct state established,related accept
    ip saddr 10.88.0.0/16 accept
    tcp dport 18730 accept
    udp dport 18730 accept
    ip saddr 192.168.0.0/16 tcp dport 1714-1764 accept
    ip saddr 192.168.0.0/16 udp dport 1714-1764 accept
  }
}
"#;
