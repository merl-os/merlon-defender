mod subnets;
pub(crate) use subnets::{container_subnets, trust_container_subnets};

use super::files::write_managed;
use super::{Commands, ExecutedStep, ProvisionOptions};
use crate::config::AegisConfig;
use crate::distro::DistroProfile;
use crate::env::SystemEnv;
use crate::l10n::tr;
use crate::model::InboundFirewall;
use anyhow::Result;
use std::path::Path;

pub(crate) fn step_inbound_firewall(
    cfg: &AegisConfig,
    profile: &DistroProfile,
    env: &dyn SystemEnv,
    opts: &ProvisionOptions,
) -> Result<ExecutedStep> {
    let mut changed = false;
    let mut commands = Commands::new(env);
    let trusted_sources = container_subnets(env, &cfg.expected_trusted_sources);

    match profile.inbound_firewall {
        InboundFirewall::Firewalld => {
            if !opts.dry_run {
                commands.run("systemctl", &["enable", "--now", "firewalld.service"]);
                commands.run(
                    "firewall-cmd",
                    &["--set-default-zone", &cfg.expected_firewall_zone],
                );
                // CRITICAL: add container subnet(s) permanently BEFORE --reload so Blocky keeps egress!
                for src in &trusted_sources {
                    let arg = format!("--add-source={src}");
                    commands.run("firewall-cmd", &["--permanent", "--zone=trusted", &arg]);
                }
                for iface in physical_interfaces(env) {
                    let ch = format!("--change-interface={iface}");
                    let z = format!("--zone={}", cfg.expected_firewall_zone);
                    commands.run("firewall-cmd", &["--permanent", &z, &ch]);
                }
                let zone_flag = format!("--zone={}", cfg.expected_firewall_zone);
                commands.run("firewall-cmd", &[
                        "--permanent",
                        &zone_flag,
                        "--add-rich-rule=rule family=\"ipv4\" source address=\"192.168.0.0/16\" port port=\"1714-1764\" protocol=\"tcp\" accept",
                    ]);
                commands.run("firewall-cmd", &[
                        "--permanent",
                        &zone_flag,
                        "--add-rich-rule=rule family=\"ipv4\" source address=\"192.168.0.0/16\" port port=\"1714-1764\" protocol=\"udp\" accept",
                    ]);
                commands.run("firewall-cmd", &["--reload"]);
                after_change(env, &mut commands);
                changed = true;
            }
        }
        InboundFirewall::Ufw => {
            if !opts.dry_run {
                commands.run("ufw", &["default", "deny", "incoming"]);
                commands.run("ufw", &["default", "allow", "outgoing"]);
                for src in &trusted_sources {
                    commands.run("ufw", &["allow", "from", src]);
                }
                commands.run(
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
                );
                commands.run(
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
                );
                commands.run("ufw", &["--force", "enable"]);
                commands.run("systemctl", &["enable", "--now", "ufw.service"]);
                after_change(env, &mut commands);
                changed = true;
            }
        }
        InboundFirewall::Nftables => {
            let conf = render_nftables_inbound_conf(&trusted_sources);
            changed |= write_managed(
                env,
                Path::new(NFTABLES_RULES_PATH),
                &conf,
                0o644,
                opts.dry_run,
            )?;
            // Each distribution has its own rules in the service of nftables, which begin by
            // removing all the others. Ours go in another one, after it.
            changed |= write_managed(
                env,
                Path::new("/etc/systemd/system/aegis-firewall.service"),
                NFTABLES_SERVICE_FILE,
                0o644,
                opts.dry_run,
            )?;
            if !opts.dry_run {
                commands.run("systemctl", &["daemon-reload"]);
                commands.run("systemctl", &["enable", NFTABLES_SERVICE]);
                commands.run("systemctl", &["restart", NFTABLES_SERVICE]);
                after_change(env, &mut commands);
            }
        }
        InboundFirewall::None => {
            if !opts.dry_run {
                commands
                    .failures
                    .push(tr("There is no firewall installed: firewalld, ufw or nftables").into());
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
        failures: commands.failures,
    })
}

/// Podman opens the port of Blocky with its own rules, which are lost when these change.
pub(crate) fn after_change(env: &dyn SystemEnv, commands: &mut Commands) {
    if env.service_is_active("blocky.service", false) {
        commands.run("systemctl", &["restart", "blocky.service"]);
    }
}

pub(crate) fn physical_interfaces(env: &dyn SystemEnv) -> Vec<String> {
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

pub(crate) const NFTABLES_SERVICE: &str = "aegis-firewall.service";
pub(crate) const NFTABLES_RULES_PATH: &str = "/etc/nftables.d/aegis-inbound.nft";

const NFTABLES_SERVICE_FILE: &str = "[Unit]
Description=Inbound firewall of Security
DefaultDependencies=no
Wants=network-pre.target
After=local-fs.target nftables.service
Before=network-pre.target shutdown.target
Conflicts=shutdown.target
PartOf=nftables.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f /etc/nftables.d/aegis-inbound.nft
ExecReload=/usr/sbin/nft -f /etc/nftables.d/aegis-inbound.nft
ExecStop=-/usr/sbin/nft delete table inet aegis_inbound

[Install]
WantedBy=sysinit.target
";

/// IPv6 does not work without its own messages, not even to find the router.
fn render_nftables_inbound_conf(subnets: &[String]) -> String {
    let mut rules = String::new();
    for src in subnets {
        if src.contains(':') {
            rules.push_str(&format!("    ip6 saddr {src} accept\n"));
        } else {
            rules.push_str(&format!("    ip saddr {src} accept\n"));
        }
    }
    format!(
        r#"#!/usr/bin/nft -f
# Loading it again replaces what there was.
table inet aegis_inbound
delete table inet aegis_inbound
table inet aegis_inbound {{
  chain input {{
    type filter hook input priority filter; policy drop;
    iifname "lo" accept
    ct state established,related accept
    icmpv6 type {{ destination-unreachable, packet-too-big, time-exceeded, parameter-problem, echo-request, mld-listener-query, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert }} accept
    ip6 saddr fe80::/10 udp dport 546 accept
{rules}    ip saddr 192.168.0.0/16 tcp dport 1714-1764 accept
    ip saddr 192.168.0.0/16 udp dport 1714-1764 accept
  }}
}}
"#
    )
}
