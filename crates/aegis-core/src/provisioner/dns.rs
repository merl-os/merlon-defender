use super::files::{write_if_missing, write_managed};
use super::firewall::physical_interfaces;
use super::{ExecutedStep, ProvisionOptions};
use crate::config::AegisConfig;
use crate::distro::DistroProfile;
use crate::env::SystemEnv;
use anyhow::Result;
use std::path::Path;

pub(super) fn step_blocky(
    cfg: &AegisConfig,
    profile: &DistroProfile,
    env: &dyn SystemEnv,
    opts: &ProvisionOptions,
) -> Result<ExecutedStep> {
    let mut changed = false;
    changed |= write_managed(
        env,
        Path::new("/etc/blocky/config.yml"),
        BLOCKY_CONFIG_YML,
        0o644,
        opts.dry_run,
    )?;
    changed |= write_if_missing(
        env,
        Path::new("/etc/blocky/allowlist.txt"),
        BLOCKY_ALLOWLIST_TXT,
        0o644,
        opts.dry_run,
    )?;

    let quadlet = render_blocky_quadlet(profile.uses_selinux_volume_label());
    changed |= write_managed(
        env,
        Path::new("/etc/containers/systemd/blocky.container"),
        &quadlet,
        0o644,
        opts.dry_run,
    )?;

    if !opts.dry_run {
        let _ = env.run_privileged("podman", &["pull", "ghcr.io/0xerr0r/blocky:latest"], false)?;
        let _ = env.run_privileged("systemctl", &["daemon-reload"], false)?;
        let _ = env.run_privileged("systemctl", &["restart", "blocky.service"], false)?;

        // Poll Blocky local API before redirecting host DNS so we never strand DNS
        if !opts.container_mode && !env.is_container_mode() {
            let mut ready = false;
            for _ in 0..20 {
                if let Ok((200, _)) =
                    env.http_request(&cfg.blocky_api_addr, "GET", "/api/blocking/status")
                {
                    ready = true;
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(250));
            }
            if !ready {
                anyhow::bail!(
                    "Blocky failed to answer on {} before switching system DNS",
                    cfg.blocky_api_addr
                );
            }
        }
    }

    changed |= write_managed(
        env,
        Path::new("/etc/systemd/resolved.conf.d/10-blocky.conf"),
        RESOLVED_BLOCKY_CONF,
        0o644,
        opts.dry_run,
    )?;
    changed |= write_managed(
        env,
        Path::new("/etc/systemd/resolved.conf.d/20-disable-llmnr.conf"),
        RESOLVED_NO_LLMNR_CONF,
        0o644,
        opts.dry_run,
    )?;
    // CRITICAL: both dns=none AND systemd-resolved=false prevent DHCP ISP DNS leaks
    changed |= write_managed(
        env,
        Path::new("/etc/NetworkManager/conf.d/10-blocky-dns.conf"),
        NM_NO_DNS_CONF,
        0o644,
        opts.dry_run,
    )?;

    if !opts.dry_run {
        if let Err(err) = env.create_symlink(
            Path::new("../run/systemd/resolve/stub-resolv.conf"),
            Path::new("/etc/resolv.conf"),
        ) && !(opts.container_mode || env.is_container_mode())
        {
            return Err(err);
        }
        let _ = env.run_privileged("systemctl", &["restart", "NetworkManager.service"], false);

        // Revert stale per-link DHCP DNS servers from systemd-resolved
        let mut ifaces = physical_interfaces(env);
        if ifaces.is_empty() {
            ifaces.push("enp7s0".into());
        }
        for iface in ifaces {
            let _ = env.run_privileged("resolvectl", &["revert", &iface], false);
        }
        let _ = env.run_privileged(
            "systemctl",
            &["enable", "--now", "systemd-resolved.service"],
            false,
        );
        let _ = env.run_privileged("systemctl", &["restart", "systemd-resolved.service"], false);
    }

    Ok(ExecutedStep {
        id: "blocky".into(),
        module: "network-dns".into(),
        description: "Configure Blocky DNS (Quad9 + DNS4EU + HaGeZi PRO++/TIF) and zero-leak systemd-resolved".into(),
        changed: changed || opts.dry_run,
        skipped: false,
        note: if profile.uses_selinux_volume_label() {
            Some("Quadlet volumes labeled :ro,Z for SELinux".into())
        } else {
            Some("Quadlet volumes mounted :ro (non-SELinux profile)".into())
        },
    })
}

fn render_blocky_quadlet(use_selinux_z: bool) -> String {
    let label = if use_selinux_z { ":ro,Z" } else { ":ro" };
    format!(
        "[Unit]
Description=Blocky DNS Proxy & Ad-Blocker
Wants=network-online.target
After=network-online.target
Before=nss-lookup.target

[Container]
Image=ghcr.io/0xerr0r/blocky:latest
ContainerName=blocky
AutoUpdate=registry
Timezone=local
DNS=9.9.9.9
PublishPort=127.0.0.1:5354:5354/udp
PublishPort=127.0.0.1:5354:5354/tcp
PublishPort=127.0.0.1:4000:4000/tcp
Volume=/etc/blocky/config.yml:/app/config.yml{label}
Volume=/etc/blocky/allowlist.txt:/app/allowlist.txt{label}
ReadOnly=true
Tmpfs=/tmp:rw,noexec,nosuid,size=64m
NoNewPrivileges=true
DropCapability=ALL

[Service]
Restart=always
RestartSec=3
TimeoutStartSec=120

[Install]
WantedBy=multi-user.target
"
    )
}

const BLOCKY_CONFIG_YML: &str = r#"# yaml-language-server: $schema=https://raw.githubusercontent.com/0xERR0R/blocky/main/docs/config.schema.json
ports:
  dns: 5354
  http: 4000

connectIPVersion: v4

upstreams:
  init:
    strategy: fast
  strategy: parallel_best
  timeout: 2s
  groups:
    default:
      - https://dns.quad9.net/dns-query
      - tcp-tls:dns.quad9.net:853
      - https://protective.joindns4.eu/dns-query
      - tcp-tls:protective.joindns4.eu:853

bootstrapDns:
  - upstream: tcp-tls:dns.quad9.net:853
    ips:
      - 9.9.9.9
      - 149.112.112.112
  - upstream: tcp-tls:protective.joindns4.eu:853
    ips:
      - 86.54.11.1
      - 86.54.11.201

blocking:
  blockType: zeroIp
  blockTTL: 1m
  loading:
    strategy: fast
    refreshPeriod: 6h
    downloads:
      timeout: 60s
      attempts: 5
      cooldown: 10s
  denylists:
    strict:
      - https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro.plus-onlydomains.txt
    security:
      - https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif-onlydomains.txt
  allowlists:
    strict:
      - /app/allowlist.txt
    security:
      - /app/allowlist.txt
  clientGroupsBlock:
    default:
      - strict
      - security

caching:
  minTime: 5m
  maxTime: 30m
  prefetching: true
  prefetchExpires: 2h
  prefetchThreshold: 5
  cacheTimeNegative: 30m

ede:
  enable: true

log:
  level: info
  format: text
  timestamp: true
  privacy: false
"#;

const BLOCKY_ALLOWLIST_TXT: &str = "# Local Blocky allowlist (one domain per line)\n";

const RESOLVED_BLOCKY_CONF: &str = "[Resolve]\nDNS=127.0.0.1:5354\nFallbackDNS=\nDomains=~.\nDNSStubListener=yes\nDNSSEC=no\nCache=no-negative\n";

const RESOLVED_NO_LLMNR_CONF: &str = "[Resolve]\nLLMNR=no\nMulticastDNS=no\n";

const NM_NO_DNS_CONF: &str = "[main]\ndns=none\nsystemd-resolved=false\n";
