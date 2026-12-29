use crate::dns_config::pause::{BLOCKY_QUADLET, PAUSED_UNTIL, close_config};
use crate::dns_config::{
    DnsSettings, NM_BLOCKY_DNS_CONF, render_blocky_config, render_resolved_dropin,
};
use crate::{l10n::tr, trf};
pub(crate) const BLOCKY_IMAGE: &str = "ghcr.io/0xerr0r/blocky@sha256:04a5467be7b950b04e0070a50bf6d5e8b701f60ca58dc5753f514390dc884092";

use super::files::{write_if_missing, write_managed};
use super::firewall::physical_interfaces;
use super::{Commands, ExecutedStep, ProvisionOptions};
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
    let defaults = DnsSettings::default();
    let config = render_blocky_config(&defaults, cfg);
    let resolved = render_resolved_dropin(&defaults, cfg).expect("Blocky uses a resolved file");
    let dns: std::net::SocketAddrV4 = cfg.blocky_dns_server.parse()?;
    let api: std::net::SocketAddrV4 = cfg.blocky_api_addr.parse()?;
    anyhow::ensure!(
        dns.ip().is_loopback()
            && api.ip().is_loopback()
            && dns.port() != 0
            && api.port() != 0
            && dns.port() != api.port(),
        tr("Invalid Blocky addresses")
    );
    let mut changed = false;
    let mut commands = Commands::new(env);
    let yaml = Path::new("/etc/blocky/config.yml");
    let resolver = Path::new("/etc/systemd/resolved.conf.d/10-blocky.conf");
    let nm = Path::new("/etc/NetworkManager/conf.d/10-blocky-dns.conf");
    // A previous choice of DHCP intentionally removes both drop-ins. A
    // missing file on an existing setup is not consent to re-enable Blocky.
    let previous = [yaml, resolver, nm].iter().any(|p| env.path_exists(p));
    let use_blocky = !previous
        || (env
            .read_file(resolver)
            .is_ok_and(|text| text.lines().any(|l| l == format!("DNS={dns}")))
            && env.path_exists(nm));
    let quadlet_path = Path::new(BLOCKY_QUADLET);
    if previous && !env.path_exists(quadlet_path) {
        return Ok(preserved(false));
    }
    let quadlet = render_blocky_quadlet(profile.uses_selinux_volume_label(), dns);
    changed |= write_managed(env, quadlet_path, &quadlet, 0o644, opts.dry_run)?;
    if !use_blocky {
        return Ok(preserved(changed));
    }
    changed |= write_if_missing(env, yaml, &config, 0o644, opts.dry_run)?;
    if let Ok(existing) = env.read_file(yaml) {
        changed |= write_managed(env, yaml, &close_config(&existing), 0o644, opts.dry_run)?;
    }
    changed |= write_if_missing(
        env,
        Path::new("/etc/blocky/allowlist.txt"),
        BLOCKY_ALLOWLIST_TXT,
        0o644,
        opts.dry_run,
    )?;

    if !opts.dry_run {
        for (command, args) in [
            ("podman", &["pull", BLOCKY_IMAGE][..]),
            ("systemctl", &["daemon-reload"]),
            ("systemctl", &["restart", "blocky.service"]),
        ] {
            let out = env.run_cmd(command, args)?;
            anyhow::ensure!(
                out.success,
                trf!(
                    "Blocky could not be prepared with {command}. {error}",
                    error = out.stderr.trim(),
                    command
                )
            );
        }
        if !opts.container_mode && !env.is_container_mode() {
            crate::system::wait_for_blocky(env, cfg)?;
        }
    }

    changed |= write_if_missing(env, resolver, &resolved, 0o644, opts.dry_run)?;
    changed |= write_managed(
        env,
        Path::new("/etc/systemd/resolved.conf.d/20-disable-llmnr.conf"),
        RESOLVED_NO_LLMNR_CONF,
        0o644,
        opts.dry_run,
    )?;
    // CRITICAL: both dns=none AND systemd-resolved=false prevent DHCP ISP DNS leaks
    changed |= write_if_missing(env, nm, NM_BLOCKY_DNS_CONF, 0o644, opts.dry_run)?;

    if !opts.dry_run {
        // A container's resolver is commonly a bind mount owned by its runtime.
        if !(opts.container_mode || env.is_container_mode()) {
            changed |= super::files::install_resolver(env)?;
        }
        if env.service_is_active("NetworkManager.service", false) {
            commands.run("systemctl", &["restart", "NetworkManager.service"]);
        }

        // Revert stale per-link DHCP DNS servers from systemd-resolved
        for iface in physical_interfaces(env) {
            commands.run("resolvectl", &["revert", &iface]);
        }
        commands.run(
            "systemctl",
            &["enable", "--now", "systemd-resolved.service"],
        );
        commands.run("systemctl", &["restart", "systemd-resolved.service"]);
    }

    Ok(ExecutedStep {
        id: "blocky".into(),
        module: "network-dns".into(),
        description: tr("Set up Blocky and local DNS resolution").into(),
        changed: changed || opts.dry_run,
        skipped: false,
        note: if profile.uses_selinux_volume_label() {
            Some(tr("Read-only volumes with SELinux labels").into())
        } else {
            Some(tr("Volumes mounted read-only").into())
        },
        failures: commands.failures,
    })
}

fn preserved(changed: bool) -> ExecutedStep {
    ExecutedStep {
        id: "blocky".into(),
        module: "network-dns".into(),
        description: tr("Keep the existing DNS configuration").into(),
        changed,
        skipped: !changed,
        note: Some(
            tr("To change the DNS mode, use the network section of the application.").into(),
        ),
        failures: Vec::new(),
    }
}

/// The port of its API is not published: `dns_config::pause` tells why.
/// With the time zone of the computer it would not start in one that has none yet.
pub(crate) fn render_blocky_quadlet(use_selinux_z: bool, dns: std::net::SocketAddrV4) -> String {
    let dns_port = dns.port();
    let label = if use_selinux_z { ":ro,Z" } else { ":ro" };
    format!(
        "[Unit]
Description=Blocky DNS Proxy & Ad-Blocker
Wants=network-online.target
After=network-online.target
Before=nss-lookup.target

[Container]
Image={BLOCKY_IMAGE}
ContainerName=blocky
DNS=9.9.9.9
PublishPort={dns}:{dns_port}/udp
PublishPort={dns}:{dns_port}/tcp
Volume=/etc/blocky/config.yml:/app/config.yml{label}
Volume=/etc/blocky/allowlist.txt:/app/allowlist.txt{label}
Volume=blocky-lists:/app/cache
ReadOnly=true
Tmpfs=/tmp:rw,noexec,nosuid,size=64m
NoNewPrivileges=true
DropCapability=ALL

[Service]
ExecStopPost=-/usr/bin/rm -f {PAUSED_UNTIL}
Restart=always
RestartSec=3
TimeoutStartSec=120

[Install]
WantedBy=multi-user.target
"
    )
}

const BLOCKY_ALLOWLIST_TXT: &str = "# Local Blocky allowlist (one domain per line)\n";

const RESOLVED_NO_LLMNR_CONF: &str = "[Resolve]\nLLMNR=no\nMulticastDNS=no\n";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns_config::{
        CuratedDnsProvider, DnsMode, DnsResolutionSettings, DnsUpstream,
        apply_dns_settings_with_env,
    };
    use crate::env::ChrootFsEnv;
    #[test]
    fn bootstrap_respects_dns_choices_and_uses_the_same_renderer() {
        let dir = tempfile::tempdir().unwrap();
        let env = ChrootFsEnv::new(dir.path().into(), true, None);
        let profile = DistroProfile::for_platform(&crate::platform::detect_platform_with_env(&env));
        let cfg = AegisConfig::default();
        let apply = || {
            step_blocky(
                &cfg,
                &profile,
                &env,
                &ProvisionOptions {
                    container_mode: true,
                    ..Default::default()
                },
            )
            .unwrap()
        };
        apply();
        let yaml = Path::new("/etc/blocky/config.yml");
        let resolved = Path::new("/etc/systemd/resolved.conf.d/10-blocky.conf");
        assert_eq!(
            env.read_file(yaml).unwrap(),
            render_blocky_config(&DnsSettings::default(), &cfg)
        );
        for mode in DnsMode::ALL {
            let settings = DnsSettings {
                resolution: DnsResolutionSettings {
                    mode: *mode,
                    upstream: DnsUpstream::single(CuratedDnsProvider::Cloudflare),
                    log_privacy: true,
                    ..Default::default()
                },
                ..Default::default()
            };
            assert!(apply_dns_settings_with_env(&settings, &cfg, false, &env).success);
            apply();
            assert_eq!(
                env.read_file(yaml).unwrap(),
                render_blocky_config(&settings, &cfg)
            );
            assert_eq!(
                env.read_file(resolved).ok(),
                render_resolved_dropin(&settings, &cfg)
            );
            assert_eq!(
                env.path_exists(Path::new("/etc/NetworkManager/conf.d/10-blocky-dns.conf")),
                *mode != DnsMode::SystemDhcp
            );
        }
    }
}
