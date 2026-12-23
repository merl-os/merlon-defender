use super::{Plan, checked};
use crate::{
    config::AegisConfig, dns_config::*, env::SystemEnv, opensnitch_config::*, vpn_config::*,
};
use anyhow::{Result, ensure};
use std::path::Path;

fn local_socket(text: &str) -> Result<std::net::SocketAddrV4> {
    let addr: std::net::SocketAddrV4 = text.parse()?;
    ensure!(
        addr.ip().is_loopback() && addr.port() != 0,
        "Se requiere una dirección DNS local válida"
    );
    Ok(addr)
}

pub(super) fn dns(
    env: &dyn SystemEnv,
    settings: &DnsSettings,
    scope: DnsApplyScope,
    dns: &str,
    api: &str,
) -> Result<()> {
    let (dns, api) = (local_socket(dns)?, local_socket(api)?);
    ensure!(
        dns.port() != api.port(),
        "El puerto de DNS coincide con el de la API"
    );
    validate_dns_settings(settings).map_err(anyhow::Error::msg)?;
    let cfg = AegisConfig {
        blocky_dns_server: dns.to_string(),
        blocky_api_addr: api.to_string(),
        ..Default::default()
    };
    let live = env.root() == Path::new("/");
    let blocky_before = live && env.service_is_active("blocky.service", false);
    let resolved_before = live && env.service_is_active("systemd-resolved.service", false);
    let nm = live && env.service_is_active("NetworkManager.service", false);
    let service = |verb, unit| checked(env, "systemctl", &[verb, unit]);

    let allowlist = render_allowlist_file(&settings.filtering.allowlist);
    let mut plan = Plan::new(env);

    if scope == DnsApplyScope::AllowlistOnly {
        plan.set("/etc/blocky/allowlist.txt", Some(&allowlist), 0o644)?;
        let reload = || -> Result<()> {
            if !live || !blocky_before {
                return Ok(());
            }
            if matches!(
                env.http_request(&cfg.blocky_api_addr, "POST", "/api/lists/refresh"),
                Ok((200, _))
            ) {
                return Ok(());
            }
            service("restart", "blocky.service")?;
            super::wait_for_blocky(env, &cfg)?;
            Ok(())
        };
        return plan.apply(reload, reload);
    }

    let yaml = render_blocky_config(settings, &cfg);
    plan.set("/etc/blocky/config.yml", Some(&yaml), 0o644)?;
    plan.set("/etc/blocky/allowlist.txt", Some(&allowlist), 0o644)?;

    if scope == DnsApplyScope::FilteringOnly {
        let reload = || -> Result<()> {
            if !live || !blocky_before {
                return Ok(());
            }
            service("restart", "blocky.service")?;
            super::wait_for_blocky(env, &cfg)?;
            Ok(())
        };
        return plan.apply(reload, reload);
    }

    let dropin = render_resolved_dropin(settings, &cfg);
    plan.set(
        "/etc/systemd/resolved.conf.d/10-blocky.conf",
        dropin.as_deref(),
        0o644,
    )?;
    plan.set(
        "/etc/NetworkManager/conf.d/10-blocky-dns.conf",
        dropin.as_ref().map(|_| NM_BLOCKY_DNS_CONF),
        0o644,
    )?;
    let activate = || -> Result<()> {
        if !live {
            return Ok(());
        }
        if settings.resolution.mode == DnsMode::Blocky {
            service("restart", "blocky.service")?;
            super::wait_for_blocky(env, &cfg)?;
        }
        service("restart", "systemd-resolved.service")?;
        if nm {
            service("reload", "NetworkManager.service")?;
        }
        if settings.resolution.mode != DnsMode::SystemDhcp {
            let links = env.run_cmd("ip", &["-o", "link", "show", "up"])?;
            ensure!(
                links.success,
                "No se pudieron consultar las interfaces de red"
            );
            for line in links.stdout.lines() {
                let Some(dev) = line.split(": ").nth(1).and_then(|s| s.split('@').next()) else {
                    continue;
                };
                if !["lo", "podman", "docker", "warp"]
                    .iter()
                    .any(|prefix| dev.starts_with(prefix))
                    && !dev.starts_with('-')
                {
                    checked(env, "resolvectl", &["revert", dev])?;
                }
            }
        }
        if settings.resolution.mode != DnsMode::Blocky && blocky_before {
            service("stop", "blocky.service")?;
        }
        checked(
            env,
            "systemctl",
            &["is-active", "--quiet", "systemd-resolved.service"],
        )?;
        checked(env, "resolvectl", &["status"])?;
        Ok(())
    };
    plan.apply(activate, || {
        let mut errors = Vec::new();
        for (unit, active) in [
            ("blocky.service", blocky_before),
            ("systemd-resolved.service", resolved_before),
        ] {
            if (active || env.service_is_active(unit, false))
                && let Err(e) = service(if active { "restart" } else { "stop" }, unit)
            {
                errors.push(e.to_string());
            }
        }
        if nm && let Err(e) = service("reload", "NetworkManager.service") {
            errors.push(e.to_string());
        }
        ensure!(errors.is_empty(), "{}", errors.join(" · "));
        Ok(())
    })
}

pub(super) fn opensnitch(
    env: &dyn SystemEnv,
    settings: Option<&OpenSnitchSettings>,
    filename: Option<&str>,
) -> Result<()> {
    let mut plan = Plan::new(env);
    match (settings, filename) {
        (Some(settings), None) => plan.update(OPENSNITCH_CONFIG_PATH, 0o644, |previous| {
            if let Some(raw) = previous {
                let json: serde_json::Value = serde_json::from_str(raw)?;
                ensure!(
                    json.is_object()
                        && ["FwOptions", "Rules", "Internal"]
                            .iter()
                            .all(|key| json.get(key).is_none_or(|v| v.is_object())),
                    "El archivo de OpenSnitch contiene ajustes no válidos"
                );
            }
            let merged = merge_opensnitch_config(previous, settings).map_err(anyhow::Error::msg)?;
            ensure!(
                &parse_opensnitch_settings(&merged) == settings,
                "No se pueden verificar los ajustes de OpenSnitch"
            );
            Ok(Some(merged))
        })?,
        (None, Some(name)) => {
            let name = validate_rule_filename(name).map_err(anyhow::Error::msg)?;
            plan.set(&format!("{OPENSNITCH_RULES_DIR}/{name}"), None, 0o644)?;
        }
        _ => anyhow::bail!("Solicitud de OpenSnitch no válida"),
    }
    let unit = detect_opensnitch_unit(env);
    let active = env.service_is_active(&unit, false);
    let reload = || {
        if active {
            checked(env, "systemctl", &["restart", &unit])?;
            ensure!(
                env.service_is_active(&unit, false),
                "OpenSnitch dejó de responder"
            );
        }
        Ok(())
    };
    plan.apply(reload, reload)
}

pub(super) fn cidr(
    env: &dyn SystemEnv,
    entries: &[VpnCidrException],
    interface: &str,
) -> Result<()> {
    ensure!(
        (1..=15).contains(&interface.len())
            && interface
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)),
        "Interfaz VPN no válida"
    );
    for entry in entries {
        ensure!(
            normalize_ipv4_cidr(&entry.cidr).map_err(anyhow::Error::msg)? == entry.cidr
                && !entry.label.chars().any(char::is_control),
            "Regla CIDR no válida"
        );
    }
    let conf = render_cidr_conf(entries);
    let nft = render_cidr_nft_table(entries);
    let unit = render_cidr_systemd_service(&format!("wg-quick@{interface}.service"));
    let mut plan = Plan::new(env);
    plan.set(VPN_CIDRS_CONF_PATH, Some(&conf), 0o644)?;
    plan.set(VPN_CIDRS_NFT_PATH, nft.as_deref(), 0o644)?;
    plan.set(
        VPN_CIDRS_SERVICE_PATH,
        nft.as_ref().map(|_| unit.as_str()),
        0o644,
    )?;
    let live = env.root() == Path::new("/");
    if live && let Some(nft) = &nft {
        let out = crate::sys::run_cmd_with_stdin("nft", &["-c", "-f", "-"], nft)?;
        ensure!(
            out.success,
            "Reglas de nftables no válidas. {}",
            out.stderr.trim()
        );
    }
    let reload = || {
        if !live {
            return Ok(());
        }
        checked(env, "systemctl", &["daemon-reload"])?;
        if env.path_exists(Path::new(VPN_CIDRS_NFT_PATH)) {
            checked(env, "systemctl", &["enable", "aegis-vpn-cidrs.service"])?;
            checked(env, "nft", &["-f", VPN_CIDRS_NFT_PATH])?;
        } else {
            if env
                .run_cmd("systemctl", &["is-enabled", "aegis-vpn-cidrs.service"])?
                .success
            {
                checked(env, "systemctl", &["disable", "aegis-vpn-cidrs.service"])?;
            }
            if env
                .run_cmd("nft", &["list", "table", "inet", "aegis_vpn_cidrs"])?
                .success
            {
                checked(env, "nft", &["delete", "table", "inet", "aegis_vpn_cidrs"])?;
            }
        }
        Ok(())
    };
    plan.apply(reload, reload)
}

#[test]
fn rejects_bad_settings_before_mutating_a_sysroot() {
    let dir = tempfile::tempdir().unwrap();
    let env = crate::env::ChrootFsEnv::new(dir.path().into(), true, None);
    assert!(
        dns(
            &env,
            &DnsSettings::default(),
            DnsApplyScope::Full,
            "0.0.0.0:53",
            "127.0.0.1:4000"
        )
        .is_err()
    );
    let mut bad_filter = DnsSettings::default();
    bad_filter
        .filtering
        .custom_lists
        .push("http://127.0.0.1/bad.txt".into());
    assert!(
        dns(
            &env,
            &bad_filter,
            DnsApplyScope::FilteringOnly,
            "127.0.0.1:5354",
            "127.0.0.1:4000"
        )
        .is_err()
    );
    assert!(cidr(&env, &[], "bogus\nname").is_err());
    assert!(opensnitch(&env, None, Some("../other.json")).is_err());
    env.write_file(Path::new(OPENSNITCH_CONFIG_PATH), "{invalid", 0o644)
        .unwrap();
    assert!(opensnitch(&env, Some(&OpenSnitchSettings::default()), None).is_err());
    assert_eq!(
        env.read_file(Path::new(OPENSNITCH_CONFIG_PATH)).unwrap(),
        "{invalid"
    );
}
