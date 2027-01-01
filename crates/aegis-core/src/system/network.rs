use super::{Plan, checked};
use crate::{
    config::AegisConfig,
    distro::DistroProfile,
    dns_config::{
        pause::{BLOCKY_CONFIG, BLOCKY_QUADLET, close_config, close_quadlet},
        *,
    },
    env::SystemEnv,
    opensnitch_config::*,
    provisioner::{
        BLOCKY_IMAGE, build_or_patch_system_fw, enable_localhost_in_system_fw,
        render_blocky_quadlet, trust_container_subnets,
    },
    vpn_config::*,
};
use crate::{l10n::tr, trf};
use anyhow::{Result, anyhow, ensure};
use std::path::Path;

fn local_socket(text: &str) -> Result<std::net::SocketAddrV4> {
    let addr: std::net::SocketAddrV4 = text.parse()?;
    ensure!(
        addr.ip().is_loopback() && addr.port() != 0,
        tr("A valid local DNS address is required")
    );
    Ok(addr)
}

pub(crate) fn dns(
    env: &dyn SystemEnv,
    settings: &DnsSettings,
    scope: DnsApplyScope,
    dns: &str,
    api: &str,
) -> Result<()> {
    let (dns, api) = (local_socket(dns)?, local_socket(api)?);
    ensure!(
        dns.port() != api.port(),
        tr("The DNS port is the same as the one of the API")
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

    // The container mounts both files by inode, so it only sees the replaced copies after a restart.
    let reload = || -> Result<()> {
        if !live || !blocky_before {
            return Ok(());
        }
        checked(env, "systemctl", &["daemon-reload"])?;
        service("restart", "blocky.service")?;
        super::wait_for_blocky(env, &cfg)
    };

    if scope == DnsApplyScope::AllowlistOnly {
        plan.set("/etc/blocky/allowlist.txt", Some(&allowlist), 0o644)?;
        return plan.apply(reload, reload);
    }

    let yaml = render_blocky_config(settings, &cfg);
    plan.set(BLOCKY_CONFIG, Some(&yaml), 0o644)?;
    plan.set("/etc/blocky/allowlist.txt", Some(&allowlist), 0o644)?;

    let install =
        settings.resolution.mode == DnsMode::Blocky && !env.path_exists(Path::new(BLOCKY_QUADLET));
    if !install {
        // That of an older version let any program pause the filter.
        plan.update(BLOCKY_QUADLET, 0o644, |unit| Ok(unit.map(close_quadlet)))?;
    }

    if scope == DnsApplyScope::FilteringOnly {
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
    if install {
        let platform = crate::platform::detect_platform_with_env(env);
        let label = DistroProfile::for_platform(&platform).uses_selinux_volume_label();
        let quadlet = render_blocky_quadlet(label, dns);
        plan.set(BLOCKY_QUADLET, Some(&quadlet), 0o644)?;
    }
    let trusted_fallback = AegisConfig::load_system_report(env)
        .config
        .expected_trusted_sources;
    let activate = || -> Result<()> {
        if !live {
            return Ok(());
        }
        if install {
            // While the DNS that there was still answers.
            checked(
                env,
                "podman",
                &["pull", "--quiet", "--policy=missing", BLOCKY_IMAGE],
            )?;
        }
        checked(env, "systemctl", &["daemon-reload"])?;
        if settings.resolution.mode == DnsMode::Blocky {
            trust_container_subnets(env, &trusted_fallback)?;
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
                tr("The network interfaces could not be read")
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
        if install {
            // Its unit goes away with its file, and has to be stopped while it is still known.
            let _ = service("stop", "blocky.service");
        }
        let _ = checked(env, "systemctl", &["daemon-reload"]);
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

/// The configuration that there was, with these settings.
fn with_settings(previous: Option<&str>, settings: &OpenSnitchSettings) -> Result<String> {
    if let Some(raw) = previous {
        let json: serde_json::Value = serde_json::from_str(raw)?;
        ensure!(
            json.is_object()
                && ["FwOptions", "Rules", "Internal"]
                    .iter()
                    .all(|key| json.get(key).is_none_or(|v| v.is_object())),
            tr("The OpenSnitch file contains invalid settings")
        );
    }
    let merged = merge_opensnitch_config(previous, settings).map_err(anyhow::Error::msg)?;
    ensure!(
        &parse_opensnitch_settings(&merged) == settings,
        tr("The OpenSnitch settings cannot be verified")
    );
    Ok(merged)
}

/// Turns the firewall on, now and with the computer, blocking what nobody answers, or off.
pub(crate) fn switch_firewall(env: &dyn SystemEnv, on: bool) -> Result<()> {
    let unit = detect_opensnitch_unit(env);
    let live = env.root() == Path::new("/");
    let service = |args: &[&str]| match live {
        true => checked(env, "systemctl", args),
        false => Ok(()),
    };
    if !on {
        return service(&["disable", "--now", &unit]);
    }
    ensure!(
        !live || env.command_exists("opensnitchd"),
        tr("OpenSnitch is not installed")
    );
    let strict = AegisConfig::load_system_report(env)
        .config
        .expected_opensnitch_default
        != "allow";
    let mut plan = Plan::new(env);
    plan.update(OPENSNITCH_CONFIG_PATH, 0o644, |previous| {
        let mut settings = previous.map(parse_opensnitch_settings).unwrap_or_default();
        if strict && settings.default_action == OpenSnitchAction::Allow {
            settings.default_action = OpenSnitchAction::Deny;
        }
        with_settings(previous, &settings).map(Some)
    })?;
    // The VPN can be older than the firewall, which would block its tunnel.
    // Even without a VPN, localhost (127.0.0.0/8, including 127.0.0.53) must stay allowed.
    if let Some((server, port)) = inspect_tunnel(env).and_then(|tunnel| tunnel.endpoint_v4()) {
        plan.update(OPENSNITCH_SYSTEM_FW_PATH, 0o644, |previous| {
            build_or_patch_system_fw(previous, &server.to_string(), port).map(Some)
        })?;
    } else if env.path_exists(Path::new(OPENSNITCH_SYSTEM_FW_PATH)) {
        plan.update(OPENSNITCH_SYSTEM_FW_PATH, 0o644, |previous| {
            previous.map(enable_localhost_in_system_fw).transpose()
        })?;
    }
    let was_active = live && env.service_is_active(&unit, false);
    plan.apply(
        || {
            service(&["restart", &unit])?;
            ensure!(
                !live || env.service_is_active(&unit, false),
                tr("OpenSnitch stopped answering")
            );
            service(&["enable", &unit])
        },
        || service(&[if was_active { "restart" } else { "stop" }, &unit]),
    )
}

pub(super) fn opensnitch(
    env: &dyn SystemEnv,
    settings: Option<&OpenSnitchSettings>,
    filename: Option<&str>,
) -> Result<()> {
    let mut plan = Plan::new(env);
    match (settings, filename) {
        (Some(settings), None) => plan.update(OPENSNITCH_CONFIG_PATH, 0o644, |previous| {
            with_settings(previous, settings).map(Some)
        })?,
        (None, Some(name)) => {
            let name = validate_rule_filename(name).map_err(anyhow::Error::msg)?;
            plan.set(&format!("{OPENSNITCH_RULES_DIR}/{name}"), None, 0o644)?;
        }
        _ => anyhow::bail!(tr("Invalid OpenSnitch request")),
    }
    restart_firewall(env, plan)
}

pub(super) fn rule(env: &dyn SystemEnv, change: &RuleChange) -> Result<()> {
    let mut plan = Plan::new(env);
    let place = |file: &str| format!("{OPENSNITCH_RULES_DIR}/{file}");
    match change {
        RuleChange::Switch { filename, on } => {
            plan.update(&place(&own_rule(filename)?), 0o600, |previous| {
                let previous =
                    previous.ok_or_else(|| anyhow!(tr("That rule is no longer there")))?;
                switched(previous, *on).map(Some)
            })?;
        }
        RuleChange::Save { rule, replaces } => {
            let old = replaces.as_deref().map(own_rule).transpose()?;
            let (name, content) = rule.file(|name| {
                let file = format!("{name}.json");
                old.as_ref() != Some(&file) && env.path_exists(Path::new(&place(&file)))
            })?;
            let file = format!("{name}.json");
            if let Some(old) = old.filter(|old| *old != file) {
                plan.set(&place(&old), None, 0o600)?;
            }
            plan.set(&place(&file), Some(&content), 0o600)?;
        }
    }
    restart_firewall(env, plan)
}

/// The daemon reads everything again, and stays as it was if it does not start.
fn restart_firewall(env: &dyn SystemEnv, plan: Plan) -> Result<()> {
    let unit = detect_opensnitch_unit(env);
    let active = env.service_is_active(&unit, false);
    let reload = || {
        if active {
            checked(env, "systemctl", &["restart", &unit])?;
            ensure!(
                env.service_is_active(&unit, false),
                tr("OpenSnitch stopped answering")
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
        tr("Invalid VPN interface")
    );
    for entry in entries {
        ensure!(
            normalize_ipv4_cidr(&entry.cidr).map_err(anyhow::Error::msg)? == entry.cidr
                && !entry.label.chars().any(char::is_control),
            tr("Invalid CIDR rule")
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
            trf!("Invalid nftables rules. {error}", error = out.stderr.trim())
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

/// So that only an administrator can pause the filter.
pub(crate) fn close_filter_api(env: &dyn SystemEnv) -> Result<()> {
    let cfg = AegisConfig::load_system_report(env).config;
    let live = env.root() == Path::new("/") && env.service_is_active("blocky.service", false);
    let mut plan = Plan::new(env);
    plan.update(BLOCKY_QUADLET, 0o644, |unit| Ok(unit.map(close_quadlet)))?;
    plan.update(BLOCKY_CONFIG, 0o644, |yaml| Ok(yaml.map(close_config)))?;
    let reload = || -> Result<()> {
        if !live {
            return Ok(());
        }
        checked(env, "systemctl", &["daemon-reload"])?;
        checked(env, "systemctl", &["restart", "blocky.service"])?;
        super::wait_for_blocky(env, &cfg)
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
