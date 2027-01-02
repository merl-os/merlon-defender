use crate::config::AegisConfig;
use crate::env::SystemEnv;
use crate::model::{
    ActionOutcome, ActionSpec, CheckResult, DistroKind, InboundFirewall, PlatformInfo, ShieldReport,
};
use crate::opensnitch_config::{detect_opensnitch_unit, is_waiting, vpn_server, who_asks};
use crate::provisioner::{NFTABLES_RULES_PATH, NFTABLES_SERVICE, container_subnets};
use crate::services::ServiceAction;
use crate::shields::Shield;
use crate::system::control_service;
use std::path::Path;

mod vpn_exclusion;
pub use vpn_exclusion::check_opensnitch_warp_exclusion;

/// Asks FirewallD without `firewall-cmd`, which starts Python each time.
fn firewalld_call(env: &dyn SystemEnv, interface: &str, method: &str) -> Option<serde_json::Value> {
    let out = env
        .run_cmd(
            "busctl",
            &[
                "--system",
                "--auto-start=no",
                "--timeout=5s",
                "--json=short",
                "call",
                "org.fedoraproject.FirewallD1",
                "/org/fedoraproject/FirewallD1",
                interface,
                method,
            ],
        )
        .ok()
        .filter(|out| out.success)?;
    let mut reply: serde_json::Value = serde_json::from_str(&out.stdout).ok()?;
    Some(reply.get_mut("data")?.get_mut(0)?.take())
}

/// Default zone and the interfaces and sources of the active ones.
fn firewalld_zones(env: &dyn SystemEnv) -> (String, String) {
    const FIREWALLD: &str = "org.fedoraproject.FirewallD1";
    if env.is_live_desktop()
        && let Some(serde_json::Value::String(default)) =
            firewalld_call(env, FIREWALLD, "getDefaultZone")
        && let Some(active) =
            firewalld_call(env, "org.fedoraproject.FirewallD1.zone", "getActiveZones")
    {
        return (default, active.to_string());
    }
    let ask = |option| {
        env.run_cmd("firewall-cmd", &[option])
            .map(|out| out.stdout)
            .unwrap_or_default()
    };
    (
        ask("--get-default-zone").trim().to_owned(),
        ask("--get-active-zones"),
    )
}

/// Whether the service of nftables loads our file too when it starts.
fn loads_ours(env: &dyn SystemEnv) -> bool {
    ["/etc/nftables.conf", "/etc/sysconfig/nftables.conf"]
        .iter()
        .filter_map(|path| env.read_file(Path::new(path)).ok())
        .any(|text| {
            text.lines()
                .filter_map(|line| line.trim().strip_prefix("include"))
                .map(|file| file.trim().trim_end_matches(';').trim_matches('"'))
                .any(|file| {
                    matches!(
                        file,
                        "/etc/nftables.d/*.nft"
                            | "/etc/nftables.d/*"
                            | "/etc/nftables.d/aegis-inbound.nft"
                    )
                })
        })
}

pub struct FirewallsShield;

impl FirewallsShield {
    fn inspect_inbound(
        cfg: &AegisConfig,
        platform: &PlatformInfo,
        env: &dyn SystemEnv,
    ) -> CheckResult {
        match platform.inbound_firewall {
            InboundFirewall::Firewalld => {
                let fw_active = env.service_is_active("firewalld.service", false);
                if !fw_active {
                    return CheckResult::critical(
                        "firewalld-zone",
                        "Inbound Firewall (firewalld)",
                        "firewalld.service is inactive",
                        "Enable firewalld with `sudo systemctl enable --now firewalld.service`",
                        30,
                    );
                }

                let (def_zone, active_zones) = firewalld_zones(env);
                let blocky_present = env
                    .path_exists(Path::new(crate::dns_config::pause::BLOCKY_QUADLET))
                    || env.service_is_active("blocky.service", false);
                let expected = if blocky_present {
                    container_subnets(env, &cfg.expected_trusted_sources)
                } else {
                    Vec::new()
                };
                let trusted_ok = expected.iter().all(|src| active_zones.contains(src));

                if def_zone == cfg.expected_firewall_zone && trusted_ok {
                    CheckResult::ok(
                        "firewalld-zone",
                        "Inbound Firewall (firewalld)",
                        format!("Active in `{def_zone}` default zone; container subnet(s) trusted"),
                        30,
                    )
                } else if def_zone == cfg.expected_firewall_zone {
                    let add = expected
                        .iter()
                        .map(|s| format!("--add-source={s}"))
                        .collect::<Vec<_>>()
                        .join(" ");
                    CheckResult::warn(
                        "firewalld-zone",
                        "Inbound Firewall (firewalld)",
                        format!(
                            "Default zone is `{def_zone}`, but expected trusted source(s) missing"
                        ),
                        format!(
                            "Run `sudo firewall-cmd --permanent --zone=trusted {add} && sudo firewall-cmd --reload`"
                        ),
                        30,
                    )
                } else {
                    CheckResult::warn(
                        "firewalld-zone",
                        "Inbound Firewall (firewalld)",
                        format!(
                            "Default zone is `{def_zone}` (expected `{}`)",
                            cfg.expected_firewall_zone
                        ),
                        format!(
                            "Set default zone to `{}` to drop unsolicited inbound traffic",
                            cfg.expected_firewall_zone
                        ),
                        30,
                    )
                }
            }
            InboundFirewall::Ufw => {
                let ufw_out = env
                    .run_cmd("ufw", &["status", "verbose"])
                    .ok()
                    .filter(|o| o.success)
                    .map(|o| o.stdout)
                    .unwrap_or_default();
                let ufw_lower = ufw_out.to_lowercase();
                let active = ufw_lower.contains("status: active")
                    && env.service_is_active("ufw.service", false);

                if !active {
                    return CheckResult::critical(
                        "firewalld-zone",
                        "Inbound Firewall (ufw)",
                        "ufw is inactive or disabled",
                        "Run `sudo ufw default deny incoming && sudo ufw enable`",
                        30,
                    );
                }

                let deny_incoming = ufw_lower.contains("deny (incoming)");
                let user_rules = env
                    .read_file_trimmed(Path::new("/etc/ufw/user.rules"))
                    .unwrap_or_default();
                let blocky_present = env
                    .path_exists(Path::new(crate::dns_config::pause::BLOCKY_QUADLET))
                    || env.service_is_active("blocky.service", false);
                let expected = if blocky_present {
                    container_subnets(env, &cfg.expected_trusted_sources)
                } else {
                    Vec::new()
                };
                let trusted_ok = expected
                    .iter()
                    .all(|src| ufw_out.contains(src) || user_rules.contains(src));

                if deny_incoming && trusted_ok {
                    CheckResult::ok(
                        "firewalld-zone",
                        "Inbound Firewall (ufw)",
                        "Active with default deny incoming; container subnet(s) allowed",
                        30,
                    )
                } else if !deny_incoming {
                    CheckResult::warn(
                        "firewalld-zone",
                        "Inbound Firewall (ufw)",
                        "ufw active, but default incoming policy is not `deny`",
                        "Run `sudo ufw default deny incoming`",
                        30,
                    )
                } else {
                    let first = expected
                        .first()
                        .map(String::as_str)
                        .unwrap_or("10.88.0.0/16");
                    CheckResult::warn(
                        "firewalld-zone",
                        "Inbound Firewall (ufw)",
                        "ufw active, but container subnet(s) missing allow rule",
                        format!("Run `sudo ufw allow from {first}`"),
                        30,
                    )
                }
            }
            InboundFirewall::Nftables => {
                let ours_active = env.service_is_active(NFTABLES_SERVICE, false);
                let nft_active = ours_active || env.service_is_active("nftables.service", false);
                let conf = env
                    .read_file_trimmed(Path::new(NFTABLES_RULES_PATH))
                    .unwrap_or_default();
                // What is loaded counts. Only an administrator can see it: the others have to
                // believe the file, if it is one of those that the service loads.
                let rules = match env.run_cmd("nft", &["list", "table", "inet", "aegis_inbound"]) {
                    Ok(out) if out.success => out.stdout,
                    Ok(out)
                        if out.stderr.contains("not permitted")
                            && (ours_active || loads_ours(env)) =>
                    {
                        conf
                    }
                    _ => String::new(),
                };
                let has_drop = rules.contains("policy drop");
                let expected = container_subnets(env, &cfg.expected_trusted_sources);
                let trusted_ok = expected.iter().all(|src| rules.contains(src));

                if nft_active && has_drop && trusted_ok {
                    CheckResult::ok(
                        "firewalld-zone",
                        "Inbound Firewall (nftables)",
                        "Active `inet aegis_inbound` with policy drop; container subnet(s) trusted",
                        30,
                    )
                } else if !nft_active {
                    CheckResult::critical(
                        "firewalld-zone",
                        "Inbound Firewall (nftables)",
                        "aegis-firewall.service and nftables.service are inactive",
                        "Load `/etc/nftables.d/aegis-inbound.nft` with `sudo aegisctl bootstrap`",
                        30,
                    )
                } else {
                    CheckResult::warn(
                        "firewalld-zone",
                        "Inbound Firewall (nftables)",
                        "nftables active, but Aegis drop-policy inbound table is incomplete",
                        "Load `/etc/nftables.d/aegis-inbound.nft` with `sudo aegisctl bootstrap`",
                        30,
                    )
                }
            }
            InboundFirewall::None => CheckResult::critical(
                "firewalld-zone",
                "Inbound Firewall",
                "No supported inbound packet filter (firewalld/ufw/nftables) detected",
                "Install and enable `firewalld`, `ufw`, or `nftables`",
                30,
            ),
        }
    }
}

impl Shield for FirewallsShield {
    fn id(&self) -> &'static str {
        "firewalls"
    }

    fn name(&self) -> &'static str {
        "Firewalls"
    }

    fn tagline(&self) -> &'static str {
        "Inbound drop-zone packet filter (firewalld/ufw/nftables) and outbound eBPF app firewall (OpenSnitch)"
    }

    fn inspect_with_env(
        &self,
        cfg: &AegisConfig,
        platform: &PlatformInfo,
        env: &dyn SystemEnv,
    ) -> ShieldReport {
        let mut checks = Vec::new();

        // 1. Inbound firewall (distro-aware: firewalld / ufw / nftables)
        checks.push(Self::inspect_inbound(cfg, platform, env));

        // 2. OpenSnitch daemon, and who asks about the new connections
        let unit = detect_opensnitch_unit(env);
        let os_daemon = env.service_is_active(&unit, false);
        let asked = who_asks(env).is_some();
        let rules_count = env
            .list_dir(Path::new("/etc/opensnitchd/rules"))
            .map(|v| v.len())
            .unwrap_or(0);

        if os_daemon && asked {
            checks.push(CheckResult::ok(
                "opensnitch-daemon",
                "Outbound App Firewall (OpenSnitch)",
                format!("Active, and it asks about new connections ({rules_count} saved rules)"),
                30,
            ));
        } else if os_daemon && is_waiting(env) {
            checks.push(CheckResult::warn(
                "opensnitch-daemon",
                "Outbound App Firewall (OpenSnitch)",
                format!("Active ({rules_count} rules), but it does not ask before the first setup"),
                "Choose how to protect this computer in Security, or with `aegisctl setup`",
                30,
            ));
        } else if os_daemon {
            checks.push(CheckResult::warn(
                "opensnitch-daemon",
                "Outbound App Firewall (OpenSnitch)",
                format!("Active ({rules_count} rules), but nobody asks about new connections"),
                "Keep the monitor of Security running (aegis-watchd), or open the window of OpenSnitch",
                30,
            ));
        } else if (platform.distro_kind == DistroKind::Bluefin || platform.is_bootc)
            && env.path_exists(Path::new("/etc/aegis/bootc/Containerfile.aegis"))
            && !env.command_exists("opensnitchd")
        {
            checks.push(CheckResult::warn(
                "opensnitch-daemon",
                "Outbound App Firewall (OpenSnitch)",
                "bootc Containerfile & /etc/opensnitchd configs staged — awaiting bootc image rebuild/reboot",
                "Rebuild and switch to your derived bootc image with `/etc/aegis/bootc/Containerfile.aegis`",
                30,
            ));
        } else {
            checks.push(CheckResult::critical(
                "opensnitch-daemon",
                "Outbound App Firewall (OpenSnitch)",
                format!("{unit} is STOPPED — outbound apps are not filtered"),
                "Start OpenSnitch with `aegisctl action opensnitch-toggle` (ensure WARP exclusion is applied first)",
                30,
            ));
        }

        // 3. OpenSnitch DefaultAction
        if let Some(raw) = env.read_file_trimmed(Path::new("/etc/opensnitchd/default-config.json"))
        {
            let expected = cfg.expected_opensnitch_default.to_lowercase();
            let actual = serde_json::from_str::<serde_json::Value>(&raw)
                .ok()
                .and_then(|v| {
                    v.get("DefaultAction")
                        .and_then(|a| a.as_str())
                        .map(|s| s.to_lowercase())
                })
                .unwrap_or_else(|| "unknown".into());

            if !os_daemon {
                checks.push(CheckResult::na(
                    "opensnitch-policy",
                    "OpenSnitch Default Policy",
                    "OpenSnitch is stopped: its policy is not in force",
                ));
            } else if actual == expected {
                checks.push(CheckResult::ok(
                    "opensnitch-policy",
                    "OpenSnitch Default Policy",
                    format!("DefaultAction is `{actual}` (strict allowlist mode)"),
                    20,
                ));
            } else {
                checks.push(CheckResult::warn(
                    "opensnitch-policy",
                    "OpenSnitch Default Policy",
                    format!("DefaultAction is `{actual}` (recommended `{expected}`)"),
                    "Set DefaultAction to `deny` once baseline app rules are saved",
                    20,
                ));
            }
        } else {
            checks.push(CheckResult::na(
                "opensnitch-policy",
                "OpenSnitch Default Policy",
                "/etc/opensnitchd/default-config.json not found",
            ));
        }

        // 4. OpenSnitch exclusion of the outer tunnel (without it, deny mode locks the VPN out)
        let id = "opensnitch-warp-excl";
        let title = "OpenSnitch VPN Tunnel Exclusion";
        let sys_fw_path = Path::new("/etc/opensnitchd/system-fw.json");
        let server = vpn_server(cfg, env);
        checks.push(match server {
            _ if !env.path_exists(sys_fw_path) => {
                CheckResult::na(id, title, "/etc/opensnitchd/system-fw.json not present")
            }
            None => CheckResult::na(id, title, "There is no VPN"),
            Some((ip, port)) => {
                let rules = env.read_file_trimmed(sys_fw_path).unwrap_or_default();
                if check_opensnitch_warp_exclusion(&rules, &ip, &port.to_string()) {
                    let detail = format!("The VPN server ({ip}:{port}/udp) is excluded in system-fw.json");
                    CheckResult::ok(id, title, detail, 20)
                } else {
                    CheckResult::critical(
                        id,
                        title,
                        format!("The VPN server ({ip}:{port}/udp) is NOT excluded in system-fw.json — deny mode will drop its handshakes"),
                        "Set up the VPN again from Security, which excludes its server",
                        20,
                    )
                }
            }
        });

        ShieldReport::from_checks(
            self.id(),
            self.name(),
            self.tagline(),
            checks,
            self.actions_with_env(cfg, platform, env),
        )
    }

    fn actions_with_env(
        &self,
        _cfg: &AegisConfig,
        _platform: &PlatformInfo,
        env: &dyn SystemEnv,
    ) -> Vec<ActionSpec> {
        let unit = detect_opensnitch_unit(env);
        let os_active = env.service_is_active(&unit, false);
        vec![
            ActionSpec {
                id: "opensnitch-toggle".into(),
                shield_id: self.id().into(),
                label: if os_active {
                    "Stop OpenSnitch".into()
                } else {
                    "Start OpenSnitch".into()
                },
                description: format!("Start or stop {unit}"),
                requires_root: true,
            },
            ActionSpec {
                id: "opensnitch-restart".into(),
                shield_id: self.id().into(),
                label: "Restart OpenSnitch".into(),
                description: format!("Restart {unit} and reload nftables rules"),
                requires_root: true,
            },
        ]
    }

    fn execute_action_with_env(
        &self,
        action_id: &str,
        _cfg: &AegisConfig,
        prefer_pkexec: bool,
        env: &dyn SystemEnv,
    ) -> Option<ActionOutcome> {
        let unit = detect_opensnitch_unit(env);
        match action_id {
            "opensnitch-toggle" => {
                let active = env.service_is_active(&unit, false);
                let verb = if active { "stop" } else { "start" };
                let action = if active {
                    ServiceAction::Stop
                } else {
                    ServiceAction::Start
                };
                let res = control_service(action, &unit, prefer_pkexec, env);
                if res.as_ref().is_ok_and(|out| out.success) {
                    crate::choices::service_changed(&unit, verb, env);
                }
                Some(match res {
                    Ok(out) if out.success => ActionOutcome {
                        action_id: action_id.into(),
                        success: true,
                        message: format!("{unit} {}.", if active { "stopped" } else { "started" }),
                    },
                    Ok(out) => ActionOutcome {
                        action_id: action_id.into(),
                        success: false,
                        message: format!("systemctl {verb} failed: {}", out.stderr.trim()),
                    },
                    Err(e) => ActionOutcome {
                        action_id: action_id.into(),
                        success: false,
                        message: format!("Failed to toggle OpenSnitch: {e}"),
                    },
                })
            }
            "opensnitch-restart" => {
                let res = control_service(ServiceAction::Restart, &unit, prefer_pkexec, env);
                Some(match res {
                    Ok(out) if out.success => ActionOutcome {
                        action_id: action_id.into(),
                        success: true,
                        message: format!("{unit} restarted."),
                    },
                    Ok(out) => ActionOutcome {
                        action_id: action_id.into(),
                        success: false,
                        message: format!("Restart failed: {}", out.stderr.trim()),
                    },
                    Err(e) => ActionOutcome {
                        action_id: action_id.into(),
                        success: false,
                        message: format!("Failed to restart OpenSnitch: {e}"),
                    },
                })
            }
            _ => None,
        }
    }
}

#[test]
fn a_file_of_nftables_only_counts_if_it_is_loaded() {
    let dir = tempfile::tempdir().unwrap();
    let env = crate::env::ChrootFsEnv::new(dir.path().into(), true, None);
    let write = |path: &str, text: &str| env.write_file(Path::new(path), text, 0o644).unwrap();
    for (text, loaded) in [
        ("include \"/etc/nftables.d/*.nft\"\n", true),
        (
            "flush ruleset\ninclude \"/etc/nftables.d/aegis-inbound.nft\";\n",
            true,
        ),
        ("# include \"/etc/nftables.d/*.nft\"\n", false),
        ("include \"/etc/nftables/main.nft\"\n", false),
    ] {
        write("/etc/sysconfig/nftables.conf", text);
        assert_eq!(loads_ours(&env), loaded, "{text}");
    }
}
