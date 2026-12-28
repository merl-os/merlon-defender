use crate::config::AegisConfig;
use crate::distro::DistroProfile;
use crate::env::SystemEnv;
use crate::model::{ActionOutcome, ActionSpec, CheckResult, PlatformInfo, ShieldReport};
use crate::shields::Shield;
use crate::trf;
use std::path::Path;

pub struct NetworkDnsShield;

/// Whether this configuration of chrony has some server that proves who it is.
pub(crate) fn uses_nts(chrony_conf: &str) -> bool {
    chrony_conf.lines().any(|l| {
        let t = l.trim();
        !t.starts_with('#')
            && (t.starts_with("server ") || t.starts_with("pool "))
            && t.split_whitespace().skip(2).any(|w| w == "nts")
    })
}

impl Shield for NetworkDnsShield {
    fn id(&self) -> &'static str {
        "network-dns"
    }

    fn name(&self) -> &'static str {
        "Network & DNS"
    }

    fn tagline(&self) -> &'static str {
        "Encrypted DNS filtering, leak prevention, VPN tunnel, and authenticated time"
    }

    fn inspect_with_env(
        &self,
        cfg: &AegisConfig,
        platform: &PlatformInfo,
        env: &dyn SystemEnv,
    ) -> ShieldReport {
        let mut checks = Vec::new();
        let profile = DistroProfile::for_platform(platform);
        let dns_state = crate::dns_config::inspect_dns_state_with_env(cfg, env);
        let dns_mode = dns_state.settings.resolution.mode;

        // 1. DNS resolver / Blocky service status (adapted to chosen DNS mode)
        match dns_mode {
            crate::dns_config::DnsMode::Blocky => {
                if dns_state.blocky_service_active {
                    match env.http_request(&cfg.blocky_api_addr, "GET", "/api/blocking/status") {
                        Ok((200, body)) => {
                            if !dns_state.settings.filtering.has_active_sources() {
                                checks.push(CheckResult::ok(
                                    "blocky-status",
                                    "Blocky DNS Proxy & Ad-Blocker",
                                    format!(
                                        "Active (encrypted DNS proxy; local filtering disabled, API {})",
                                        cfg.blocky_api_addr
                                    ),
                                    25,
                                ));
                            } else if body.contains("\"enabled\":true") {
                                checks.push(CheckResult::ok(
                                    "blocky-status",
                                    "Blocky DNS Proxy & Ad-Blocker",
                                    format!(
                                        "Active and blocking enabled (API {})",
                                        cfg.blocky_api_addr
                                    ),
                                    25,
                                ));
                            } else {
                                checks.push(CheckResult::warn(
                                    "blocky-status",
                                    "Blocky DNS Proxy & Ad-Blocker",
                                    format!("Service active, but blocking is PAUSED ({body})"),
                                    "Resume blocking with `aegisctl action blocky-resume`",
                                    25,
                                ));
                            }
                        }
                        Ok((code, _)) => checks.push(CheckResult::warn(
                            "blocky-status",
                            "Blocky DNS Proxy & Ad-Blocker",
                            format!("Service active, API returned HTTP {code}"),
                            "Check `sudo journalctl -u blocky.service -n 30`",
                            25,
                        )),
                        Err(e) => checks.push(CheckResult::warn(
                            "blocky-status",
                            "Blocky DNS Proxy & Ad-Blocker",
                            format!("Service active, API unreachable: {e}"),
                            "Verify Blocky HTTP port 4000 is published on 127.0.0.1",
                            25,
                        )),
                    }
                } else {
                    checks.push(CheckResult::critical(
                        "blocky-status",
                        "Blocky DNS Proxy & Ad-Blocker",
                        "blocky.service is not active",
                        "Start Blocky with `sudo systemctl start blocky.service`",
                        25,
                    ));
                }
            }
            crate::dns_config::DnsMode::DirectDot => {
                if dns_state.resolved_active {
                    checks.push(CheckResult::ok(
                        "blocky-status",
                        "Encrypted DNS (Direct DoT)",
                        format!(
                            "Direct DoT mode active via systemd-resolved ({})",
                            dns_state.settings.resolution.upstream.summary_label()
                        ),
                        25,
                    ));
                } else {
                    checks.push(CheckResult::critical(
                        "blocky-status",
                        "Encrypted DNS (Direct DoT)",
                        "systemd-resolved.service is not active while Direct DoT mode is configured",
                        "Start systemd-resolved or reconfigure DNS mode in Aegis",
                        25,
                    ));
                }
            }
            crate::dns_config::DnsMode::SystemDhcp if dns_state.blocky_config_present => {
                checks.push(CheckResult::warn(
                    "blocky-status",
                    "Encrypted DNS Resolver",
                    "System DHCP DNS mode active (unencrypted router/ISP DNS; Blocky disabled)",
                    "Switch to Blocky or Direct DoT in DNS & Filtering for encrypted DNS",
                    25,
                ));
            }
            crate::dns_config::DnsMode::SystemDhcp => {
                checks.push(CheckResult::critical(
                    "blocky-status",
                    "Blocky DNS Proxy & Ad-Blocker",
                    "blocky.service is not active",
                    "Provision or enable Blocky / Direct DoT in DNS & Filtering",
                    25,
                ));
            }
        }

        // 2. DNS leak protection (resolvectl dns)
        let resolved_rt = &dns_state.resolved_runtime;
        if dns_mode == crate::dns_config::DnsMode::SystemDhcp && dns_state.blocky_config_present {
            checks.push(CheckResult::warn(
                "dns-leaks",
                "Zero DNS Leaks (systemd-resolved)",
                "System DHCP mode active; DNS queries use the local router/ISP resolver",
                "Switch to Blocky or Direct DoT to prevent unencrypted ISP DNS queries",
                25,
            ));
        } else if resolved_rt.query_ok {
            let global_joined = resolved_rt.global_dns.join(" ");
            let global_ok = match dns_mode {
                crate::dns_config::DnsMode::Blocky => global_joined == cfg.blocky_dns_server,
                crate::dns_config::DnsMode::DirectDot => {
                    !resolved_rt.global_dns.is_empty()
                        && resolved_rt
                            .global_dns
                            .iter()
                            .all(|entry| entry.contains('#'))
                }
                crate::dns_config::DnsMode::SystemDhcp => false,
            };
            if global_ok && resolved_rt.leaked_links.is_empty() {
                let detail = match dns_mode {
                    crate::dns_config::DnsMode::Blocky => format!(
                        "Global DNS exclusively set to {}; no per-link ISP DNS",
                        cfg.blocky_dns_server
                    ),
                    _ => format!(
                        "Global DNS exclusively using encrypted DoT ({global_joined}); no per-link ISP DNS"
                    ),
                };
                checks.push(CheckResult::ok(
                    "dns-leaks",
                    "Zero DNS Leaks (systemd-resolved)",
                    detail,
                    25,
                ));
            } else if !resolved_rt.leaked_links.is_empty() {
                checks.push(CheckResult::critical(
                    "dns-leaks",
                    "Zero DNS Leaks (systemd-resolved)",
                    format!("Per-link DNS detected: {}", resolved_rt.leaked_links.join(", ")),
                    "Ensure NetworkManager has `dns=none` and `systemd-resolved=false`, then run `resolvectl revert <iface>`",
                    25,
                ));
            } else {
                checks.push(CheckResult::warn(
                    "dns-leaks",
                    "Zero DNS Leaks (systemd-resolved)",
                    format!(
                        "Global DNS is not pointing solely to expected encrypted resolver ({})",
                        if dns_mode == crate::dns_config::DnsMode::Blocky {
                            cfg.blocky_dns_server.as_str()
                        } else {
                            "Direct DoT"
                        }
                    ),
                    "Check `/etc/systemd/resolved.conf.d/10-blocky.conf`",
                    25,
                ));
            }
        } else {
            checks.push(CheckResult::warn(
                "dns-leaks",
                "Zero DNS Leaks (systemd-resolved)",
                "Could not query `resolvectl dns`",
                "Verify systemd-resolved.service is running",
                25,
            ));
        }

        // 3. Cloudflare WARP WireGuard tunnel + cgroupv2 bypass slice
        let warp_unit = format!("wg-quick@{}.service", cfg.warp_interface);
        let warp_active = env.service_is_active(&warp_unit, false);
        let warp_iface_up =
            env.path_exists(Path::new(&format!("/sys/class/net/{}", cfg.warp_interface)));
        let bypass_active = env.service_is_active(&cfg.bypass_slice, true);

        if warp_active && warp_iface_up {
            let bypass_note = if bypass_active {
                format!("; {} bypass active", cfg.bypass_slice)
            } else {
                format!("; {} inactive", cfg.bypass_slice)
            };
            checks.push(CheckResult::ok(
                "warp-tunnel",
                "Cloudflare WARP Tunnel (WireGuard)",
                format!(
                    "Interface `{}` is UP via {}{}",
                    cfg.warp_interface, warp_unit, bypass_note
                ),
                25,
            ));
        } else {
            checks.push(CheckResult::warn(
                "warp-tunnel",
                "Cloudflare WARP Tunnel (WireGuard)",
                format!("{} is inactive or interface `{}` is down (real IP exposed)", warp_unit, cfg.warp_interface),
                format!("Enable tunnel with `aegisctl action warp-toggle` or `sudo systemctl start {warp_unit}`"),
                25,
            ));
        }

        // 4. Chrony NTS (Network Time Security) — supports both Fedora/Arch `/etc/chrony.conf` & Ubuntu `/etc/chrony/chrony.conf`
        let chrony_svc = profile.chrony_service_name();
        let chrony_conf_path = profile.chrony_conf_path();
        let chrony_active = env.service_is_active(chrony_svc, false);
        let chrony_conf = env
            .read_file_trimmed(Path::new(chrony_conf_path))
            .unwrap_or_default();
        let has_nts = uses_nts(&chrony_conf);
        let sources = env
            .run_cmd("chronyc", &["-N", "sources"])
            .ok()
            .filter(|o| o.success)
            .map(|o| parse_chrony_sources(&o.stdout))
            .unwrap_or_default();

        if chrony_active && has_nts && sources.has_primary {
            checks.push(CheckResult::ok(
                "chrony-nts",
                "Authenticated Time Sync (Chrony NTS)",
                format!("{chrony_svc} active and synchronized via TLS-authenticated NTS servers"),
                25,
            ));
        } else if chrony_active
            && has_nts
            && (sources.has_reachable || chrony_in_warmup(chrony_svc, env))
        {
            checks.push(CheckResult::ok(
                "chrony-nts",
                "Authenticated Time Sync (Chrony NTS)",
                format!(
                    "{chrony_svc} active with NTS configured in `{chrony_conf_path}` (synchronizing with TLS-authenticated servers)"
                ),
                25,
            ));
        } else if chrony_active && has_nts {
            checks.push(CheckResult::warn(
                "chrony-nts",
                "Authenticated Time Sync (Chrony NTS)",
                format!(
                    "{chrony_svc} configured with NTS in `{chrony_conf_path}` but cannot reach any NTS time server"
                ),
                "Check internet connectivity or firewall rules for NTS (TCP 4460 / UDP 123)",
                25,
            ));
        } else {
            checks.push(CheckResult::warn(
                "chrony-nts",
                "Authenticated Time Sync (Chrony NTS)",
                format!("{chrony_svc} is not using NTS-authenticated time servers (`{chrony_conf_path}`)"),
                format!("Configure `server ... iburst nts` in `{chrony_conf_path}`"),
                25,
            ));
        }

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
        cfg: &AegisConfig,
        _platform: &PlatformInfo,
        env: &dyn SystemEnv,
    ) -> Vec<ActionSpec> {
        let warp_unit = format!("wg-quick@{}.service", cfg.warp_interface);
        let warp_active = env.service_is_active(&warp_unit, false);
        vec![
            ActionSpec {
                id: "blocky-pause-5m".into(),
                shield_id: self.id().into(),
                label: "Pause Blocky (5m)".into(),
                description: "Temporarily disable DNS ad/tracker blocking for 5 minutes".into(),
                requires_root: false,
            },
            ActionSpec {
                id: "blocky-resume".into(),
                shield_id: self.id().into(),
                label: "Resume Blocky".into(),
                description: "Re-enable Blocky DNS blocking immediately".into(),
                requires_root: false,
            },
            ActionSpec {
                id: "blocky-refresh".into(),
                shield_id: self.id().into(),
                label: "Refresh Blocklists".into(),
                description: "Reload HaGeZi denylists and local allowlist".into(),
                requires_root: false,
            },
            ActionSpec {
                id: "warp-toggle".into(),
                shield_id: self.id().into(),
                label: if warp_active {
                    "Disable WARP".into()
                } else {
                    "Enable WARP".into()
                },
                description: format!("Toggle {warp_unit} (Cloudflare WARP WireGuard tunnel)"),
                requires_root: true,
            },
        ]
    }

    fn execute_action_with_env(
        &self,
        action_id: &str,
        cfg: &AegisConfig,
        prefer_pkexec: bool,
        env: &dyn SystemEnv,
    ) -> Option<ActionOutcome> {
        match action_id {
            "blocky-pause-5m" | "blocky-pause-15m" => {
                let mins = if action_id == "blocky-pause-15m" {
                    15
                } else {
                    5
                };
                let path = format!("/api/blocking/disable?duration={mins}m");
                let res = env.http_request(&cfg.blocky_api_addr, "GET", &path);
                Some(match res {
                    Ok((200, _)) => ActionOutcome {
                        action_id: action_id.into(),
                        success: true,
                        message: trf!(
                            "Blocky DNS filtering paused for {minutes} minutes.",
                            minutes = mins
                        ),
                    },
                    Ok((c, b)) => ActionOutcome {
                        action_id: action_id.into(),
                        success: false,
                        message: format!("Blocky API returned HTTP {c}: {b}"),
                    },
                    Err(e) => ActionOutcome {
                        action_id: action_id.into(),
                        success: false,
                        message: format!("Failed to reach Blocky API: {e}"),
                    },
                })
            }
            "blocky-resume" => {
                let res = env.http_request(&cfg.blocky_api_addr, "GET", "/api/blocking/enable");
                Some(match res {
                    Ok((200, _)) => ActionOutcome {
                        action_id: action_id.into(),
                        success: true,
                        message: "Blocky DNS blocking enabled.".into(),
                    },
                    Ok((c, b)) => ActionOutcome {
                        action_id: action_id.into(),
                        success: false,
                        message: format!("Blocky API returned HTTP {c}: {b}"),
                    },
                    Err(e) => ActionOutcome {
                        action_id: action_id.into(),
                        success: false,
                        message: format!("Failed to reach Blocky API: {e}"),
                    },
                })
            }
            "blocky-refresh" => {
                let res = env.http_request(&cfg.blocky_api_addr, "POST", "/api/lists/refresh");
                Some(match res {
                    Ok((200, _)) => ActionOutcome {
                        action_id: action_id.into(),
                        success: true,
                        message: "Blocky blocklists and allowlist refreshed.".into(),
                    },
                    Ok((c, b)) => ActionOutcome {
                        action_id: action_id.into(),
                        success: false,
                        message: format!("Blocky API returned HTTP {c}: {b}"),
                    },
                    Err(e) => ActionOutcome {
                        action_id: action_id.into(),
                        success: false,
                        message: format!("Failed to reach Blocky API: {e}"),
                    },
                })
            }
            "warp-toggle" => {
                let unit = format!("wg-quick@{}.service", cfg.warp_interface);
                let active = env.service_is_active(&unit, false);
                let verb = if active { "stop" } else { "start" };
                let res = env.run_privileged("systemctl", &[verb, &unit], prefer_pkexec);
                if res.as_ref().is_ok_and(|out| out.success) {
                    crate::choices::service_changed(&unit, verb, env);
                }
                Some(match res {
                    Ok(out) if out.success => ActionOutcome {
                        action_id: action_id.into(),
                        success: true,
                        message: format!(
                            "WARP tunnel {} ({verb} {unit}).",
                            if active { "stopped" } else { "started" }
                        ),
                    },
                    Ok(out) => ActionOutcome {
                        action_id: action_id.into(),
                        success: false,
                        message: format!("systemctl {verb} failed: {}", out.stderr.trim()),
                    },
                    Err(e) => ActionOutcome {
                        action_id: action_id.into(),
                        success: false,
                        message: format!("Failed to toggle WARP: {e}"),
                    },
                })
            }
            _ => None,
        }
    }
}

const CHRONY_WARMUP_SECS: u64 = 300;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct ChronySourcesState {
    has_primary: bool,
    has_reachable: bool,
}

fn parse_chrony_sources(stdout: &str) -> ChronySourcesState {
    let mut state = ChronySourcesState::default();
    for line in stdout.lines() {
        let mut parts = line.split_whitespace();
        let Some(ms) = parts.next() else { continue };
        let bytes = ms.as_bytes();
        if bytes.len() != 2 || !matches!(bytes[0], b'^' | b'=' | b'#') {
            continue;
        }
        let status = bytes[1];
        if !matches!(status, b'*' | b'+' | b'-' | b'?' | b'x' | b'~') {
            continue;
        }
        let Some(_name) = parts.next() else { continue };
        let Some(_stratum) = parts.next() else {
            continue;
        };
        let Some(_poll) = parts.next() else { continue };
        let Some(reach) = parts.next() else { continue };

        if status == b'*' {
            state.has_primary = true;
            state.has_reachable = true;
        } else if matches!(status, b'+' | b'-')
            || (status == b'?' && u32::from_str_radix(reach, 8).unwrap_or(0) > 0)
        {
            state.has_reachable = true;
        }
    }
    state
}

fn parse_systemd_unix_timestamp(raw: &str) -> Option<u64> {
    let trimmed = raw.trim().strip_prefix('@').unwrap_or(raw.trim());
    let whole = trimmed.split('.').next()?;
    whole.parse::<u64>().ok().filter(|&v| v > 0)
}

fn chrony_in_warmup(chrony_svc: &str, env: &dyn SystemEnv) -> bool {
    if crate::watch_guard::inspect_boot_state_with_env(env).booting
        || crate::watch_guard::active_maintenance_window_with_env(env).is_some()
    {
        return true;
    }
    if env.is_container_mode() {
        return false;
    }
    let Ok(now_unix) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) else {
        return false;
    };
    let Ok(out) = env.run_cmd(
        "systemctl",
        &[
            "show",
            "--timestamp=unix",
            "-p",
            "ActiveEnterTimestamp",
            "--value",
            chrony_svc,
        ],
    ) else {
        return false;
    };
    if !out.success {
        return false;
    }
    let Some(enter_unix) = parse_systemd_unix_timestamp(&out.stdout) else {
        return false;
    };
    let now_secs = now_unix.as_secs();
    now_secs >= enter_unix && now_secs.saturating_sub(enter_unix) < CHRONY_WARMUP_SECS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_chrony_sources_distinguishes_locked_converging_and_unreachable() {
        let locked = "\
MS Name/IP address         Stratum Poll Reach LastRx Last sample
===============================================================================
^* time.cloudflare.com           3   6   377    12   +123us[ +150us] +/-    8ms
^+ ptbtime1.ptb.de               1   6   377    15   +210us[ +200us] +/-   10ms
";
        assert_eq!(
            parse_chrony_sources(locked),
            ChronySourcesState {
                has_primary: true,
                has_reachable: true,
            }
        );

        let converging = "\
MS Name/IP address         Stratum Poll Reach LastRx Last sample
===============================================================================
^? time.cloudflare.com           3   6     7     8   +100us[ +100us] +/-   12ms
^? ptbtime1.ptb.de               0   6     0     -     +0ns[   +0ns] +/-    0ns
";
        assert_eq!(
            parse_chrony_sources(converging),
            ChronySourcesState {
                has_primary: false,
                has_reachable: true,
            }
        );

        let unreachable = "\
MS Name/IP address         Stratum Poll Reach LastRx Last sample
===============================================================================
^? time.cloudflare.com           0   6     0     -     +0ns[   +0ns] +/-    0ns
^? ptbtime1.ptb.de               0   6     0     -     +0ns[   +0ns] +/-    0ns
";
        assert_eq!(
            parse_chrony_sources(unreachable),
            ChronySourcesState {
                has_primary: false,
                has_reachable: false,
            }
        );
    }
}
