//! Managed kernel `sysctl` hardening, IPv6 VPN-leak inspection, and NetworkManager MAC randomization.

use crate::coredumps;
use crate::env::{RealEnv, SystemEnv};
use crate::model::ActionOutcome;
use crate::system::Plan;
use crate::{
    l10n::{mark, tr},
    trf,
};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

pub const HARDENING_SYSCTL_PATH: &str = "/etc/sysctl.d/99-aegis-hardening.conf";
pub const NM_MAC_RAND_PATH: &str = "/etc/NetworkManager/conf.d/99-aegis-mac-randomization.conf";

pub struct SysctlSpec {
    pub key: &'static str,
    pub recommended: &'static str,
    pub min_compliant: i64,
    pub description: &'static str,
}

pub const MANAGED_SYSCTLS: &[SysctlSpec] = &[
    SysctlSpec {
        key: "kernel.yama.ptrace_scope",
        recommended: "2",
        min_compliant: 2,
        description: mark(
            "Restricts ptrace to root only (prevents stealing the memory of browsers/wallets)",
        ),
    },
    SysctlSpec {
        key: "kernel.kptr_restrict",
        recommended: "2",
        min_compliant: 2,
        description: mark("Hides kernel pointers from unprivileged users"),
    },
    SysctlSpec {
        key: "kernel.dmesg_restrict",
        recommended: "1",
        min_compliant: 1,
        description: mark("Restricts access to the dmesg ring buffer of the kernel"),
    },
    SysctlSpec {
        key: "kernel.unprivileged_bpf_disabled",
        recommended: "1",
        min_compliant: 1,
        description: mark("Keeps unprivileged processes from loading eBPF programs"),
    },
    SysctlSpec {
        key: "net.core.bpf_jit_harden",
        recommended: "2",
        min_compliant: 2,
        description: mark("Hardens the eBPF JIT against JIT spraying attacks"),
    },
    SysctlSpec {
        key: "kernel.io_uring_disabled",
        recommended: "2",
        min_compliant: 2,
        description: mark(
            "Turns io_uring off for unprivileged processes (closes exploits and EDR bypasses)",
        ),
    },
];

/// They go in the same file. The kernel or systemd already bring most of them like this, and those of
/// IPv6 do not exist where it is turned off.
const NETWORK_SYSCTLS: &str = "\
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.tcp_syncookies = 1
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
";

/// Another file with other values that the setup of the system used to write. It was read after ours, so
/// its values won.
const OLD_SYSCTL_PATH: &str = "/etc/sysctl.d/99-hardening.conf";
const OLD_SYSCTL_LINES: &[&str] = &[
    "kernel.yama.ptrace_scope = 1",
    "kernel.kptr_restrict = 2",
    "kernel.dmesg_restrict = 1",
    "fs.suid_dumpable = 0",
];

/// Takes it away, unless somebody has written something else in it.
pub(crate) fn drop_old_sysctls(plan: &mut Plan) -> Result<()> {
    let is_ours = |line: &str| {
        OLD_SYSCTL_LINES.contains(&line) || NETWORK_SYSCTLS.lines().any(|known| known == line)
    };
    plan.drop_if(OLD_SYSCTL_PATH, |text| {
        text.lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .all(is_ours)
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SysctlItemStatus {
    pub key: String,
    pub current: Option<String>,
    pub recommended: String,
    pub compliant: bool,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Ipv6LeakStatus {
    pub vpn_interface: Option<String>,
    pub ipv6_disabled_globally: bool,
    pub leaking: bool,
    pub default_v6_routes: Vec<String>,
    pub non_vpn_v6_routes: Vec<String>,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MacRandomizationStatus {
    pub config_path: String,
    pub enabled: bool,
    pub wifi_scan_random: bool,
    pub wifi_cloned_mac: Option<String>,
    pub ethernet_cloned_mac: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HardeningStatus {
    pub sysctl_config_path: String,
    pub sysctl_config_present: bool,
    pub sysctl_compliant_count: usize,
    pub sysctl_total_count: usize,
    pub sysctls: Vec<SysctlItemStatus>,
    pub ipv6: Ipv6LeakStatus,
    pub mac_randomization: MacRandomizationStatus,
}

/// The file of the kernel settings, wherever it is written from.
pub fn render_hardening_sysctl_conf(env: &dyn SystemEnv) -> String {
    let mut out = String::from(
        "# Managed by Aegis Security Center (aegisctl harden apply)\n\
         # Kernel attack-surface reduction compatible with desktop, Wayland, Flatpak and Steam/Proton.\n\n",
    );
    for spec in MANAGED_SYSCTLS {
        out.push_str(&format!("# {}\n", spec.description));
        // The strictest value of ptrace cannot be left without restarting, and trying it is an error.
        let current = env.read_sysctl(spec.key);
        let value = match current.as_deref().map(str::trim) {
            Some("3") if spec.key == "kernel.yama.ptrace_scope" => "3",
            _ => spec.recommended,
        };
        out.push_str(&format!("{} = {value}\n\n", spec.key));
    }
    out.push_str("# Network and links\n");
    out.push_str(NETWORK_SYSCTLS);
    out
}

pub fn render_mac_randomization_conf() -> String {
    "# Managed by Aegis Security Center (aegisctl harden mac-randomization on)\n\
     # Randomizes Wi-Fi probe scans and uses stable per-SSID MACs while preserving\n\
     # Ethernet hardware MAC so LAN DHCP/Samba reservations keep working.\n\n\
     [device-aegis-mac-rand]\n\
     wifi.scan-rand-mac-address=yes\n\n\
     [connection-aegis-mac-rand]\n\
     wifi.cloned-mac-address=stable\n\
     ethernet.cloned-mac-address=preserve\n"
        .to_string()
}

pub(crate) fn parse_sysctl_file(content: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            map.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    map
}

fn is_vpn_iface(dev: &str) -> bool {
    let d = dev.to_lowercase();
    d == "warp"
        || d == "cloudflarewarp"
        || d.starts_with("wg")
        || d.starts_with("tun")
        || d.starts_with("tailscale")
        || d.starts_with("mullvad")
}

/// Pure analyzer for `ip -6 route show` output, easy to unit-test.
pub fn analyze_ipv6_routes(
    routes_stdout: &str,
    vpn_interface: Option<String>,
    ipv6_disabled_globally: bool,
) -> Ipv6LeakStatus {
    let mut default_v6_routes = Vec::new();
    let mut non_vpn_v6_routes = Vec::new();

    for raw in routes_stdout.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        // Ignore link-local, loopback, multicast, or blackhole/unreachable/prohibit routes
        if line.starts_with("fe80::")
            || line.starts_with("::1")
            || line.starts_with("ff00::")
            || line.starts_with("multicast")
            || line.starts_with("local ")
            || line.starts_with("unreachable ")
            || line.starts_with("blackhole ")
            || line.starts_with("prohibit ")
        {
            continue;
        }

        let tokens: Vec<&str> = line.split_whitespace().collect();
        let dev = tokens
            .windows(2)
            .find(|w| w[0] == "dev")
            .map(|w| w[1])
            .unwrap_or("");

        if dev == "lo" || dev.is_empty() {
            continue;
        }

        if line.starts_with("default ") {
            default_v6_routes.push(line.to_string());
            if !is_vpn_iface(dev) {
                non_vpn_v6_routes.push(line.to_string());
            }
        } else if !is_vpn_iface(dev) && is_global_v6_prefix(tokens[0]) {
            non_vpn_v6_routes.push(line.to_string());
        }
    }

    let leaking =
        !ipv6_disabled_globally && vpn_interface.is_some() && !non_vpn_v6_routes.is_empty();

    let summary = if ipv6_disabled_globally {
        tr("IPv6 is turned off globally in the kernel (no risk of an IPv6 leak).").to_string()
    } else if let Some(ref vpn) = vpn_interface {
        if leaking {
            trf!(
                "POSSIBLE IPv6 LEAK: VPN `{vpn}` is active, but IPv6 routes go out of the tunnel: {n}.",
                n = non_vpn_v6_routes.len(),
                vpn
            )
        } else if default_v6_routes.is_empty() {
            trf!(
                "OK: VPN `{vpn}` is active and there are no global IPv6 routes outside the tunnel.",
                vpn
            )
        } else {
            trf!(
                "OK: VPN `{vpn}` is active and all the default IPv6 traffic goes through the VPN.",
                vpn
            )
        }
    } else if default_v6_routes.is_empty() {
        tr("No active VPN; there is no default IPv6 route either.").to_string()
    } else {
        tr("No active VPN; there are direct IPv6 routes in the system.").to_string()
    };

    Ipv6LeakStatus {
        vpn_interface,
        ipv6_disabled_globally,
        leaking,
        default_v6_routes,
        non_vpn_v6_routes,
        summary,
    }
}

fn is_global_v6_prefix(prefix: &str) -> bool {
    let lower = prefix.to_lowercase();
    // Global unicast IPv6 is 2000::/3 (starts with 2 or 3)
    (lower.starts_with('2') || lower.starts_with('3')) && lower.contains(':')
}

fn detect_vpn_interface(env: &dyn SystemEnv) -> Option<String> {
    if let Ok(entries) = env.list_dir(Path::new("/sys/class/net")) {
        for p in entries {
            if let Some(name) = p.file_name().and_then(|s| s.to_str())
                && is_vpn_iface(name)
            {
                return Some(name.to_string());
            }
        }
    }
    None
}

pub fn inspect_ipv6_leak() -> Ipv6LeakStatus {
    inspect_ipv6_leak_with_env(&RealEnv)
}

pub fn inspect_ipv6_leak_with_env(env: &dyn SystemEnv) -> Ipv6LeakStatus {
    let vpn_interface = detect_vpn_interface(env);
    let ipv6_disabled_globally =
        env.read_sysctl("net.ipv6.conf.all.disable_ipv6").as_deref() == Some("1");

    let routes_stdout = if env.is_container_mode() {
        String::new()
    } else {
        env.run_cmd("ip", &["-6", "route", "show"])
            .ok()
            .filter(|o| o.success)
            .map(|o| o.stdout)
            .unwrap_or_default()
    };

    analyze_ipv6_routes(&routes_stdout, vpn_interface, ipv6_disabled_globally)
}

pub fn inspect_mac_randomization_with_env(env: &dyn SystemEnv) -> MacRandomizationStatus {
    let path = Path::new(NM_MAC_RAND_PATH);
    let content = env.read_file(path).unwrap_or_default();
    let enabled = !content.trim().is_empty();
    let mut wifi_scan_random = false;
    let mut wifi_cloned_mac = None;
    let mut ethernet_cloned_mac = None;

    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('[') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            match k.trim() {
                "wifi.scan-rand-mac-address" => {
                    wifi_scan_random = matches!(v.trim(), "yes" | "true" | "1");
                }
                "wifi.cloned-mac-address" => {
                    wifi_cloned_mac = Some(v.trim().to_string());
                }
                "ethernet.cloned-mac-address" => {
                    ethernet_cloned_mac = Some(v.trim().to_string());
                }
                _ => {}
            }
        }
    }

    MacRandomizationStatus {
        config_path: NM_MAC_RAND_PATH.to_string(),
        enabled,
        wifi_scan_random,
        wifi_cloned_mac,
        ethernet_cloned_mac,
    }
}

pub fn inspect_hardening() -> HardeningStatus {
    inspect_hardening_with_env(&RealEnv)
}

pub fn inspect_hardening_with_env(env: &dyn SystemEnv) -> HardeningStatus {
    let conf_path = Path::new(HARDENING_SYSCTL_PATH);
    let conf_content = env.read_file(conf_path).ok();
    let sysctl_config_present = conf_content.is_some();
    let conf_map = conf_content
        .as_deref()
        .map(parse_sysctl_file)
        .unwrap_or_default();

    let mut sysctls = Vec::with_capacity(MANAGED_SYSCTLS.len());
    for spec in MANAGED_SYSCTLS {
        let current = env.read_sysctl(spec.key).or_else(|| {
            if env.is_container_mode() {
                conf_map.get(spec.key).cloned()
            } else {
                None
            }
        });
        let compliant = current
            .as_deref()
            .and_then(|v| v.parse::<i64>().ok())
            .map(|n| n >= spec.min_compliant)
            .unwrap_or(false);

        sysctls.push(SysctlItemStatus {
            key: spec.key.to_string(),
            current,
            recommended: spec.recommended.to_string(),
            compliant,
            description: tr(spec.description).to_string(),
        });
    }

    let sysctl_compliant_count = sysctls.iter().filter(|s| s.compliant).count();
    let sysctl_total_count = sysctls.len();

    HardeningStatus {
        sysctl_config_path: HARDENING_SYSCTL_PATH.to_string(),
        sysctl_config_present,
        sysctl_compliant_count,
        sysctl_total_count,
        sysctls,
        ipv6: inspect_ipv6_leak_with_env(env),
        mac_randomization: inspect_mac_randomization_with_env(env),
    }
}

pub fn apply_sysctl_hardening(prefer_pkexec: bool) -> Result<ActionOutcome> {
    apply_sysctl_hardening_with_env(prefer_pkexec, &RealEnv)
}

pub fn apply_sysctl_hardening_with_env(
    prefer_pkexec: bool,
    env: &dyn SystemEnv,
) -> Result<ActionOutcome> {
    let content = render_hardening_sysctl_conf(env);
    if env.is_container_mode() {
        for (path, content) in [
            (HARDENING_SYSCTL_PATH, content.as_str()),
            (coredumps::CONF_PATH, coredumps::CONF),
            (coredumps::SYSCTL_PATH, coredumps::SYSCTL_CONF),
        ] {
            env.write_file(Path::new(path), content, 0o644)?;
        }
        return Ok(ActionOutcome {
            action_id: "harden-sysctl-apply".into(),
            success: true,
            message: trf!(
                "sysctl profile written to {path} (container mode).",
                path = HARDENING_SYSCTL_PATH
            ),
        });
    }

    let out = crate::system::Request::Sysctl.submit(prefer_pkexec, env)?;
    Ok(ActionOutcome {
        action_id: "harden-sysctl-apply".into(),
        success: out.success,
        message: if out.success {
            trf!(
                "sysctl profile applied and reloaded from {path}.",
                path = HARDENING_SYSCTL_PATH
            )
        } else {
            trf!(
                "Error applying sysctl: {error}",
                error = out
                    .stderr
                    .trim()
                    .lines()
                    .next()
                    .unwrap_or(tr("unknown failure"))
            )
        },
    })
}

pub fn set_mac_randomization(enabled: bool, prefer_pkexec: bool) -> Result<ActionOutcome> {
    set_mac_randomization_with_env(enabled, prefer_pkexec, &RealEnv)
}

pub fn set_mac_randomization_with_env(
    enabled: bool,
    prefer_pkexec: bool,
    env: &dyn SystemEnv,
) -> Result<ActionOutcome> {
    let content = render_mac_randomization_conf();
    if env.is_container_mode() {
        if enabled {
            env.write_file(Path::new(NM_MAC_RAND_PATH), &content, 0o644)?;
        } else {
            env.remove_path(Path::new(NM_MAC_RAND_PATH))?;
        }
        return Ok(ActionOutcome {
            action_id: "harden-mac-randomization".into(),
            success: true,
            message: if enabled {
                trf!(
                    "MAC randomization written to {path} (container mode).",
                    path = NM_MAC_RAND_PATH
                )
            } else {
                trf!(
                    "MAC randomization removed from {path} (container mode).",
                    path = NM_MAC_RAND_PATH
                )
            },
        });
    }

    let out = (if enabled {
        crate::system::Request::MacOn
    } else {
        crate::system::Request::MacOff
    })
    .submit(prefer_pkexec, env)?;
    Ok(ActionOutcome {
        action_id: "harden-mac-randomization".into(),
        success: out.success,
        message: if out.success {
            if enabled {
                trf!(
                    "MAC randomization turned on in {path} (NetworkManager reloaded).",
                    path = NM_MAC_RAND_PATH
                )
            } else {
                tr("MAC randomization turned off and NetworkManager reloaded.").into()
            }
        } else {
            trf!(
                "Error updating NetworkManager: {error}",
                error = out
                    .stderr
                    .trim()
                    .lines()
                    .next()
                    .unwrap_or(tr("unknown failure"))
            )
        },
    })
}
