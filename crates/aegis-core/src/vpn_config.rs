use crate::config::AegisConfig;
use crate::env::{RealEnv, SystemEnv};
use crate::model::ActionOutcome;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

pub const VPN_CIDRS_CONF_PATH: &str = "/etc/aegis/vpn-bypass-cidrs.conf";
pub const VPN_CIDRS_NFT_PATH: &str = "/etc/nftables.d/aegis-vpn-cidrs.nft";
pub const VPN_CIDRS_SERVICE_PATH: &str = "/etc/systemd/system/aegis-vpn-cidrs.service";
pub const VPN_BYPASS_FWMARK: &str = "0xca6c";

/// High-level global VPN policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VpnMode {
    /// Global VPN active now AND auto-started at boot (`wg-quick@warp.service` enabled + active).
    GlobalAlwaysOn,
    /// Manual on-demand mode: does NOT auto-start at boot; user toggles Connect/Disconnect freely.
    OnDemand,
    /// Global VPN disabled (`wg-quick@warp.service` stopped and disabled at boot).
    Disabled,
}

impl VpnMode {
    pub const ALL: &'static [VpnMode] = &[
        VpnMode::GlobalAlwaysOn,
        VpnMode::OnDemand,
        VpnMode::Disabled,
    ];

    pub fn id(self) -> &'static str {
        match self {
            VpnMode::GlobalAlwaysOn => "global",
            VpnMode::OnDemand => "on-demand",
            VpnMode::Disabled => "disabled",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            VpnMode::GlobalAlwaysOn => "Global VPN (Always On)",
            VpnMode::OnDemand => "On-Demand (Manual)",
            VpnMode::Disabled => "VPN Disabled (Direct)",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            VpnMode::GlobalAlwaysOn => {
                "Auto-connects at boot and routes all system traffic through WireGuard/WARP except listed exceptions"
            }
            VpnMode::OnDemand => {
                "Does not auto-start at boot — connect or disconnect the global VPN manually whenever needed"
            }
            VpnMode::Disabled => {
                "Stops the tunnel and disables auto-start at boot (all apps use direct ISP routing)"
            }
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_lowercase().as_str() {
            "global" | "always" | "always-on" | "on" | "enabled" => Some(VpnMode::GlobalAlwaysOn),
            "on-demand" | "manual" | "ondemand" => Some(VpnMode::OnDemand),
            "disabled" | "off" | "none" | "direct" => Some(VpnMode::Disabled),
            _ => None,
        }
    }
}

/// An installed Flatpak application and its VPN split-tunnel exception status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnAppEntry {
    pub app_id: String,
    pub name: String,
    /// True when `~/.config/systemd/user/app-flatpak-<id>-.scope.d/10-slice.conf` routes it to `vpnbypass.slice`.
    pub bypassed: bool,
    /// True when an active scope for this app is currently running inside `vpnbypass.slice`.
    pub running_in_bypass: bool,
}

/// A native (non-Flatpak) `.desktop` launcher entry in user space and its `sin-warp` status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnDesktopEntry {
    pub desktop_file: String,
    pub name: String,
    pub bypassed: bool,
}

/// A destination IPv4 / CIDR subnet exempted from the global VPN tunnel via nftables fwmark `0xca6c`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnCidrException {
    pub cidr: String,
    pub label: String,
}

/// Complete live snapshot of Global VPN status and configured exceptions.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VpnLiveState {
    pub interface: String,
    pub service_unit: String,
    pub active: bool,
    pub enabled_at_boot: bool,
    pub interface_up: bool,
    pub mode: VpnMode,
    pub bypass_slice: String,
    pub bypass_slice_active: bool,
    pub sin_warp_available: bool,
    pub running_bypass_units: Vec<String>,
    pub flatpak_apps: Vec<VpnAppEntry>,
    pub desktop_apps: Vec<VpnDesktopEntry>,
    pub cidr_exceptions: Vec<VpnCidrException>,
}

impl VpnLiveState {
    pub fn bypassed_flatpak_count(&self) -> usize {
        self.flatpak_apps.iter().filter(|a| a.bypassed).count()
    }

    pub fn bypassed_desktop_count(&self) -> usize {
        self.desktop_apps.iter().filter(|a| a.bypassed).count()
    }

    pub fn total_exception_count(&self) -> usize {
        self.bypassed_flatpak_count()
            + self.bypassed_desktop_count()
            + self.cidr_exceptions.len()
    }
}

/// Validates a Flatpak application ID (reverse-DNS format, safe path segment).
pub fn validate_flatpak_id(app_id: &str) -> Result<(), String> {
    let trimmed = app_id.trim();
    if trimmed.is_empty()
        || !trimmed.contains('.')
        || trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.starts_with('.')
        || trimmed.ends_with('.')
    {
        return Err(format!("Invalid Flatpak app ID: `{app_id}`"));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        return Err(format!(
            "Flatpak app ID contains invalid characters: `{app_id}`"
        ));
    }
    Ok(())
}

/// Validates a `.desktop` filename (no directory traversal).
pub fn validate_desktop_filename(name: &str) -> Result<String, String> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains("..")
        || !trimmed.ends_with(".desktop")
    {
        return Err(format!(
            "Invalid desktop filename `{name}` (expected e.g. `myapp.desktop`)"
        ));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        return Err(format!(
            "Desktop filename contains invalid characters: `{name}`"
        ));
    }
    Ok(trimmed.to_string())
}

/// Validates and normalizes an IPv4 address or CIDR (e.g. `1.2.3.4` -> `1.2.3.4/32`).
pub fn normalize_ipv4_cidr(input: &str) -> Result<String, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("IP or CIDR cannot be empty".into());
    }
    if let Some((ip_part, prefix_part)) = trimmed.split_once('/') {
        let addr: Ipv4Addr = ip_part
            .parse()
            .map_err(|_| format!("Invalid IPv4 address `{ip_part}`"))?;
        let prefix: u8 = prefix_part
            .parse()
            .map_err(|_| format!("Invalid CIDR prefix `/{prefix_part}`"))?;
        if prefix > 32 {
            return Err(format!("CIDR prefix `/{prefix}` must be between 0 and 32"));
        }
        Ok(format!("{addr}/{prefix}"))
    } else {
        let addr: Ipv4Addr = trimmed
            .parse()
            .map_err(|_| format!("Invalid IPv4 address `{trimmed}` (expected e.g. 1.2.3.4 or 10.20.0.0/16)"))?;
        Ok(format!("{addr}/32"))
    }
}

fn sanitize_label(label: &str) -> String {
    label
        .chars()
        .filter(|c| !matches!(c, '\n' | '\r' | '\0'))
        .collect::<String>()
        .trim()
        .to_string()
}

pub fn flatpak_slice_dropin_dir(home: &Path, app_id: &str) -> PathBuf {
    home.join(format!(
        ".config/systemd/user/app-flatpak-{app_id}-.scope.d"
    ))
}

pub fn flatpak_slice_dropin_path(home: &Path, app_id: &str) -> PathBuf {
    flatpak_slice_dropin_dir(home, app_id).join("10-slice.conf")
}

pub fn vpnbypass_slice_path(home: &Path, cfg: &AegisConfig) -> PathBuf {
    home.join(format!(".config/systemd/user/{}", cfg.bypass_slice))
}

pub fn sin_warp_path(home: &Path) -> PathBuf {
    home.join(".local/bin/sin-warp")
}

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
        if let Ok(norm) = normalize_ipv4_cidr(cidr_raw) {
            if seen.insert(norm.clone()) {
                out.push(VpnCidrException { cidr: norm, label });
            }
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
            s.push_str(&format!("{} # {}\n", entry.cidr, sanitize_label(&entry.label)));
        }
    }
    s
}

/// Renders `/etc/nftables.d/aegis-vpn-cidrs.nft`. Returns `None` when no CIDRs are configured.
pub fn render_cidr_nft_table(entries: &[VpnCidrException]) -> Option<String> {
    if entries.is_empty() {
        return None;
    }
    let cidrs: Vec<&str> = entries.iter().map(|e| e.cidr.as_str()).collect();
    let set_body = cidrs.join(", ");
    Some(format!(
        r#"#!/usr/sbin/nft -f
# Managed by Aegis VPN Manager — bypass global WireGuard/WARP for specific destination IPs/CIDRs
table inet aegis_vpn_cidrs {{
  chain output {{
    type route hook output priority mangle; policy accept;
    ip daddr {{ {set_body} }} meta mark set {VPN_BYPASS_FWMARK}
  }}
}}
"#
    ))
}

fn render_cidr_systemd_service(warp_unit: &str) -> String {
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

fn render_vpnbypass_slice(slice_name: &str) -> String {
    format!(
        "[Unit]\nDescription=User slice for applications bypassing global VPN ({slice_name})\n\n[Install]\nWantedBy=default.target\n"
    )
}

fn render_sin_warp_script(slice_name: &str) -> String {
    format!(
        "#!/usr/bin/env bash\n# Managed by Aegis VPN Manager — run any command outside global VPN\nset -euo pipefail\nexec systemd-run --user --quiet --slice={slice_name} --scope -- \"$@\"\n"
    )
}

fn parse_desktop_name(content: &str, fallback: &str) -> String {
    let mut in_entry = false;
    for line in content.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            in_entry = t == "[Desktop Entry]";
            continue;
        }
        if in_entry {
            if let Some(name) = t.strip_prefix("Name=") {
                let n = name.trim();
                if !n.is_empty() {
                    return n.to_string();
                }
            }
        }
    }
    fallback.trim_end_matches(".desktop").to_string()
}

fn desktop_has_sin_warp(content: &str) -> bool {
    content.lines().any(|l| {
        let t = l.trim();
        t.starts_with("Exec=") && (t.contains("/sin-warp ") || t.starts_with("Exec=sin-warp "))
    })
}

/// Discovers active systemd scopes/units currently running inside `vpnbypass.slice`.
fn discover_running_bypass_units(cfg: &AegisConfig, env: &dyn SystemEnv) -> Vec<String> {
    let uid = env.uid();
    let cgroup_dir = PathBuf::from(format!(
        "/sys/fs/cgroup/user.slice/user-{uid}.slice/user@{uid}.service/{}",
        cfg.bypass_slice
    ));
    let mut units = Vec::new();
    if let Ok(entries) = env.list_dir(&cgroup_dir) {
        for p in entries {
            if env.is_dir(&p) {
                if let Some(name) = p.file_name().and_then(|s| s.to_str()) {
                    if name.ends_with(".scope") || name.ends_with(".service") {
                        units.push(name.to_string());
                    }
                }
            }
        }
    }
    units.sort();
    units
}

fn discover_flatpak_apps(
    cfg: &AegisConfig,
    running_bypass_units: &[String],
    env: &dyn SystemEnv,
) -> Vec<VpnAppEntry> {
    let home = env.home_dir();
    let mut apps_map: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();

    if let Ok(out) = env.run_cmd("flatpak", &["list", "--app", "--columns=application,name"]) {
        if out.success {
            for line in out.stdout.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let mut parts = trimmed.split('\t');
                let app_id = parts.next().unwrap_or("").trim();
                let name = parts.next().unwrap_or(app_id).trim();
                if validate_flatpak_id(app_id).is_ok() {
                    apps_map.insert(app_id.to_string(), name.to_string());
                }
            }
        }
    }

    // Also pick up any configured bypass drop-ins even if flatpak CLI is unavailable (e.g. sysroot test)
    let user_systemd_dir = home.join(".config/systemd/user");
    if let Ok(entries) = env.list_dir(&user_systemd_dir) {
        for entry in entries {
            if let Some(fname) = entry.file_name().and_then(|s| s.to_str()) {
                if let Some(rest) = fname
                    .strip_prefix("app-flatpak-")
                    .and_then(|s| s.strip_suffix("-.scope.d"))
                {
                    if validate_flatpak_id(rest).is_ok() {
                        apps_map
                            .entry(rest.to_string())
                            .or_insert_with(|| rest.rsplit('.').next().unwrap_or(rest).to_string());
                    }
                }
            }
        }
    }

    let mut result = Vec::with_capacity(apps_map.len());
    for (app_id, name) in apps_map {
        let dropin = flatpak_slice_dropin_path(&home, &app_id);
        let bypassed = env
            .read_file(&dropin)
            .map(|c| c.contains(&format!("Slice={}", cfg.bypass_slice)))
            .unwrap_or(false);
        let prefix = format!("app-flatpak-{app_id}-");
        let running_in_bypass = running_bypass_units
            .iter()
            .any(|u| u.starts_with(&prefix));
        result.push(VpnAppEntry {
            app_id,
            name,
            bypassed,
            running_in_bypass,
        });
    }

    // Sort bypassed apps first, then alphabetical by display name
    result.sort_by(|a, b| {
        b.bypassed
            .cmp(&a.bypassed)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    result
}

fn discover_desktop_apps(
    flatpak_ids: &BTreeSet<String>,
    env: &dyn SystemEnv,
) -> Vec<VpnDesktopEntry> {
    let home = env.home_dir();
    let apps_dir = home.join(".local/share/applications");
    let mut result = Vec::new();

    if let Ok(entries) = env.list_dir(&apps_dir) {
        for path in entries {
            let Some(fname) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if !fname.ends_with(".desktop") {
                continue;
            }
            // Skip Aegis own tools and Flatpak desktop wrappers (Flatpaks use systemd slice drop-ins)
            if fname.starts_with("aegis-") {
                continue;
            }
            let stem = fname.trim_end_matches(".desktop");
            if flatpak_ids.contains(stem) {
                continue;
            }
            if let Ok(content) = env.read_file(&path) {
                if content.contains("flatpak run") {
                    continue;
                }
                let name = parse_desktop_name(&content, fname);
                let bypassed = desktop_has_sin_warp(&content);
                result.push(VpnDesktopEntry {
                    desktop_file: fname.to_string(),
                    name,
                    bypassed,
                });
            }
        }
    }

    result.sort_by(|a, b| {
        b.bypassed
            .cmp(&a.bypassed)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    result
}

/// Inspects current live Global VPN (WireGuard/WARP) state and all configured exceptions.
pub fn inspect_vpn_state(cfg: &AegisConfig) -> VpnLiveState {
    inspect_vpn_state_with_env(cfg, &RealEnv)
}

pub fn inspect_vpn_state_with_env(cfg: &AegisConfig, env: &dyn SystemEnv) -> VpnLiveState {
    let service_unit = format!("wg-quick@{}.service", cfg.warp_interface);
    let active = env.service_is_active(&service_unit, false);
    let enabled_at_boot = env
        .run_cmd("systemctl", &["is-enabled", &service_unit])
        .map(|o| {
            let s = o.stdout.trim();
            s == "enabled" || s == "enabled-runtime" || s == "static"
        })
        .unwrap_or(false);
    let interface_up = env.path_exists(Path::new(&format!(
        "/sys/class/net/{}",
        cfg.warp_interface
    )));

    let mode = if enabled_at_boot {
        VpnMode::GlobalAlwaysOn
    } else if active {
        VpnMode::OnDemand
    } else {
        VpnMode::Disabled
    };

    let bypass_slice_active = env.service_is_active(&cfg.bypass_slice, true);
    let home = env.home_dir();
    let sin_warp_available = env.path_exists(&sin_warp_path(&home))
        || env.path_exists(Path::new("/usr/local/bin/sin-warp"));

    let running_bypass_units = discover_running_bypass_units(cfg, env);
    let flatpak_apps = discover_flatpak_apps(cfg, &running_bypass_units, env);
    let flatpak_ids: BTreeSet<String> = flatpak_apps.iter().map(|a| a.app_id.clone()).collect();
    let desktop_apps = discover_desktop_apps(&flatpak_ids, env);

    let cidr_content = env
        .read_file(Path::new(VPN_CIDRS_CONF_PATH))
        .unwrap_or_default();
    let cidr_exceptions = parse_cidr_exceptions(&cidr_content);

    VpnLiveState {
        interface: cfg.warp_interface.clone(),
        service_unit,
        active,
        enabled_at_boot,
        interface_up,
        mode,
        bypass_slice: cfg.bypass_slice.clone(),
        bypass_slice_active,
        sin_warp_available,
        running_bypass_units,
        flatpak_apps,
        desktop_apps,
        cidr_exceptions,
    }
}

/// Immediately connects or disconnects the global VPN tunnel (does not alter boot setting).
pub fn set_vpn_active(active: bool, cfg: &AegisConfig, prefer_pkexec: bool) -> ActionOutcome {
    set_vpn_active_with_env(active, cfg, prefer_pkexec, &RealEnv)
}

pub fn set_vpn_active_with_env(
    active: bool,
    cfg: &AegisConfig,
    prefer_pkexec: bool,
    env: &dyn SystemEnv,
) -> ActionOutcome {
    crate::watch_guard::begin_maintenance_window_with_env(
        25,
        if active { "Conectando VPN" } else { "Desconectando VPN" },
        env,
    );
    let unit = format!("wg-quick@{}.service", cfg.warp_interface);
    let verb = if active { "start" } else { "stop" };
    let action_id = if active { "vpn-connect" } else { "vpn-disconnect" }.to_string();

    match env.run_privileged("systemctl", &[verb, &unit], prefer_pkexec) {
        Ok(o) if o.success => ActionOutcome {
            action_id,
            success: true,
            message: if active {
                format!("Global VPN connected ({unit} started).")
            } else {
                format!("Global VPN disconnected ({unit} stopped — direct routing active).")
            },
        },
        Ok(o) => ActionOutcome {
            action_id,
            success: false,
            message: format!(
                "Failed to {verb} {unit}: {}",
                if o.stderr.trim().is_empty() {
                    format!("exit code {}", o.code)
                } else {
                    o.stderr.trim().to_string()
                }
            ),
        },
        Err(e) => ActionOutcome {
            action_id,
            success: false,
            message: format!("Privilege elevation failed: {e}"),
        },
    }
}

/// Applies the high-level Global VPN policy (`GlobalAlwaysOn`, `OnDemand`, or `Disabled`).
pub fn apply_vpn_mode(mode: VpnMode, cfg: &AegisConfig, prefer_pkexec: bool) -> ActionOutcome {
    apply_vpn_mode_with_env(mode, cfg, prefer_pkexec, &RealEnv)
}

pub fn apply_vpn_mode_with_env(
    mode: VpnMode,
    cfg: &AegisConfig,
    prefer_pkexec: bool,
    env: &dyn SystemEnv,
) -> ActionOutcome {
    crate::watch_guard::begin_maintenance_window_with_env(
        25,
        &format!("Cambiando modo VPN ({})", mode.label()),
        env,
    );
    let unit = format!("wg-quick@{}.service", cfg.warp_interface);
    let action_id = format!("vpn-mode-{}", mode.id());

    let args: Vec<&str> = match mode {
        VpnMode::GlobalAlwaysOn => vec!["enable", "--now", &unit],
        VpnMode::OnDemand => vec!["disable", &unit],
        VpnMode::Disabled => vec!["disable", "--now", &unit],
    };

    match env.run_privileged("systemctl", &args, prefer_pkexec) {
        Ok(o) if o.success => ActionOutcome {
            action_id,
            success: true,
            message: format!("VPN mode updated to {}: {unit}.", mode.label()),
        },
        Ok(o) => ActionOutcome {
            action_id,
            success: false,
            message: format!(
                "Failed setting VPN mode ({}): {}",
                mode.label(),
                if o.stderr.trim().is_empty() {
                    format!("exit code {}", o.code)
                } else {
                    o.stderr.trim().to_string()
                }
            ),
        },
        Err(e) => ActionOutcome {
            action_id,
            success: false,
            message: format!("Privilege elevation failed: {e}"),
        },
    }
}

/// Adds or removes a Flatpak application from the VPN bypass slice (`vpnbypass.slice`).
/// Runs completely in user space — NO root password needed!
pub fn set_flatpak_vpn_bypass(app_id: &str, bypass: bool, cfg: &AegisConfig) -> ActionOutcome {
    set_flatpak_vpn_bypass_with_env(app_id, bypass, cfg, &RealEnv)
}

pub fn set_flatpak_vpn_bypass_with_env(
    app_id: &str,
    bypass: bool,
    cfg: &AegisConfig,
    env: &dyn SystemEnv,
) -> ActionOutcome {
    let action_id = if bypass {
        format!("vpn-bypass-add-{app_id}")
    } else {
        format!("vpn-bypass-remove-{app_id}")
    };

    if let Err(msg) = validate_flatpak_id(app_id) {
        return ActionOutcome {
            action_id,
            success: false,
            message: msg,
        };
    }

    let home = env.home_dir();
    let dropin_path = flatpak_slice_dropin_path(&home, app_id);
    let dropin_dir = flatpak_slice_dropin_dir(&home, app_id);

    if bypass {
        // Ensure vpnbypass.slice unit exists
        let slice_file = vpnbypass_slice_path(&home, cfg);
        if !env.path_exists(&slice_file) {
            if let Err(e) = env.write_file(&slice_file, &render_vpnbypass_slice(&cfg.bypass_slice), 0o644) {
                return ActionOutcome {
                    action_id,
                    success: false,
                    message: format!("Failed creating {}: {e}", slice_file.display()),
                };
            }
        }

        let content = format!(
            "# Managed by Aegis VPN Manager\n[Scope]\nSlice={}\n",
            cfg.bypass_slice
        );
        if let Err(e) = env.write_file(&dropin_path, &content, 0o644) {
            return ActionOutcome {
                action_id,
                success: false,
                message: format!("Failed writing drop-in {}: {e}", dropin_path.display()),
            };
        }

        let _ = env.run_cmd("systemctl", &["--user", "daemon-reload"]);
        let _ = env.run_cmd("systemctl", &["--user", "enable", "--now", &cfg.bypass_slice]);

        ActionOutcome {
            action_id,
            success: true,
            message: format!(
                "{app_id} added to VPN exceptions ({}). Restart the app if it is already open.",
                cfg.bypass_slice
            ),
        }
    } else {
        if let Err(e) = env.remove_path(&dropin_path) {
            return ActionOutcome {
                action_id,
                success: false,
                message: format!("Failed removing drop-in {}: {e}", dropin_path.display()),
            };
        }
        // Clean up empty drop-in directory if nothing else is inside
        if let Ok(items) = env.list_dir(&dropin_dir) {
            if items.is_empty() {
                let _ = env.remove_path(&dropin_dir);
            }
        }
        let _ = env.run_cmd("systemctl", &["--user", "daemon-reload"]);

        ActionOutcome {
            action_id,
            success: true,
            message: format!(
                "{app_id} removed from VPN exceptions — it will route via global VPN on next launch."
            ),
        }
    }
}

/// Adds or removes a native `.desktop` launcher exception using `sin-warp`.
/// Runs completely in user space — NO root password needed!
pub fn set_desktop_vpn_bypass(desktop_file: &str, bypass: bool, cfg: &AegisConfig) -> ActionOutcome {
    set_desktop_vpn_bypass_with_env(desktop_file, bypass, cfg, &RealEnv)
}

pub fn set_desktop_vpn_bypass_with_env(
    desktop_file: &str,
    bypass: bool,
    cfg: &AegisConfig,
    env: &dyn SystemEnv,
) -> ActionOutcome {
    let action_id = if bypass {
        format!("vpn-desktop-bypass-add-{desktop_file}")
    } else {
        format!("vpn-desktop-bypass-remove-{desktop_file}")
    };

    let clean_name = match validate_desktop_filename(desktop_file) {
        Ok(n) => n,
        Err(msg) => {
            return ActionOutcome {
                action_id,
                success: false,
                message: msg,
            };
        }
    };

    let home = env.home_dir();
    let user_desktop = home.join(".local/share/applications").join(&clean_name);
    let system_desktop = PathBuf::from("/usr/share/applications").join(&clean_name);

    let source_content = if env.path_exists(&user_desktop) {
        env.read_file(&user_desktop)
    } else if env.path_exists(&system_desktop) {
        env.read_file(&system_desktop)
    } else {
        return ActionOutcome {
            action_id,
            success: false,
            message: format!("Desktop launcher `{clean_name}` not found in user or system applications."),
        };
    };

    let content = match source_content {
        Ok(c) => c,
        Err(e) => {
            return ActionOutcome {
                action_id,
                success: false,
                message: format!("Failed reading `{clean_name}`: {e}"),
            };
        }
    };

    let sin_warp = sin_warp_path(&home);
    let sin_warp_str = sin_warp.to_string_lossy().to_string();

    if bypass {
        // Ensure vpnbypass.slice and sin-warp wrapper exist
        let slice_file = vpnbypass_slice_path(&home, cfg);
        if !env.path_exists(&slice_file) {
            let _ = env.write_file(&slice_file, &render_vpnbypass_slice(&cfg.bypass_slice), 0o644);
            let _ = env.run_cmd("systemctl", &["--user", "daemon-reload"]);
            let _ = env.run_cmd("systemctl", &["--user", "enable", "--now", &cfg.bypass_slice]);
        }
        if !env.path_exists(&sin_warp) {
            if let Err(e) = env.write_file(&sin_warp, &render_sin_warp_script(&cfg.bypass_slice), 0o755) {
                return ActionOutcome {
                    action_id,
                    success: false,
                    message: format!("Failed creating {}: {e}", sin_warp.display()),
                };
            }
        }
    }

    let mut out_lines = Vec::new();
    let mut changed = false;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("Exec=") {
            let trimmed = rest.trim();
            if bypass {
                if trimmed.contains("/sin-warp ") || trimmed.starts_with("sin-warp ") {
                    out_lines.push(line.to_string());
                } else {
                    out_lines.push(format!("Exec={sin_warp_str} {trimmed}"));
                    changed = true;
                }
            } else {
                let stripped = trimmed
                    .strip_prefix(&format!("{sin_warp_str} "))
                    .or_else(|| trimmed.strip_prefix("/usr/local/bin/sin-warp "))
                    .or_else(|| trimmed.strip_prefix("sin-warp "));
                if let Some(original) = stripped {
                    out_lines.push(format!("Exec={original}"));
                    changed = true;
                } else {
                    out_lines.push(line.to_string());
                }
            }
        } else {
            out_lines.push(line.to_string());
        }
    }

    let mut rendered = out_lines.join("\n");
    if !rendered.ends_with('\n') {
        rendered.push('\n');
    }

    if let Err(e) = env.write_file(&user_desktop, &rendered, 0o644) {
        return ActionOutcome {
            action_id,
            success: false,
            message: format!("Failed updating {}: {e}", user_desktop.display()),
        };
    }

    ActionOutcome {
        action_id,
        success: true,
        message: if bypass {
            if changed {
                format!("`{clean_name}` will now launch outside the global VPN via `sin-warp`.")
            } else {
                format!("`{clean_name}` is already configured to bypass VPN.")
            }
        } else if changed {
            format!("`{clean_name}` reverted — it will now use the global VPN.")
        } else {
            format!("`{clean_name}` was not bypassing VPN.")
        },
    }
}

fn apply_cidr_list_with_env(
    entries: &[VpnCidrException],
    action_id: String,
    success_msg: String,
    cfg: &AegisConfig,
    prefer_pkexec: bool,
    env: &dyn SystemEnv,
) -> ActionOutcome {
    let conf_content = render_cidr_conf(entries);
    let nft_content = render_cidr_nft_table(entries);
    let warp_unit = format!("wg-quick@{}.service", cfg.warp_interface);
    let service_content = render_cidr_systemd_service(&warp_unit);

    // Isolated sysroot / test mode
    if env.root() != Path::new("/") {
        if let Err(e) = env.write_file(Path::new(VPN_CIDRS_CONF_PATH), &conf_content, 0o644) {
            return ActionOutcome {
                action_id,
                success: false,
                message: format!("Failed writing {VPN_CIDRS_CONF_PATH}: {e}"),
            };
        }
        match nft_content {
            Some(ref nft) => {
                if let Err(e) = env.write_file(Path::new(VPN_CIDRS_NFT_PATH), nft, 0o644) {
                    return ActionOutcome {
                        action_id,
                        success: false,
                        message: format!("Failed writing {VPN_CIDRS_NFT_PATH}: {e}"),
                    };
                }
                let _ = env.write_file(Path::new(VPN_CIDRS_SERVICE_PATH), &service_content, 0o644);
            }
            None => {
                let _ = env.remove_path(Path::new(VPN_CIDRS_NFT_PATH));
                let _ = env.remove_path(Path::new(VPN_CIDRS_SERVICE_PATH));
            }
        }
        return ActionOutcome {
            action_id,
            success: true,
            message: success_msg,
        };
    }

    // Live host: single atomic privileged bash script
    let mut script = String::from("set -euo pipefail\n");
    script.push_str("mkdir -p /etc/aegis /etc/nftables.d\n");
    script.push_str(&format!("cat <<'AEGIS_CIDR_CONF_EOF' > {VPN_CIDRS_CONF_PATH}\n"));
    script.push_str(&conf_content);
    script.push_str("AEGIS_CIDR_CONF_EOF\n");
    script.push_str(&format!("chmod 0644 {VPN_CIDRS_CONF_PATH}\n"));

    match nft_content {
        Some(ref nft) => {
            script.push_str(&format!("cat <<'AEGIS_CIDR_NFT_EOF' > {VPN_CIDRS_NFT_PATH}\n"));
            script.push_str(nft);
            script.push_str("AEGIS_CIDR_NFT_EOF\n");
            script.push_str(&format!("chmod 0644 {VPN_CIDRS_NFT_PATH}\n"));

            script.push_str(&format!(
                "cat <<'AEGIS_CIDR_SVC_EOF' > {VPN_CIDRS_SERVICE_PATH}\n"
            ));
            script.push_str(&service_content);
            script.push_str("AEGIS_CIDR_SVC_EOF\n");
            script.push_str(&format!("chmod 0644 {VPN_CIDRS_SERVICE_PATH}\n"));

            script.push_str("nft delete table inet aegis_vpn_cidrs 2>/dev/null || true\n");
            script.push_str(&format!("nft -f {VPN_CIDRS_NFT_PATH}\n"));
            script.push_str("systemctl daemon-reload\n");
            script.push_str("systemctl enable aegis-vpn-cidrs.service >/dev/null 2>&1 || true\n");
        }
        None => {
            script.push_str("nft delete table inet aegis_vpn_cidrs 2>/dev/null || true\n");
            script.push_str("systemctl disable aegis-vpn-cidrs.service >/dev/null 2>&1 || true\n");
            script.push_str(&format!(
                "rm -f {VPN_CIDRS_NFT_PATH} {VPN_CIDRS_SERVICE_PATH}\n"
            ));
            script.push_str("systemctl daemon-reload\n");
        }
    }

    match env.run_privileged("bash", &["-c", &script], prefer_pkexec) {
        Ok(o) if o.success => ActionOutcome {
            action_id,
            success: true,
            message: success_msg,
        },
        Ok(o) => ActionOutcome {
            action_id,
            success: false,
            message: format!(
                "Failed applying CIDR bypass rules: {}",
                if o.stderr.trim().is_empty() {
                    format!("exit code {}", o.code)
                } else {
                    o.stderr.trim().to_string()
                }
            ),
        },
        Err(e) => ActionOutcome {
            action_id,
            success: false,
            message: format!("Privilege elevation failed: {e}"),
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
pub fn remove_cidr_vpn_bypass(
    cidr: &str,
    cfg: &AegisConfig,
    prefer_pkexec: bool,
) -> ActionOutcome {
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
