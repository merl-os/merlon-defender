mod filter;
use crate::trf;
pub use filter::StateFilter;

use crate::env::{RealEnv, SystemEnv};
use crate::model::ActionOutcome;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ServiceScope {
    System,
    User,
}

impl ServiceScope {
    pub fn label(self) -> &'static str {
        match self {
            ServiceScope::System => "SYSTEM",
            ServiceScope::User => "USER",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ServiceAction {
    Start,
    Stop,
    Restart,
    Enable,
    Disable,
    EnableNow,
    DisableNow,
}

impl ServiceAction {
    pub fn label(self) -> &'static str {
        match self {
            ServiceAction::Start => "Start",
            ServiceAction::Stop => "Stop",
            ServiceAction::Restart => "Restart",
            ServiceAction::Enable => "Enable at Boot",
            ServiceAction::Disable => "Disable at Boot",
            ServiceAction::EnableNow => "Enable & Start",
            ServiceAction::DisableNow => "Disable & Stop",
        }
    }

    pub fn systemctl_args(self, unit: &str) -> Vec<&str> {
        match self {
            ServiceAction::Start => vec!["start", unit],
            ServiceAction::Stop => vec!["stop", unit],
            ServiceAction::Restart => vec!["restart", unit],
            ServiceAction::Enable => vec!["enable", unit],
            ServiceAction::Disable => vec!["disable", unit],
            ServiceAction::EnableNow => vec!["enable", "--now", unit],
            ServiceAction::DisableNow => vec!["disable", "--now", unit],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceInfo {
    pub unit: String,
    pub scope: ServiceScope,
    /// `active`, `inactive`, `failed`, `activating`, `deactivating`, etc.
    pub active_state: String,
    /// `running`, `exited`, `dead`, `failed`, `waiting`, etc.
    pub sub_state: String,
    /// `enabled`, `enabled-runtime`, `disabled`, `static`, `masked`, `indirect`, `generated`, `transient`, `unknown`
    pub unit_file_state: String,
    /// True if explicitly configured to launch at boot/login (`enabled`, `enabled-runtime`, `alias`, or Quadlet `generated` & active).
    pub starts_on_boot: bool,
    pub description: String,
    /// True for security, networking, firewall, vault, or core distro daemons.
    pub is_security_service: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServiceSummary {
    pub total: usize,
    pub active_count: usize,
    pub boot_enabled_count: usize,
    pub failed_count: usize,
    pub system_count: usize,
    pub user_count: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServicesReport {
    pub summary: ServiceSummary,
    pub services: Vec<ServiceInfo>,
}

const SECURITY_PREFIXES: &[&str] = &[
    "aegis-",
    "auditd",
    "audit-rules",
    "avahi-",
    "blocky",
    "bluetooth",
    "chrony",
    "docker",
    "fail2ban",
    "firewalld",
    "fwupd",
    "NetworkManager",
    "nftables",
    "nmb",
    "opensnitch",
    "podman",
    "polkit",
    "rpm-ostreed",
    "smb",
    "sshd",
    "systemd-resolved",
    "systemd-timesyncd",
    "tailscaled",
    "ufw",
    "unattended-upgrades",
    "vault-autolockd",
    "wg-quick@",
    "wireplumber",
];

fn is_security_unit(unit: &str) -> bool {
    let lower = unit.to_lowercase();
    SECURITY_PREFIXES
        .iter()
        .any(|p| lower.starts_with(&p.to_lowercase()))
}

/// Filters out ephemeral KDE/GNOME transient window app scopes (`app-<name>@<hex-uuid>.service`)
/// so the User tab displays real daemons & autostart services cleanly.
fn is_ephemeral_gui_window_unit(unit: &str) -> bool {
    if !unit.starts_with("app-") || unit.ends_with("@autostart.service") {
        return false;
    }
    if let Some((_, instance)) = unit.split_once('@') {
        let stem = instance.trim_end_matches(".service");
        if stem.len() >= 16 && stem.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
            return true;
        }
        if unit.starts_with("app-flatpak-") {
            return true;
        }
    }
    false
}

pub fn validate_service_unit(unit: &str) -> Result<(), String> {
    if unit.len() < 9 || unit.len() > 160 {
        return Err("Invalid service unit length.".into());
    }
    // systemctl would take a name with a dash in front for an option.
    if unit.starts_with('-')
        || !unit.ends_with(".service")
        || unit.contains("..")
        || unit.contains('/')
    {
        return Err(format!(
            "Invalid systemd service unit '{unit}' (must end with .service)."
        ));
    }
    if !unit
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '@' | ':' | '\\'))
    {
        return Err(format!(
            "Service unit '{unit}' contains unsupported characters."
        ));
    }
    Ok(())
}

fn compute_starts_on_boot(unit_file_state: &str, active_state: &str) -> bool {
    matches!(unit_file_state, "enabled" | "enabled-runtime" | "alias")
        || (unit_file_state == "generated" && active_state == "active")
}

/// Folders with the unit files. What they hold only changes together with one of their dates.
fn unit_folders(scope: ServiceScope, env: &dyn SystemEnv) -> Vec<PathBuf> {
    let home = env.home_dir();
    let places = match scope {
        ServiceScope::System => [
            "/etc/systemd",
            "/run/systemd",
            "/usr/local/lib/systemd",
            "/usr/lib/systemd",
        ]
        .map(PathBuf::from)
        .to_vec(),
        ServiceScope::User => vec![
            home.join(".config/systemd"),
            home.join(".local/share/systemd"),
            PathBuf::from(format!("/run/user/{}/systemd", env.uid())),
            "/etc/systemd".into(),
            "/run/systemd".into(),
            "/usr/local/lib/systemd".into(),
            "/usr/lib/systemd".into(),
        ],
    };
    let folders_in = |dir: &Path| -> Vec<PathBuf> {
        let entries = std::fs::read_dir(dir).into_iter().flatten().flatten();
        entries
            .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
            .map(|entry| entry.path())
            .collect()
    };
    let mut folders = Vec::new();
    for place in places {
        for kind in folders_in(&place) {
            let name = kind.file_name().unwrap_or_default().to_string_lossy();
            let wanted = match scope {
                ServiceScope::System => name.starts_with("system") || name.starts_with("generator"),
                ServiceScope::User => {
                    name.starts_with("user") || name.starts_with("generator") || name == "transient"
                }
            };
            if wanted || name == "transient" {
                folders.extend(folders_in(&kind));
                folders.push(kind);
            }
        }
    }
    // The order in which a folder is read may vary.
    folders.sort();
    folders
}

/// The services that systemd has loaded, and with `installed` also the other ones and what each
/// one does at startup. For the latter systemd reads every unit file, which takes seconds.
fn collect_scope_with_env(
    scope: ServiceScope,
    installed: bool,
    env: &dyn SystemEnv,
) -> Vec<ServiceInfo> {
    let base_args: &[&str] = match scope {
        ServiceScope::System => &[],
        ServiceScope::User => &["--user"],
    };

    // 1. Parse `systemctl list-unit-files --type=service` -> unit -> unit_file_state
    let mut unit_files: BTreeMap<String, String> = BTreeMap::new();
    let mut uf_args = base_args.to_vec();
    uf_args.extend_from_slice(&[
        "list-unit-files",
        "--type=service",
        "--no-pager",
        "--no-legend",
        "--plain",
    ]);
    if installed
        && let Ok(out) = crate::memo::unit_files(env, &uf_args, &unit_folders(scope, env))
        && out.success
    {
        for line in out.stdout.lines() {
            let mut cols = line.split_whitespace();
            let Some(unit) = cols.next() else { continue };
            let Some(state) = cols.next() else { continue };
            if !unit.ends_with(".service") {
                continue;
            }
            unit_files.insert(unit.to_string(), state.to_string());
        }
    }

    // 2. Parse `systemctl list-units --type=service --all`
    let mut merged: BTreeMap<String, ServiceInfo> = BTreeMap::new();
    let mut lu_args = base_args.to_vec();
    lu_args.extend_from_slice(&[
        "list-units",
        "--type=service",
        "--all",
        "--no-pager",
        "--no-legend",
        "--plain",
    ]);
    if let Ok(out) = env.run_cmd("systemctl", &lu_args)
        && out.success
    {
        for line in out.stdout.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            // Format: UNIT LOAD ACTIVE SUB DESCRIPTION...
            let parts: Vec<&str> = trimmed.splitn(5, char::is_whitespace).collect();
            if parts.len() < 4 {
                continue;
            }
            let unit = parts[0].trim();
            let load = parts[1].trim();
            if !unit.ends_with(".service") || load == "not-found" {
                continue;
            }
            if scope == ServiceScope::User && is_ephemeral_gui_window_unit(unit) {
                continue;
            }

            // Re-split cleanly because splitn(5, whitespace) keeps leading spaces on later fields
            let mut tokens = trimmed.split_whitespace();
            let Some(u_name) = tokens.next() else {
                continue;
            };
            let Some(u_load) = tokens.next() else {
                continue;
            };
            let Some(u_active) = tokens.next() else {
                continue;
            };
            let Some(u_sub) = tokens.next() else { continue };
            if u_load == "not-found" {
                continue;
            }
            let desc = tokens.collect::<Vec<&str>>().join(" ");

            // Look up exact unit_file_state, or fallback to template unit (`foo@.service`)
            let uf_state = unit_files
                .get(u_name)
                .cloned()
                .or_else(|| {
                    u_name.split_once('@').and_then(|(prefix, _)| {
                        unit_files.get(&format!("{prefix}@.service")).cloned()
                    })
                })
                .unwrap_or_else(|| {
                    if !installed {
                        "unknown".into()
                    } else if u_name.ends_with("@autostart.service") {
                        "generated".into()
                    } else {
                        "static".into()
                    }
                });

            let starts_on_boot = compute_starts_on_boot(&uf_state, u_active);
            let is_sec = is_security_unit(u_name);

            merged.insert(
                u_name.to_string(),
                ServiceInfo {
                    unit: u_name.to_string(),
                    scope,
                    active_state: u_active.to_string(),
                    sub_state: u_sub.to_string(),
                    unit_file_state: uf_state,
                    starts_on_boot,
                    description: desc,
                    is_security_service: is_sec,
                },
            );
        }
    }

    // 3. Merge installed-but-unloaded unit files (enabled / disabled / masked — skip uninstantiated `@.service` templates)
    for (unit, uf_state) in unit_files {
        if unit.contains("@.service") || merged.contains_key(&unit) {
            continue;
        }
        // Only include unloaded services that are enabled, disabled, or masked (skip hundreds of static oneshot helpers unless loaded)
        if !matches!(
            uf_state.as_str(),
            "enabled" | "enabled-runtime" | "disabled" | "masked" | "generated"
        ) {
            continue;
        }
        if scope == ServiceScope::User && is_ephemeral_gui_window_unit(&unit) {
            continue;
        }
        let starts_on_boot = compute_starts_on_boot(&uf_state, "inactive");
        let is_sec = is_security_unit(&unit);
        merged.insert(
            unit.clone(),
            ServiceInfo {
                unit,
                scope,
                active_state: "inactive".into(),
                sub_state: "dead".into(),
                unit_file_state: uf_state,
                starts_on_boot,
                description: String::new(),
                is_security_service: is_sec,
            },
        );
    }

    merged.into_values().collect()
}

/// Collects both System and User systemd services and summarizes active, boot-enabled, and failed counts.
pub fn collect_services() -> ServicesReport {
    collect_services_with_env(&RealEnv)
}

pub fn collect_services_with_env(env: &dyn SystemEnv) -> ServicesReport {
    collect(true, env)
}

/// Only what is loaded, without what starts at boot. It takes a moment instead of seconds.
pub fn collect_loaded_services() -> ServicesReport {
    collect(false, &RealEnv)
}

fn collect(installed: bool, env: &dyn SystemEnv) -> ServicesReport {
    // Each one has its own systemd, so neither waits for the other.
    let mut services = std::thread::scope(|scope| {
        let user = scope.spawn(|| collect_scope_with_env(ServiceScope::User, installed, env));
        let mut services = collect_scope_with_env(ServiceScope::System, installed, env);
        services.extend(user.join().unwrap_or_default());
        services
    });

    // Sort like Windows Services: Failed -> Active (Running first) -> Boot-Enabled -> Others; then alphabetical
    services.sort_by(|a, b| {
        let rank = |s: &ServiceInfo| -> u8 {
            if s.active_state == "failed" {
                0
            } else if s.active_state == "active" && s.sub_state == "running" {
                1
            } else if s.active_state == "active" {
                2
            } else if s.starts_on_boot {
                3
            } else if s.unit_file_state == "masked" {
                5
            } else {
                4
            }
        };
        rank(a)
            .cmp(&rank(b))
            .then_with(|| a.unit.to_lowercase().cmp(&b.unit.to_lowercase()))
    });

    let mut summary = ServiceSummary {
        total: services.len(),
        ..Default::default()
    };
    for s in &services {
        if s.active_state == "active" {
            summary.active_count += 1;
        }
        if s.starts_on_boot {
            summary.boot_enabled_count += 1;
        }
        if s.active_state == "failed" {
            summary.failed_count += 1;
        }
        match s.scope {
            ServiceScope::System => summary.system_count += 1,
            ServiceScope::User => summary.user_count += 1,
        }
    }

    ServicesReport { summary, services }
}

/// Executes a start/stop/restart/enable/disable action against a System or User systemd service.
pub fn control_service(
    unit: &str,
    scope: ServiceScope,
    action: ServiceAction,
    prefer_pkexec: bool,
) -> ActionOutcome {
    control_service_with_env(unit, scope, action, prefer_pkexec, &RealEnv)
}

pub fn control_service_with_env(
    unit: &str,
    scope: ServiceScope,
    action: ServiceAction,
    prefer_pkexec: bool,
    env: &dyn SystemEnv,
) -> ActionOutcome {
    crate::watch_guard::begin_maintenance_window_with_env(
        20,
        &trf!("Service control {unit}", unit),
        env,
    );
    let action_id = format!(
        "service-{}-{unit}",
        action.label().to_lowercase().replace(' ', "-")
    );

    if let Err(msg) = validate_service_unit(unit) {
        return ActionOutcome {
            action_id,
            success: false,
            message: msg,
        };
    }

    let mut args = Vec::new();
    if scope == ServiceScope::User {
        args.push("--user");
    }
    args.extend(action.systemctl_args(unit));

    let res = match scope {
        ServiceScope::User => env.run_cmd("systemctl", &args),
        ServiceScope::System => crate::system::control_service(action, unit, prefer_pkexec, env),
    };

    if scope == ServiceScope::System && res.as_ref().is_ok_and(|out| out.success) {
        crate::choices::service_changed(unit, action.systemctl_args(unit)[0], env);
    }
    match res {
        Ok(o) if o.success => ActionOutcome {
            action_id,
            success: true,
            message: format!(
                "{} succeeded for {} ({}).",
                action.label(),
                unit,
                scope.label()
            ),
        },
        Ok(o) => ActionOutcome {
            action_id,
            success: false,
            message: format!(
                "{} failed for {unit}: {}",
                action.label(),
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
            message: format!("Failed invoking systemctl for {unit}: {e}"),
        },
    }
}

/// Reads a concise, read-only `systemctl status` snapshot for inspection in the UI.
pub fn service_status_detail(unit: &str, scope: ServiceScope) -> String {
    if let Err(msg) = validate_service_unit(unit) {
        return msg;
    }
    let mut args = Vec::new();
    if scope == ServiceScope::User {
        args.push("--user");
    }
    args.extend(["status", "--no-pager", "-n", "10", "--", unit]);
    match RealEnv.run_cmd("systemctl", &args) {
        Ok(out) => {
            let text = if !out.stdout.trim().is_empty() {
                out.stdout
            } else {
                out.stderr
            };
            crate::activity::strip_ansi(text.trim())
        }
        Err(err) => trf!("systemctl status could not be read: {error}", error = err),
    }
}
