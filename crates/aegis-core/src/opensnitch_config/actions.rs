use super::{
    OPENSNITCH_CONFIG_PATH, OPENSNITCH_RULES_DIR, OpenSnitchSettings, detect_opensnitch_unit,
    merge_opensnitch_config, validate_rule_filename,
};
use crate::env::{RealEnv, SystemEnv};
use crate::model::ActionOutcome;
use std::path::Path;

/// Immediately starts, stops, or restarts the OpenSnitch daemon.
pub fn control_opensnitch_service(verb: &str, prefer_pkexec: bool) -> ActionOutcome {
    control_opensnitch_service_with_env(verb, prefer_pkexec, &RealEnv)
}

pub fn control_opensnitch_service_with_env(
    verb: &str,
    prefer_pkexec: bool,
    env: &dyn SystemEnv,
) -> ActionOutcome {
    crate::watch_guard::begin_maintenance_window_with_env(
        25,
        &format!("Control de OpenSnitch ({verb})"),
        env,
    );
    let unit = detect_opensnitch_unit(env);
    let action_id = format!("opensnitch-{verb}");
    let args: Vec<&str> = match verb {
        "start" => vec!["start", &unit],
        "stop" => vec!["stop", &unit],
        "restart" => vec!["restart", &unit],
        "enable" => vec!["enable", "--now", &unit],
        "disable" => vec!["disable", &unit],
        "disable-now" => vec!["disable", "--now", &unit],
        other => {
            return ActionOutcome {
                action_id,
                success: false,
                message: format!("Unknown OpenSnitch service action `{other}`"),
            };
        }
    };

    match env.run_privileged("systemctl", &args, prefer_pkexec) {
        Ok(o) if o.success => ActionOutcome {
            action_id,
            success: true,
            message: format!("OpenSnitch ({unit}): `{}` succeeded.", args.join(" ")),
        },
        Ok(o) => ActionOutcome {
            action_id,
            success: false,
            message: format!(
                "Failed OpenSnitch `{verb}` on {unit}: {}",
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

/// Applies updated `OpenSnitchSettings` to `/etc/opensnitchd/default-config.json` and restarts
/// the daemon if active — all in a SINGLE atomic Polkit/`sudo` call!
pub fn apply_opensnitch_settings(
    settings: &OpenSnitchSettings,
    prefer_pkexec: bool,
) -> ActionOutcome {
    apply_opensnitch_settings_with_env(settings, prefer_pkexec, &RealEnv)
}

pub fn apply_opensnitch_settings_with_env(
    settings: &OpenSnitchSettings,
    prefer_pkexec: bool,
    env: &dyn SystemEnv,
) -> ActionOutcome {
    crate::watch_guard::begin_maintenance_window_with_env(
        25,
        "Aplicando configuración de OpenSnitch",
        env,
    );
    let action_id = "opensnitch-apply-settings".to_string();
    let existing = env.read_file(Path::new(OPENSNITCH_CONFIG_PATH)).ok();
    let merged = match merge_opensnitch_config(existing.as_deref(), settings) {
        Ok(json) => json,
        Err(msg) => {
            return ActionOutcome {
                action_id,
                success: false,
                message: msg,
            };
        }
    };

    if env.root() != Path::new("/") {
        if let Err(e) = env.write_file(Path::new(OPENSNITCH_CONFIG_PATH), &merged, 0o644) {
            return ActionOutcome {
                action_id,
                success: false,
                message: format!("Failed writing {OPENSNITCH_CONFIG_PATH}: {e}"),
            };
        }
        return ActionOutcome {
            action_id,
            success: true,
            message: format!(
                "OpenSnitch settings updated (default={}, duration={}, monitor={}, backend={}).",
                settings.default_action.config_value(),
                settings.default_duration.config_value(),
                settings.proc_monitor_method.config_value(),
                settings.firewall_backend.config_value(),
            ),
        };
    }

    let unit = detect_opensnitch_unit(env);
    let mut script = String::from("set -euo pipefail\n");
    script.push_str("mkdir -p /etc/opensnitchd\n");
    script.push_str(&format!(
        "cat <<'AEGIS_OS_EOF' > {OPENSNITCH_CONFIG_PATH}\n"
    ));
    script.push_str(&merged);
    if !merged.ends_with('\n') {
        script.push('\n');
    }
    script.push_str("AEGIS_OS_EOF\n");
    script.push_str(&format!("chmod 0644 {OPENSNITCH_CONFIG_PATH}\n"));
    script.push_str(&format!(
        "if systemctl is-active --quiet {unit}; then systemctl restart {unit}; fi\n"
    ));

    match env.run_privileged("bash", &["-c", &script], prefer_pkexec) {
        Ok(o) if o.success => ActionOutcome {
            action_id,
            success: true,
            message: format!(
                "OpenSnitch updated: default={}, duration={}, monitor={}, backend={}.",
                settings.default_action.config_value(),
                settings.default_duration.config_value(),
                settings.proc_monitor_method.config_value(),
                settings.firewall_backend.config_value(),
            ),
        },
        Ok(o) => ActionOutcome {
            action_id,
            success: false,
            message: format!(
                "Failed updating OpenSnitch config: {}",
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

/// Deletes a saved OpenSnitch rule JSON file inside `/etc/opensnitchd/rules/`.
pub fn delete_opensnitch_rule(filename: &str, prefer_pkexec: bool) -> ActionOutcome {
    delete_opensnitch_rule_with_env(filename, prefer_pkexec, &RealEnv)
}

pub fn delete_opensnitch_rule_with_env(
    filename: &str,
    prefer_pkexec: bool,
    env: &dyn SystemEnv,
) -> ActionOutcome {
    let action_id = format!("opensnitch-delete-rule-{filename}");
    let clean = match validate_rule_filename(filename) {
        Ok(n) => n,
        Err(msg) => {
            return ActionOutcome {
                action_id,
                success: false,
                message: msg,
            };
        }
    };

    let full_path = format!("{OPENSNITCH_RULES_DIR}/{clean}");
    if env.root() != Path::new("/") {
        if let Err(e) = env.remove_path(Path::new(&full_path)) {
            return ActionOutcome {
                action_id,
                success: false,
                message: format!("Failed deleting rule `{clean}`: {e}"),
            };
        }
        return ActionOutcome {
            action_id,
            success: true,
            message: format!("Deleted OpenSnitch rule `{clean}`."),
        };
    }

    let unit = detect_opensnitch_unit(env);
    let script = format!(
        "set -euo pipefail\nrm -f '{full_path}'\nif systemctl is-active --quiet {unit}; then systemctl reload-or-restart {unit}; fi\n"
    );

    match env.run_privileged("bash", &["-c", &script], prefer_pkexec) {
        Ok(o) if o.success => ActionOutcome {
            action_id,
            success: true,
            message: format!("Deleted OpenSnitch rule `{clean}`."),
        },
        Ok(o) => ActionOutcome {
            action_id,
            success: false,
            message: format!(
                "Failed deleting rule `{clean}`: {}",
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

/// Launches the desktop `opensnitch-ui` application detached in the user session.
pub fn launch_opensnitch_ui() -> ActionOutcome {
    let action_id = "opensnitch-launch-ui".to_string();
    match std::process::Command::new("opensnitch-ui")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
    {
        Ok(_) => ActionOutcome {
            action_id,
            success: true,
            message: "Launched OpenSnitch UI in background.".into(),
        },
        Err(e) => ActionOutcome {
            action_id,
            success: false,
            message: format!("Failed to launch `opensnitch-ui`: {e}"),
        },
    }
}
