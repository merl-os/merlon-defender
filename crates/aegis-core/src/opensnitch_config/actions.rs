use super::{OpenSnitchSettings, detect_opensnitch_unit, validate_rule_filename};
use crate::env::{RealEnv, SystemEnv};
use crate::model::ActionOutcome;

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
            message: format!("OpenSnitch ({unit}) · Se completó «{}».", args.join(" ")),
        },
        Ok(o) => ActionOutcome {
            action_id,
            success: false,
            message: format!(
                "Falló «{verb}» en {unit}. {}",
                if o.stderr.trim().is_empty() {
                    format!("código de salida {}", o.code)
                } else {
                    o.stderr.trim().to_string()
                }
            ),
        },
        Err(e) => ActionOutcome {
            action_id,
            success: false,
            message: format!("No se pudo autorizar el cambio. {e}"),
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
    match (crate::system::Request::OpenSnitch {
        settings: settings.clone(),
    })
    .submit(prefer_pkexec, env)
    {
        Ok(o) if o.success => ActionOutcome {
            action_id,
            success: true,
            message: format!(
                "OpenSnitch actualizado · Acción {} · Duración {} · Monitor {} · Motor {}.",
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
                "Error al actualizar OpenSnitch. {}",
                if o.stderr.trim().is_empty() {
                    format!("código de salida {}", o.code)
                } else {
                    o.stderr.trim().to_string()
                }
            ),
        },
        Err(e) => ActionOutcome {
            action_id,
            success: false,
            message: format!("No se pudo autorizar el cambio. {e}"),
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

    match (crate::system::Request::DeleteRule {
        filename: clean.clone(),
    })
    .submit(prefer_pkexec, env)
    {
        Ok(o) if o.success => ActionOutcome {
            action_id,
            success: true,
            message: format!("Regla de OpenSnitch «{clean}» eliminada."),
        },
        Ok(o) => ActionOutcome {
            action_id,
            success: false,
            message: format!(
                "Error al eliminar «{clean}». {}",
                if o.stderr.trim().is_empty() {
                    format!("código de salida {}", o.code)
                } else {
                    o.stderr.trim().to_string()
                }
            ),
        },
        Err(e) => ActionOutcome {
            action_id,
            success: false,
            message: format!("No se pudo autorizar el cambio. {e}"),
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
            message: "Interfaz de OpenSnitch iniciada en segundo plano.".into(),
        },
        Err(e) => ActionOutcome {
            action_id,
            success: false,
            message: format!("Error al abrir OpenSnitch. {e}"),
        },
    }
}
