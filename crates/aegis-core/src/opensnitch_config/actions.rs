use super::{
    OPENSNITCH_CONFIG_PATH, OpenSnitchSettings, RuleChange, detect_opensnitch_unit,
    parse_opensnitch_settings, validate_rule_filename,
};
use crate::env::{RealEnv, SystemEnv};
use crate::model::ActionOutcome;
use crate::services::ServiceAction;
use crate::system::control_service;
use crate::{l10n::tr, trf};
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
        &trf!("OpenSnitch control ({action})", action = verb),
        env,
    );
    let unit = detect_opensnitch_unit(env);
    let action_id = format!("opensnitch-{verb}");
    let action = match verb {
        "start" => ServiceAction::Start,
        "stop" => ServiceAction::Stop,
        "restart" => ServiceAction::Restart,
        "enable" => ServiceAction::EnableNow,
        "disable" => ServiceAction::Disable,
        "disable-now" => ServiceAction::DisableNow,
        other => {
            return ActionOutcome {
                action_id,
                success: false,
                message: format!("Unknown OpenSnitch service action `{other}`"),
            };
        }
    };

    let args = action.systemctl_args(&unit);
    let res = control_service(action, &unit, prefer_pkexec, env);
    if res.as_ref().is_ok_and(|out| out.success) {
        crate::choices::service_changed(&unit, args[0], env);
    }
    match res {
        Ok(o) if o.success => ActionOutcome {
            action_id,
            success: true,
            message: trf!(
                "OpenSnitch ({unit}) · “{command}” completed.",
                command = args.join(" "),
                unit
            ),
        },
        Ok(o) => ActionOutcome {
            action_id,
            success: false,
            message: trf!(
                "“{action}” failed on {unit}. {detail}",
                detail = if o.stderr.trim().is_empty() {
                    trf!("exit code {code}", code = o.code)
                } else {
                    o.stderr.trim().to_string()
                },
                action = verb,
                unit
            ),
        },
        Err(e) => ActionOutcome {
            action_id,
            success: false,
            message: trf!("The change could not be authorized. {error}", error = e),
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
        tr("Applying the OpenSnitch configuration"),
        env,
    );
    let action_id = "opensnitch-apply-settings".to_string();
    let before = env
        .read_file(Path::new(OPENSNITCH_CONFIG_PATH))
        .map(|raw| parse_opensnitch_settings(&raw).default_action);
    let res = (crate::system::Request::OpenSnitch {
        settings: settings.clone(),
    })
    .submit(prefer_pkexec, env);
    if let Ok(before) = before
        && res.as_ref().is_ok_and(|out| out.success)
    {
        crate::choices::answers_changed(before, settings, env);
    }
    match res {
        Ok(o) if o.success => ActionOutcome {
            action_id,
            success: true,
            message: trf!(
                "OpenSnitch updated · Action {action} · Duration {duration} · Monitor {monitor} · Engine {engine}.",
                action = settings.default_action.config_value(),
                duration = settings.default_duration.config_value(),
                monitor = settings.proc_monitor_method.config_value(),
                engine = settings.firewall_backend.config_value(),
            ),
        },
        Ok(o) => ActionOutcome {
            action_id,
            success: false,
            message: trf!(
                "OpenSnitch could not be updated. {error}",
                error = if o.stderr.trim().is_empty() {
                    trf!("exit code {code}", code = o.code)
                } else {
                    o.stderr.trim().to_string()
                }
            ),
        },
        Err(e) => ActionOutcome {
            action_id,
            success: false,
            message: trf!("The change could not be authorized. {error}", error = e),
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
            message: trf!("OpenSnitch rule “{name}” deleted.", name = clean),
        },
        Ok(o) => ActionOutcome {
            action_id,
            success: false,
            message: trf!(
                "“{name}” could not be deleted. {error}",
                error = if o.stderr.trim().is_empty() {
                    trf!("exit code {code}", code = o.code)
                } else {
                    o.stderr.trim().to_string()
                },
                name = clean
            ),
        },
        Err(e) => ActionOutcome {
            action_id,
            success: false,
            message: trf!("The change could not be authorized. {error}", error = e),
        },
    }
}

/// Saves a rule, or turns one on or off.
pub fn change_opensnitch_rule(change: &RuleChange, prefer_pkexec: bool) -> ActionOutcome {
    change_opensnitch_rule_with_env(change, prefer_pkexec, &RealEnv)
}

pub fn change_opensnitch_rule_with_env(
    change: &RuleChange,
    prefer_pkexec: bool,
    env: &dyn SystemEnv,
) -> ActionOutcome {
    let outcome = |success, message| ActionOutcome {
        action_id: "opensnitch-rule".into(),
        success,
        message,
    };
    // What is wrong in it is told before asking for the password.
    if let RuleChange::Save { rule, .. } = change
        && let Err(e) = rule.check()
    {
        return outcome(false, e.to_string());
    }
    crate::watch_guard::begin_maintenance_window_with_env(
        25,
        tr("Applying the OpenSnitch configuration"),
        env,
    );
    let request = crate::system::Request::Rule {
        change: change.clone(),
    };
    match request.submit(prefer_pkexec, env) {
        Ok(out) if out.success => {
            let message = match change {
                RuleChange::Save { .. } => tr("Rule saved."),
                RuleChange::Switch { on: true, .. } => tr("Rule turned on."),
                RuleChange::Switch { on: false, .. } => tr("Rule turned off."),
            };
            outcome(true, message.into())
        }
        Ok(out) => {
            let error = match out.stderr.trim() {
                "" => trf!("exit code {code}", code = out.code),
                error => error.to_owned(),
            };
            outcome(false, trf!("The rule could not be changed. {error}", error))
        }
        Err(e) => outcome(
            false,
            trf!("The change could not be authorized. {error}", error = e),
        ),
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
            message: tr("OpenSnitch window started in the background.").into(),
        },
        Err(e) => ActionOutcome {
            action_id,
            success: false,
            message: trf!("OpenSnitch could not be opened. {error}", error = e),
        },
    }
}
