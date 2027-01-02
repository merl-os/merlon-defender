//! Services, firmware, hardening plan and clipboard.
use crate::{Answer, done, flag, text, to_json};
use aegis_core::AegisEngine;
use aegis_core::env::RealEnv;
use aegis_core::privacy;
use aegis_core::repair::{self, Repair};
use aegis_core::services::{self, ServiceAction, ServiceScope};
use aegis_core::toggles::{self, Feature};
use serde_json::Value;

/// `None` when it is not something of the system.
pub fn dispatch(engine: &AegisEngine, method: &str, args: &Value) -> Option<Answer> {
    Some(match method {
        "services" if args["loaded"] == true => to_json(services::collect_loaded_services()),
        "services" => to_json(engine.list_services()),
        "service-status" => {
            service(args).map(|(unit, scope)| services::service_status_detail(unit, scope).into())
        }
        "control-service" => service(args).and_then(|(unit, scope)| {
            let action: ServiceAction = parse(args, "action")?;
            done(services::control_service(unit, scope, action, true))
        }),
        "firmware" => to_json(engine.inspect_bios()),
        "repair" => parse::<Vec<Repair>>(args, "checks")
            .and_then(|checks| done(repair::run(engine, &checks, true, &RealEnv))),
        "plan" => to_json(engine.provision_plan(&engine.inspect())),
        "toggles" => to_json(toggles::inspect_all(&engine.config, &RealEnv)),
        "set-toggle" => parse::<Feature>(args, "id")
            .and_then(|feature| Ok((feature, flag(args, "on")?)))
            .and_then(|(feature, on)| {
                done(toggles::set(feature, on, &engine.config, true, &RealEnv))
            }),
        "clipboard" => to_json(privacy::clipboard_timer_with_env(&RealEnv)),
        "set-clipboard-timer" => args["seconds"]
            .as_u64()
            .ok_or_else(|| "Missing `seconds`".into())
            .and_then(|seconds| done(privacy::set_clipboard_timer(seconds))),
        "clear-clipboard" => done(privacy::clear_clipboard_now()),
        _ => return None,
    })
}

fn parse<T: serde::de::DeserializeOwned>(args: &Value, name: &str) -> Result<T, String> {
    serde_json::from_value(args[name].clone()).map_err(|error| error.to_string())
}

/// The same unit can be in the system and in the session of the user.
fn service(args: &Value) -> Result<(&str, ServiceScope), String> {
    Ok((text(args, "unit")?, parse(args, "scope")?))
}
