//! The engine for programs that are not in Rust: what it reads and does, as JSON, behind the two
//! functions of `include/aegis.h`. Nothing is decided here about how it is shown.
mod machine;
mod network;
mod protection;
mod setup;
mod vaults;

use aegis_core::AegisEngine;
use aegis_core::choices::{self, Protection};
use aegis_core::config::AegisConfig;
use aegis_core::env::RealEnv;
use aegis_core::history::{self, Origin};
use aegis_core::model::{ActionOutcome, CheckResult};
use aegis_core::notices::Notice;
use aegis_core::{edr, notices, presentation, repair, report, system};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::ffi::{CStr, CString, c_char};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::LazyLock;

type Answer = Result<Value, String>;

struct Loaded {
    engine: AegisEngine,
    /// Settings that could not be applied.
    diagnostics: Vec<String>,
}

static LOADED: LazyLock<Loaded> = LazyLock::new(|| {
    let report = AegisConfig::load_report(&RealEnv);
    Loaded {
        diagnostics: report.diagnostics.iter().map(ToString::to_string).collect(),
        engine: AegisEngine::new(report.config),
    }
});

fn to_json(value: impl Serialize) -> Answer {
    serde_json::to_value(value).map_err(|error| error.to_string())
}

fn text<'a>(args: &'a Value, name: &str) -> Result<&'a str, String> {
    args[name]
        .as_str()
        .ok_or_else(|| format!("Missing `{name}`"))
}

fn flag(args: &Value, name: &str) -> Result<bool, String> {
    args[name]
        .as_bool()
        .ok_or_else(|| format!("Missing `{name}`"))
}

/// The settings with only what is in `changes` replaced, so that what somebody else has changed
/// meanwhile is not undone.
fn with_changes<T: Serialize + DeserializeOwned>(
    settings: &T,
    changes: &Value,
) -> Result<T, String> {
    let mut json = to_json(settings)?;
    for (name, value) in changes.as_object().ok_or("Missing the changes")? {
        *json
            .get_mut(name)
            .ok_or_else(|| format!("Unknown option `{name}`"))? = value.clone();
    }
    serde_json::from_value(json).map_err(|error| error.to_string())
}

/// The audit, and in each check the words and the page that the notifications also use.
fn audit(engine: &AegisEngine) -> Answer {
    let snapshot = engine.inspect();
    let mut json = to_json(&snapshot)?;
    let closed = system::unavailable_reason();
    for (shield, shown) in snapshot.shields.iter().enumerate() {
        for (index, check) in shown.checks.iter().enumerate() {
            describe(
                &mut json["shields"][shield]["checks"][index],
                &shown.id,
                check,
            );
            offer(
                &mut json["shields"][shield]["checks"][index],
                repair::offered(check, &engine.config, &RealEnv),
                closed.as_deref(),
            );
        }
    }
    Ok(json)
}

fn describe(json: &mut Value, shield: &str, check: &CheckResult) {
    json["page"] = presentation::check_target_page(shield, &check.id).into();
    json["shown"] = json!({
        "title": presentation::check_title(&check.id, &check.title),
        "detail": presentation::check_detail(check),
        "remediation": presentation::check_remediation(check),
    });
}

/// The action that fixes a check. Without the administration package it would be rejected, and it
/// says why instead.
fn offer(json: &mut Value, fix: Option<String>, closed: Option<&str>) {
    match (fix, closed) {
        (Some(fix), Some(reason)) if repair::needs_administrator(&fix, &RealEnv) => {
            json["shown"]["remediation"] = reason.into();
        }
        (fix, _) => json["fix"] = fix.into(),
    }
}

fn sensors(engine: &AegisEngine) -> Answer {
    let status = engine.edr_status();
    let mut json = to_json(&status)?;
    json["audit_left_out"] =
        choices::is_left_out(Protection::Audit, &engine.config, &RealEnv).into();
    json["enabled_rules"] = status.config.enabled_rule_count().into();
    // Without the administration package the changes of the system would be rejected.
    json["read_only"] = system::unavailable_reason().into();
    for (index, alert) in status.recent_alerts.iter().enumerate() {
        let message = alert.message();
        json["recent_alerts"][index]["shown"] = json!({
            "title": message.title,
            "body": message.body,
            "source": alert.source.label(),
        });
    }
    Ok(json)
}

/// Everything that has happened. What the services write all the time only if it is asked for.
fn timeline(engine: &AegisEngine, live: bool) -> Answer {
    let changes: Vec<Value> = history::recent(200)
        .unwrap_or_default()
        .iter()
        .map(|change| {
            json!({
                "time": change.timestamp.timestamp_micros(),
                "window": change.origin == Origin::Window,
                "label": change.operation.label(),
                "success": change.success,
            })
        })
        .collect();
    Ok(json!({
        "notices": notices::recent(notices::LOG_LIMIT),
        "alerts": sensors(engine)?["recent_alerts"],
        "changes": changes,
        "events": live.then(|| engine.collect_activity(100)),
    }))
}

/// Leaves notices only in the history. `alerts` are those that had none, which get one there.
fn dismiss(args: &Value) -> Answer {
    let times: Vec<i64> =
        serde_json::from_value(args["times"].clone()).map_err(|error| error.to_string())?;
    let alerts: Vec<Notice> =
        serde_json::from_value(args["alerts"].clone()).map_err(|error| error.to_string())?;
    if let Some(dir) = notices::state_directory() {
        for mut alert in alerts {
            alert.read = true;
            notices::save(&dir, alert).map_err(|error| error.to_string())?;
        }
        notices::mark_read(&dir, &times, true).map_err(|error| error.to_string())?;
    }
    Ok(Value::Null)
}

fn clear_history() -> Answer {
    notices::clear_default().map_err(|error| error.to_string())?;
    history::clear().map_err(|error| error.to_string())?;
    Ok(Value::Null)
}

fn done(outcome: ActionOutcome) -> Answer {
    // It is the name that the history has for the window, whatever it is made with.
    history::record_outcome(Origin::Window, &outcome);
    to_json(outcome)
}

fn dispatch(method: &str, args: &Value) -> Answer {
    let engine = &LOADED.engine;
    match method {
        "audit" => audit(engine),
        "sensors" => sensors(engine),
        "notices" => to_json(notices::recent(notices::LOG_LIMIT)),
        "diagnostics" => to_json(&LOADED.diagnostics),
        "report" => {
            let bios = engine.inspect_bios();
            Ok(report::to_markdown(&engine.inspect(), Some(&bios)).into())
        }
        "timeline" => timeline(engine, args["live"] == true),
        "dismiss" => dismiss(args),
        "clear-history" => clear_history(),
        "end-process" => {
            let pid = args["pid"].as_u64().and_then(|pid| u32::try_from(pid).ok());
            done(edr::kill_suspicious_pid(pid.ok_or("Missing `pid`")?))
        }
        "allow-process" => done(edr::add_ignored_process(text(args, "name")?)),
        "forbid-process" => done(edr::remove_ignored_process(text(args, "name")?)),
        "add-project" => done(edr::add_project_folder(text(args, "folder")?)),
        "remove-project" => done(edr::remove_project_folder(text(args, "folder")?)),
        "set-detection" => protection::set_option(args),
        "browsers" => protection::browsers(),
        "apply-shield" => protection::apply_shield(args),
        "boot" => protection::boot(),
        "inventory" => protection::inventory(args),
        "start-self-test" => protection::start_self_test(),
        "self-test" => protection::self_test(),
        "action" => {
            let id = text(args, "id")?;
            done(protection::act(id).unwrap_or_else(|| engine.execute_action(id, true)))
        }
        _ => network::dispatch(engine, method, args)
            .or_else(|| machine::dispatch(engine, method, args))
            .or_else(|| vaults::dispatch(engine, method, args))
            .or_else(|| setup::dispatch(engine, method, args))
            .unwrap_or_else(|| Err(format!("Unknown request `{method}`"))),
    }
}

/// A failure in here never closes the program that asks.
fn answer(method: &str, args: &str) -> String {
    let answer = catch_unwind(AssertUnwindSafe(|| {
        let args = serde_json::from_str(args).map_err(|error| error.to_string())?;
        dispatch(method, &args)
    }))
    .unwrap_or_else(|_| Err(format!("Internal error in `{method}`")));
    match answer {
        Ok(value) => json!({ "ok": value }),
        Err(message) => json!({ "error": message }),
    }
    .to_string()
}

/// # Safety
/// Both are strings that end in zero. The answer is freed with [`aegis_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn aegis_call(method: *const c_char, args: *const c_char) -> *mut c_char {
    let read = |text| unsafe { CStr::from_ptr(text) }.to_str().unwrap_or_default();
    CString::new(answer(read(method), read(args)))
        .expect("JSON writes the zeros as \\u0000")
        .into_raw()
}

/// # Safety
/// The pointer comes from [`aegis_call`] and is not used again.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn aegis_free(answer: *mut c_char) {
    if !answer.is_null() {
        drop(unsafe { CString::from_raw(answer) });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_not_known_is_an_error_and_not_a_crash() {
        for (method, args) in [
            ("nothing", "{}"),
            ("action", "{}"),
            ("end-process", "{}"),
            ("end-process", r#"{"pid":4294967297}"#),
            ("allow-process", "{}"),
            ("add-project", "{}"),
            ("dismiss", "{}"),
            ("set-detection", "{}"),
            ("inventory", "{}"),
            ("apply-shield", "{}"),
            ("connect-vpn", "{}"),
            (
                "leave-out-of-vpn",
                r#"{"kind":"nothing","id":"x","on":true}"#,
            ),
            ("set-dns", r#"{"nothing":true}"#),
            ("change-dns-list", "{}"),
            ("set-firewall", r#"{"log_level":"nothing"}"#),
            (
                "change-firewall-rule",
                r#"{"switch":{"filename":"x.json"}}"#,
            ),
            (
                "change-firewall-rule",
                r#"{"save":{"rule":{"allow":true}}}"#,
            ),
            (
                "control-service",
                r#"{"unit":"x","scope":"nothing","action":"start"}"#,
            ),
            (
                "control-service",
                r#"{"unit":"x","scope":"user","action":"nothing"}"#,
            ),
            ("create-vault", r#"{"name":"x"}"#),
            ("open-vault", "{}"),
            (
                "set-vault-access",
                r#"{"device":"x","app":"x","mode":"nothing","close":true}"#,
            ),
            ("set-vault-opening", r#"{"app":"x","mode":"nothing"}"#),
            ("encrypt-app", r#"{"app":"x","password":""}"#),
            ("change-wallet-password", r#"{"password":"x"}"#),
            ("export-wallet", r#"{"path":"/x","password":"x"}"#),
            ("set-clipboard-timer", "{}"),
            ("set-clipboard-timer", r#"{"seconds":-1}"#),
            ("repair", "{}"),
            ("repair", r#"{"checks":["selinux","nothing"]}"#),
            ("audit", "not JSON"),
        ] {
            let answer: Value = serde_json::from_str(&answer(method, args)).unwrap();
            assert!(answer["error"].is_string(), "{method}");
        }
    }

    #[test]
    fn a_check_goes_with_its_words_and_its_page() {
        let check = CheckResult::warn("warp-tunnel", "WARP", "inactive", "Turn it on", 25);
        let mut json = to_json(&check).unwrap();
        describe(&mut json, "network-dns", &check);
        assert_eq!(json["page"], "vpn");
        assert_eq!(json["status"], "warn");
        assert!(json["shown"]["remediation"].is_string());
    }

    #[test]
    fn what_cannot_be_authorized_is_not_offered() {
        let offered = |fix: &str, closed| {
            let mut json = json!({ "shown": { "remediation": "Do it" } });
            offer(&mut json, Some(fix.into()), closed);
            (json["fix"].clone(), json["shown"]["remediation"].clone())
        };
        let sysctl = "repair-sysctl-hardening";
        assert_eq!(offered(sysctl, None), (json!(sysctl), json!("Do it")));
        assert_eq!(
            offered(sysctl, Some("Update")),
            (Value::Null, json!("Update"))
        );
        let games = "repair-game-sandbox";
        assert_eq!(
            offered(games, Some("Update")),
            (json!(games), json!("Do it"))
        );
    }
}
