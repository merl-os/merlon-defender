//! Real-time protection: detections, sensors, browser shield and what starts the computer.
use crate::{Answer, done, flag, text, to_json};
use aegis_core::boot_trust::secure_boot::{Comparison, Overview, State};
use aegis_core::boot_trust::{Inventory, Review};
use aegis_core::edr::browser::{BROWSERS, Shield};
use aegis_core::edr::self_test::{self, CHECKS, Progress};
use aegis_core::edr::{self, EdrConfig};
use aegis_core::env::RealEnv;
use aegis_core::history::{self, Origin};
use aegis_core::kernel_lsm;
use aegis_core::model::ActionOutcome;
use aegis_core::services::{ServiceAction, ServiceScope, control_service};
use serde_json::{Value, json};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};

const SENSOR: &str = "aegis-tetragon.service";

/// Those that need nothing else to be done.
pub fn act(id: &str) -> Option<ActionOutcome> {
    let sensor = |action| control_service(SENSOR, ServiceScope::System, action, true);
    Some(match id {
        "start-monitor" => control_service(
            "aegis-watchd.service",
            ServiceScope::User,
            ServiceAction::Start,
            false,
        ),
        "start-sensor" => sensor(ServiceAction::Start),
        "stop-sensor" => sensor(ServiceAction::Stop),
        "apply-sensor" => {
            edr::stage_tetragon_policy(edr::load_edr_config().tetragon_enforce_sigkill, true)
        }
        "install-audit-rules" => edr::install_auditd_rules(true),
        "remove-audit-rules" => edr::uninstall_auditd_rules(true),
        "restore-detections" => edr::restore_config(&RealEnv),
        "enable-lsm" => kernel_lsm::enable_bpf_landlock_lsm(true),
        "restart" => kernel_lsm::request_reboot(),
        _ => return None,
    })
}

fn with_option(config: &EdrConfig, name: &str, on: bool) -> Result<EdrConfig, String> {
    let mut json = serde_json::to_value(config).map_err(|error| error.to_string())?;
    match json.get_mut(name) {
        Some(value) if value.is_boolean() => *value = on.into(),
        _ => return Err(format!("Unknown option `{name}`")),
    }
    serde_json::from_value(json).map_err(|error| error.to_string())
}

/// One at a time over what is saved, so that two changes in a row do not undo each other.
pub fn set_option(args: &Value) -> Answer {
    static CHANGING: Mutex<()> = Mutex::new(());
    let _guard = CHANGING.lock();
    let on = flag(args, "on")?;
    let config = with_option(&edr::load_edr_config(), text(args, "name")?, on)?;
    done(edr::save_edr_config(&config))
}

pub fn browsers() -> Answer {
    Ok(BROWSERS
        .iter()
        .map(|browser| json!({ "id": browser.id, "name": browser.label, "example": browser.example }))
        .collect())
}

/// `before` is what the window showed: if somebody has changed it since, it is not written over.
pub fn apply_shield(args: &Value) -> Answer {
    let read = |name: &str| -> Result<Shield, String> {
        serde_json::from_value(args[name].clone()).map_err(|error| error.to_string())
    };
    let shield = read("shield")?;
    shield.validate()?;
    if args["check"] == true {
        return Ok(Value::Null);
    }
    if Shield::installed()? != read("before")? {
        return Err("changed".into());
    }
    done(shield.apply(true))
}

fn reference_path() -> PathBuf {
    let absolute = |name| {
        std::env::var_os(name)
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
    };
    absolute("XDG_DATA_HOME")
        .or_else(|| absolute("HOME").map(|home| home.join(".local/share")))
        .unwrap_or_default()
        .join("aegis/boot-reference.json")
}

fn state_name(state: &State) -> &'static str {
    match state {
        State::Enabled => "enabled",
        State::Disabled => "disabled",
        State::Setup => "setup",
        State::Audit => "audit",
        State::ShimDisabled => "shim-disabled",
        State::Unknown => "unknown",
    }
}

fn boot_json(data: &Overview) -> Value {
    let databases: Vec<Value> = data
        .databases
        .iter()
        .map(|database| {
            json!({
                "id": database.store.id(),
                "comparison": match database.comparison {
                    Comparison::Same => "same",
                    Comparison::Changed => "changed",
                    Comparison::Unknown => "unknown",
                },
                "entries": database.entries.as_ref().map(|entries| json!({
                    "count": entries.count(),
                    "unrecognized": entries.unrecognized,
                    "hashes": entries.hashes,
                    "certificates": entries.certificates.iter().map(|certificate| json!({
                        "subject": certificate.subject,
                        "issuer": certificate.issuer,
                        "expires": certificate.expires,
                        "fingerprint": certificate.fingerprint,
                    })).collect::<Vec<_>>(),
                })),
            })
        })
        .collect();
    json!({
        "state": state_name(&data.state),
        "lockdown": data.lockdown,
        "databases": databases,
        "reference": match &data.reference {
            Ok(()) => "saved",
            Err(error) if error.kind() == io::ErrorKind::NotFound => "missing",
            Err(_) => "unreadable",
        },
    })
}

pub fn boot() -> Answer {
    Ok(boot_json(&Overview::collect(&reference_path())))
}

fn review_json(review: &Review) -> Value {
    json!({
        "pending": review.pending.iter().map(|(_, text)| text).collect::<Vec<_>>(),
        "update": review.update,
    })
}

fn inventory_at(mode: &str, path: &Path) -> Answer {
    let current = Inventory::collect();
    let failed = |error: io::Error| format!("{} · {error}", path.display());
    match mode {
        "show" => to_json(&current),
        "save" => {
            std::fs::create_dir_all(path.parent().ok_or("No folder")?).map_err(failed)?;
            current.save(path).map_err(failed)?;
            Ok(path.display().to_string().into())
        }
        "compare" => Ok(review_json(
            &current.review(&Inventory::load(path).map_err(failed)?),
        )),
        _ => Err(format!("Unknown mode `{mode}`")),
    }
}

pub fn inventory(args: &Value) -> Answer {
    inventory_at(text(args, "mode")?, &reference_path())
}

/// The test goes on by itself, and the window asks how it goes.
struct Test {
    running: bool,
    /// State and reason of each check.
    steps: Vec<(&'static str, &'static str)>,
    outcome: Option<ActionOutcome>,
}

static TEST: LazyLock<Mutex<Test>> = LazyLock::new(|| {
    Mutex::new(Test {
        running: false,
        steps: vec![("waiting", ""); CHECKS.len()],
        outcome: None,
    })
});

fn test() -> std::sync::MutexGuard<'static, Test> {
    TEST.lock().unwrap_or_else(|broken| broken.into_inner())
}

pub fn start_self_test() -> Answer {
    {
        let mut test = test();
        if test.running {
            return Ok(Value::Null);
        }
        *test = Test {
            running: true,
            steps: vec![("waiting", ""); CHECKS.len()],
            outcome: None,
        };
    }
    std::thread::spawn(|| {
        let outcome = std::panic::catch_unwind(|| {
            self_test::run(|index, progress| {
                test().steps[index] = match progress {
                    Progress::Running => ("running", ""),
                    Progress::Passed(reason) => ("passed", reason),
                    Progress::Failed(reason) => ("failed", reason),
                    Progress::Skipped(reason) => ("skipped", reason),
                };
            })
        })
        .ok();
        if let Some(outcome) = &outcome {
            history::record_outcome(Origin::Window, outcome);
        }
        let mut test = test();
        test.running = false;
        test.outcome = outcome;
    });
    Ok(Value::Null)
}

pub fn self_test() -> Answer {
    let test = test();
    Ok(json!({
        "running": test.running,
        "outcome": test.outcome,
        "steps": CHECKS.iter().zip(&test.steps).map(|(check, (state, reason))| json!({
            "title": check.title,
            "description": check.description,
            "state": state,
            "reason": reason,
        })).collect::<Vec<_>>(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_options_that_exist_can_be_changed() {
        let config = EdrConfig::default();
        let changed = with_option(&config, "rule_persistence", !config.rule_persistence).unwrap();
        assert_ne!(changed.rule_persistence, config.rule_persistence);
        assert_eq!(changed.ignored_processes, config.ignored_processes);
        assert!(with_option(&config, "ignored_processes", true).is_err());
        assert!(with_option(&config, "nothing", true).is_err());
    }

    #[test]
    fn a_shield_without_readers_is_refused_before_asking_for_anything() {
        let shield =
            |mode: &str| json!({ "shield": { "mode": mode, "readers": {} }, "check": true });
        assert!(apply_shield(&shield("strict")).is_err());
        assert!(apply_shield(&shield("monitor")).is_ok());
        assert!(apply_shield(&shield("nothing")).is_err());
    }

    #[test]
    fn a_reference_is_never_written_over() {
        let folder = std::env::temp_dir().join(format!("aegis-capi-{}", std::process::id()));
        let path = folder.join("reference.json");
        assert!(inventory_at("compare", &path).is_err());
        assert!(inventory_at("save", &path).is_ok());
        assert!(inventory_at("save", &path).is_err());
        assert!(inventory_at("compare", &path).unwrap()["pending"].is_array());
        std::fs::remove_dir_all(folder).unwrap();
    }
}
