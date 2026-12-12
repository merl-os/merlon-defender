use crate::model::ActionOutcome;
use std::path::Path;

/// Safely terminates a user-owned suspicious process (`kill -9 <pid>`).
pub fn kill_suspicious_pid(pid: u32) -> ActionOutcome {
    let action_id = format!("edr-kill-{pid}");
    if pid <= 1 || pid == std::process::id() {
        return ActionOutcome {
            action_id,
            success: false,
            message: format!("Refusing to terminate protected PID {pid}."),
        };
    }
    match crate::sys::run_cmd("kill", &["-9", &pid.to_string()]) {
        Ok(o) if o.success => ActionOutcome {
            action_id,
            success: true,
            message: format!("Terminated suspicious process PID {pid} (SIGKILL)."),
        },
        Ok(o) => ActionOutcome {
            action_id,
            success: false,
            message: format!("Failed killing PID {pid}: {}", o.stderr.trim()),
        },
        Err(e) => ActionOutcome {
            action_id,
            success: false,
            message: format!("Error invoking kill: {e}"),
        },
    }
}

/// Runs the Purple-Team live EDR self-test script if installed in the workspace.
pub fn run_edr_purple_self_test() -> ActionOutcome {
    let action_id = "edr-purple-selftest".to_string();
    let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
    let candidates = [
        format!("{home}/Proyectos/aegis/tests/redteam/run-edr-purple-test.sh"),
        "/usr/share/aegis/tests/run-edr-purple-test.sh".to_string(),
    ];
    let Some(script) = candidates.into_iter().find(|p| Path::new(p).is_file()) else {
        return ActionOutcome {
            action_id,
            success: false,
            message: "Purple-Team self-test script not found on disk.".into(),
        };
    };

    match crate::sys::run_cmd("bash", &[&script]) {
        Ok(o) if o.success => {
            let summary = o
                .stdout
                .lines()
                .rev()
                .find(|l| l.contains("Summary:"))
                .unwrap_or("All EDR self-tests passed")
                .trim()
                .to_string();
            ActionOutcome {
                action_id,
                success: true,
                message: format!("EDR Purple-Team self-test OK — {summary}"),
            }
        }
        Ok(o) => ActionOutcome {
            action_id,
            success: false,
            message: format!(
                "EDR self-test reported failure: {}",
                o.stderr.lines().next().unwrap_or("check logs")
            ),
        },
        Err(e) => ActionOutcome {
            action_id,
            success: false,
            message: format!("Failed launching EDR self-test: {e}"),
        },
    }
}
