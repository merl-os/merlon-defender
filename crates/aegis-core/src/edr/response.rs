use crate::model::ActionOutcome;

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
