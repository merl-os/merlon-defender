use super::config::{load_edr_config_with_env, save_edr_config_with_env};
use super::templates::{render_auditd_rules, render_tetragon_policy, render_tetragon_quadlet};
use super::{AUDITD_RULES_PATH, TETRAGON_POLICY_PATH, TETRAGON_QUADLET_PATH};
use crate::env::{RealEnv, SystemEnv};
use crate::model::ActionOutcome;
use std::path::Path;

/// Installs `/etc/audit/rules.d/99-aegis-edr.rules` and loads rules via `augenrules --load`
/// in a single Polkit/`sudo` call.
pub fn install_auditd_rules(prefer_pkexec: bool) -> ActionOutcome {
    install_auditd_rules_with_env(prefer_pkexec, &RealEnv)
}

pub fn install_auditd_rules_with_env(prefer_pkexec: bool, env: &dyn SystemEnv) -> ActionOutcome {
    let action_id = "edr-install-auditd".to_string();
    let rules = render_auditd_rules(&env.home_dir(), env.uid());

    if env.root() != Path::new("/") {
        if let Err(e) = env.write_file(Path::new(AUDITD_RULES_PATH), &rules, 0o640) {
            return ActionOutcome {
                action_id,
                success: false,
                message: format!("Failed writing {AUDITD_RULES_PATH}: {e}"),
            };
        }
        return ActionOutcome {
            action_id,
            success: true,
            message: format!("Installed Aegis EDR auditd rules at {AUDITD_RULES_PATH}."),
        };
    }

    let mut script = String::from("set -euo pipefail\n");
    script.push_str("mkdir -p /etc/audit/rules.d\n");
    script.push_str(&format!("cat <<'AEGIS_AUDIT_EOF' > {AUDITD_RULES_PATH}\n"));
    script.push_str(&rules);
    script.push_str("AEGIS_AUDIT_EOF\n");
    script.push_str(&format!("chmod 0640 {AUDITD_RULES_PATH}\n"));
    script.push_str("augenrules --load\n");
    script.push_str("systemctl enable --now auditd.service\n");

    match env.run_privileged("bash", &["-c", &script], prefer_pkexec) {
        Ok(o) if o.success => ActionOutcome {
            action_id,
            success: true,
            message: "Installed the Aegis auditd file and requested a rule reload.".into(),
        },
        Ok(o) => ActionOutcome {
            action_id,
            success: false,
            message: format!(
                "Failed installing auditd rules: {}",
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

/// Removes `/etc/audit/rules.d/99-aegis-edr.rules` and reloads `augenrules`.
pub fn uninstall_auditd_rules(prefer_pkexec: bool) -> ActionOutcome {
    uninstall_auditd_rules_with_env(prefer_pkexec, &RealEnv)
}

pub fn uninstall_auditd_rules_with_env(prefer_pkexec: bool, env: &dyn SystemEnv) -> ActionOutcome {
    let action_id = "edr-uninstall-auditd".to_string();
    if env.root() != Path::new("/") {
        let _ = env.remove_path(Path::new(AUDITD_RULES_PATH));
        return ActionOutcome {
            action_id,
            success: true,
            message: format!("Removed {AUDITD_RULES_PATH}."),
        };
    }
    let script = format!("set -euo pipefail\nrm -f '{AUDITD_RULES_PATH}'\naugenrules --load\n");
    match env.run_privileged("bash", &["-c", &script], prefer_pkexec) {
        Ok(o) if o.success => ActionOutcome {
            action_id,
            success: true,
            message: "Removed the Aegis auditd file and requested a rule reload.".into(),
        },
        Ok(o) => ActionOutcome {
            action_id,
            success: false,
            message: format!("Failed removing auditd rules: {}", o.stderr.trim()),
        },
        Err(e) => ActionOutcome {
            action_id,
            success: false,
            message: format!("Privilege elevation failed: {e}"),
        },
    }
}

/// Stages Cilium Tetragon `TracingPolicy` + Podman Quadlet (`aegis-tetragon.container`) atomically.
pub fn stage_tetragon_policy(enforce_sigkill: bool, prefer_pkexec: bool) -> ActionOutcome {
    stage_tetragon_policy_with_env(enforce_sigkill, prefer_pkexec, &RealEnv)
}

pub fn stage_tetragon_policy_with_env(
    enforce_sigkill: bool,
    prefer_pkexec: bool,
    env: &dyn SystemEnv,
) -> ActionOutcome {
    let action_id = "edr-stage-tetragon".to_string();
    let policy = render_tetragon_policy(&env.home_dir(), enforce_sigkill);
    let quadlet = render_tetragon_quadlet();

    // Also persist user preference in ~/.config/aegis/edr.toml
    let mut cfg = load_edr_config_with_env(env);
    cfg.tetragon_enforce_sigkill = enforce_sigkill;
    let _ = save_edr_config_with_env(&cfg, env);

    if env.root() != Path::new("/") {
        if let Err(e) = env.write_file(Path::new(TETRAGON_POLICY_PATH), &policy, 0o644) {
            return ActionOutcome {
                action_id,
                success: false,
                message: format!("Failed writing {TETRAGON_POLICY_PATH}: {e}"),
            };
        }
        let _ = env.write_file(Path::new(TETRAGON_QUADLET_PATH), &quadlet, 0o644);
        return ActionOutcome {
            action_id,
            success: true,
            message: format!(
                "Staged Tetragon policy ({}) and Podman Quadlet.",
                if enforce_sigkill {
                    "SIGKILL"
                } else {
                    "Detect-Only"
                }
            ),
        };
    }

    let mut script = String::from("set -euo pipefail\n");
    script.push_str("mkdir -p /etc/aegis/tetragon /etc/containers/systemd /var/log/aegis\n");
    script.push_str(&format!(
        "cat <<'AEGIS_TETRA_POL_EOF' > {TETRAGON_POLICY_PATH}\n"
    ));
    script.push_str(&policy);
    script.push_str("AEGIS_TETRA_POL_EOF\n");
    script.push_str(&format!("chmod 0644 {TETRAGON_POLICY_PATH}\n"));
    script.push_str(&format!(
        "cat <<'AEGIS_TETRA_QUAD_EOF' > {TETRAGON_QUADLET_PATH}\n"
    ));
    script.push_str(&quadlet);
    script.push_str("AEGIS_TETRA_QUAD_EOF\n");
    script.push_str(&format!("chmod 0644 {TETRAGON_QUADLET_PATH}\n"));
    script.push_str("systemctl daemon-reload\n");
    script.push_str(
        "if systemctl is-active --quiet aegis-tetragon.service; then systemctl restart aegis-tetragon.service; fi\n",
    );

    match env.run_privileged("bash", &["-c", &script], prefer_pkexec) {
        Ok(o) if o.success => ActionOutcome {
            action_id,
            success: true,
            message: format!(
                "Tetragon eBPF policy ({}) & Quadlet deployed. Start sensor with `sudo systemctl start aegis-tetragon.service`.",
                if enforce_sigkill {
                    "Enforce SIGKILL"
                } else {
                    "Detect-Only"
                }
            ),
        },
        Ok(o) => ActionOutcome {
            action_id,
            success: false,
            message: format!("Failed staging Tetragon policy: {}", o.stderr.trim()),
        },
        Err(e) => ActionOutcome {
            action_id,
            success: false,
            message: format!("Privilege elevation failed: {e}"),
        },
    }
}
