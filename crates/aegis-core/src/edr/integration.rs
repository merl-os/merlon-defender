use super::bridge::{
    BRIDGE_CONFIG_PATH, BRIDGE_SERVICE_UNIT_PATH, BRIDGE_SOCKET_UNIT_PATH, BridgeConfig,
    ROOT_AEGISCTL_PATH, client_token_path, default_allowed_exes, generate_pairing_token,
    render_bridge_service, render_bridge_socket,
};
use super::config::{load_edr_config_with_env, save_edr_config_with_env};
use super::templates::{render_auditd_rules, render_tetragon_quadlet};
use super::{AUDITD_RULES_PATH, TETRAGON_EVENTS_LOG, TETRAGON_POLICY_PATH, TETRAGON_QUADLET_PATH};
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
    let mut rules = render_auditd_rules(&env.home_dir(), env.uid())
        .lines()
        .filter(|line| {
            let mut words = line.split_whitespace();
            let path = if line.starts_with("-w ") {
                words.nth(1)
            } else {
                words.find_map(|w| w.strip_prefix("dir="))
            };
            path.is_none_or(|path| env.path_exists(Path::new(path)))
        })
        .collect::<Vec<_>>()
        .join("\n");
    rules.push('\n');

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
    stage_with_browser_block(enforce_sigkill, prefer_pkexec, env, None)
}

pub fn stage_with_browser_block(
    enforce_sigkill: bool,
    prefer_pkexec: bool,
    env: &dyn SystemEnv,
    block: Option<&str>,
) -> ActionOutcome {
    let action_id = "edr-stage-tetragon".to_string();
    let policy = match browser_policy(&env.home_dir(), enforce_sigkill, block) {
        Ok(policy) => policy,
        Err(message) => {
            return ActionOutcome {
                action_id,
                success: false,
                message,
            };
        }
    };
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
                if enforce_sigkill || block.is_some() {
                    "SIGKILL"
                } else {
                    "Detect-Only"
                }
            ),
        };
    }

    let uid = env.uid();
    let gid = read_primary_gid().unwrap_or(uid);
    let token_path = client_token_path(&env.home_dir());
    let token = match load_or_create_pairing_token(&token_path) {
        Ok(t) if !t.is_empty() => t,
        Ok(_) => {
            return ActionOutcome {
                action_id,
                success: false,
                message: "El secreto de vinculación del puente EDR está vacío.".into(),
            };
        }
        Err(e) => {
            return ActionOutcome {
                action_id,
                success: false,
                message: format!(
                    "No se pudo guardar el secreto de vinculación del puente EDR: {e}"
                ),
            };
        }
    };

    let bridge_cfg = BridgeConfig {
        allowed_uid: uid,
        allowed_exes: default_allowed_exes(&env.home_dir()),
        token,
        log_path: TETRAGON_EVENTS_LOG.to_string(),
    };
    let bridge_json = serde_json::to_string_pretty(&bridge_cfg).unwrap_or_default();
    let bridge_socket = render_bridge_socket(gid);
    let bridge_service = render_bridge_service();
    let src_aegisctl = resolve_aegisctl_source(&env.home_dir());

    let mut script = String::from("set -euo pipefail\n");
    script.push_str(
        "mkdir -p /etc/aegis/tetragon /etc/containers/systemd /var/log/aegis /usr/local/bin\n",
    );
    script.push_str("chmod 0700 /var/log/aegis\n");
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
    if let Some(ref src) = src_aegisctl {
        let escaped = src.to_string_lossy().replace('\'', "'\\''");
        script.push_str(&format!(
            "install -m 0755 -o root -g root '{escaped}' '{ROOT_AEGISCTL_PATH}'\n"
        ));
    }
    script.push_str(&format!(
        "cat <<'AEGIS_BRIDGE_CFG_EOF' > {BRIDGE_CONFIG_PATH}\n"
    ));
    script.push_str(&bridge_json);
    script.push_str("\nAEGIS_BRIDGE_CFG_EOF\n");
    script.push_str(&format!("chmod 0600 {BRIDGE_CONFIG_PATH}\n"));
    script.push_str(&format!(
        "cat <<'AEGIS_BRIDGE_SOCK_EOF' > {BRIDGE_SOCKET_UNIT_PATH}\n"
    ));
    script.push_str(&bridge_socket);
    script.push_str("AEGIS_BRIDGE_SOCK_EOF\n");
    script.push_str(&format!("chmod 0644 {BRIDGE_SOCKET_UNIT_PATH}\n"));
    script.push_str(&format!(
        "cat <<'AEGIS_BRIDGE_SVC_EOF' > {BRIDGE_SERVICE_UNIT_PATH}\n"
    ));
    script.push_str(&bridge_service);
    script.push_str("AEGIS_BRIDGE_SVC_EOF\n");
    script.push_str(&format!("chmod 0644 {BRIDGE_SERVICE_UNIT_PATH}\n"));
    script.push_str("systemctl daemon-reload\n");
    script.push_str("systemctl enable --now aegis-edr-bridge.socket\n");
    script.push_str(
        "if systemctl is-active --quiet aegis-edr-bridge.service; then systemctl restart aegis-edr-bridge.service; fi\n",
    );
    script.push_str(
        "if systemctl is-active --quiet aegis-tetragon.service; then systemctl restart aegis-tetragon.service; fi\n",
    );

    match env.run_privileged("bash", &["-c", &script], prefer_pkexec) {
        Ok(o) if o.success => ActionOutcome {
            action_id,
            success: true,
            message: format!(
                "Tetragon eBPF ({}) y puente autenticado desplegados correctamente.",
                if enforce_sigkill || block.is_some() {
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

fn read_primary_gid() -> Option<u32> {
    std::fs::read_to_string("/proc/self/status")
        .ok()?
        .lines()
        .find(|l| l.starts_with("Gid:"))?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()
}

fn load_or_create_pairing_token(path: &Path) -> std::io::Result<String> {
    if let Ok(existing) = std::fs::read_to_string(path) {
        let trimmed = existing.trim();
        if trimmed.len() == 64 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
            return Ok(trimmed.to_string());
        }
    }
    let token = generate_pairing_token()?;
    if let Some(parent) = path.parent() {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)?;
    }
    crate::local_file::replace(path, token.as_bytes())?;
    Ok(token)
}

fn resolve_aegisctl_source(home: &Path) -> Option<std::path::PathBuf> {
    if let Ok(exe) = std::env::current_exe()
        && exe.file_name().and_then(|n| n.to_str()) == Some("aegisctl")
        && exe.is_file()
    {
        return Some(exe);
    }
    let local = home.join(".local/bin/aegisctl");
    if local.is_file() {
        return Some(local);
    }
    None
}

pub fn browser_policy(home: &Path, enforce: bool, block: Option<&str>) -> Result<String, String> {
    if let Some(exe) = block
        && (!exe.starts_with('/')
            || exe.len() > 255
            || exe.ends_with('/')
            || !exe
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/._+-".contains(&b))
            || exe.split('/').any(|s| s == ".." || s == "."))
    {
        return Err("Indica la ruta absoluta de un ejecutable sin espacios".into());
    }
    Ok(super::templates::render_with_browser_block(
        home, enforce, block,
    ))
}
