use super::bridge::{
    BRIDGE_CONFIG_PATH, BRIDGE_SERVICE_UNIT_PATH, BRIDGE_SOCKET_UNIT_PATH, BridgeConfig,
    client_token_path, default_allowed_exes, generate_pairing_token, render_bridge_service,
    render_bridge_socket,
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
    match (crate::system::Request::AuditOn).submit(prefer_pkexec, env) {
        Ok(o) if o.success => ActionOutcome {
            action_id,
            success: true,
            message: "Reglas de auditd instaladas y recargadas.".into(),
        },
        Ok(o) => ActionOutcome {
            action_id,
            success: false,
            message: format!(
                "Error al instalar las reglas de auditd. {}",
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

/// Removes `/etc/audit/rules.d/99-aegis-edr.rules` and reloads `augenrules`.
pub fn uninstall_auditd_rules(prefer_pkexec: bool) -> ActionOutcome {
    uninstall_auditd_rules_with_env(prefer_pkexec, &RealEnv)
}

pub fn uninstall_auditd_rules_with_env(prefer_pkexec: bool, env: &dyn SystemEnv) -> ActionOutcome {
    let action_id = "edr-uninstall-auditd".to_string();
    match (crate::system::Request::AuditOff).submit(prefer_pkexec, env) {
        Ok(o) if o.success => ActionOutcome {
            action_id,
            success: true,
            message: "Reglas de Aegis retiradas de auditd.".into(),
        },
        Ok(o) => ActionOutcome {
            action_id,
            success: false,
            message: format!("Error al retirar las reglas de auditd. {}", o.stderr.trim()),
        },
        Err(e) => ActionOutcome {
            action_id,
            success: false,
            message: format!("No se pudo autorizar el cambio. {e}"),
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
    if let Err(message) = browser_policy(&env.home_dir(), enforce_sigkill, block) {
        return ActionOutcome {
            action_id,
            success: false,
            message,
        };
    }
    let token = if env.root() != Path::new("/") {
        "0".repeat(64)
    } else {
        let token_path = client_token_path(&env.home_dir());
        match load_or_create_pairing_token(&token_path) {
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
        }
    };
    let request = crate::system::Request::Tetragon {
        enforce: enforce_sigkill,
        block: block.map(str::to_owned),
        token,
    };
    match request.submit(prefer_pkexec, env) {
        Ok(o) if o.success => {
            let mut cfg = load_edr_config_with_env(env);
            cfg.tetragon_enforce_sigkill = enforce_sigkill;
            let saved = save_edr_config_with_env(&cfg, env);
            if !saved.success {
                let e = saved.message;
                return ActionOutcome {
                    action_id,
                    success: false,
                    message: format!(
                        "Política aplicada. No se pudo guardar la preferencia de usuario. {e}"
                    ),
                };
            }
            ActionOutcome {
                action_id,
                success: true,
                message: format!(
                    "Tetragon eBPF ({}) y puente autenticado desplegados correctamente.",
                    if enforce_sigkill || block.is_some() {
                        "bloqueo activo"
                    } else {
                        "solo detección"
                    }
                ),
            }
        }
        Ok(o) => ActionOutcome {
            action_id,
            success: false,
            message: format!("Error al configurar Tetragon. {}", o.stderr.trim()),
        },
        Err(e) => ActionOutcome {
            action_id,
            success: false,
            message: format!("No se pudo autorizar el cambio. {e}"),
        },
    }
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

use crate::system::{Caller, Plan, checked};

pub(crate) fn audit(env: &dyn SystemEnv, caller: &Caller, enabled: bool) -> anyhow::Result<()> {
    let mut rules = render_auditd_rules(&caller.home, caller.uid)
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

    let mut plan = Plan::new(env);
    plan.set(AUDITD_RULES_PATH, enabled.then_some(rules.as_str()), 0o640)?;
    let live = env.root() == Path::new("/");
    let reload = || {
        if live {
            checked(env, "augenrules", &["--load"])?;
        }
        Ok(())
    };
    plan.apply(
        || {
            reload()?;
            if enabled && live {
                checked(env, "systemctl", &["enable", "--now", "auditd.service"])?;
            }
            Ok(())
        },
        reload,
    )
}

pub(crate) fn tetragon(
    env: &dyn SystemEnv,
    caller: &Caller,
    enforce: bool,
    block: Option<&str>,
    token: String,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        token.len() == 64 && token.bytes().all(|b| b.is_ascii_hexdigit()),
        "Secreto de vinculación no válido"
    );
    let policy = browser_policy(&caller.home, enforce, block).map_err(anyhow::Error::msg)?;
    let bridge_cfg = BridgeConfig {
        allowed_uid: caller.uid,
        allowed_exes: default_allowed_exes(&caller.home),
        token,
        log_path: TETRAGON_EVENTS_LOG.to_string(),
    };
    let live = env.root() == Path::new("/");
    if live {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt};
        crate::sys::trusted_system_file(Path::new(super::bridge::BRIDGE_BINARY), true)?;
        let dir = Path::new("/var/log/aegis");
        if !dir.try_exists()? {
            std::fs::DirBuilder::new().mode(0o700).create(dir)?;
        }
        let meta = dir.symlink_metadata()?;
        anyhow::ensure!(
            meta.is_dir() && meta.uid() == 0 && meta.mode() & 0o077 == 0,
            "El registro de Aegis debe pertenecer a root y tener permisos 0700"
        );
    }
    let mut plan = Plan::new(env);
    plan.set(TETRAGON_POLICY_PATH, Some(&policy), 0o644)?;
    plan.set(
        TETRAGON_QUADLET_PATH,
        Some(&render_tetragon_quadlet()),
        0o644,
    )?;
    plan.set(
        BRIDGE_CONFIG_PATH,
        Some(&serde_json::to_string_pretty(&bridge_cfg)?),
        0o600,
    )?;
    plan.set(
        BRIDGE_SOCKET_UNIT_PATH,
        Some(&render_bridge_socket(caller.gid)),
        0o644,
    )?;
    plan.set(
        BRIDGE_SERVICE_UNIT_PATH,
        Some(&render_bridge_service()),
        0o644,
    )?;
    let reload = || {
        if live {
            checked(env, "systemctl", &["daemon-reload"])?;
            for unit in [
                "aegis-edr-bridge.socket",
                "aegis-edr-bridge.service",
                "aegis-tetragon.service",
            ] {
                if env.service_is_active(unit, false) {
                    checked(env, "systemctl", &["restart", unit])?;
                }
            }
        }
        Ok(())
    };
    plan.apply(
        || {
            reload()?;
            if live {
                checked(
                    env,
                    "systemctl",
                    &["enable", "--now", "aegis-edr-bridge.socket"],
                )?;
            }
            Ok(())
        },
        reload,
    )
}
