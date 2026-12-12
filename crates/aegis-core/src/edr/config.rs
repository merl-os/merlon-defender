use super::EdrConfig;
use crate::env::{RealEnv, SystemEnv};
use crate::model::ActionOutcome;
use std::path::PathBuf;

pub fn edr_config_path_with_env(env: &dyn SystemEnv) -> PathBuf {
    env.home_dir().join(".config/aegis/edr.toml")
}

pub fn load_edr_config() -> EdrConfig {
    load_edr_config_with_env(&RealEnv)
}

pub fn load_edr_config_with_env(env: &dyn SystemEnv) -> EdrConfig {
    let path = edr_config_path_with_env(env);
    env.read_file(&path)
        .ok()
        .and_then(|txt| toml::from_str::<EdrConfig>(&txt).ok())
        .unwrap_or_default()
}

pub fn save_edr_config(cfg: &EdrConfig) -> ActionOutcome {
    save_edr_config_with_env(cfg, &RealEnv)
}

pub fn save_edr_config_with_env(cfg: &EdrConfig, env: &dyn SystemEnv) -> ActionOutcome {
    let action_id = "edr-save-config".to_string();
    let path = edr_config_path_with_env(env);
    let content = match toml::to_string_pretty(cfg) {
        Ok(s) => s,
        Err(e) => {
            return ActionOutcome {
                action_id,
                success: false,
                message: format!("Failed serializing EDR config: {e}"),
            };
        }
    };
    match env.write_file(&path, &content, 0o644) {
        Ok(()) => ActionOutcome {
            action_id,
            success: true,
            message: format!(
                "EDR configuration saved ({}/7 rules enabled, {} allowlisted process(es)).",
                cfg.enabled_rule_count(),
                cfg.ignored_processes.len()
            ),
        },
        Err(e) => ActionOutcome {
            action_id,
            success: false,
            message: format!("Failed writing {}: {e}", path.display()),
        },
    }
}

pub fn add_ignored_process(process_name: &str) -> ActionOutcome {
    add_ignored_process_with_env(process_name, &RealEnv)
}

pub fn add_ignored_process_with_env(process_name: &str, env: &dyn SystemEnv) -> ActionOutcome {
    let clean = process_name.trim();
    if clean.is_empty() {
        return ActionOutcome {
            action_id: "edr-ignore-process".into(),
            success: false,
            message: "Process name cannot be empty.".into(),
        };
    }
    let mut cfg = load_edr_config_with_env(env);
    if !cfg.is_process_ignored(clean) {
        cfg.ignored_processes.push(clean.to_string());
        cfg.ignored_processes.sort();
    }
    save_edr_config_with_env(&cfg, env)
}

pub fn remove_ignored_process(process_name: &str) -> ActionOutcome {
    remove_ignored_process_with_env(process_name, &RealEnv)
}

pub fn remove_ignored_process_with_env(process_name: &str, env: &dyn SystemEnv) -> ActionOutcome {
    let target = process_name.trim().to_lowercase();
    let mut cfg = load_edr_config_with_env(env);
    cfg.ignored_processes
        .retain(|p| p.trim().to_lowercase() != target);
    save_edr_config_with_env(&cfg, env)
}
