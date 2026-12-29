use super::EdrConfig;
use crate::env::{RealEnv, SystemEnv};
use crate::model::ActionOutcome;
use crate::trf;
use std::path::PathBuf;

pub fn edr_config_path_with_env(env: &dyn SystemEnv) -> PathBuf {
    env.home_dir().join(".config/aegis/edr.toml")
}

pub fn load_edr_config() -> EdrConfig {
    load_edr_config_with_env(&RealEnv)
}

/// With a file that cannot be understood, all the detections: `config_error` tells it.
pub fn load_edr_config_with_env(env: &dyn SystemEnv) -> EdrConfig {
    read(env).unwrap_or_default()
}

fn read(env: &dyn SystemEnv) -> Result<EdrConfig, String> {
    let path = edr_config_path_with_env(env);
    match env.resolve_path(&path).try_exists() {
        Ok(false) => return Ok(EdrConfig::default()),
        Ok(true) => {}
        Err(error) => return Err(error.to_string()),
    }
    let text = env.read_file(&path).map_err(|error| format!("{error:#}"))?;
    toml::from_str(&text).map_err(|error| {
        let line = error
            .span()
            .map_or(1, |span| text[..span.start].matches('\n').count() + 1);
        trf!("Line {line}: {error}", line, error = error.message())
    })
}

/// Why the file of the person cannot be used, if it cannot. What it said is then not followed, and
/// nothing is written over it.
pub fn config_error(env: &dyn SystemEnv) -> Option<String> {
    read(env).err()
}

/// Leaves a file that cannot be understood next to the new one, which has all the detections.
pub fn restore_config(env: &dyn SystemEnv) -> ActionOutcome {
    let path = edr_config_path_with_env(env);
    let saved = path.with_extension("toml.old");
    let result = match config_error(env) {
        None => Ok(()),
        Some(_) => std::fs::rename(env.resolve_path(&path), env.resolve_path(&saved)),
    };
    ActionOutcome {
        action_id: "edr-restore-config".into(),
        success: result.is_ok(),
        message: match result {
            Ok(()) => trf!(
                "All the detections are on again. Your previous settings are in {path}.",
                path = saved.display()
            ),
            Err(error) => error.to_string(),
        },
    }
}

pub fn save_edr_config(cfg: &EdrConfig) -> ActionOutcome {
    save_edr_config_with_env(cfg, &RealEnv)
}

pub fn save_edr_config_with_env(cfg: &EdrConfig, env: &dyn SystemEnv) -> ActionOutcome {
    let action_id = "edr-save-config".to_string();
    let path = edr_config_path_with_env(env);
    if let Some(error) = config_error(env) {
        return ActionOutcome {
            action_id,
            success: false,
            message: trf!(
                "Nothing was changed, because {path} has an error. {error}",
                path = path.display(),
                error
            ),
        };
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env::ChrootFsEnv;

    #[test]
    fn a_mistake_in_the_file_is_told_and_never_written_over() {
        let folder = tempfile::tempdir().unwrap();
        let env = ChrootFsEnv::new(folder.path().to_owned(), true, Some("tester"));
        let path = edr_config_path_with_env(&env);
        assert_eq!(config_error(&env), None);
        assert!(add_ignored_process_with_env("backup", &env).success);

        let broken = "rule_persistence = false\nignored_processes = backup]\n";
        env.write_file(&path, broken, 0o600).unwrap();
        assert!(config_error(&env).unwrap().contains('2'));
        assert!(load_edr_config_with_env(&env).rule_persistence);
        assert!(!add_ignored_process_with_env("other", &env).success);
        assert!(!remove_ignored_process_with_env("backup", &env).success);
        assert_eq!(env.read_file(&path).unwrap(), broken);

        assert!(restore_config(&env).success);
        assert_eq!(config_error(&env), None);
        let old = path.with_extension("toml.old");
        assert_eq!(env.read_file(&old).unwrap(), broken);
        assert!(add_ignored_process_with_env("other", &env).success);
        // Without anything to restore, what there is stays.
        assert!(restore_config(&env).success);
        assert!(load_edr_config_with_env(&env).is_process_ignored("other"));
    }
}
