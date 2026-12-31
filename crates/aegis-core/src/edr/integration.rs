use super::bridge::{
    BRIDGE_CONFIG_PATH, BRIDGE_SERVICE_UNIT_PATH, BRIDGE_SOCKET_UNIT_PATH, BridgeConfig,
    client_token_path, generate_pairing_token, render_bridge_service, render_bridge_socket,
};
use super::config::{load_edr_config_with_env, save_edr_config_with_env};
use super::policy::own_programs;
use super::templates::{TETRAGON_IMAGE, render_auditd_rules, render_tetragon_quadlet};
use super::{
    AUDITD_ACCOUNTS_PATH, AUDITD_ENABLE_PATH, AUDITD_RULES_PATH, TETRAGON_EVENTS_LOG,
    TETRAGON_POLICY_PATH, TETRAGON_QUADLET_PATH,
};
use crate::choices::{Protection, decide};
use crate::env::{RealEnv, SystemEnv};
use crate::model::ActionOutcome;
use crate::{l10n::tr, trf};
use std::path::{Path, PathBuf};

/// Installs `/etc/audit/rules.d/99-aegis-edr.rules` and loads rules via `augenrules --load`
/// in a single Polkit/`sudo` call.
pub fn install_auditd_rules(prefer_pkexec: bool) -> ActionOutcome {
    install_auditd_rules_with_env(prefer_pkexec, &RealEnv)
}

pub fn install_auditd_rules_with_env(prefer_pkexec: bool, env: &dyn SystemEnv) -> ActionOutcome {
    let action_id = "edr-install-auditd".to_string();
    match (crate::system::Request::AuditOn).submit(prefer_pkexec, env) {
        Ok(o) if o.success => {
            decide(Protection::Audit, true, env);
            ActionOutcome {
                action_id,
                success: true,
                message: tr("auditd rules installed and reloaded.").into(),
            }
        }
        Ok(o) => ActionOutcome {
            action_id,
            success: false,
            message: trf!(
                "The auditd rules could not be installed. {error}",
                error = if o.stderr.trim().is_empty() {
                    trf!("exit code {code}", code = o.code)
                } else {
                    o.stderr.trim().to_string()
                }
            ),
        },
        Err(e) => ActionOutcome {
            action_id,
            success: false,
            message: trf!("The change could not be authorized. {error}", error = e),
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
        Ok(o) if o.success => {
            decide(Protection::Audit, false, env);
            ActionOutcome {
                action_id,
                success: true,
                message: tr("Security rules removed from auditd.").into(),
            }
        }
        Ok(o) => ActionOutcome {
            action_id,
            success: false,
            message: trf!(
                "The auditd rules could not be removed. {error}",
                error = o.stderr.trim()
            ),
        },
        Err(e) => ActionOutcome {
            action_id,
            success: false,
            message: trf!("The change could not be authorized. {error}", error = e),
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
    if let Err(message) = browser_policy(env, &env.real_home(), enforce_sigkill, block) {
        return ActionOutcome {
            action_id,
            success: false,
            message,
        };
    }
    let token = match pairing_token(env) {
        Ok(token) => token,
        Err(message) => {
            return ActionOutcome {
                action_id,
                success: false,
                message,
            };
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
                    message: trf!(
                        "Policy applied. The user preference could not be saved. {error}",
                        error = e
                    ),
                };
            }
            ActionOutcome {
                action_id,
                success: true,
                message: trf!(
                    "Tetragon eBPF ({mode}) and the authenticated bridge were deployed correctly.",
                    mode = if enforce_sigkill || block.is_some() {
                        tr("blocking on")
                    } else {
                        tr("detection only")
                    }
                ),
            }
        }
        Ok(o) => ActionOutcome {
            action_id,
            success: false,
            message: trf!(
                "Tetragon could not be set up. {error}",
                error = o.stderr.trim()
            ),
        },
        Err(e) => ActionOutcome {
            action_id,
            success: false,
            message: trf!("The change could not be authorized. {error}", error = e),
        },
    }
}

/// The secret that the watchdog of this account shows to the bridge.
pub(crate) fn pairing_token(env: &dyn SystemEnv) -> Result<String, String> {
    if env.root() != Path::new("/") {
        return Ok("0".repeat(64));
    }
    match load_or_create_pairing_token(&client_token_path(&env.home_dir())) {
        Ok(token) if !token.is_empty() => Ok(token),
        Ok(_) => Err(tr("The pairing secret of the EDR bridge is empty.").into()),
        Err(e) => Err(trf!(
            "The pairing secret of the EDR bridge could not be saved: {error}",
            error = e
        )),
    }
}

/// Downloads it first, as the start of a service does not wait that long.
pub(crate) fn start_tetragon(env: &dyn SystemEnv) -> anyhow::Result<()> {
    if env.root() != Path::new("/") {
        return Ok(());
    }
    checked(
        env,
        "podman",
        &["pull", "--quiet", "--policy=missing", TETRAGON_IMAGE],
    )?;
    checked(env, "systemctl", &["start", "aegis-tetragon.service"])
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

pub fn browser_policy(
    env: &dyn SystemEnv,
    home: &Path,
    enforce: bool,
    block: Option<&str>,
) -> Result<String, String> {
    if let Some(exe) = block
        && (!exe.starts_with('/')
            || exe.len() > 255
            || exe.ends_with('/')
            || !exe
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/._+-".contains(&b))
            || exe.split('/').any(|s| s == ".." || s == "."))
    {
        return Err(tr("Give the absolute path of an executable without spaces").into());
    }
    Ok(super::templates::render_with_browser_block(
        home,
        &own_programs(env, home),
        enforce,
        block,
    ))
}

use crate::system::{Caller, Plan, checked};

/// Fedora brings a rule that turns the auditing of processes off: with it, those of here are loaded
/// but never record anything.
const AUDITD_ENABLE: &str = "\
# Managed by Aegis EDR: without this, the rules of 99-aegis-edr.rules would not record anything
-i
-d task,never
";

fn distribution_turns_auditing_off(env: &dyn SystemEnv) -> bool {
    let folder = Path::new(AUDITD_RULES_PATH).parent().expect("it has one");
    env.list_dir(folder)
        .unwrap_or_default()
        .iter()
        .filter(|path| !path.ends_with("zz-aegis-edr.rules"))
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "rules")
        })
        .filter_map(|path| env.read_file(path).ok())
        .any(|rules| {
            rules.lines().any(|line| {
                let mut words = line.split_whitespace();
                matches!(words.next(), Some("-a" | "-A"))
                    && matches!(words.next(), Some("task,never" | "never,task"))
            })
        })
}

/// The accounts that the rules watch. Before there was a file with them, there was only one, and it
/// is in the rules.
fn watched_accounts(env: &dyn SystemEnv) -> Vec<u32> {
    if let Ok(accounts) = env.read_file(Path::new(AUDITD_ACCOUNTS_PATH)) {
        return accounts
            .lines()
            .filter_map(|uid| uid.parse().ok())
            .collect();
    }
    let rules = env
        .read_file(Path::new(AUDITD_RULES_PATH))
        .unwrap_or_default();
    rules
        .split_whitespace()
        .find_map(|word| word.strip_prefix("auid=")?.parse().ok())
        .into_iter()
        .collect()
}

/// Turns the rules on or off for whoever asks for it. Those of the other accounts stay.
pub(crate) fn audit(env: &dyn SystemEnv, caller: &Caller, enabled: bool) -> anyhow::Result<()> {
    audit_with(env, caller, enabled, |uid| {
        Some(Caller::lookup(env, Some(uid)).ok()?.home)
    })
}

fn audit_with(
    env: &dyn SystemEnv,
    caller: &Caller,
    enabled: bool,
    home_of: impl Fn(u32) -> Option<PathBuf>,
) -> anyhow::Result<()> {
    // One that no longer exists is not watched any more.
    let mut homes: Vec<_> = watched_accounts(env)
        .into_iter()
        .filter(|&uid| uid != caller.uid)
        .filter_map(|uid| Some((uid, home_of(uid)?)))
        .collect();
    if enabled {
        homes.push((caller.uid, caller.home.clone()));
    }
    let enabled = !homes.is_empty();
    let accounts: String = homes.iter().map(|(uid, _)| format!("{uid}\n")).collect();
    // What is of the system is the same for all of them, and auditd refuses a repeated rule.
    let mut seen = std::collections::BTreeSet::new();
    let text: String = homes
        .iter()
        .map(|(uid, home)| render_auditd_rules(home, *uid))
        .collect();
    let mut rules = text
        .lines()
        .filter(|line| line.is_empty() || seen.insert(*line))
        .filter(|line| {
            let mut words = line.split_whitespace();
            if line.starts_with("-w ") {
                // The kernel also accepts what does not exist yet, if the folder it goes in does.
                words.nth(1).is_none_or(|path| {
                    let path = Path::new(path);
                    env.path_exists(path) || path.parent().is_some_and(|dir| env.is_dir(dir))
                })
            } else {
                words
                    .find_map(|word| word.strip_prefix("dir="))
                    .is_none_or(|path| env.path_exists(Path::new(path)))
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    rules.push('\n');

    let mut plan = Plan::new(env);
    plan.set(AUDITD_RULES_PATH, enabled.then_some(rules.as_str()), 0o640)?;
    plan.set(
        AUDITD_ACCOUNTS_PATH,
        enabled.then_some(accounts.as_str()),
        0o644,
    )?;
    let enable = enabled && distribution_turns_auditing_off(env);
    plan.set(AUDITD_ENABLE_PATH, enable.then_some(AUDITD_ENABLE), 0o640)?;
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

/// Tetragon only creates its log with the first event, and there may be none for days: until then
/// it would look as if they were missing. It continues the one that it finds.
fn create_event_log(env: &dyn SystemEnv) -> anyhow::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
    let log = env.resolve_path(Path::new(TETRAGON_EVENTS_LOG));
    let dir = log.parent().expect("it has one");
    if !dir.try_exists()? {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
    }
    if env.root() == Path::new("/") {
        let meta = dir.symlink_metadata()?;
        anyhow::ensure!(
            meta.is_dir() && meta.uid() == 0 && meta.mode() & 0o077 == 0,
            tr("The log must belong to root and have 0700 permissions")
        );
    }
    std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .open(log)?;
    Ok(())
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
        tr("Invalid pairing secret")
    );
    let policy = browser_policy(env, &caller.home, enforce, block).map_err(anyhow::Error::msg)?;
    let bridge_cfg = BridgeConfig {
        allowed_uid: caller.uid,
        allowed_exes: own_programs(env, &caller.home),
        token,
        log_path: TETRAGON_EVENTS_LOG.to_string(),
    };
    let live = env.root() == Path::new("/");
    if live {
        crate::sys::trusted_system_file(Path::new(super::bridge::BRIDGE_BINARY), true)?;
    }
    create_event_log(env)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::edr::inspect_edr_status_with_env;
    use crate::env::ChrootFsEnv;

    fn caller(env: &dyn SystemEnv, uid: u32, home: &str) -> Caller {
        Caller {
            uid,
            gid: env.uid(),
            home: home.into(),
            name: "tester".into(),
        }
    }

    #[test]
    fn each_account_has_its_own_audit_rules() {
        let dir = tempfile::tempdir().unwrap();
        let env = ChrootFsEnv::new(dir.path().into(), true, None);
        let rules = || env.read_file(Path::new(AUDITD_RULES_PATH));
        let own = env.home_dir();
        std::fs::create_dir_all(env.resolve_path(&own.join(".ssh"))).unwrap();
        std::fs::create_dir_all(env.resolve_path(Path::new("/root/.ssh"))).unwrap();
        std::fs::create_dir_all(env.resolve_path(Path::new("/etc/wireguard"))).unwrap();
        let me = caller(&env, env.uid(), own.to_str().unwrap());
        let other = caller(&env, 65534, "/root");
        let audit = |env: &dyn SystemEnv, caller: &Caller, on| {
            audit_with(env, caller, on, |uid| {
                (uid == 65534).then(|| "/root".into())
            })
        };

        audit(&env, &other, true).unwrap();
        assert!(!inspect_edr_status_with_env(&env).auditd_rules_installed);
        audit(&env, &me, true).unwrap();
        assert!(inspect_edr_status_with_env(&env).auditd_rules_installed);
        let both = rules().unwrap();
        assert!(both.contains("auid=65534") && both.contains(&format!("auid={}", me.uid)));
        // auditd stops at a rule that is already there.
        assert_eq!(both.matches("-w /etc/wireguard ").count(), 1);

        audit(&env, &me, false).unwrap();
        assert!(rules().unwrap().contains("auid=65534"));
        assert!(!inspect_edr_status_with_env(&env).auditd_rules_installed);
        audit(&env, &other, false).unwrap();
        assert!(rules().is_err());
        assert!(!env.path_exists(Path::new(AUDITD_ACCOUNTS_PATH)));
    }

    #[test]
    fn the_account_of_the_rules_of_an_older_version_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let env = ChrootFsEnv::new(dir.path().into(), true, None);
        let old = render_auditd_rules(Path::new("/home/other"), 1234);
        env.write_file(Path::new(AUDITD_RULES_PATH), &old, 0o640)
            .unwrap();
        assert_eq!(watched_accounts(&env), [1234]);
    }

    #[test]
    fn a_sensor_for_another_account_is_not_said_to_watch_this_one() {
        let dir = tempfile::tempdir().unwrap();
        let env = ChrootFsEnv::new(dir.path().into(), true, None);
        for (home, other) in [
            (PathBuf::from("/home/other"), true),
            (env.home_dir(), false),
        ] {
            let policy = browser_policy(&env, &home, false, None).unwrap();
            env.write_file(Path::new(TETRAGON_POLICY_PATH), &policy, 0o644)
                .unwrap();
            let status = inspect_edr_status_with_env(&env);
            assert!(status.tetragon_policy_installed);
            assert_eq!(status.tetragon_watches_other, other);
        }
    }
}
