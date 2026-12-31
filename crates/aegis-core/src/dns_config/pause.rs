//! Pausing the filter, and knowing whether it is paused.
//!
//! The API of Blocky has no password: whoever reaches it can pause the filter. That is why it only
//! listens inside of its container, where only an administrator gets. What the rest need to know, until
//! when it is paused, is left in a file that everybody can read.
use super::BlockingRuntimeInfo;
use crate::config::AegisConfig;
use crate::env::SystemEnv;
use crate::l10n::tr;
use crate::system::{Request, checked};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::path::Path;

pub(crate) const BLOCKY_QUADLET: &str = "/etc/containers/systemd/blocky.container";
pub(crate) const BLOCKY_CONFIG: &str = "/etc/blocky/config.yml";
/// The second in which the pause ends. The unit removes it when it stops, as Blocky forgets it.
pub(crate) const PAUSED_UNTIL: &str = "/run/aegis-dns-pause";
const MAX_MINUTES: u32 = 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FilterChange {
    Pause {
        minutes: u32,
    },
    Resume,
    /// Downloads the lists again.
    Refresh,
}

/// The ports that a unit publishes only for TCP: those of DNS are also there for UDP.
fn published_api(quadlet: &str) -> impl Iterator<Item = &str> {
    quadlet.lines().filter(|line| {
        line.trim()
            .strip_prefix("PublishPort=")
            .and_then(|port| port.strip_suffix("/tcp"))
            .is_some_and(|port| {
                let udp = format!("PublishPort={port}/udp");
                !quadlet.lines().any(|other| other.trim() == udp)
            })
    })
}

/// The port of the API, if the configuration lets more than its container reach it.
fn open_port(line: &str) -> Option<&str> {
    let address = line.strip_prefix("  http:")?.trim();
    (!address.starts_with("127.0.0.1:")).then(|| address.rsplit(':').next().unwrap_or(address))
}

/// The unit without the port of the API.
pub(crate) fn close_quadlet(quadlet: &str) -> String {
    let api: Vec<_> = published_api(quadlet).collect();
    let forgets = quadlet.contains(PAUSED_UNTIL);
    let mut text = String::new();
    for line in quadlet.lines().filter(|line| !api.contains(line)) {
        text.push_str(line);
        text.push('\n');
        if line.trim() == "[Service]" && !forgets {
            text.push_str(&format!("ExecStopPost=-/usr/bin/rm -f {PAUSED_UNTIL}\n"));
        }
    }
    text
}

/// The configuration with the API only inside of the container.
pub(crate) fn close_config(yaml: &str) -> String {
    yaml.lines()
        .map(|line| match open_port(line) {
            Some(port) => format!("  http: 127.0.0.1:{port}\n"),
            None => format!("{line}\n"),
        })
        .collect()
}

/// Whether Blocky is the one that Security installs, in its container.
pub(crate) fn is_ours(env: &dyn SystemEnv) -> bool {
    env.path_exists(Path::new(BLOCKY_QUADLET))
}

/// Whether any program can pause the filter, because an older version of Security set it up.
pub(crate) fn anybody_can_pause(env: &dyn SystemEnv) -> bool {
    let read = |path| env.read_file(Path::new(path)).unwrap_or_default();
    let quadlet = read(BLOCKY_QUADLET);
    !quadlet.is_empty()
        && (published_api(&quadlet).next().is_some()
            || read(BLOCKY_CONFIG).lines().any(|l| open_port(l).is_some()))
}

/// Whether this program reaches the API: somebody else set Blocky up, or an older version did.
fn api_is_reachable(env: &dyn SystemEnv) -> bool {
    env.read_file(Path::new(BLOCKY_QUADLET))
        .map_or(true, |quadlet| published_api(&quadlet).next().is_some())
}

/// Whether it is blocking now. `None` if it does not answer.
pub(super) fn runtime(cfg: &AegisConfig, env: &dyn SystemEnv) -> Option<BlockingRuntimeInfo> {
    if !api_is_reachable(env) {
        let until = env.read_file_trimmed(Path::new(PAUSED_UNTIL));
        let left = until
            .and_then(|until| until.parse::<i64>().ok())
            .map_or(0, |until| until - chrono::Utc::now().timestamp());
        let left = u64::try_from(left).ok().filter(|&left| left > 0);
        return Some(BlockingRuntimeInfo {
            enabled: left.is_none(),
            auto_enable_in_secs: left,
            disabled_groups: Vec::new(),
        });
    }
    let (200, body) = env
        .http_request(&cfg.blocky_api_addr, "GET", "/api/blocking/status")
        .ok()?
    else {
        return None;
    };
    let answer = serde_json::from_str::<serde_json::Value>(&body).ok()?;
    let groups = answer["disabledGroups"].as_array();
    Some(BlockingRuntimeInfo {
        enabled: answer["enabled"].as_bool()?,
        auto_enable_in_secs: answer["autoEnableInSec"].as_u64().filter(|&n| n > 0),
        disabled_groups: groups
            .into_iter()
            .flatten()
            .filter_map(|group| group.as_str().map(ToString::to_string))
            .collect(),
    })
}

/// Asks for it as the account that uses the computer.
pub(crate) fn change_filter(
    change: FilterChange,
    cfg: &AegisConfig,
    prefer_pkexec: bool,
    env: &dyn SystemEnv,
) -> Result<()> {
    if api_is_reachable(env) {
        let (method, path) = match change {
            FilterChange::Pause { minutes } => {
                ("GET", format!("/api/blocking/disable?duration={minutes}m"))
            }
            FilterChange::Resume => ("GET", "/api/blocking/enable".into()),
            FilterChange::Refresh => ("POST", "/api/lists/refresh".into()),
        };
        let (code, body) = env.http_request(&cfg.blocky_api_addr, method, &path)?;
        ensure!(code == 200, "HTTP {code}: {}", body.trim());
        return Ok(());
    }
    let out = Request::filter(change, cfg).submit(prefer_pkexec, env)?;
    ensure!(out.success, "{}", out.stderr.trim());
    Ok(())
}

/// One of the orders of Blocky, inside of its container.
pub(crate) fn order(env: &dyn SystemEnv, args: &[&str]) -> Result<()> {
    if env.root() != Path::new("/") {
        return Ok(());
    }
    let mut all = vec!["exec", "blocky", "/app/blocky"];
    all.extend(args);
    checked(env, "podman", &all)
}

/// In the administration helper.
pub(crate) fn apply_filter_change(env: &dyn SystemEnv, change: FilterChange) -> Result<()> {
    let paused = Path::new(PAUSED_UNTIL);
    match change {
        FilterChange::Pause { minutes } => {
            ensure!(
                (1..=MAX_MINUTES).contains(&minutes),
                tr("The filter can be paused for an hour at most")
            );
            let duration = format!("{minutes}m");
            order(env, &["blocking", "disable", "--duration", &duration])?;
            let until = chrono::Utc::now().timestamp() + i64::from(minutes) * 60;
            env.write_file(paused, &format!("{until}\n"), 0o644)
        }
        FilterChange::Resume => {
            order(env, &["blocking", "enable"])?;
            env.remove_path(paused)
        }
        FilterChange::Refresh => order(env, &["lists", "refresh"]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env::ChrootFsEnv;

    const OLD_QUADLET: &str = "[Container]\nPublishPort=127.0.0.1:5354:5354/udp\nPublishPort=127.0.0.1:5354:5354/tcp\nPublishPort=127.0.0.1:4000:4000/tcp\nReadOnly=true\n\n[Service]\nRestart=always\n";
    const OLD_CONFIG: &str = "ports:\n  dns: 5354\n  http: 4000\nlog:\n  privacy: true\n";

    #[test]
    fn only_the_port_of_the_api_is_closed() {
        let quadlet = close_quadlet(OLD_QUADLET);
        assert!(!quadlet.contains("4000"));
        assert_eq!(quadlet.matches("PublishPort=").count(), 2);
        assert_eq!(quadlet.matches(PAUSED_UNTIL).count(), 1);
        assert_eq!(close_quadlet(&quadlet), quadlet);
        let yaml = close_config(OLD_CONFIG);
        assert_eq!(
            yaml,
            OLD_CONFIG.replace("http: 4000", "http: 127.0.0.1:4000")
        );
        assert_eq!(close_config(&yaml), yaml);
    }

    #[test]
    fn a_pause_is_known_without_the_api_and_ends_by_itself() {
        let dir = tempfile::tempdir().unwrap();
        let env = ChrootFsEnv::new(dir.path().into(), true, None);
        let cfg = AegisConfig::default();
        let write = |path, text: &str| env.write_file(Path::new(path), text, 0o644).unwrap();
        write(BLOCKY_QUADLET, OLD_QUADLET);
        write(BLOCKY_CONFIG, OLD_CONFIG);
        assert!(anybody_can_pause(&env));
        // Closing one of them is not enough: the container also has an address of its own.
        write(BLOCKY_QUADLET, &close_quadlet(OLD_QUADLET));
        assert!(anybody_can_pause(&env));
        write(BLOCKY_CONFIG, &close_config(OLD_CONFIG));
        assert!(!anybody_can_pause(&env));

        assert!(runtime(&cfg, &env).unwrap().enabled);
        change_filter(FilterChange::Pause { minutes: 5 }, &cfg, false, &env).unwrap();
        let paused = runtime(&cfg, &env).unwrap();
        assert!(!paused.enabled);
        assert!((290..=300).contains(&paused.auto_enable_in_secs.unwrap()));
        change_filter(FilterChange::Resume, &cfg, false, &env).unwrap();
        assert!(runtime(&cfg, &env).unwrap().enabled);
        write(PAUSED_UNTIL, "1000\n");
        assert!(runtime(&cfg, &env).unwrap().enabled);
        for minutes in [0, 61] {
            let pause = FilterChange::Pause { minutes };
            assert!(change_filter(pause, &cfg, false, &env).is_err());
        }
    }
}
