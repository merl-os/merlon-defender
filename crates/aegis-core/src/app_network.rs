//! Network activity grouped by application.
//!
//! Every query reaches Blocky from systemd-resolved, so its log does not name the application.
//! Open sockets do, through their control group. This module joins both by the address that each
//! name resolved to, so a name without a connection stays without an application.
mod identify;
mod queries;
mod report;
mod sample;
mod sockets;

pub(crate) use identify::unescape;
pub use identify::{AppKey, AppKind};
pub use queries::Queries;
pub use report::{AppActivity, Domain, Report, build};
pub use sample::Sampler;

use crate::config::AegisConfig;
use crate::env::{RealEnv, SystemEnv};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

/// Addresses kept for one application. A BitTorrent client reaches thousands of them.
const MAX_PER_APP: usize = 2000;
/// The monitor saves more often than this while it runs.
const STALE_SECS: i64 = 60;

/// How a connection leaves the computer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Route {
    /// The VPN was off.
    NoVpn,
    Vpn,
    /// The user left the application or the address out of the VPN.
    Excluded,
    /// The VPN was on, but the connection does not use it and nothing excludes it.
    Outside,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Connection {
    pub app: AppKey,
    pub peer: IpAddr,
    pub route: Route,
    pub first: i64,
    pub last: i64,
}

/// Connections seen since `since`. They only live in the runtime directory, which is in
/// memory, so nothing remains after shutting down.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Observed {
    pub since: i64,
    pub updated: i64,
    pub connections: Vec<Connection>,
}

impl Observed {
    pub fn merge(&mut self, sample: Vec<Connection>, now: i64) {
        if self.since == 0 {
            self.since = now;
        }
        self.updated = now;
        let mut known: BTreeMap<(AppKey, IpAddr), Connection> =
            std::mem::take(&mut self.connections)
                .into_iter()
                .map(|c| ((c.app.clone(), c.peer), c))
                .collect();
        for new in sample {
            known
                .entry((new.app.clone(), new.peer))
                .and_modify(|old| {
                    old.last = new.last;
                    old.route = new.route;
                })
                .or_insert(new);
        }
        let mut connections: Vec<_> = known.into_values().collect();
        connections.sort_by(|a, b| a.app.cmp(&b.app).then(b.last.cmp(&a.last)));
        let mut kept = 0;
        let mut app: Option<AppKey> = None;
        connections.retain(|c| {
            if app.as_ref() != Some(&c.app) {
                app = Some(c.app.clone());
                kept = 0;
            }
            kept += 1;
            kept <= MAX_PER_APP
        });
        self.connections = connections;
    }

    pub fn path() -> Option<PathBuf> {
        std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .map(|p| p.join("aegis/connections.json"))
    }

    pub fn load(path: &Path) -> io::Result<Self> {
        Ok(serde_json::from_slice(&std::fs::read(path)?)?)
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        crate::local_file::replace(path, &serde_json::to_vec(self)?)
    }
}

/// Joins the queries with the connections that the monitor recorded in this session. If it is not
/// running, it adds the ones open right now.
pub fn inspect(cfg: &AegisConfig) -> Report {
    inspect_with_env(cfg, &RealEnv, Observed::path().as_deref())
}

pub fn inspect_with_env(cfg: &AegisConfig, env: &dyn SystemEnv, recorded: Option<&Path>) -> Report {
    let now = chrono::Utc::now().timestamp();
    let mut observed = recorded
        .and_then(|p| Observed::load(p).ok())
        .unwrap_or_default();
    let watching = (now - observed.updated).abs() <= STALE_SECS;
    if !watching && let Some(sample) = Sampler::new(cfg).sample(env, now) {
        observed.merge(sample, now);
    }
    let log = env
        .run_cmd(
            "journalctl",
            &[
                "-u",
                "blocky.service",
                "-b",
                "-n",
                "20000",
                "--no-pager",
                "-o",
                "cat",
            ],
        )
        .ok()
        .filter(|out| out.success)
        .map(|out| out.stdout)
        .unwrap_or_default();
    let mut report = build(&observed, &Queries::parse(&log));
    report.watching = watching;
    let radicle = crate::edr::uses_radicle(env);
    report.review_names(|name| crate::edr::is_encoded_name(name, radicle));
    let home = env.home_dir();
    for app in &mut report.apps {
        (app.name, app.icon) = identify::describe(&app.key, &home, env);
    }
    report.sort();
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conn(app: &str, peer: &str, last: i64) -> Connection {
        Connection {
            app: AppKey {
                kind: AppKind::Program,
                id: app.into(),
            },
            peer: peer.parse().unwrap(),
            route: Route::Vpn,
            first: last,
            last,
        }
    }

    #[test]
    fn merging_keeps_the_first_time_and_the_newest_route() {
        let mut seen = Observed::default();
        seen.merge(vec![conn("a", "1.1.1.1", 10)], 10);
        let mut again = conn("a", "1.1.1.1", 20);
        again.route = Route::Outside;
        seen.merge(vec![again, conn("b", "1.1.1.1", 20)], 20);
        assert_eq!((seen.since, seen.updated), (10, 20));
        assert_eq!(seen.connections.len(), 2);
        let first = &seen.connections[0];
        assert_eq!(
            (first.first, first.last, first.route),
            (10, 20, Route::Outside)
        );
    }

    #[test]
    fn one_busy_application_does_not_displace_the_others() {
        let mut seen = Observed::default();
        seen.merge(vec![conn("quiet", "9.9.9.9", 1)], 1);
        let busy = (0..MAX_PER_APP as u32 + 500)
            .map(|n| {
                let peer = std::net::Ipv4Addr::from(0x0100_0000 + n).to_string();
                conn("busy", &peer, i64::from(n) + 2)
            })
            .collect();
        seen.merge(busy, 5000);
        let count = |id: &str| seen.connections.iter().filter(|c| c.app.id == id).count();
        assert_eq!((count("quiet"), count("busy")), (1, MAX_PER_APP));
        // The oldest ones go first.
        assert!(
            !seen
                .connections
                .iter()
                .any(|c| c.app.id == "busy" && c.last < 502)
        );
    }

    #[test]
    fn the_record_is_private_and_survives_a_round_trip() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("aegis/connections.json");
        let mut seen = Observed::default();
        seen.merge(vec![conn("a", "2606:4700::1", 10)], 10);
        seen.save(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0);
        assert_eq!(Observed::load(&path).unwrap(), seen);
    }
}
