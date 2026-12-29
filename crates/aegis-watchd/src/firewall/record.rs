//! Writes down what the daemon tells of the connections, for the window of Security.
use super::protocol::{Alert, Connection, Happened, Rule};
use super::question::{Subject, WAIT, cgroup, shown};
use aegis_core::app_network::{AppKind, Program, program};
use aegis_core::env::SystemEnv;
use aegis_core::opensnitch_config::{FirewallLog, Outcome, Seen};
use std::net::IpAddr;
use std::time::{Duration, Instant};

/// The window does not read it more often.
const SAVE: Duration = Duration::from_secs(3);
const INFORMATION: i32 = 2;

#[derive(Default)]
pub struct Record {
    log: FirewallLog,
    changed: bool,
    saved: Option<Instant>,
}

/// Every program asks this computer for the names, and nothing goes out.
fn stays_here(address: &str) -> bool {
    address.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn seen(connection: &Connection, rule: &Rule, time: i64) -> Seen {
    let subject = Subject::new(connection);
    let outcome = match rule.action.as_str() {
        "allow" => Outcome::Allowed,
        _ if rule.duration == WAIT => Outcome::Held,
        _ => Outcome::Blocked,
    };
    Seen {
        program: Program {
            kind: AppKind::Program,
            name: String::new(),
            icon: None,
            from: None,
        },
        path: shown(&subject.path, 400),
        flatpak: subject.flatpak.map(|id| shown(&id, 253)),
        host: shown(connection.host.trim_end_matches('.'), 253),
        address: shown(&connection.address, 60),
        port: connection.port,
        protocol: connection.protocol.trim_end_matches('6').to_owned(),
        user: connection.user,
        process: connection.process,
        outcome,
        rule: shown(&rule.name, 200),
        count: 1,
        first: time,
        last: time,
    }
}

impl Record {
    /// Goes on with that of the last time, if the monitor has started again.
    pub fn load(env: &dyn SystemEnv) -> Self {
        Self {
            log: FirewallLog::load(env),
            ..Self::default()
        }
    }

    pub fn add(&mut self, events: &[Happened], env: &dyn SystemEnv) {
        for event in events {
            let (Some(connection), Some(rule)) = (&event.connection, &event.rule) else {
                continue;
            };
            let seen = seen(connection, rule, event.time / 1_000_000_000);
            if seen.outcome == Outcome::Allowed && stays_here(&connection.address) {
                continue;
            }
            self.changed = true;
            self.log.add(seen, |_| {
                let cgroup = cgroup(connection, env);
                let mut program = program(&connection.path, &cgroup, &env.real_home(), env);
                program.name = shown(&program.name, 60);
                program
            });
        }
    }

    pub fn tell(&mut self, alert: &Alert, now: i64) {
        let text = shown(&alert.text, 400);
        if !text.is_empty() && alert.kind != INFORMATION {
            self.log.tell(&text, now);
            self.changed = true;
        }
    }

    /// Nothing else is coming for now.
    pub fn end(&mut self) {
        self.saved = None;
    }

    pub fn save(&mut self, env: &dyn SystemEnv, now: Instant) {
        let recent = self.saved.is_some_and(|saved| now < saved + SAVE);
        if !self.changed || recent {
            return;
        }
        self.changed = false;
        self.saved = Some(now);
        if let Err(e) = self.log.save(env) {
            eprintln!("aegis-watchd: the connections of the firewall: {e}");
        }
    }
}

#[cfg(test)]
#[path = "record_tests.rs"]
mod tests;
