//! What the firewall has done with the connections. The daemon only tells it to who asks, which is
//! the monitor of Security.
use crate::app_network::Program;
use crate::env::SystemEnv;
use serde::{Deserialize, Serialize};
use std::io;
use std::path::PathBuf;

/// Those that nobody would get to when looking for one.
const MOST: usize = 400;
const MOST_MESSAGES: usize = 10;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    Allowed,
    Blocked,
    /// It was stopped while the user was asked.
    Held,
}

/// The connections of a program to a place that ended the same way.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Seen {
    pub program: Program,
    pub path: String,
    pub flatpak: Option<String>,
    /// Empty if only the address is known.
    pub host: String,
    /// The last one, if it is a name with several.
    pub address: String,
    pub port: u32,
    /// `tcp`, `udp`…
    pub protocol: String,
    pub user: u32,
    pub process: u32,
    pub outcome: Outcome,
    /// The one that decided it.
    pub rule: String,
    pub count: u64,
    /// Seconds since 1970.
    pub first: i64,
    pub last: i64,
}

impl Seen {
    /// The same program connecting to the same place.
    fn is_same(&self, other: &Self) -> bool {
        let place = |seen: &Self| match seen.host.as_str() {
            "" => seen.address.clone(),
            host => host.to_owned(),
        };
        self.path == other.path
            && self.flatpak == other.flatpak
            && (self.port, &self.protocol) == (other.port, &other.protocol)
            && self.user == other.user
            && place(self) == place(other)
    }

    pub fn is_like(&self, other: &Self) -> bool {
        (self.outcome, &self.rule) == (other.outcome, &other.rule) && self.is_same(other)
    }

    /// It waited for an answer, and what came after tells which one it had.
    fn is_settled_by(&self, other: &Self) -> bool {
        self.outcome == Outcome::Held
            && other.outcome != Outcome::Held
            && self.last <= other.last
            && self.is_same(other)
    }
}

/// A problem that the daemon tells about.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Message {
    pub time: i64,
    pub text: String,
}

/// It only lives in the runtime directory, which is in memory, so nothing remains after shutting
/// down.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallLog {
    /// When it started, in seconds since 1970, or 0.
    pub since: i64,
    /// The most recent first.
    pub connections: Vec<Seen>,
    pub messages: Vec<Message>,
}

impl FirewallLog {
    fn path(env: &dyn SystemEnv) -> Option<PathBuf> {
        let folder = PathBuf::from(env.env_var("XDG_RUNTIME_DIR")?);
        folder
            .is_absolute()
            .then(|| folder.join("aegis/firewall-log.json"))
    }

    /// Empty if there is none.
    pub fn load(env: &dyn SystemEnv) -> Self {
        let text = Self::path(env).and_then(|path| env.read_file(&path).ok());
        text.and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, env: &dyn SystemEnv) -> io::Result<()> {
        let path = Self::path(env).ok_or(io::ErrorKind::NotFound)?;
        crate::local_file::replace(&path, &serde_json::to_vec(self)?)
    }

    /// `name` finds out which program it is, and is only used for what had not been seen.
    pub fn add(&mut self, mut seen: Seen, name: impl FnOnce(&Seen) -> Program) {
        if self.since == 0 {
            self.since = seen.first;
        }
        if self.connections.iter().any(|k| seen.is_settled_by(k)) {
            return;
        }
        self.connections.retain(|k| !k.is_settled_by(&seen));
        let known = self.connections.iter().position(|k| k.is_like(&seen));
        if let Some(at) = known {
            let known = self.connections.remove(at);
            seen.count += known.count;
            seen.first = known.first;
            seen.last = seen.last.max(known.last);
            seen.program = known.program;
        } else {
            seen.program = name(&seen);
        }
        // They do not always arrive in order.
        let at = self.connections.partition_point(|k| k.last > seen.last);
        self.connections.insert(at, seen);
        self.connections.truncate(MOST);
    }

    pub fn tell(&mut self, text: &str, time: i64) {
        self.messages.retain(|message| message.text != text);
        let text = text.to_owned();
        self.messages.insert(0, Message { time, text });
        self.messages.truncate(MOST_MESSAGES);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app_network::AppKind;
    use crate::env::ChrootFsEnv;

    fn seen(host: &str, outcome: Outcome, time: i64) -> Seen {
        Seen {
            program: program(""),
            path: "/usr/bin/curl".into(),
            flatpak: None,
            host: host.into(),
            address: format!("192.0.2.{}", time % 250),
            port: 443,
            protocol: "tcp".into(),
            user: 1000,
            process: 42,
            outcome,
            rule: "x".into(),
            count: 1,
            first: time,
            last: time,
        }
    }

    fn program(name: &str) -> Program {
        Program {
            kind: AppKind::Program,
            name: name.into(),
            icon: None,
            from: None,
        }
    }

    #[test]
    fn what_is_the_same_is_counted_and_goes_first() {
        let mut log = FirewallLog::default();
        log.add(seen("a.example", Outcome::Allowed, 10), |_| program("A"));
        log.add(seen("b.example", Outcome::Allowed, 20), |_| program("B"));
        log.add(seen("a.example", Outcome::Allowed, 30), |_| unreachable!());
        log.add(seen("a.example", Outcome::Blocked, 25), |_| program("A"));
        let told: Vec<_> = log
            .connections
            .iter()
            .map(|c| (&*c.program.name, c.outcome, c.count, c.first, c.last))
            .collect();
        let expected = [
            ("A", Outcome::Allowed, 2, 10, 30),
            ("A", Outcome::Blocked, 1, 25, 25),
            ("B", Outcome::Allowed, 1, 20, 20),
        ];
        assert_eq!(told, expected);
        assert_eq!(log.since, 10);
        // Without a name, each address is another place.
        for time in 40..40 + MOST as i64 {
            let mut other = seen("", Outcome::Allowed, time);
            other.address = format!("2001:db8::{time:x}");
            log.add(other, |_| program(""));
        }
        assert_eq!(log.connections.len(), MOST);
        assert!(log.connections.iter().all(|c| c.host.is_empty()));
    }

    #[test]
    fn what_waited_leaves_when_it_is_answered() {
        let mut log = FirewallLog::default();
        let mut add = |host, outcome, time| {
            log.add(seen(host, outcome, time), |_| program(""));
            log.connections
                .iter()
                .map(|c| c.outcome)
                .collect::<Vec<_>>()
        };
        assert_eq!(add("a.example", Outcome::Held, 10), [Outcome::Held]);
        assert_eq!(add("a.example", Outcome::Allowed, 12), [Outcome::Allowed]);
        assert_eq!(add("a.example", Outcome::Held, 11), [Outcome::Allowed]);
        let both = [Outcome::Held, Outcome::Allowed];
        assert_eq!(add("a.example", Outcome::Held, 13), both); // asked again
        assert_eq!(add("b.example", Outcome::Blocked, 9).len(), 3);
    }

    #[test]
    fn it_is_kept_and_a_message_is_not_repeated() {
        let root = tempfile::tempdir().unwrap();
        let mut log = FirewallLog::default();
        log.add(seen("a.example", Outcome::Held, 10), |_| program("A"));
        for (text, time) in [("one", 1), ("two", 2), ("one", 3)] {
            log.tell(text, time);
        }
        let told: Vec<_> = log.messages.iter().map(|m| (&*m.text, m.time)).collect();
        assert_eq!(told, [("one", 3), ("two", 2)]);

        let env = ChrootFsEnv::new(root.path().into(), true, None);
        assert_eq!(FirewallLog::load(&env), FirewallLog::default());
        let copy = serde_json::to_string(&log).unwrap();
        assert_eq!(serde_json::from_str::<FirewallLog>(&copy).unwrap(), log);
    }
}
