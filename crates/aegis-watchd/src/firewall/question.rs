//! From a connection to the question that the user sees, and from the answer to a rule.
use super::protocol::{Connection, Operator, Rule};
use aegis_core::app_network::{AppKind, Program, installed, program};
use aegis_core::env::SystemEnv;
use aegis_core::opensnitch_config::KnownRule;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::path::Path;

/// Programs that run what others have written, or that connect wherever they are told. Allowing one
/// of them allows whoever starts it.
const ERRAND_RUNNERS: [&str; 24] = [
    "bash", "bun", "busybox", "curl", "dash", "deno", "fish", "gjs", "java", "lua", "ncat", "nc",
    "node", "perl", "php", "pwsh", "python", "ruby", "sh", "socat", "ssh", "telnet", "wget", "zsh",
];
/// AppImages are in a folder with another name each time.
const APPIMAGE: &str = "/tmp/.mount_";
const LONGEST_NAME: usize = 120;
const SERVICE: &str = "Service of the system";
/// Those that the system has from its installation. Others change each time that they start.
const SYSTEM_USERS: std::ops::Range<u32> = 0..1000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Scope {
    /// Wherever this program connects.
    Program,
    /// Only where it wants to connect now.
    Address,
}

/// What the window answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "answer")]
pub enum Answer {
    Allow {
        scope: Scope,
        duration: Duration,
    },
    Block {
        scope: Scope,
        duration: Duration,
    },
    /// The default action for a while, and then it is asked again.
    Later,
    /// Nobody has answered yet.
    #[serde(skip)]
    Wait,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Duration {
    Once,
    Hour,
    UntilRestart,
    Always,
}

/// What the window shows.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Question {
    pub id: u64,
    pub program: Program,
    pub path: String,
    pub command: String,
    /// Any program of the user can change it.
    pub own: bool,
    /// It connects on behalf of others: see `ERRAND_RUNNERS`.
    pub errands: bool,
    pub process: u32,
    pub root: bool,
    /// It does not go to one computer, but to whoever listens in the network.
    pub nearby: bool,
    /// Empty if only the address is known.
    pub host: String,
    pub address: String,
    pub port: u32,
    pub protocol: String,
}

/// What makes two questions the same one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Subject {
    pub path: String,
    /// Of a program that it shares with the system or with other Flatpaks, such as Python.
    pub flatpak: Option<String>,
    pub address: String,
}

impl Subject {
    pub fn new(connection: &Connection) -> Self {
        let (path, host) = (&connection.path, &connection.host);
        let flatpak = connection.environment.get("FLATPAK_ID");
        Self {
            path: path.clone(),
            // Its own programs are already told apart by their folder, and Chromium writes over
            // its environment.
            flatpak: flatpak
                .filter(|id| !id.is_empty() && !path.starts_with("/app/"))
                .cloned(),
            address: if host.is_empty() {
                &connection.address
            } else {
                host
            }
            .clone(),
        }
    }

    /// Without a path, there is nothing to recognize the program by.
    fn known(&self) -> bool {
        self.path.starts_with('/')
    }

    /// Whether an answer about `other` also answers this.
    pub fn is_within(&self, other: &Self, scope: Scope) -> bool {
        let program = self.path == other.path && self.flatpak == other.flatpak;
        program && (self.address == other.address || (scope == Scope::Program && self.known()))
    }
}

fn runs_errands(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or_default();
    // python3.14, perl5.42.0, lua-5.4…
    let name = name.trim_end_matches(|c: char| c.is_ascii_digit() || matches!(c, '.' | '-'));
    ERRAND_RUNNERS.contains(&name)
}

/// No longer than what fits, and without what is not seen but changes how the rest is read.
fn shown(text: &str, longest: usize) -> String {
    let hidden = |c: char| {
        c.is_control()
            || matches!(c, '\u{ad}' | '\u{61c}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
                | '\u{2060}'..='\u{2069}' | '\u{feff}')
    };
    let clean = text.chars().filter(|&c| !hidden(c));
    aegis_core::notices::brief(&clean.collect::<String>(), longest)
}

/// The group of systemd of the process. Only root can choose one out of its session.
pub fn cgroup(connection: &Connection, env: &dyn SystemEnv) -> String {
    let file = format!("/proc/{}/cgroup", connection.process);
    let cgroups = env.read_file(Path::new(&file)).unwrap_or_default();
    let cgroup = cgroups.lines().find_map(|line| line.strip_prefix("0::"));
    cgroup.unwrap_or_default().to_owned()
}

fn is_nearby(address: &str) -> bool {
    match address.parse() {
        Ok(IpAddr::V4(address)) => address.is_multicast() || address.is_broadcast(),
        Ok(IpAddr::V6(address)) => address.is_multicast(),
        Err(_) => false,
    }
}

impl Question {
    pub fn new(id: u64, connection: &Connection, cgroup: &str, env: &dyn SystemEnv) -> Self {
        let path = &connection.path;
        let mut program = program(path, cgroup, &env.home_dir(), env);
        program.name = shown(&program.name, 60);
        Self {
            id,
            path: shown(path, 400),
            command: shown(&connection.arguments.join(" "), 400),
            own: path.starts_with('/') && !installed(path),
            errands: runs_errands(path) && program.kind != AppKind::Flatpak,
            program,
            process: connection.process,
            root: connection.user == 0,
            nearby: is_nearby(&connection.address),
            host: shown(connection.host.trim_end_matches('.'), 253),
            address: shown(&connection.address, 60),
            port: connection.port,
            // The address already says which IP it is.
            protocol: connection.protocol.trim_end_matches('6').to_owned(),
        }
    }
}

fn condition(operand: &str, data: &str, sensitive: bool) -> Operator {
    Operator {
        kind: "simple".into(),
        operand: operand.into(),
        data: data.into(),
        sensitive,
        list: Vec::new(),
    }
}

fn regexp(text: &str) -> String {
    let mut escaped = String::new();
    for c in text.chars() {
        if c.is_ascii_punctuation() && !matches!(c, '/' | '_') {
            escaped.push('\\');
        }
        escaped.push(c);
    }
    escaped
}

fn of_program(subject: &Subject) -> Operator {
    let mounted = subject.path.strip_prefix(APPIMAGE).and_then(|rest| {
        let (folder, file) = rest.split_once('/')?;
        // The last six characters of the folder are different each time.
        let name = folder.get(..folder.len().checked_sub(6)?)?;
        Some((name, file))
    });
    match mounted {
        Some((name, file)) => Operator {
            kind: "regexp".into(),
            operand: "process.path".into(),
            data: format!(
                "^{}{}[0-9A-Za-z]{{6}}/{}$",
                regexp(APPIMAGE),
                regexp(name),
                regexp(file)
            ),
            sensitive: true,
            list: Vec::new(),
        },
        None => condition("process.path", &subject.path, true),
    }
}

/// Only with what a file name of the daemon can have.
fn slug(text: &str) -> String {
    let mut slug = String::new();
    for c in text.chars() {
        if c.is_ascii_alphanumeric() {
            slug.push(c.to_ascii_lowercase());
        } else if !slug.is_empty() && !slug.ends_with('-') {
            slug.push('-');
        }
    }
    slug.trim_end_matches('-').to_owned()
}

/// The rule for an answer. `default` is what the firewall does without one, and `taken` the rules
/// that there are.
pub fn rule(
    subject: &Subject,
    answer: Answer,
    default: &str,
    now: i64,
    taken: &[KnownRule],
) -> Rule {
    let (action, scope, duration) = match answer {
        Answer::Allow { scope, duration } => ("allow", scope, duration.name()),
        Answer::Block { scope, duration } => ("deny", scope, duration.name()),
        Answer::Later => (default, Scope::Program, "5m"),
        // Linux tries again by itself several times, and one of them finds the answer.
        Answer::Wait => ("deny", Scope::Address, "18s"),
    };
    let mut conditions = Vec::new();
    if subject.known() {
        conditions.push(of_program(subject));
        if let Some(id) = &subject.flatpak {
            conditions.push(condition("process.env.FLATPAK_ID", id, true));
        }
    }
    if scope == Scope::Address || !subject.known() {
        let numeric = subject.address.parse::<IpAddr>().is_ok();
        let operand = if numeric { "dest.ip" } else { "dest.host" };
        conditions.push(condition(operand, &subject.address, false));
    }
    build(action, duration, conditions, now, taken)
}

/// The rule for a service of the system. Who has installed it has already decided, and it is
/// nothing that the user has opened and could recognize. It is saved, because the services start
/// before anybody signs in. `None` if it is not one of them.
pub fn of_service(connection: &Connection, cgroup: &str, now: i64) -> Option<Rule> {
    if !cgroup.starts_with("/system.slice/") || !connection.path.starts_with('/') {
        return None;
    }
    let duration = if runs_errands(&connection.path) {
        "once" // root also uses them for something else
    } else if SYSTEM_USERS.contains(&connection.user) {
        Duration::Always.name()
    } else {
        Duration::UntilRestart.name()
    };
    let conditions = vec![
        condition("process.path", &connection.path, true),
        condition("user.id", &connection.user.to_string(), true),
    ];
    Some(Rule {
        description: SERVICE.into(),
        ..build("allow", duration, conditions, now, &[])
    })
}

fn build(
    action: &str,
    duration: &str,
    mut conditions: Vec<Operator>,
    now: i64,
    taken: &[KnownRule],
) -> Rule {
    // The names that the interface of OpenSnitch would have given them.
    let kind = if conditions.len() == 1 {
        "simple"
    } else {
        "list"
    };
    let about: Vec<&str> = conditions.iter().map(|c| c.data.as_str()).collect();
    let mut name = slug(&format!("{action} {duration} {kind} {}", about.join(" ")));
    name.truncate(LONGEST_NAME);
    let is_taken = |name: &str| taken.iter().any(|rule| rule.name == name);
    if is_taken(&name) {
        let free = (2..).map(|n| format!("{name}-{n}")).find(|n| !is_taken(n));
        name = free.unwrap_or(name);
    }
    let operator = if conditions.len() == 1 {
        conditions.remove(0)
    } else {
        Operator {
            kind: "list".into(),
            operand: "list".into(),
            list: conditions,
            ..Operator::default()
        }
    };
    Rule {
        created: now,
        name,
        description: "Answered in Security".into(),
        enabled: true,
        action: action.into(),
        duration: duration.into(),
        operator: Some(operator),
        ..Rule::default()
    }
}

impl Duration {
    fn name(self) -> &'static str {
        match self {
            // For the next attempt of the same connection, which arrives in a few seconds.
            Self::Once => "1m",
            Self::Hour => "1h",
            Self::UntilRestart => "until restart",
            Self::Always => "always",
        }
    }
}

/// For the page that shows the rules.
pub fn summary(rule: &Rule) -> KnownRule {
    let mut known = KnownRule {
        name: rule.name.clone(),
        enabled: rule.enabled,
        action: rule.action.clone(),
        duration: rule.duration.clone(),
        service: rule.description == SERVICE,
        ..KnownRule::default()
    };
    let operator = rule.operator.as_ref();
    let conditions = operator.map_or(&[][..], |operator| {
        if operator.list.is_empty() {
            std::slice::from_ref(operator)
        } else {
            &operator.list
        }
    });
    for condition in conditions {
        let place = match condition.operand.as_str() {
            "true" => continue,
            "user.id" if known.service => continue,
            "process.path" => &mut known.path,
            "process.env.FLATPAK_ID" => &mut known.flatpak,
            "dest.host" | "dest.ip" | "dest.network" => &mut known.address,
            _ => {
                known.more = true;
                continue;
            }
        };
        match place {
            None if condition.kind != "lists" => *place = Some(condition.data.clone()),
            _ => known.more = true,
        }
    }
    known
}

#[cfg(test)]
#[path = "question_tests.rs"]
mod tests;
