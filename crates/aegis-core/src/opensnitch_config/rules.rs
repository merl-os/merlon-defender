//! The rules that the user writes in Security, as the files that the daemon reads.
use super::{RuleKind, inspect::kind_of, validate_rule_filename};
use crate::l10n::tr;
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::net::IpAddr;

/// AppImages are in a folder with another name each time.
const APPIMAGE: &str = "/tmp/.mount_";
const LONGEST_NAME: usize = 120;
/// What the rule for a domain with all that is inside it has around the name.
const INSIDE: (&str, &str) = (r"^(.*\.)?", "$");

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Tcp,
    Udp,
}

impl Protocol {
    fn name(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

/// A rule as the user writes it. What is left out means any.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleDraft {
    pub allow: bool,
    pub path: Option<String>,
    /// Of a program that it shares with others.
    pub flatpak: Option<String>,
    /// An address, a network, a name, or `*.name` for all that is inside it too.
    pub address: Option<String>,
    pub port: Option<u16>,
    pub protocol: Option<Protocol>,
    /// Also if another rule blocks it.
    pub precedence: bool,
}

/// What can be asked of the rules.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub enum RuleChange {
    Switch {
        filename: String,
        on: bool,
    },
    Save {
        rule: RuleDraft,
        replaces: Option<String>,
    },
}

/// One of the things that a connection has to be for a rule to be about it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Condition {
    pub kind: &'static str,
    pub operand: &'static str,
    pub data: String,
    pub sensitive: bool,
}

impl Condition {
    fn new(kind: &'static str, operand: &'static str, data: String) -> Self {
        Self {
            kind,
            operand,
            data,
            sensitive: false,
        }
    }

    fn json(&self) -> Value {
        json!({ "type": self.kind, "operand": self.operand, "data": self.data,
            "sensitive": self.sensitive, "list": [] })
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

pub fn of_program(path: &str) -> Condition {
    let mounted = path.strip_prefix(APPIMAGE).and_then(|rest| {
        let (folder, file) = rest.split_once('/')?;
        // The last six characters of the folder are different each time.
        let name = folder.get(..folder.len().checked_sub(6)?)?;
        Some((regexp(name), regexp(file)))
    });
    let (kind, data) = match mounted {
        Some((name, file)) => {
            let folder = regexp(APPIMAGE);
            ("regexp", format!("^{folder}{name}[0-9A-Za-z]{{6}}/{file}$"))
        }
        None => ("simple", path.to_owned()),
    };
    Condition {
        sensitive: true,
        ..Condition::new(kind, "process.path", data)
    }
}

fn is_domain(name: &str) -> bool {
    name.len() <= 253
        && name.split('.').all(|part| {
            (1..=63).contains(&part.len())
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
        })
}

fn is_network(text: &str) -> bool {
    text.split_once('/').is_some_and(|(address, size)| {
        let longest = match address.parse() {
            Ok(IpAddr::V4(_)) => 32,
            Ok(IpAddr::V6(_)) => 128,
            Err(_) => return false,
        };
        size.parse::<u8>().is_ok_and(|size| size <= longest)
    })
}

fn of_address(address: &str) -> Option<Condition> {
    if let Ok(ip) = address.parse::<IpAddr>() {
        // The daemon compares it as text, in its shortest form.
        return Some(Condition::new("simple", "dest.ip", ip.to_string()));
    }
    if is_network(address) {
        return Some(Condition::new("network", "dest.network", address.into()));
    }
    let name = address.trim_end_matches('.').to_ascii_lowercase();
    if let Some(domain) = name.strip_prefix("*.").filter(|domain| is_domain(domain)) {
        let data = format!("{}{}{}", INSIDE.0, regexp(domain), INSIDE.1);
        return Some(Condition::new("regexp", "dest.host", data));
    }
    is_domain(&name).then(|| Condition::new("simple", "dest.host", name))
}

/// How the user would have written it. `None` if it is something else.
pub fn address_of(kind: &str, operand: &str, data: &str) -> Option<String> {
    match (kind, operand) {
        ("simple", "dest.ip" | "dest.host") | ("network", "dest.network") => Some(data.into()),
        ("regexp", "dest.host") => {
            let name = data.strip_prefix(INSIDE.0)?.strip_suffix(INSIDE.1)?;
            let name = name.replace(r"\.", ".").replace(r"\-", "-");
            is_domain(&name).then(|| format!("*.{name}"))
        }
        _ => None,
    }
}

/// The daemon adds a 6 to those of IPv6.
fn of_protocol(protocol: Protocol) -> Condition {
    Condition::new("regexp", "protocol", format!("^{}6?$", protocol.name()))
}

pub fn protocol_of(kind: &str, data: &str) -> Option<Protocol> {
    [Protocol::Tcp, Protocol::Udp]
        .into_iter()
        .find(|&protocol| of_protocol(protocol).data == data && kind == "regexp")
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

/// The name that the interface of OpenSnitch would have given to a rule, or the first one that is
/// free after it.
pub fn name_of(
    action: &str,
    duration: &str,
    about: &[&str],
    is_taken: impl Fn(&str) -> bool,
) -> String {
    let kind = if about.len() == 1 { "simple" } else { "list" };
    let mut name = slug(&format!("{action} {duration} {kind} {}", about.join(" ")));
    name.truncate(LONGEST_NAME);
    if is_taken(&name) {
        let free = (2..).map(|n| format!("{name}-{n}")).find(|n| !is_taken(n));
        name = free.unwrap_or(name);
    }
    name
}

impl RuleDraft {
    fn conditions(&self) -> Result<Vec<Condition>> {
        let mut conditions = Vec::new();
        if let Some(path) = &self.path {
            ensure!(
                path.starts_with('/') && path.len() < 4096 && !path.chars().any(char::is_control),
                tr("Write the whole path of the program, such as /usr/bin/firefox")
            );
            conditions.push(of_program(path));
        }
        if let Some(id) = &self.flatpak {
            ensure!(
                self.path.is_some() && is_domain(id),
                tr("Invalid OpenSnitch request")
            );
            conditions.push(Condition {
                sensitive: true,
                ..Condition::new("simple", "process.env.FLATPAK_ID", id.clone())
            });
        }
        if let Some(address) = &self.address {
            let condition = of_address(address);
            ensure!(
                condition.is_some(),
                tr(
                    "Write a domain, an address or a network, such as example.org or 192.168.1.0/24"
                )
            );
            conditions.extend(condition);
        }
        if let Some(port) = self.port {
            ensure!(port != 0, tr("Write a port from 1 to 65535"));
            conditions.push(Condition::new("simple", "dest.port", port.to_string()));
        }
        ensure!(
            !conditions.is_empty(),
            tr("Choose a program, an address or a port")
        );
        conditions.extend(self.protocol.map(of_protocol));
        Ok(conditions)
    }

    /// Whether it can be saved, before asking for the password.
    pub fn check(&self) -> Result<()> {
        self.conditions().map(|_| ())
    }

    /// Its name, and what its file says.
    pub(crate) fn file(&self, is_taken: impl Fn(&str) -> bool) -> Result<(String, String)> {
        let conditions = self.conditions()?;
        let action = if self.allow { "allow" } else { "deny" };
        let about: Vec<&str> = conditions.iter().map(|c| c.data.as_str()).collect();
        let name = name_of(action, "always", &about, is_taken);
        let operator = match conditions.as_slice() {
            [only] => only.json(),
            all => json!({ "type": "list", "operand": "list", "data": "", "sensitive": false,
                "list": all.iter().map(Condition::json).collect::<Vec<_>>() }),
        };
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let rule = json!({
            "created": now, "updated": now, "name": name, "description": "Written in Security",
            "enabled": true, "precedence": self.allow && self.precedence, "nolog": false,
            "action": action, "duration": "always", "operator": operator,
        });
        Ok((name, format!("{}\n", serde_json::to_string_pretty(&rule)?)))
    }
}

/// The name of a file that the user can change. The others are what the system needs to work.
pub(crate) fn own_rule(filename: &str) -> Result<String> {
    let name = validate_rule_filename(filename).map_err(anyhow::Error::msg)?;
    ensure!(
        kind_of(&name) != RuleKind::System,
        tr("The rules of the system cannot be changed")
    );
    Ok(name)
}

/// The same rule, in use or not.
pub(crate) fn switched(rule: &str, on: bool) -> Result<String> {
    let mut rule: Value = serde_json::from_str(rule)?;
    ensure!(
        rule["operator"].is_object(),
        tr("Invalid OpenSnitch request")
    );
    rule["enabled"] = on.into();
    Ok(format!("{}\n", serde_json::to_string_pretty(&rule)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn draft() -> RuleDraft {
        RuleDraft {
            allow: true,
            path: None,
            flatpak: None,
            address: None,
            port: None,
            protocol: None,
            precedence: false,
        }
    }

    #[test]
    fn an_address_is_read_as_it_was_written() {
        for (written, kind, operand) in [
            ("192.0.2.7", "simple", "dest.ip"),
            ("2001:db8::7", "simple", "dest.ip"),
            ("192.0.2.0/24", "network", "dest.network"),
            ("2001:db8::/32", "network", "dest.network"),
            ("example.org", "simple", "dest.host"),
            ("*.my-example.org", "regexp", "dest.host"),
        ] {
            let condition = of_address(written).unwrap();
            assert_eq!((condition.kind, condition.operand), (kind, operand));
            assert_eq!(
                address_of(kind, operand, &condition.data).as_deref(),
                Some(written)
            );
        }
        assert_eq!(of_address("Example.ORG.").unwrap().data, "example.org");
        assert_eq!(of_address("2001:DB8:0::7").unwrap().data, "2001:db8::7");
        for wrong in ["", "192.0.2.0/33", "a b", "https://example.org", "*", "*."] {
            assert!(of_address(wrong).is_none(), "{wrong}");
        }
        assert_eq!(address_of("regexp", "dest.host", ".*"), None);
        assert_eq!(address_of("lists", "lists.domains", "/etc/x"), None);
    }

    #[test]
    fn a_rule_has_to_be_about_something() {
        assert!(draft().check().is_err());
        let udp = RuleDraft {
            protocol: Some(Protocol::Udp),
            ..draft()
        };
        assert!(udp.check().is_err()); // it would let out almost everything
        for (path, valid) in [("/usr/bin/curl", true), ("curl", false), ("/a\nb", false)] {
            let rule = RuleDraft {
                path: Some(path.into()),
                ..draft()
            };
            assert_eq!(rule.check().is_ok(), valid, "{path}");
        }
    }

    #[test]
    fn the_file_is_what_the_daemon_expects() {
        let rule = RuleDraft {
            allow: false,
            path: Some("/usr/bin/curl".into()),
            address: Some("example.org".into()),
            port: Some(443),
            protocol: Some(Protocol::Tcp),
            precedence: true,
            ..draft()
        };
        let taken = "deny-always-list-usr-bin-curl-example-org-443-tcp6";
        let (name, file) = rule.file(|name| name == taken).unwrap();
        assert_eq!(name, format!("{taken}-2"));
        let json: Value = serde_json::from_str(&file).unwrap();
        assert_eq!(json["name"], name.as_str());
        assert_eq!(
            (&json["action"], &json["duration"]),
            (&"deny".into(), &"always".into())
        );
        assert_eq!(json["precedence"], false); // only what allows needs it
        let list = json["operator"]["list"].as_array().unwrap();
        let operands: Vec<_> = list
            .iter()
            .map(|c| c["operand"].as_str().unwrap())
            .collect();
        assert_eq!(
            operands,
            ["process.path", "dest.host", "dest.port", "protocol"]
        );
        assert_eq!(list[3]["data"], "^tcp6?$");
        assert_eq!(protocol_of("regexp", "^tcp6?$"), Some(Protocol::Tcp));

        let off: Value = serde_json::from_str(&switched(&file, false).unwrap()).unwrap();
        assert_eq!(off["enabled"], false);
        assert_eq!(off["operator"], json["operator"]);
        assert!(switched("{}", true).is_err());
        assert!(own_rule("000-allow-localhost.json").is_err());
        assert!(own_rule("../x.json").is_err());
    }
}
