use chrono::{Local, NaiveDateTime, TimeZone};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;

/// systemd-resolved asks for the target of an alias right after the alias itself.
const ALIAS_SECS: i64 = 2;

#[derive(Debug, Default)]
pub(super) struct Name {
    /// Seconds with at least one query. A lookup asks for several record types at once.
    pub asked: BTreeSet<i64>,
    pub blocked: BTreeSet<i64>,
    pub addresses: BTreeSet<IpAddr>,
    aliases: BTreeSet<String>,
}

/// Queries in the Blocky log, by name.
#[derive(Debug, Default)]
pub struct Queries {
    pub(super) names: BTreeMap<String, Name>,
    /// Blocky hides the names when its log privacy is on.
    pub(super) hidden: bool,
}

fn field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    // The answer comes first and can hold any text, so look for the last match.
    let start = line.rfind(&format!(" {key}="))? + key.len() + 2;
    line[start..].split_whitespace().next()
}

fn time(line: &str) -> Option<i64> {
    let stamp = line.split_once('[')?.1.split_once(']')?.0;
    let naive = NaiveDateTime::parse_from_str(stamp, "%Y-%m-%d %H:%M:%S").ok()?;
    Some(Local.from_local_datetime(&naive).earliest()?.timestamp())
}

/// Blocky escapes the characters that are unusual in a name, such as `\@`.
fn clean(name: &str) -> String {
    name.trim_end_matches('.')
        .replace("\\@", "@")
        .to_ascii_lowercase()
}

impl Queries {
    pub fn parse(log: &str) -> Self {
        let mut out = Self::default();
        for line in log.lines().filter(|l| l.contains(" queryLog: ")) {
            let (Some(at), Some(raw)) = (time(line), field(line, "question_name")) else {
                continue;
            };
            let name = clean(raw);
            if name.is_empty() || name.ends_with(".arpa") {
                continue;
            }
            if name.contains('*') {
                out.hidden = true;
                continue;
            }
            let entry = out.names.entry(name).or_default();
            entry.asked.insert(at);
            if field(line, "response_type") == Some("BLOCKED") {
                entry.blocked.insert(at);
                continue;
            }
            let Some(answer) = line
                .split_once(" answer=")
                .and_then(|(_, rest)| rest.split_once(" client_ip="))
                .map(|(answer, _)| answer)
            else {
                continue;
            };
            for record in answer.split("), ") {
                let Some((kind, value)) = record.trim_end_matches(')').split_once(" (") else {
                    continue;
                };
                match kind {
                    "A" | "AAAA" => {
                        if let Ok(ip) = value.parse::<IpAddr>()
                            && !ip.is_unspecified()
                        {
                            entry.addresses.insert(ip);
                        }
                    }
                    "CNAME" => {
                        entry.aliases.insert(clean(value));
                    }
                    _ => {}
                }
            }
        }
        out.fold_aliases();
        out
    }

    /// Joins the target of an alias to the name that the application asked for. A target that was
    /// also queried on its own stays apart, so one name cannot take over the traffic of another.
    fn fold_aliases(&mut self) {
        let mut parents: HashMap<String, String> = HashMap::new();
        for (name, entry) in &self.names {
            for target in &entry.aliases {
                let follows = self.names.get(target).is_some_and(|t| {
                    target != name
                        && t.asked
                            .iter()
                            .all(|at| entry.asked.range(at - ALIAS_SECS..=*at).next().is_some())
                });
                if follows {
                    parents.insert(target.clone(), name.clone());
                }
            }
        }
        for target in parents.keys() {
            let mut top = target;
            for _ in 0..8 {
                match parents.get(top) {
                    Some(parent) if parent != target => top = parent,
                    _ => break,
                }
            }
            // In a loop, the first one that was joined is no longer there.
            if top == target || !self.names.contains_key(top) {
                continue;
            }
            let top = top.clone();
            if let Some(entry) = self.names.remove(target)
                && let Some(parent) = self.names.get_mut(&top)
            {
                parent.addresses.extend(entry.addresses);
            }
        }
    }
}

#[cfg(test)]
pub(super) fn line(time: &str, name: &str, kind: &str, answer: &str, response: &str) -> String {
    let answer = if answer.is_empty() {
        String::new()
    } else {
        format!("answer={answer} ")
    };
    format!(
        "[2026-12-23 {time}]  INFO queryLog: query resolved {answer}client_ip=10.88.0.1 \
         client_names=10.88.0.1 instance=52370c030377 question_name={name}. question_type={kind} \
         response_code=NOERROR response_reason={response} response_type={response}\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(lines: &[String]) -> Queries {
        Queries::parse(&lines.concat())
    }

    #[test]
    fn record_types_asked_together_count_once() {
        let q = parse(&[
            line("20:00:00", "Example.org", "A", "A (192.0.2.1)", "RESOLVED"),
            line(
                "20:00:00",
                "example.org",
                "AAAA",
                "AAAA (2001:db8::1)",
                "RESOLVED",
            ),
            line("20:05:00", "example.org", "HTTPS", "", "CACHED"),
        ]);
        let name = &q.names["example.org"];
        assert_eq!((name.asked.len(), name.addresses.len()), (2, 2));
        assert!(name.blocked.is_empty());
    }

    #[test]
    fn blocked_names_have_no_address() {
        let q = parse(&[line("20:00:00", "ads.test", "A", "A (0.0.0.0)", "BLOCKED")]);
        let name = &q.names["ads.test"];
        assert_eq!((name.blocked.len(), name.addresses.len()), (1, 0));
    }

    #[test]
    fn an_alias_target_joins_the_name_that_was_asked() {
        let cname = "CNAME (edge.cdn.test.)";
        let q = parse(&[
            line("20:00:00", "www.shop.test", "A", cname, "RESOLVED"),
            line(
                "20:00:01",
                "edge.cdn.test",
                "A",
                "A (192.0.2.7)",
                "RESOLVED",
            ),
        ]);
        assert_eq!(q.names.len(), 1);
        assert_eq!(q.names["www.shop.test"].addresses.len(), 1);
    }

    #[test]
    fn an_alias_cannot_take_over_a_name_used_on_its_own() {
        let q = parse(&[
            line(
                "19:00:00",
                "www.known.test",
                "A",
                "A (192.0.2.7)",
                "RESOLVED",
            ),
            line(
                "20:00:00",
                "evil.test",
                "A",
                "CNAME (www.known.test.)",
                "RESOLVED",
            ),
            line("20:00:00", "www.known.test", "A", "A (192.0.2.7)", "CACHED"),
        ]);
        assert_eq!(q.names.len(), 2);
        assert!(q.names["evil.test"].addresses.is_empty());
    }

    #[test]
    fn alias_loops_end() {
        let q = parse(&[
            line("20:00:00", "a.test", "A", "CNAME (b.test.)", "RESOLVED"),
            line("20:00:00", "b.test", "A", "CNAME (a.test.)", "RESOLVED"),
        ]);
        assert!(!q.names.is_empty());
    }

    #[test]
    fn text_in_an_answer_cannot_fake_a_name() {
        let txt = "TXT (x question_name=fake.test. response_type=BLOCKED y)";
        let q = parse(&[line("20:00:00", "real.test", "TXT", txt, "RESOLVED")]);
        assert_eq!(q.names.keys().collect::<Vec<_>>(), ["real.test"]);
        assert!(q.names["real.test"].blocked.is_empty());
    }

    #[test]
    fn hidden_names_are_reported_and_other_lines_ignored() {
        let q = parse(&[
            line("20:00:00", "****.***", "A", "", "RESOLVED"),
            "[2026-12-23 20:00:00]  INFO server: question_name=no.test.\n".into(),
            line("20:00:00", "7.2.0.192.in-addr.arpa", "PTR", "", "RESOLVED"),
        ]);
        assert!(q.hidden && q.names.is_empty());
    }
}
