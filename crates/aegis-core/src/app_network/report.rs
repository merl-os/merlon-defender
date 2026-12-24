use super::identify::AppKey;
use super::queries::Queries;
use super::{Observed, Route};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;

/// A connection opened this soon after a query is taken as its result.
const PROMPT_SECS: i64 = 15;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Domain {
    pub name: String,
    pub lookups: usize,
    pub last: i64,
    pub blocked: bool,
    /// The name has no address, so nothing can connect to it.
    pub unresolved: bool,
    /// Another name shares the address, so the application may not be the one that asked for it.
    pub probable: bool,
    pub review: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AppActivity {
    pub key: AppKey,
    pub name: String,
    pub icon: Option<String>,
    pub route: Route,
    pub domains: Vec<Domain>,
    /// Addresses that no query explains, such as those of other BitTorrent users.
    pub unnamed: usize,
    pub last: i64,
    /// Last time that a connection was seen outside the VPN without being excluded.
    pub outside: Option<i64>,
}

impl AppActivity {
    pub fn needs_review(&self) -> bool {
        self.route == Route::Outside || self.domains.iter().any(|d| d.review)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Report {
    pub apps: Vec<AppActivity>,
    /// Queries without a known application.
    pub unmatched: Vec<Domain>,
    /// Whether the monitor is recording connections, and not only the ones open now are known.
    pub watching: bool,
    pub since: i64,
    pub names_hidden: bool,
    pub has_queries: bool,
}

impl Report {
    pub(super) fn review_names(&mut self, suspicious: impl Fn(&str) -> bool) {
        for domain in self
            .apps
            .iter_mut()
            .flat_map(|a| &mut a.domains)
            .chain(&mut self.unmatched)
        {
            domain.review = suspicious(&domain.name);
        }
    }

    /// What needs review goes first. The rest keeps an order that does not change on each refresh.
    pub(super) fn sort(&mut self) {
        self.apps.sort_by_cached_key(|a| {
            (
                !a.needs_review(),
                a.name.is_empty(),
                a.name.to_lowercase(),
                a.key.clone(),
            )
        });
        for app in &mut self.apps {
            app.domains.sort_by(|a, b| {
                (!a.review, a.probable, &a.name).cmp(&(!b.review, b.probable, &b.name))
            });
        }
        self.unmatched.sort_by(|a, b| {
            (!a.review, !a.blocked, &a.name).cmp(&(!b.review, !b.blocked, &b.name))
        });
    }
}

/// Assigns each name to the applications that connected to one of its addresses.
pub fn build(observed: &Observed, queries: &Queries) -> Report {
    let mut by_address: HashMap<IpAddr, Vec<&str>> = HashMap::new();
    for (name, entry) in &queries.names {
        for ip in &entry.addresses {
            by_address.entry(*ip).or_default().push(name);
        }
    }
    let mut users: HashMap<IpAddr, BTreeSet<&AppKey>> = HashMap::new();
    for c in &observed.connections {
        users.entry(c.peer).or_default().insert(&c.app);
    }

    // Name to whether it is only probable.
    let mut names: BTreeMap<&AppKey, BTreeMap<&str, bool>> = BTreeMap::new();
    let mut unnamed: BTreeMap<&AppKey, usize> = BTreeMap::new();
    for c in &observed.connections {
        let own = names.entry(&c.app).or_default();
        let Some(candidates) = by_address.get(&c.peer) else {
            *unnamed.entry(&c.app).or_default() += 1;
            continue;
        };
        // The query closest to the start of the connection.
        let asked = |name: &str| {
            queries.names[name]
                .asked
                .range(..=c.first + 1)
                .next_back()
                .copied()
        };
        let best = candidates.iter().copied().max_by_key(|name| asked(name));
        for name in candidates {
            let chosen = best == Some(*name);
            // Browsers reuse a connection for every name on the same server.
            if !chosen && users[&c.peer].len() > 1 {
                continue;
            }
            let prompt = asked(name).is_some_and(|at| c.first - at <= PROMPT_SECS);
            let probable = candidates.len() > 1 && !(chosen && prompt);
            own.entry(name)
                .and_modify(|p| *p &= probable)
                .or_insert(probable);
        }
    }

    let certain: BTreeSet<&str> = names
        .values()
        .flatten()
        .filter(|(_, probable)| !**probable)
        .map(|(name, _)| *name)
        .collect();
    let domain = |name: &str, probable: bool| {
        let entry = &queries.names[name];
        Domain {
            name: name.into(),
            lookups: entry.asked.len(),
            last: entry.asked.last().copied().unwrap_or_default(),
            blocked: !entry.blocked.is_empty(),
            unresolved: entry.addresses.is_empty() && entry.blocked.is_empty(),
            probable,
            review: false,
        }
    };
    let mut matched = BTreeSet::new();
    let mut apps = Vec::new();
    for (key, own) in &names {
        let domains: Vec<_> = own
            .iter()
            .filter(|(name, probable)| !**probable || !certain.contains(*name))
            .map(|(name, probable)| {
                matched.insert(*name);
                domain(name, *probable)
            })
            .collect();
        let of_app = || observed.connections.iter().filter(|c| c.app == **key);
        apps.push(AppActivity {
            key: (*key).clone(),
            name: key.id.clone(),
            icon: None,
            route: of_app().map(|c| c.route).max().unwrap_or(Route::NoVpn),
            domains,
            unnamed: unnamed.get(key).copied().unwrap_or_default(),
            last: of_app().map(|c| c.last).max().unwrap_or_default(),
            outside: of_app()
                .filter(|c| c.route == Route::Outside)
                .map(|c| c.last)
                .max(),
        });
    }
    Report {
        apps,
        unmatched: queries
            .names
            .keys()
            .filter(|name| !matched.contains(name.as_str()))
            .map(|name| domain(name, false))
            .collect(),
        watching: false,
        since: observed.since,
        names_hidden: queries.hidden,
        has_queries: !queries.names.is_empty(),
    }
}

#[cfg(test)]
mod tests {
    use super::super::queries::line;
    use super::super::{AppKind, Connection};
    use super::*;

    fn at(time: &str) -> i64 {
        let text = line(time, "t.test", "A", "", "RESOLVED");
        let q = Queries::parse(&text);
        *q.names["t.test"].asked.first().unwrap()
    }

    fn conn(app: &str, peer: &str, time: &str, route: Route) -> Connection {
        Connection {
            app: AppKey {
                kind: AppKind::Program,
                id: app.into(),
            },
            peer: peer.parse().unwrap(),
            route,
            first: at(time),
            last: at(time),
        }
    }

    fn report(connections: Vec<Connection>, log: &[String]) -> Report {
        let observed = Observed {
            since: 1,
            updated: 1,
            connections,
        };
        let mut report = build(&observed, &Queries::parse(&log.concat()));
        report.sort();
        report
    }

    fn names(domains: &[Domain]) -> Vec<(&str, bool)> {
        domains
            .iter()
            .map(|d| (d.name.as_str(), d.probable))
            .collect()
    }

    #[test]
    fn names_go_to_the_application_that_connected() {
        let log = [
            line("20:00:00", "seed.test", "A", "A (192.0.2.1)", "RESOLVED"),
            line("20:00:00", "ads.test", "A", "A (0.0.0.0)", "BLOCKED"),
            line("20:00:00", "gone.test", "A", "", "RESOLVED"),
        ];
        let r = report(
            vec![
                conn("node", "192.0.2.1", "20:00:01", Route::Vpn),
                conn("node", "198.51.100.9", "20:00:01", Route::Vpn),
            ],
            &log,
        );
        assert_eq!(r.apps.len(), 1);
        assert_eq!(names(&r.apps[0].domains), [("seed.test", false)]);
        assert_eq!(r.apps[0].unnamed, 1);
        assert_eq!(
            names(&r.unmatched),
            [("ads.test", false), ("gone.test", false)]
        );
        assert!(r.unmatched[0].blocked && !r.unmatched[0].unresolved);
        assert!(r.unmatched[1].unresolved);
    }

    #[test]
    fn a_shared_address_goes_to_the_query_just_before_the_connection() {
        let log = [
            line("20:00:00", "one.test", "A", "A (192.0.2.1)", "RESOLVED"),
            line("20:10:00", "two.test", "A", "A (192.0.2.1)", "RESOLVED"),
        ];
        let r = report(
            vec![
                conn("a", "192.0.2.1", "20:00:01", Route::Vpn),
                conn("b", "192.0.2.1", "20:10:01", Route::Vpn),
            ],
            &log,
        );
        assert_eq!(names(&r.apps[0].domains), [("one.test", false)]);
        assert_eq!(names(&r.apps[1].domains), [("two.test", false)]);
        assert!(r.unmatched.is_empty());
    }

    #[test]
    fn names_on_a_reused_connection_are_only_probable() {
        let log = [
            line("20:00:00", "mail.test", "A", "A (192.0.2.1)", "RESOLVED"),
            line("20:05:00", "chat.test", "A", "A (192.0.2.1)", "RESOLVED"),
        ];
        let r = report(vec![conn("web", "192.0.2.1", "20:00:01", Route::Vpn)], &log);
        assert_eq!(
            names(&r.apps[0].domains),
            [("mail.test", false), ("chat.test", true)]
        );
    }

    #[test]
    fn a_probable_name_gives_way_to_a_certain_one() {
        let log = [
            line(
                "20:00:00",
                "fill.test",
                "A",
                "A (192.0.2.1), A (192.0.2.2)",
                "RESOLVED",
            ),
            line("20:20:00", "code.test", "A", "A (192.0.2.2)", "RESOLVED"),
        ];
        let r = report(
            vec![
                conn("agent", "192.0.2.2", "20:20:01", Route::Vpn),
                conn("web", "192.0.2.1", "20:00:01", Route::Vpn),
            ],
            &log,
        );
        assert_eq!(names(&r.apps[0].domains), [("code.test", false)]);
        assert_eq!(names(&r.apps[1].domains), [("fill.test", false)]);
    }

    #[test]
    fn one_connection_outside_the_vpn_marks_the_application() {
        let r = report(
            vec![
                conn("mixed", "192.0.2.1", "20:00:01", Route::Vpn),
                conn("mixed", "192.0.2.2", "20:00:01", Route::Outside),
                conn("bypassed", "192.0.2.3", "20:00:01", Route::Excluded),
            ],
            &[],
        );
        let review: Vec<_> = r
            .apps
            .iter()
            .map(|a| (a.name.as_str(), a.needs_review()))
            .collect();
        assert_eq!(review, [("mixed", true), ("bypassed", false)]);
        assert_eq!(r.apps[0].outside, Some(at("20:00:01")));
        assert_eq!(r.apps[1].outside, None);
        assert!(!r.has_queries);
    }
}
