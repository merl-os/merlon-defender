use super::*;
use crate::firewall::Orders;
use crate::firewall::protocol::{CHANGE_RULE, DELETE_RULE, Notification};
use aegis_core::env::ChrootFsEnv;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::mpsc::channel;

/// What reaches the daemon, in order.
type Log = Arc<Mutex<Vec<String>>>;

struct Asked(Log, &'static str);

impl Ask for Asked {
    fn answer(&self, rule: &Rule) {
        let text = format!("{}: {} {}", self.1, rule.action, rule.duration);
        self.0.lock().unwrap().push(text);
    }

    fn pass(&self) {
        self.0.lock().unwrap().push(format!("{}: pass", self.1));
    }
}

struct Channel(Log);

impl Orders for Channel {
    fn order(&self, order: &Notification) -> bool {
        let what = match order.action {
            DELETE_RULE => "remove",
            CHANGE_RULE => "add",
            _ => "?",
        };
        for rule in &order.rules {
            self.0.lock().unwrap().push(format!("{what} {}", rule.name));
        }
        true
    }
}

struct Fixture {
    desk: Desk,
    received: Receiver<Event>,
    log: Log,
    root: tempfile::TempDir,
}

impl Fixture {
    /// With a program that takes the place of the window.
    fn new(window: &'static str) -> Self {
        let root = tempfile::tempdir().unwrap();
        let env = ChrootFsEnv::new(PathBuf::from(root.path()), true, None);
        let log = Log::default();
        let daemon = Arc::new(Daemon::default());
        daemon.state().channel = Some(Box::new(Channel(Arc::clone(&log))));
        let (events, received) = channel();
        let open = Box::new(move || {
            let mut shell = Command::new("sh");
            shell.args(["-c", window]);
            vec![Command::new("/nonexistent"), shell]
        });
        Self {
            desk: Desk::new(daemon, Box::new(env), open, events),
            received,
            log,
            root,
        }
    }

    fn ask(&mut self, name: &'static str, path: &str, host: &str) {
        let connection = Connection {
            path: path.into(),
            host: host.into(),
            process: 42,
            ..Connection::default()
        };
        let call = Asked(Arc::clone(&self.log), name);
        self.desk.handle(Event::Ask(connection, Box::new(call)));
    }

    /// As if the time had passed for all that is waiting.
    fn nobody_answers(&mut self) {
        for pending in &mut self.desk.pending {
            pending.until = Instant::now();
        }
    }

    /// The window says something, or ends.
    fn next(&mut self) {
        let event = self.received.recv_timeout(Time::from_secs(10)).unwrap();
        self.desk.handle(event);
    }

    fn answer(&mut self, id: u64, text: &str) {
        let reply = serde_json::from_str(&format!("{{\"id\": {id}, {text}}}")).unwrap();
        self.desk.answered(reply);
    }

    fn log(&self) -> Vec<String> {
        std::mem::take(&mut *self.log.lock().unwrap())
    }
}

const WAITS: &str = "cat >/dev/null";
const ALLOW: &str = r#""answer": "allow", "scope": "program", "duration": "always""#;
const ONCE: &str = r#""answer": "allow", "scope": "program", "duration": "once""#;
const BLOCK_HERE: &str = r#""answer": "block", "scope": "address", "duration": "hour""#;

#[test]
fn the_window_shows_the_question_and_its_answer_arrives() {
    let mut fixture = Fixture::new(
        r#"read -r line
        case $line in
        *'"host":"example.org"'*'"path":"/usr/bin/a"'*)
            echo '{"id": 1, "answer": "allow", "scope": "program", "duration": "always"}' ;;
        esac
        cat >/dev/null"#,
    );
    fixture.ask("one", "/usr/bin/a", "example.org");
    // The daemon does not wait for anybody: it can ask about the others.
    assert_eq!(fixture.log(), ["one: deny 18s"]);
    fixture.next();
    let done = [
        "add allow-always-simple-usr-bin-a",
        "remove deny-18s-list-usr-bin-a-example-org",
    ];
    assert_eq!(fixture.log(), done);
    assert!(fixture.desk.pending.is_empty());
}

#[test]
fn if_nobody_answers_the_default_action_is_applied_until_somebody_does() {
    let mut fixture = Fixture::new(WAITS);
    fixture.ask("one", "/usr/bin/a", "example.org");
    fixture.ask("again", "/usr/bin/a", "example.org");
    assert_eq!(fixture.log(), ["one: deny 18s", "again: deny once"]);
    fixture.nobody_answers();
    fixture.ask("again", "/usr/bin/a", "example.org");
    assert_eq!(fixture.log(), ["again: pass"]);
    assert_eq!(fixture.desk.pending.len(), 1);
    // For the next attempt, once has to last a little.
    fixture.answer(1, ONCE);
    assert_eq!(fixture.log()[0], "add allow-1m-simple-usr-bin-a");
}

#[test]
fn an_answer_can_solve_other_questions() {
    let mut fixture = Fixture::new(WAITS);
    fixture.ask("one", "/usr/bin/a", "example.org");
    fixture.ask("two", "/usr/bin/a", "example.com");
    fixture.ask("other", "/usr/bin/b", "example.org");
    fixture.log();

    fixture.answer(1, BLOCK_HERE); // only there
    let done = [
        "add deny-1h-list-usr-bin-a-example-org",
        "remove deny-18s-list-usr-bin-a-example-org",
    ];
    assert_eq!(fixture.log(), done);
    fixture.ask("three", "/usr/bin/a", "example.net");
    fixture.log();
    fixture.answer(2, ALLOW); // for all of the program
    let done = [
        "add allow-always-simple-usr-bin-a",
        "remove deny-18s-list-usr-bin-a-example-com",
        "remove deny-18s-list-usr-bin-a-example-net",
    ];
    assert_eq!(fixture.log(), done);
    assert_eq!(fixture.desk.pending.len(), 1);

    fixture.answer(2, ALLOW); // twice, or one that is not there
    assert!(fixture.log().is_empty());
    fixture.answer(3, r#""answer": "later""#);
    assert_eq!(fixture.log()[0], "add deny-5m-simple-usr-bin-b");
}

#[test]
fn it_does_not_pile_up_more_than_what_can_be_read() {
    let mut fixture = Fixture::new(WAITS);
    for i in 0..MOST {
        fixture.ask("one", "/usr/bin/a", &format!("{i}.example.org"));
    }
    fixture.log();
    fixture.ask("too many", "/usr/bin/a", "example.org");
    assert_eq!(fixture.log(), ["too many: deny once"]); // there may be room when it tries again
    fixture.nobody_answers();
    fixture.ask("too many", "/usr/bin/a", "example.org");
    assert_eq!(fixture.log(), ["too many: pass"]);
    assert_eq!(fixture.desk.pending.len(), MOST);
    fixture.desk.handle(Event::Gone);
    assert!(fixture.desk.pending.is_empty());
}

#[test]
fn the_services_of_the_system_are_not_asked_about() {
    let mut fixture = Fixture::new(WAITS);
    let process = fixture.root.path().join("proc/42");
    std::fs::create_dir_all(&process).unwrap();
    let mut ask = |cgroup: &str, path: &str| {
        std::fs::write(process.join("cgroup"), format!("0::{cgroup}\n")).unwrap();
        fixture.ask("one", path, "example.org");
        fixture.log().remove(0)
    };
    let service = "/system.slice/chronyd.service";
    assert_eq!(ask(service, "/usr/bin/chronyd"), "one: allow always");
    // Root also uses curl by hand.
    assert_eq!(ask(service, "/usr/bin/curl"), "one: allow once");
    let own = "/user.slice/user-1000.slice/user@1000.service/system.slice/a.service";
    assert_eq!(ask(own, "/usr/bin/chronyd"), "one: deny 18s");
    assert_eq!(fixture.desk.pending.len(), 1);
    let rules = &fixture.desk.daemon.state().rules;
    assert_eq!(rules.len(), 1); // for the page
    assert!(rules[0].service);
}

#[test]
fn without_a_window_nobody_waits() {
    let mut fixture = Fixture::new("exit 1");
    fixture.ask("one", "/usr/bin/a", "example.org");
    fixture.log();
    fixture.next();
    assert_eq!(
        fixture.log(),
        ["remove deny-18s-list-usr-bin-a-example-org"]
    );
    fixture.ask("two", "/usr/bin/a", "example.org");
    assert_eq!(fixture.log(), ["two: pass"]);
    assert!(fixture.desk.window.is_none());
}

#[test]
fn the_window_closes_when_there_is_nothing_else_to_ask() {
    let mut fixture = Fixture::new(WAITS);
    fixture.ask("one", "/usr/bin/a", "example.org");
    fixture.answer(1, ALLOW);
    fixture.desk.check(Instant::now());
    assert!(fixture.desk.window.is_some());
    assert!(fixture.desk.next_deadline().is_some());
    fixture
        .desk
        .check(Instant::now() + KEEP_WINDOW + Time::from_secs(1));
    assert!(fixture.desk.window.is_none());
    assert!(fixture.desk.next_deadline().is_none());
    fixture.next(); // its end is not a failure
    assert!(fixture.desk.unable_until.is_none());
}
