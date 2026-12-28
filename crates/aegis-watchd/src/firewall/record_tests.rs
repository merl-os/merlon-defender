use super::*;
use crate::firewall::question::{Answer, Duration as Length, Scope, rule};
use aegis_core::env::ChrootFsEnv;
use std::path::Path;

fn connection(host: &str, address: &str) -> Connection {
    Connection {
        protocol: "tcp6".into(),
        address: address.into(),
        host: host.into(),
        port: 443,
        user: 1000,
        process: 42,
        path: "/usr/bin/mail".into(),
        ..Connection::default()
    }
}

fn happened(connection: Connection, answer: Answer, seconds: i64) -> Happened {
    let rule = rule(&Subject::new(&connection), answer, "deny", 0, &[]);
    Happened {
        connection: Some(connection),
        rule: Some(rule),
        time: seconds * 1_000_000_000 + 5,
    }
}

#[test]
fn what_was_done_with_each_connection_is_written_down() {
    let root = tempfile::tempdir().unwrap();
    let env = ChrootFsEnv::new(root.path().into(), true, None);
    let write = |path: &str, text: &str| env.write_file(Path::new(path), text, 0o644).unwrap();
    write(
        "/proc/42/cgroup",
        "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-mail@1.service\n",
    );
    write(
        "/usr/share/applications/mail.desktop",
        "[Desktop Entry]\nName=Mail\nIcon=mail\nExec=/usr/bin/mail %u\n",
    );
    let allow = Answer::Allow {
        scope: Scope::Program,
        duration: Length::Always,
    };
    let block = Answer::Block {
        scope: Scope::Address,
        duration: Length::Hour,
    };
    let mut record = Record::default();
    record.add(
        &[
            happened(connection("example.net", "2001:db8::9"), Answer::Wait, 9),
            happened(connection("example.org", "2001:db8::7"), Answer::Wait, 10),
            happened(connection("example.org", "2001:db8::8"), allow, 11),
            happened(connection("example.org", "2001:db8::7"), allow, 12),
            happened(connection("", "127.0.0.53"), allow, 13),
            happened(connection("", "192.0.2.7"), block, 14),
            Happened::default(),
        ],
        &env,
    );
    let told: Vec<_> = record
        .log
        .connections
        .iter()
        .map(|c| (c.outcome, &*c.host, &*c.address, c.count, c.last))
        .collect();
    let expected = [
        (Outcome::Blocked, "", "192.0.2.7", 1, 14),
        (Outcome::Allowed, "example.org", "2001:db8::7", 2, 12),
        (Outcome::Held, "example.net", "2001:db8::9", 1, 9), // the other one was answered
    ];
    assert_eq!(told, expected);
    let first = &record.log.connections[0];
    assert_eq!((&*first.program.name, &*first.protocol), ("Mail", "tcp"));
    assert_eq!(first.program.icon.as_deref(), Some("mail"));
    assert!(record.changed);
}

#[test]
fn only_problems_are_told() {
    let mut record = Record::default();
    let alert = |kind, text: &str| Alert {
        kind,
        text: text.into(),
        ..Alert::default()
    };
    record.tell(&alert(INFORMATION, "All is well"), 1);
    record.tell(&alert(1, ""), 2);
    assert!(!record.changed);
    record.tell(&alert(0, "eBPF could\nnot be loaded"), 3);
    assert_eq!(record.log.messages.len(), 1);
    assert!(!record.log.messages[0].text.contains('\n'));
}
