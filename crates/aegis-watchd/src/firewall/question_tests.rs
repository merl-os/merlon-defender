use super::*;
use aegis_core::env::ChrootFsEnv;
use serde_json::{from_value, json};

fn connection(path: &str, host: &str) -> Connection {
    Connection {
        protocol: "tcp6".into(),
        address: "192.0.2.7".into(),
        host: host.into(),
        port: 443,
        user: 1000,
        process: 42,
        path: path.into(),
        arguments: vec![path.into(), "--new\nwindow".into()],
        ..Connection::default()
    }
}

fn subject(path: &str, host: &str) -> Subject {
    Subject::new(&connection(path, host))
}

fn answer(json: serde_json::Value) -> Answer {
    from_value(json).unwrap()
}

/// As the daemon receives it: its name and its conditions.
fn conditions(rule: &Rule) -> (String, Vec<(String, String, String)>) {
    let operator = rule.operator.clone().unwrap();
    let list = if operator.list.is_empty() {
        vec![operator]
    } else {
        assert_eq!((&*operator.kind, &*operator.operand), ("list", "list"));
        operator.list
    };
    let list = list.into_iter().map(|c| (c.kind, c.operand, c.data));
    (rule.name.clone(), list.collect())
}

fn simple(operand: &str, data: &str) -> (String, String, String) {
    ("simple".into(), operand.into(), data.into())
}

#[test]
fn each_answer_is_the_rule_that_it_says() {
    let curl = subject("/usr/bin/curl", "Example.org");
    let always = answer(json!({"answer": "allow", "scope": "program", "duration": "always"}));
    let new = rule(&curl, always, "deny", 7, &[]);
    assert_eq!((&*new.action, &*new.duration), ("allow", "always"));
    assert!(new.enabled && !new.precedence && new.created == 7);
    assert_eq!(
        conditions(&new),
        (
            "allow-always-simple-usr-bin-curl".into(),
            vec![simple("process.path", "/usr/bin/curl")]
        )
    );

    let here = answer(json!({"answer": "block", "scope": "address", "duration": "until-restart"}));
    let new = rule(&curl, here, "allow", 7, &[]);
    assert_eq!((&*new.action, &*new.duration), ("deny", "until restart"));
    let (name, list) = conditions(&new);
    assert_eq!(name, "deny-until-restart-list-usr-bin-curl-example-org");
    assert_eq!(list[1], simple("dest.host", "Example.org"));

    // Without a name, by its address.
    let new = rule(&subject("/usr/bin/curl", ""), here, "deny", 7, &[]);
    assert_eq!(conditions(&new).1[1], simple("dest.ip", "192.0.2.7"));

    let later = answer(json!({"answer": "later"}));
    let new = rule(&curl, later, "reject", 7, &[]);
    assert_eq!((&*new.action, &*new.duration), ("reject", "5m"));
}

#[test]
fn a_name_is_never_that_of_another_rule_nor_leaves_its_folder() {
    let always = answer(json!({"answer": "allow", "scope": "program", "duration": "always"}));
    let program = subject("/usr/bin/curl", "example.org");
    let mut taken = Vec::new();
    for expected in ["curl", "curl-2", "curl-3"] {
        let new = rule(&program, always, "deny", 0, &taken);
        assert_eq!(new.name, format!("allow-always-simple-usr-bin-{expected}"));
        taken.push(summary(&new));
    }
    for path in ["/home/a/../../etc/pass wd", "/ñ/\n.json", &"/x".repeat(500)] {
        let name = rule(&subject(path, ""), always, "deny", 0, &[]).name;
        assert!(name.len() <= 120, "{name}");
        let file = format!("{name}.json");
        aegis_core::opensnitch_config::validate_rule_filename(&file).unwrap();
    }
}

#[test]
fn a_program_that_cannot_be_recognized_is_only_allowed_there() {
    let always = answer(json!({"answer": "allow", "scope": "program", "duration": "always"}));
    let unknown = subject("", "example.org");
    let (_, list) = conditions(&rule(&unknown, always, "deny", 0, &[]));
    assert_eq!(list, [simple("dest.host", "example.org")]);
    let other = subject("", "example.com");
    assert!(!other.is_within(&unknown, Scope::Program));
    assert!(unknown.is_within(&unknown.clone(), Scope::Address));
}

#[test]
fn what_flatpaks_share_belongs_to_one_of_them() {
    let of = |path: &str, id: &str| {
        let mut connection = connection(path, "example.org");
        connection
            .environment
            .insert("FLATPAK_ID".into(), id.into());
        Subject::new(&connection)
    };
    let always = answer(json!({"answer": "allow", "scope": "program", "duration": "always"}));
    let (_, list) = conditions(&rule(
        &of("/usr/bin/python3.14", "org.a"),
        always,
        "deny",
        0,
        &[],
    ));
    assert_eq!(list[1], simple("process.env.FLATPAK_ID", "org.a"));
    let (_, list) = conditions(&rule(&of("/app/bin/a", "org.a"), always, "deny", 0, &[]));
    assert_eq!(list, [simple("process.path", "/app/bin/a")]);
    let (one, other) = (
        of("/usr/bin/python3.14", "org.a"),
        of("/usr/bin/python3.14", "org.b"),
    );
    assert!(!one.is_within(&other, Scope::Program));
}

#[test]
fn an_appimage_is_the_same_the_next_time() {
    let always = answer(json!({"answer": "allow", "scope": "program", "duration": "always"}));
    let image = subject("/tmp/.mount_My-Appa1B2c3/usr/bin/my.app", "example.org");
    let new = rule(&image, always, "deny", 0, &[]);
    let (_, list) = conditions(&new);
    assert_eq!(
        list,
        [(
            "regexp".into(),
            "process.path".into(),
            r"^/tmp/\.mount_My\-App[0-9A-Za-z]{6}/usr/bin/my\.app$".into()
        )]
    );
}

#[test]
fn the_question_warns_about_what_can_surprise() {
    let root = tempfile::tempdir().unwrap();
    let env = ChrootFsEnv::new(root.path().into(), true, None);
    let ask = |path: &str| Question::new(1, &connection(path, "example.org."), "", &env);

    let curl = ask("/usr/bin/curl");
    assert!(curl.errands && !curl.own);
    assert_eq!(curl.command, "/usr/bin/curl --newwindow"); // one line, as it is shown
    assert_eq!(curl.host, "example.org");
    assert_eq!(curl.protocol, "tcp");
    assert!(ask("/usr/bin/python3.14").errands);
    assert!(!ask("/usr/bin/shotwell").errands);
    let download = ask("/home/user/Downloads/setup");
    assert!(download.own && !download.errands);
    assert_eq!(download.program.name, "setup");
    assert_eq!(ask("/tmp/\u{202e}gpj.exe").path, "/tmp/gpj.exe"); // it would be read backwards
    assert!(!ask("").own);
}

#[test]
fn what_looks_for_devices_says_so() {
    let root = tempfile::tempdir().unwrap();
    let env = ChrootFsEnv::new(root.path().into(), true, None);
    let nearby = |address: &str| {
        let connection = Connection {
            address: address.into(),
            ..connection("/usr/bin/kdeconnectd", "")
        };
        Question::new(1, &connection, "", &env).nearby
    };
    assert!(nearby("224.0.0.251") && nearby("255.255.255.255") && nearby("ff02::fb"));
    assert!(!nearby("192.0.2.7") && !nearby("2001:db8::7") && !nearby(""));
}

#[test]
fn a_service_is_allowed_only_as_its_user() {
    let mut chrony = connection("/usr/bin/chronyd", "example.org");
    chrony.user = 991;
    let new = of_service(&chrony, "/system.slice/chronyd.service", 0).unwrap();
    assert_eq!((&*new.action, &*new.duration), ("allow", "always"));
    let known = summary(&new);
    assert!(known.service && !known.more);
    let (_, list) = conditions(&new);
    let own = [
        simple("process.path", "/usr/bin/chronyd"),
        simple("user.id", "991"),
    ];
    assert_eq!(list, own);
    assert!(of_service(&chrony, "/user.slice/user-1000.slice/a.scope", 0).is_none());
    chrony.user = 61_442; // systemd gives it another one the next time
    let new = of_service(&chrony, "/system.slice/chronyd.service", 0).unwrap();
    assert_eq!(new.duration, "until restart");
    assert!(of_service(&chrony, "", 0).is_none()); // it has already ended
    chrony.path.clear();
    assert!(of_service(&chrony, "/system.slice/chronyd.service", 0).is_none());
}

#[test]
fn a_rule_is_told_as_it_is() {
    let list = Operator {
        kind: "list".into(),
        operand: "list".into(),
        list: vec![
            condition("process.path", "/usr/bin/curl", true),
            condition("dest.network", "192.0.2.0/24", false),
            condition("user.id", "1000", false),
        ],
        ..Operator::default()
    };
    let known = summary(&Rule {
        name: "a".into(),
        operator: Some(list),
        ..Rule::default()
    });
    assert_eq!(known.path.as_deref(), Some("/usr/bin/curl"));
    assert_eq!(known.address.as_deref(), Some("192.0.2.0/24"));
    assert!(known.more);
    let everything = summary(&Rule {
        operator: Some(condition("true", "", false)),
        ..Rule::default()
    });
    assert!(everything.path.is_none() && everything.address.is_none() && !everything.more);
}

#[test]
fn a_rule_can_be_written_again_only_if_it_is_told_whole() {
    let told = |conditions: Vec<Operator>| {
        summary(&Rule {
            operator: Some(Operator {
                kind: "list".into(),
                operand: "list".into(),
                list: conditions,
                ..Operator::default()
            }),
            ..Rule::default()
        })
    };
    let of = |kind: &str, operand: &str, data: &str| Operator {
        kind: kind.into(),
        ..condition(operand, data, false)
    };
    let known = told(vec![
        of("simple", "process.path", "/usr/bin/curl"),
        of("regexp", "dest.host", r"^(.*\.)?example\.org$"),
        of("simple", "dest.port", "443"),
        of("regexp", "protocol", "^tcp6?$"),
    ]);
    assert!(known.whole && !known.more);
    assert_eq!(known.address.as_deref(), Some("*.example.org"));
    assert_eq!(known.port.as_deref(), Some("443"));
    assert_eq!(known.protocol, Some(opensnitch_config::Protocol::Tcp));

    let mounted = told(vec![of("regexp", "process.path", "^/tmp/x$")]);
    assert_eq!(mounted.path.as_deref(), Some("^/tmp/x$"));
    assert!(!mounted.whole && !mounted.more);
    for other in [
        of("simple", "user.id", "1000"),
        of("simple", "protocol", "tcp"),
        of("lists", "lists.domains", "/etc/lists"),
        of("simple", "dest.host", "a.example"),
    ] {
        let first = of("simple", "dest.host", "example.org");
        let known = told(vec![first, other]);
        assert!(known.more && !known.whole);
    }
}
