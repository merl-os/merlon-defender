use aegis_core::edr::{
    TETRAGON_EVENTS_LOG,
    browser::{Mode, POLICY, Shield},
    collect_edr_alerts_with_env, parse_tetragon_events,
};
use aegis_core::env::{ChrootFsEnv, SystemEnv};
use serde_json::{Value, json};
use std::{fs, os::unix::fs::symlink, path::Path};

const CHROME: &str = "/app/chromium/chrome";
const COOKIE: &str =
    "/home/tester/.var/app/org.chromium.Chromium/config/chromium/Default/Cookies-journal";

fn event(pid: u32, binary: &str, file: &str) -> Value {
    json!({"process_kprobe":{
        "policy_name":"aegis-vault-edr","function_name":"security_file_open",
        "action":"KPROBE_ACTION_POST","process":{"pid":pid,"uid":1000,"binary":binary},
        "args":[{"file_arg":{"path":file}}]
    }})
}

fn setup(label: &str) -> ChrootFsEnv {
    let root = std::env::temp_dir().join(format!("browser-alerts-{label}-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let env = ChrootFsEnv::new(root, true, Some("tester"));
    let cfg = Shield {
        mode: Mode::Strict,
        readers: [
            (
                "chromium".into(),
                vec![CHROME.into(), "/usr/bin/backup".into()],
            ),
            (
                "firefox".into(),
                vec!["/app/lib/firefox/firefox-bin".into()],
            ),
        ]
        .into(),
    };
    env.write_file(
        Path::new(POLICY),
        &cfg.render(&env.home_dir()).unwrap(),
        0o644,
    )
    .unwrap();
    env
}

#[test]
fn filter_exact_browser_posts_before_the_limit_but_keep_the_raw_log() {
    let env = setup("posts");
    let mut rows = vec![
        event(1, "/tmp/chrome", COOKIE),
        event(
            2,
            CHROME,
            "/home/tester/.var/app/org.mozilla.firefox/p/cookies.sqlite",
        ),
        event(3, CHROME, COOKIE),
        event(4, CHROME, COOKIE),
        event(5, CHROME, COOKIE),
        event(6, CHROME, COOKIE),
        event(7, CHROME, COOKIE),
        event(
            8,
            CHROME,
            "/home/tester/.var/app/org.chromium.Chromium.evil/Cookies",
        ),
        event(9, CHROME, "/home/other/.config/chromium/Default/Cookies"),
        event(10, "/usr/bin/backup", COOKIE),
        event(11, CHROME, "/home/tester/.ssh/id_ed25519"),
        event(12, CHROME, "/home/tester/.config/chromium/../other/Cookies"),
        event(13, CHROME, COOKIE),
        event(
            14,
            "/app/lib/firefox/firefox-bin",
            "/home/tester/.var/app/org.mozilla.firefox/p/cookies.sqlite",
        ),
    ];
    rows[2]["process_kprobe"]["action"] = json!("KPROBE_ACTION_SIGKILL");
    rows[3]["process_kprobe"]["process"]["uid"] = json!(0);
    rows[4]["process_kprobe"]["process"]["uid"] = Value::Null;
    rows[5]["process_kprobe"]["process"]["process_credentials"] = json!({"euid":0});
    rows[6]["process_kprobe"]["policy_name"] = json!("another-policy");
    let log = rows
        .iter()
        .map(Value::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    env.write_file(Path::new(TETRAGON_EVENTS_LOG), &log, 0o600)
        .unwrap();
    assert_eq!(parse_tetragon_events(&log, 100).len(), 14);
    let alerts = collect_edr_alerts_with_env(100, &env);
    assert_eq!(
        alerts.iter().map(|a| a.pid.unwrap()).collect::<Vec<_>>(),
        (1..=12).rev().collect::<Vec<_>>()
    );
    assert!(alerts.iter().any(|a| a.tetragon_killed()));
    assert_eq!(collect_edr_alerts_with_env(1, &env)[0].pid, Some(12));
    env.write_file(Path::new(POLICY), "invalid", 0o600).unwrap();
    assert_eq!(collect_edr_alerts_with_env(100, &env).len(), 14);
    fs::remove_dir_all(env.root()).unwrap();
}

#[test]
fn native_descriptor_requires_verified_process_owner() {
    let env = setup("fd");
    let proc_dir = env.root().join("proc/599991");
    fs::create_dir_all(proc_dir.join("fd")).unwrap();
    symlink(CHROME, proc_dir.join("exe")).unwrap();
    symlink(
        "/home/tester/.config/chromium/Default/Cookies",
        proc_dir.join("fd/4"),
    )
    .unwrap();
    fs::write(proc_dir.join("comm"), "chrome").unwrap();
    for (uids, alert) in [
        ("", true),
        ("1000 1000", false),
        ("1000 0", true),
        ("0 0", true),
        ("1001 1001", true),
    ] {
        fs::write(proc_dir.join("status"), format!("Uid: {uids}\n")).unwrap();
        assert_eq!(
            collect_edr_alerts_with_env(10, &env)
                .iter()
                .any(|a| a.rule_id == "AEGIS-EDR-006"),
            alert
        );
    }
    fs::remove_dir_all(env.root()).unwrap();
}

/// Without the shield, which is what most people have.
#[test]
fn an_installed_browser_reads_its_own_profile() {
    let root = std::env::temp_dir().join(format!("browser-native-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let env = ChrootFsEnv::new(root, true, Some("tester"));
    let firefox = "/usr/lib64/firefox/firefox";
    let own = "/home/tester/.mozilla/firefox/p/cookies.sqlite";
    let other = "/home/tester/.config/chromium/Default/Cookies";
    for path in [firefox, "/tmp/firefox"] {
        env.write_file(Path::new(path), "program", 0o755).unwrap();
    }
    let alerts = |exe: &str, file: &str| {
        let proc_dir = env.root().join("proc/599992");
        let _ = fs::remove_dir_all(&proc_dir);
        fs::create_dir_all(proc_dir.join("fd")).unwrap();
        symlink(exe, proc_dir.join("exe")).unwrap();
        symlink(file, proc_dir.join("fd/4")).unwrap();
        fs::write(proc_dir.join("comm"), "firefox").unwrap();
        fs::write(proc_dir.join("status"), "Uid: 1000 1000\n").unwrap();
        let log = event(7, exe, file).to_string();
        env.write_file(Path::new(TETRAGON_EVENTS_LOG), &log, 0o600)
            .unwrap();
        collect_edr_alerts_with_env(10, &env).len()
    };
    // What is open now, and what the sensor has seen.
    assert_eq!(alerts(firefox, own), 0);
    assert_eq!(alerts(firefox, other), 2);
    assert_eq!(alerts("/tmp/firefox", own), 2);
    fs::remove_file(env.resolve_path(Path::new(firefox))).unwrap();
    assert_eq!(alerts(firefox, own), 2);
    fs::remove_dir_all(env.root()).unwrap();
}

#[test]
fn live_view_does_not_replay_previous_boot_when_browser_noise_disappears() {
    let env = setup("boot");
    env.write_file(Path::new("/proc/stat"), "btime 1704067200\n", 0o600)
        .unwrap();
    let mut before = event(21, "/usr/bin/test", COOKIE);
    before["time"] = json!("2023-12-31T23:59:59.999Z");
    let mut after = event(22, "/usr/bin/test", COOKIE);
    after["time"] = json!("2024-01-01T01:00:00+01:00");
    let undated = event(23, "/usr/bin/test", COOKIE);
    let own = event(24, CHROME, COOKIE);
    let log = format!("{before}\n{after}\n{undated}\n{own}");
    env.write_file(Path::new(TETRAGON_EVENTS_LOG), &log, 0o600)
        .unwrap();
    let alerts = collect_edr_alerts_with_env(20, &env);
    assert_eq!(
        alerts.iter().map(|a| a.pid).collect::<Vec<_>>(),
        [Some(23), Some(22)]
    );
    assert_eq!(parse_tetragon_events(&log, 20).len(), 4);
    fs::remove_dir_all(env.root()).unwrap();
}

/// As the sensor writes it when it has forgotten the process.
fn nameless(pid: u32, start: &str, file: &str) -> Value {
    json!({"process_kprobe":{
        "policy_name":"aegis-vault-edr","function_name":"security_file_open",
        "action":"KPROBE_ACTION_POST","process":{"pid":pid,"start_time":start},
        "args":[{"file_arg":{"path":file}}]
    }})
}

fn named(pid: u32, start: &str, binary: &str, file: &str) -> Value {
    let mut event = event(pid, binary, file);
    event["process_kprobe"]["process"]["start_time"] = json!(start);
    event
}

fn write_log(env: &ChrootFsEnv, rows: &[Value]) {
    let log: Vec<_> = rows.iter().map(Value::to_string).collect();
    env.write_file(Path::new(TETRAGON_EVENTS_LOG), &log.join("\n"), 0o600)
        .unwrap();
}

const START: &str = "2026-12-27T10:00:00.100000000Z";
/// The same one, as it is worked out again later.
const START_AGAIN: &str = "2026-12-27T10:00:00.350000000Z";

#[test]
fn a_browser_that_the_sensor_forgot_is_still_the_same_browser() {
    let env = setup("forgotten");
    let pids = |limit| -> Vec<u32> {
        let alerts = collect_edr_alerts_with_env(limit, &env);
        alerts.iter().map(|a| a.pid.unwrap()).collect()
    };

    // Nobody has said who it is.
    write_log(&env, &[nameless(40, START_AGAIN, COOKIE)]);
    assert_eq!(pids(20), [40]);

    // The event that tells it is before more nameless ones than the limit.
    let mut rows = vec![named(40, START, CHROME, COOKIE)];
    rows.extend((0..30).map(|_| nameless(40, START_AGAIN, COOKIE)));
    write_log(&env, &rows);
    assert!(pids(20).is_empty());

    // It is remembered when that event is no longer in the log.
    let mut killed = nameless(40, START_AGAIN, COOKIE);
    killed["process_kprobe"]["action"] = json!("KPROBE_ACTION_SIGKILL");
    let mut other_user = nameless(40, START_AGAIN, COOKIE);
    other_user["process_kprobe"]["process"]["uid"] = json!(0);
    let mut other_program = nameless(40, START_AGAIN, COOKIE);
    other_program["process_kprobe"]["process"]["binary"] = json!("/tmp/chrome");
    let without_start = event(40, "", COOKIE);
    let still_alerts = [
        nameless(41, START_AGAIN, COOKIE),
        nameless(40, "2026-12-27T10:00:05Z", COOKIE),
        nameless(40, START_AGAIN, "/home/tester/.ssh/id_ed25519"),
        nameless(
            40,
            START_AGAIN,
            "/home/tester/.var/app/org.mozilla.firefox/p/cookies.sqlite",
        ),
        killed,
        other_user,
        other_program,
        without_start,
    ];
    let mut rows = still_alerts.to_vec();
    rows.push(nameless(40, START_AGAIN, COOKIE));
    write_log(&env, &rows);
    assert_eq!(pids(20), [40, 40, 40, 40, 40, 40, 40, 41]);
    fs::remove_dir_all(env.root()).unwrap();
}

#[test]
fn only_a_browser_with_its_own_profile_is_remembered() {
    let env = setup("strangers");
    write_log(
        &env,
        &[
            named(50, START, "/usr/bin/backup", COOKIE),
            named(51, START, "/tmp/chrome", COOKIE),
        ],
    );
    assert_eq!(collect_edr_alerts_with_env(20, &env).len(), 2);
    write_log(
        &env,
        &[nameless(50, START, COOKIE), nameless(51, START, COOKIE)],
    );
    assert_eq!(collect_edr_alerts_with_env(20, &env).len(), 2);
    fs::remove_dir_all(env.root()).unwrap();
}
