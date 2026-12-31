use aegis_core::{
    boot_trust::Inventory,
    distro::{OsRelease, classify_distro},
    edr::*,
    env::RealEnv,
    model::DistroKind,
};
use std::path::Path;

#[test]
fn classic_and_dakota() {
    let classic = OsRelease::parse("ID=bluefin\nNAME=Bluefin");
    assert_eq!(
        classify_distro(&classic, true, true, true),
        DistroKind::BluefinClassic
    );
    let dakota = OsRelease::parse("ID=bluefin\nVARIANT_ID=dakota");
    assert_eq!(
        classify_distro(&dakota, true, true, true),
        DistroKind::Bluefin
    );
}
#[test]
fn browser_opens() {
    let events = r#"{"process_kprobe":{"function_name":"security_file_open","process":{"pid":99,"binary":"/usr/bin/test","uid":0},"parent":{"binary":"/usr/bin/parent"},"args":[{"file_arg":{"path":"/home/a/.var/app/org.mozilla.firefox/p/cookies.sqlite"}}]}}"#;
    let alerts = parse_tetragon_events(events, 10);
    assert_eq!(alerts.len(), 1);
    assert!(alerts[0].summary.contains("UID 0"));
    assert!(alerts[0].detail.contains("parent=/usr/bin/parent"));
    assert!(
        alerts[0]
            .detail
            .contains("profile_flatpak=org.mozilla.firefox")
    );
    assert!(
        evaluate_fd_access(
            &Process {
                pid: 99,
                comm: "test",
                exe: "/usr/bin/test",
                flatpak: None,
                program: Some("test"),
            },
            "/home/a/.config/chromium/Default/Sessions/Session_12",
            "/home/a",
        )
        .is_some()
    );
}
#[test]
fn explicit_browser_enforcement() {
    let home = Path::new("/home/a");
    let passive = browser_policy(&RealEnv, home, false, None).unwrap();
    assert!(passive.contains("/Login Data"));
    assert!(!passive.contains("action: Sigkill"));
    let policy = browser_policy(&RealEnv, home, false, Some("/usr/bin/test")).unwrap();
    assert_eq!(policy.matches("action: Sigkill").count(), 1);
    assert!(browser_policy(&RealEnv, home, false, Some("/bin/a\nb")).is_err());
    assert!(render_auditd_rules(home, 1000).contains("-F perm=r -F euid=0 -k aegis-edr-browser"));
}
#[test]
fn inventory_diff_private_and_exclusive() {
    use std::os::unix::fs::PermissionsExt;
    let path = std::env::temp_dir().join(format!("aegis-reference-{}.json", std::process::id()));
    let mut old = Inventory::default();
    old.fields.insert("db".into(), "old".into());
    old.modules.insert("gone".into(), "old".into());
    old.save(&path).unwrap();
    assert!(old.save(&path).is_err());
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o077,
        0
    );
    let mut new = Inventory::load(&path).unwrap();
    std::fs::remove_file(path).unwrap();
    assert!(new.changes(&old).is_empty());
    new.modules.clear();
    new.modules.insert("new".into(), "signer".into());
    new.fields.insert("db".into(), "changed".into());
    assert_eq!(new.changes(&old).len(), 3);
}
