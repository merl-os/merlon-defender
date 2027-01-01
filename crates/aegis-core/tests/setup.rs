//! The choices of the first use, applied to an empty system in a folder.
use aegis_core::AegisEngine;
use aegis_core::config::AegisConfig;
use aegis_core::edr::{EventLogStatus, TETRAGON_EVENTS_LOG, inspect_edr_status_with_env};
use aegis_core::env::{ChrootFsEnv, SystemEnv};
use aegis_core::model::Severity;
use aegis_core::opensnitch_config::{inspect_opensnitch_state_with_env, waits_for_setup};
use aegis_core::setup::{self, Choices, Part, PartResult, apply_with_env};
use aegis_core::vpn_config::{VpnSource, WireGuardProfile, inspect_vpn_state_with_env};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

const QUADLET: &str = "/etc/containers/systemd/blocky.container";
const RESOLVED: &str = "/etc/systemd/resolved.conf.d/10-blocky.conf";
const VPN: &str = "/etc/wireguard/warp.conf";
const AUDIT: &str = "/etc/audit/rules.d/99-aegis-edr.rules";
const TETRAGON: &str = "/etc/containers/systemd/aegis-tetragon.container";
const FIREWALL: &str = "/etc/opensnitchd/system-fw.json";
const FIREWALL_CONFIG: &str = "/etc/opensnitchd/default-config.json";
const ENTRY: &str = "/etc/xdg/autostart/io.aegis.Setup.desktop";

fn system() -> (tempfile::TempDir, ChrootFsEnv) {
    let dir = tempfile::tempdir().unwrap();
    let env = ChrootFsEnv::new(dir.path().into(), true, Some("tester"));
    let release = "ID=fedora\nVARIANT_ID=kinoite\nVERSION_ID=45\n";
    env.write_file(Path::new("/etc/os-release"), release, 0o644)
        .unwrap();
    std::fs::create_dir_all(env.resolve_path(&env.home_dir())).unwrap();
    (dir, env)
}

fn file(server: &str) -> WireGuardProfile {
    let key = format!("{}=", "A".repeat(43));
    let text = format!(
        "[Interface]\nPrivateKey = {key}\nAddress = 10.2.0.2/32\nDNS = 10.2.0.1\nPostUp = id\n\
         [Peer]\nPublicKey = {key}\nAllowedIPs = 0.0.0.0/0\nEndpoint = {server}\n"
    );
    WireGuardProfile::parse(&text).unwrap().profile
}

fn apply(env: &ChrootFsEnv, choices: Choices) -> Vec<PartResult> {
    apply_with_env(choices, &AegisConfig::default(), true, env).unwrap()
}

fn done(part: Part) -> PartResult {
    PartResult { part, error: None }
}

#[test]
fn saying_no_to_everything_changes_nothing() {
    let (dir, env) = system();
    assert!(apply(&env, Choices::default()).is_empty());
    let etc: Vec<_> = std::fs::read_dir(dir.path().join("etc")).unwrap().collect();
    assert_eq!(etc.len(), 1, "only os-release: {etc:?}");
    assert!(env.recorded_commands().is_empty());
}

#[test]
fn failed_warp_registration_leaves_only_the_vpn_for_the_first_session() {
    let (_dir, env) = system();
    let requested = Choices {
        dns: Some(setup::encrypted_dns()),
        warp_terms_accepted: true,
        firewall: Some(false),
        audit: true,
        sensor: true,
        ..Default::default()
    };
    assert!(
        !requested
            .left_out()
            .contains(&aegis_core::choices::Protection::Vpn)
    );
    let pending = setup::Retry::from_choices(&requested).unwrap();
    pending.save(&env).unwrap();
    let first = setup::Retry::load(&env).unwrap();
    assert_eq!(first.dns, Some(setup::DnsChoice::Encrypted));
    assert_eq!(first.firewall, Some(false));
    // wgcf is absent in this filesystem. All other operations run in the test root.
    let results = apply(&env, requested);
    assert_eq!(results.len(), 5);
    assert_eq!(results[0], done(Part::Dns));
    assert_eq!(results[1].part, Part::Vpn);
    assert!(results[1].error.as_ref().unwrap().contains("wgcf"));
    assert_eq!(
        results[2..],
        [done(Part::Audit), done(Part::Sensor), done(Part::Firewall)]
    );
    assert!(env.path_exists(Path::new(AUDIT)));
    assert!(env.path_exists(Path::new(RESOLVED)));
    assert!(!env.path_exists(Path::new(VPN)));
    first.remaining(&results).save(&env).unwrap();
    let next = setup::Retry::load(&env).unwrap();
    assert_eq!(
        next,
        setup::Retry {
            warp_terms_accepted: true,
            ..Default::default()
        }
    );
    let state = env.home_dir().join(".config/aegis-setuprc");
    assert!(!env.read_file(&state).unwrap().contains("wgcf"));
    next.remaining(&[done(Part::Vpn)]).save(&env).unwrap();
    assert!(setup::Retry::load(&env).is_none());
    assert!(env.read_file(&state).unwrap().contains("Pending=false"));
}

#[test]
fn multiple_failures_are_kept_in_order_and_a_retry_shrinks() {
    let (_dir, env) = system();
    // An existing file prevents auditd's watched directory from being created.
    env.write_file(&env.home_dir().join(".local"), "", 0o600)
        .unwrap();
    let requested = Choices {
        dns: Some(setup::filtered_dns()),
        warp_terms_accepted: true,
        firewall: Some(true),
        audit: true,
        sensor: true,
        ..Default::default()
    };
    let pending = setup::Retry::from_choices(&requested).unwrap();
    assert_eq!(pending.dns, Some(setup::DnsChoice::Filtered));
    let results = apply(&env, requested);
    assert_eq!(results.len(), 5);
    assert_eq!(results[0], done(Part::Dns));
    assert_eq!(results[1].part, Part::Vpn);
    assert_eq!(results[2].part, Part::Audit);
    assert!(results[1].error.is_some() && results[2].error.is_some());
    assert_eq!(results[3..], [done(Part::Sensor), done(Part::Firewall)]);
    let retry = pending.remaining(&results);
    assert_eq!(
        retry,
        setup::Retry {
            warp_terms_accepted: true,
            audit: true,
            ..Default::default()
        }
    );
    retry.remaining(&[done(Part::Audit)]).save(&env).unwrap();
    assert_eq!(
        setup::Retry::load(&env),
        Some(setup::Retry {
            warp_terms_accepted: true,
            ..Default::default()
        })
    );
}

#[test]
fn only_warp_can_fail_without_asking_for_an_administrator() {
    let (_dir, env) = system();
    let results = apply(
        &env,
        Choices {
            warp_terms_accepted: true,
            ..Default::default()
        },
    );
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].part, Part::Vpn);
    assert!(results[0].error.is_some());
    assert!(env.recorded_commands().is_empty());
}

#[test]
fn a_wireguard_file_is_never_saved_for_retry() {
    let request = Choices {
        vpn: Some((VpnSource::File, file("198.51.100.7:51820"))),
        ..Default::default()
    };
    assert!(setup::Retry::from_choices(&request).is_none());
}

#[test]
fn everything_is_set_up_in_a_single_request() {
    let (_dir, env) = system();
    let results = apply(
        &env,
        Choices {
            dns: Some(setup::filtered_dns()),
            vpn: Some((VpnSource::File, file("198.51.100.7:51820"))),
            warp_terms_accepted: false,
            firewall: Some(true),
            audit: true,
            sensor: true,
        },
    );
    let parts = [
        Part::Dns,
        Part::Vpn,
        Part::Audit,
        Part::Sensor,
        Part::Firewall,
    ];
    assert_eq!(results, parts.map(done));

    let quadlet = env.read_file(Path::new(QUADLET)).unwrap();
    assert!(quadlet.contains("/etc/blocky/config.yml:/app/config.yml:ro,Z"));
    assert!(quadlet.contains("Volume=blocky-lists:/app/cache\n"));
    let blocky = env.read_file(Path::new("/etc/blocky/config.yml")).unwrap();
    assert!(blocky.contains("wildcard/multi.txt"), "{blocky}");
    assert!(blocky.contains("cachePath: /app/cache\n"));

    let vpn = env.read_file(Path::new(VPN)).unwrap();
    assert!(!vpn.contains("DNS"), "it would leave the filter out: {vpn}");
    assert!(!vpn.contains("= id"));
    let mode = env.resolve_path(Path::new(VPN)).metadata().unwrap();
    assert_eq!(mode.permissions().mode() & 0o777, 0o600);
    let script = env
        .read_file(Path::new("/etc/wireguard/warp-bypass.sh"))
        .unwrap();
    assert!(script.contains("BYPASS_USER:-tester"));

    let policy = env
        .read_file(Path::new("/etc/aegis/tetragon/aegis-vault-edr.yaml"))
        .unwrap();
    assert!(!policy.contains("action: Sigkill"), "it only detects");
    assert!(env.path_exists(Path::new(TETRAGON)));
}

#[test]
fn the_events_of_the_sensor_can_be_read_before_the_first_one() {
    let (_dir, env) = system();
    let sensor = || Choices {
        sensor: true,
        ..Default::default()
    };
    let status = || inspect_edr_status_with_env(&env).tetragon_log;
    assert_eq!(status(), EventLogStatus::Missing);
    assert_eq!(apply(&env, sensor()), [done(Part::Sensor)]);
    assert_eq!(status(), EventLogStatus::Readable);
    let log = env.resolve_path(Path::new(TETRAGON_EVENTS_LOG));
    let mode = log.metadata().unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);

    // Setting it up again keeps what there was.
    std::fs::write(&log, "{}\n").unwrap();
    apply(&env, sensor());
    assert_eq!(std::fs::read_to_string(&log).unwrap(), "{}\n");
}

#[test]
fn a_part_that_fails_does_not_stop_the_others() {
    let (dir, env) = system();
    std::fs::create_dir_all(dir.path().join("elsewhere")).unwrap();
    std::os::unix::fs::symlink(
        dir.path().join("elsewhere"),
        dir.path().join("etc/wireguard"),
    )
    .unwrap();
    let results = apply(
        &env,
        Choices {
            vpn: Some((VpnSource::File, file("198.51.100.7:51820"))),
            audit: true,
            ..Default::default()
        },
    );
    assert_eq!(results[0].part, Part::Vpn);
    assert!(results[0].error.is_some());
    assert_eq!(results[1], done(Part::Audit));
    assert!(env.path_exists(Path::new(AUDIT)));
}

#[test]
fn without_the_encrypted_dns_the_vpn_brings_its_own() {
    let (_dir, env) = system();
    let choices = || Choices {
        vpn: Some((VpnSource::File, file("198.51.100.7:51820"))),
        ..Default::default()
    };
    apply(&env, choices());
    let conf = env.read_file(Path::new(VPN)).unwrap();
    assert!(conf.contains("DNS = 10.2.0.1\n"));
}

#[test]
fn the_encrypted_dns_downloads_nothing() {
    let (_dir, env) = system();
    let results = apply(
        &env,
        Choices {
            dns: Some(setup::encrypted_dns()),
            ..Default::default()
        },
    );
    assert_eq!(results, [done(Part::Dns)]);
    assert!(!env.path_exists(Path::new(QUADLET)));
    let resolved = env.read_file(Path::new(RESOLVED)).unwrap();
    assert!(resolved.contains("dns.quad9.net"), "{resolved}");
}

#[test]
fn an_existing_blocky_is_not_replaced() {
    let (_dir, env) = system();
    env.write_file(Path::new(QUADLET), "changed by hand\n", 0o644)
        .unwrap();
    apply(
        &env,
        Choices {
            dns: Some(setup::filtered_dns()),
            ..Default::default()
        },
    );
    let quadlet = env.read_file(Path::new(QUADLET)).unwrap();
    assert_eq!(quadlet, "changed by hand\n");
}

#[test]
fn auditd_also_watches_what_a_new_account_does_not_have_yet() {
    let (_dir, env) = system();
    let home = env.home_dir();
    assert!(!env.path_exists(&home.join(".ssh")));
    apply(
        &env,
        Choices {
            audit: true,
            ..Default::default()
        },
    );
    let ssh = env.resolve_path(&home.join(".ssh")).metadata().unwrap();
    assert_eq!(ssh.permissions().mode() & 0o777, 0o700);
    let rules = env.read_file(Path::new(AUDIT)).unwrap();
    for watched in [
        ".ssh",
        ".config/autostart",
        ".local/bin",
        ".npmrc",
        ".bashrc",
    ] {
        let rule = format!("-w {}/{watched} ", home.display());
        assert!(rules.contains(&rule), "{watched} is missing in:\n{rules}");
    }
    // Its folder does not exist, and the kernel would reject the whole file.
    assert!(!rules.contains(".cargo/credentials.toml"));
}

#[test]
fn auditd_records_even_if_the_distribution_turns_it_off() {
    let (_dir, env) = system();
    let enable = Path::new("/etc/audit/rules.d/zz-aegis-edr.rules");
    let choices = || Choices {
        audit: true,
        ..Default::default()
    };
    apply(&env, choices());
    assert!(!env.path_exists(enable), "there is nothing to undo");

    let of_fedora = Path::new("/etc/audit/rules.d/audit.rules");
    env.write_file(of_fedora, "## Comment\n-D\n\n-a task,never\n", 0o640)
        .unwrap();
    apply(&env, choices());
    let rules = env.read_file(enable).unwrap();
    assert!(rules.ends_with("-i\n-d task,never\n"), "{rules}");

    env.write_file(of_fedora, "-D\n# -a task,never\n", 0o640)
        .unwrap();
    apply(&env, choices());
    assert!(!env.path_exists(enable), "undoing it again would fail");
}

#[test]
fn the_firewall_lets_out_the_server_of_the_chosen_vpn() {
    let (_dir, env) = system();
    let cfg = AegisConfig::default();
    let base = r#"{"SystemRules":[{"Chains":[{"Name":"mangle_output","Rules":[]}]}]}"#;
    env.write_file(Path::new(FIREWALL), base, 0o644).unwrap();
    let exclusion = || {
        let snapshot = AegisEngine::new(cfg.clone()).inspect_with_env(&env);
        let mut checks = snapshot.shields.iter().flat_map(|shield| &shield.checks);
        checks
            .find(|c| c.id == "opensnitch-warp-excl")
            .unwrap()
            .status
    };
    // Without a VPN there is nothing to let out.
    assert!(inspect_opensnitch_state_with_env(&cfg, &env).warp_exclusion_ok);
    assert_eq!(exclusion(), Severity::NotApplicable);
    apply(
        &env,
        Choices {
            vpn: Some((VpnSource::File, file("198.51.100.7:51820"))),
            ..Default::default()
        },
    );
    let rules = env.read_file(Path::new(FIREWALL)).unwrap();
    assert!(rules.contains("198.51.100.7") && rules.contains("51820"));
    assert!(inspect_opensnitch_state_with_env(&cfg, &env).warp_exclusion_ok);
    assert_eq!(exclusion(), Severity::Ok);

    let tunnel = inspect_vpn_state_with_env(&cfg, &env).tunnel.unwrap();
    assert_eq!(tunnel.source, VpnSource::File);
    assert_eq!(tunnel.endpoint, "198.51.100.7:51820");
    assert!(!tunnel.covers_ipv6);
}

#[test]
fn the_chosen_firewall_blocks_what_nobody_answers_but_not_the_vpn() {
    let (_dir, env) = system();
    let read = |path| env.read_file(Path::new(path)).unwrap();
    // That of its package lets it through.
    let packaged = r#"{"DefaultAction":"allow","LogLevel":2,"Other":"kept"}"#;
    env.write_file(Path::new(FIREWALL_CONFIG), packaged, 0o644)
        .unwrap();
    let vpn = Choices {
        vpn: Some((VpnSource::File, file("198.51.100.7:51820"))),
        ..Default::default()
    };
    apply(&env, vpn);
    assert!(!env.path_exists(Path::new(FIREWALL)));

    let firewall = |on| Choices {
        firewall: Some(on),
        ..Default::default()
    };
    assert_eq!(apply(&env, firewall(false)), [done(Part::Firewall)]);
    assert_eq!(read(FIREWALL_CONFIG), packaged);

    assert_eq!(apply(&env, firewall(true)), [done(Part::Firewall)]);
    let config: serde_json::Value = serde_json::from_str(&read(FIREWALL_CONFIG)).unwrap();
    assert_eq!(config["DefaultAction"], "deny");
    assert_eq!(config["Other"], "kept");
    let rules = read(FIREWALL);
    assert!(rules.contains("198.51.100.7") && rules.contains("51820"));

    // Telling the program that it is blocked is as strict.
    let reject = r#"{"DefaultAction":"reject"}"#;
    env.write_file(Path::new(FIREWALL_CONFIG), reject, 0o644)
        .unwrap();
    apply(&env, firewall(true));
    assert!(read(FIREWALL_CONFIG).contains(r#""reject""#));
}

#[test]
fn the_chosen_firewall_enables_localhost_in_system_fw_without_a_vpn() {
    let (_dir, env) = system();
    let packaged_cfg = r#"{"DefaultAction":"allow","LogLevel":2}"#;
    let packaged_fw = r#"{"Enabled":true,"Version":1,"SystemRules":[{"Chains":[{"Name":"mangle_output","Rules":[{"Enabled":false,"Description":"allow localhost connections","Target":"accept"}]}]}]}"#;
    env.write_file(Path::new(FIREWALL_CONFIG), packaged_cfg, 0o644)
        .unwrap();
    env.write_file(Path::new(FIREWALL), packaged_fw, 0o644)
        .unwrap();
    let results = apply(
        &env,
        Choices {
            firewall: Some(true),
            ..Default::default()
        },
    );
    assert_eq!(results, [done(Part::Firewall)]);
    let fw: serde_json::Value =
        serde_json::from_str(&env.read_file(Path::new(FIREWALL)).unwrap()).unwrap();
    let rules = fw["SystemRules"][0]["Chains"][0]["Rules"]
        .as_array()
        .unwrap();
    assert_eq!(rules.len(), 1, "should not add an unused VPN rule");
    assert_eq!(rules[0]["Enabled"], true);
}

#[test]
fn the_firewall_does_not_ask_before_the_assistant_of_the_first_session_ends() {
    let (_dir, env) = system();
    let action = |action: &str| {
        let config = format!(r#"{{"DefaultAction":"{action}"}}"#);
        env.write_file(Path::new(FIREWALL_CONFIG), &config, 0o644)
            .unwrap();
    };
    assert!(!waits_for_setup(&env, "KDE"));
    action("allow");
    assert!(!waits_for_setup(&env, "KDE"), "without the assistant");
    let entry = include_str!("../../../packaging/io.aegis.Setup.desktop");
    assert!(entry.contains("\nX-KDE-autostart-condition=aegis-setuprc:General:Pending:true\n"));
    env.write_file(Path::new(ENTRY), entry, 0o644).unwrap();
    assert!(waits_for_setup(&env, "KDE"));
    assert!(!waits_for_setup(&env, "GNOME"), "it does not open there");

    // Whoever does not answer is already blocked, so somebody has to ask.
    action("deny");
    assert!(!waits_for_setup(&env, "KDE"));

    action("allow");
    setup::mark_seen(&env).unwrap();
    let seen = env
        .read_file(&env.home_dir().join(".config/aegis-setuprc"))
        .unwrap();
    assert_eq!(seen, "[General]\nPending=false\n");
    assert!(!waits_for_setup(&env, "KDE"));
}
