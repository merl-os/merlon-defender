use aegis_core::config::AegisConfig;
use aegis_core::env::{ChrootFsEnv, SystemEnv};
use aegis_core::provisioner::{AegisProvisioner, ProvisionOptions};
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;

fn fixture(account: &str) -> (tempfile::TempDir, ChrootFsEnv, ProvisionOptions) {
    let dir = tempfile::tempdir().unwrap();
    let env = ChrootFsEnv::new(dir.path().into(), true, Some(account));
    env.write_file(
        Path::new("/etc/os-release"),
        "ID=fedora\nVERSION_ID=45\n",
        0o644,
    )
    .unwrap();
    let opts = ProvisionOptions {
        dry_run: false,
        container_mode: true,
        skip_packages: true,
        target_user: "tester".into(),
    };
    (dir, env, opts)
}

#[test]
fn no_manifest_means_no_file_or_service_changes() {
    let (_dir, env, opts) = fixture("tester");
    let warp = Path::new("/etc/wireguard/warp.conf");
    env.write_file(warp, "already here", 0o600).unwrap();
    let report = AegisProvisioner::rollback(&AegisConfig::default(), &env, &opts).unwrap();
    assert!(report.steps_executed.iter().all(|s| !s.changed));
    assert_eq!(env.read_file(warp).unwrap(), "already here");
    assert!(!env.path_exists(Path::new("/var/lib/aegis")));
    assert!(!env.path_exists(&env.home_dir()));
    assert!(
        env.recorded_commands()
            .iter()
            .all(|c| !c.contains("stop") && !c.contains("disable") && !c.contains("restart"))
    );
}

#[test]
fn rollback_preserves_warp_and_restores_original_firefox_policy_once() {
    let (_dir, env, mut opts) = fixture("tester");
    let cfg = AegisConfig::default();
    let warp = Path::new("/etc/wireguard/warp.conf");
    let firefox = Path::new("/etc/firefox/policies/policies.json");
    let original = r#"{"policies":{"DisableAppUpdate":true}}"#;
    env.write_file(warp, "existing-warp-config", 0o600).unwrap();
    env.write_file(firefox, original, 0o640).unwrap();
    for _ in 0..2 {
        AegisProvisioner::bootstrap(&cfg, &env, &opts).unwrap();
    }
    assert_ne!(env.read_file(firefox).unwrap(), original);
    assert_eq!(
        env.resolve_path(firefox)
            .metadata()
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o640
    );
    let journal = Path::new("/var/lib/aegis/bootstrap/manifest.json");
    assert_eq!(
        env.resolve_path(journal)
            .metadata()
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert!(
        !env.read_file(journal)
            .unwrap()
            .contains("/etc/wireguard/warp.conf")
    );
    opts.dry_run = true;
    AegisProvisioner::rollback(&cfg, &env, &opts).unwrap();
    assert_ne!(env.read_file(firefox).unwrap(), original);
    opts.dry_run = false;
    AegisProvisioner::rollback(&cfg, &env, &opts).unwrap();
    assert_eq!(env.read_file(firefox).unwrap(), original);
    assert_eq!(
        env.resolve_path(firefox)
            .metadata()
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o640
    );
    assert_eq!(env.read_file(warp).unwrap(), "existing-warp-config");
    assert!(!env.path_exists(journal));
    let again = AegisProvisioner::rollback(&cfg, &env, &opts).unwrap();
    assert!(again.steps_executed.iter().all(|s| !s.changed));
}

#[test]
fn a_new_warp_configuration_is_preserved_if_edited_after_bootstrap() {
    let (_dir, env, opts) = fixture("tester");
    let cfg = AegisConfig::default();
    AegisProvisioner::bootstrap(&cfg, &env, &opts).unwrap();
    let warp = Path::new("/etc/wireguard/warp.conf");
    env.write_file(warp, "new user configuration", 0o600)
        .unwrap();
    let report = AegisProvisioner::rollback(&cfg, &env, &opts).unwrap();
    assert!(
        report.steps_executed[0]
            .note
            .as_deref()
            .unwrap()
            .contains("warp.conf")
    );
    assert_eq!(env.read_file(warp).unwrap(), "new user configuration");
    assert!(!env.path_exists(Path::new("/etc/blocky/config.yml")));
}

#[test]
fn system_phase_never_writes_or_activates_user_files() {
    let (_dir, env, opts) = fixture("root");
    let home = env.home_dir();
    let system = Path::new("/etc/fixture");
    fs::create_dir_all(env.resolve_path(system)).unwrap();
    fs::create_dir_all(env.resolve_path(&home)).unwrap();
    symlink(
        env.resolve_path(system),
        env.resolve_path(&home.join(".local")),
    )
    .unwrap();
    env.write_file(
        &home.join(".config/aegis/aegis.toml"),
        "warp_interface = 'other'",
        0o600,
    )
    .unwrap();
    let cfg = AegisConfig::load_system_report(&env).config;
    assert_ne!(cfg.warp_interface, "other");
    AegisProvisioner::bootstrap(&cfg, &env, &opts).unwrap();
    assert!(!env.path_exists(&system.join("bin")));
    assert!(!env.path_exists(&home.join(".var")));
    assert!(!env.path_exists(&home.join(".config/systemd")));
    assert!(
        env.recorded_commands()
            .iter()
            .all(|c| !c.contains("--user"))
    );
    assert!(env.path_exists(Path::new("/etc/blocky/config.yml")));
}

#[test]
fn symlink_in_a_managed_parent_is_rejected_without_writing_through_it() {
    let (_dir, env, opts) = fixture("tester");
    let here = env.resolve_path(Path::new("/etc/other"));
    fs::create_dir_all(&here).unwrap();
    symlink(&here, env.resolve_path(Path::new("/etc/blocky"))).unwrap();
    let result = AegisProvisioner::bootstrap(&AegisConfig::default(), &env, &opts);
    assert!(result.is_err());
    assert!(!here.join("config.yml").exists());
}

#[test]
fn an_existing_integrated_monitor_does_not_get_a_second_autolock_daemon() {
    let (_dir, env, opts) = fixture("tester");
    let services = env.home_dir().join(".config/systemd/user");
    env.write_file(&services.join("aegis-watchd.service"), "current", 0o644)
        .unwrap();
    AegisProvisioner::bootstrap(&AegisConfig::default(), &env, &opts).unwrap();
    assert!(!env.path_exists(&services.join("vault-autolockd.service")));
    assert!(!env.path_exists(&env.home_dir().join(".local/bin/vault-autolockd")));
    assert!(
        env.recorded_commands()
            .iter()
            .all(|c| !c.contains("vault-autolockd"))
    );
}
