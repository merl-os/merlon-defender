use aegis_core::desktop_menus;
use aegis_core::env::ChrootFsEnv;
use aegis_core::hardening;
use aegis_core::installer::{
    InstallOptions, InstallProfile, UninstallOptions, install_aegis_with_env,
    uninstall_aegis_with_env,
};
use aegis_core::privacy::{self, PrivacyConfig};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

fn unique_temp_dir(prefix: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("{prefix}-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn create_mock_release_dir(base: &std::path::Path) -> PathBuf {
    let rel = base.join("mock-release");
    fs::create_dir_all(&rel).unwrap();
    for bin in ["aegisctl", "aegis-run", "aegis-watchd", "aegis-ui"] {
        let p = rel.join(bin);
        fs::write(&p, "#!/bin/sh\necho ok\n").unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let catalog = rel.join("locale/es/LC_MESSAGES/aegis-ui.mo");
    fs::create_dir_all(catalog.parent().unwrap()).unwrap();
    fs::write(catalog, [0xde, 0x12, 0x04, 0x95]).unwrap();
    rel
}

#[test]
fn installer_dry_run_recommended_idempotency_and_safe_uninstall() {
    let base = unique_temp_dir("aegis-installer-test");
    let root = base.join("sysroot");
    fs::create_dir_all(&root).unwrap();
    let release_dir = create_mock_release_dir(&base);

    let env = ChrootFsEnv::new(root.clone(), true, Some("tester"));

    // Seed an existing vault & oo7 keyring to verify uninstall NEVER deletes user secrets
    let keyring = root.join("home/tester/.local/share/aegis/keyrings/v1/aegis-vaults.keyring");
    fs::create_dir_all(keyring.parent().unwrap()).unwrap();
    fs::write(&keyring, "ENCRYPTED-OO7-DATA").unwrap();

    // 1. Dry-run must make ZERO disk modifications
    let mut opts = InstallOptions {
        profile: InstallProfile::Recommended,
        from_dir: Some(release_dir.clone()),
        dry_run: true,
        ..Default::default()
    };

    let dry_report = install_aegis_with_env(&opts, &env).unwrap();
    assert!(dry_report.success);
    assert!(dry_report.dry_run);
    assert!(!root.join("home/tester/.local/bin/aegisctl").exists());
    assert!(!root.join("etc/sysctl.d/99-aegis-hardening.conf").exists());

    // 2. Real Recommended install in sysroot
    opts.dry_run = false;
    let report = install_aegis_with_env(&opts, &env).unwrap();
    assert!(report.success, "install failed: {:?}", report.steps);

    assert!(root.join("home/tester/.local/bin/aegisctl").is_file());
    assert!(root.join("home/tester/.local/bin/aegis-run").is_file());
    assert!(root.join("home/tester/.local/bin/aegis-watchd").is_file());
    assert!(root.join("home/tester/.local/bin/aegis-ui").is_file());
    let launcher = fs::read_to_string(
        root.join("home/tester/.local/share/applications/io.aegis.ControlCenter.desktop"),
    )
    .unwrap();
    assert!(launcher.contains("\nName=Security\nName[es]=Seguridad\n"));
    let icon = launcher
        .lines()
        .find_map(|line| line.strip_prefix("Icon="))
        .unwrap();
    let icon = root.join(format!(
        "home/tester/.local/share/icons/hicolor/scalable/apps/{icon}.svg"
    ));
    assert!(icon.is_file());
    let catalog = root.join("home/tester/.local/share/locale/es/LC_MESSAGES/aegis-ui.mo");
    assert!(catalog.is_file());
    assert!(
        root.join("home/tester/.config/systemd/user/aegis-watchd.service")
            .is_file()
    );

    let menus = desktop_menus::dolphin_menus_status_with_env(&env);
    assert!(menus.all_installed);

    let priv_cfg = privacy::load_privacy_config_with_env(&env);
    assert_eq!(priv_cfg.clipboard_autoclear_secs, 30);
    assert_eq!(priv_cfg.bluetooth_auto_off_mins, 10);

    let harden = hardening::inspect_hardening_with_env(&env);
    assert!(harden.sysctl_config_present);
    assert_eq!(harden.sysctl_compliant_count, harden.sysctl_total_count);
    assert!(harden.mac_randomization.enabled);
    let dumps = "etc/systemd/coredump.conf.d/99-aegis-coredump.conf";
    assert!(root.join(dumps).is_file());

    // 3. Idempotency: user customizes privacy.toml to 60s; re-running installer preserves 60s
    privacy::save_privacy_config_with_env(
        &PrivacyConfig {
            clipboard_autoclear_secs: 60,
            bluetooth_auto_off_mins: 5,
        },
        &env,
    )
    .unwrap();
    // What is the same keeps its date, or the watchdog would tell it as a change
    let watched = [
        ".local/bin/aegisctl",
        ".config/systemd/user/aegis-watchd.service",
    ]
    .map(|file| root.join("home/tester").join(file));
    let old = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000_000);
    for file in &watched {
        let file = fs::File::options().write(true).open(file).unwrap();
        file.set_modified(old).unwrap();
    }
    let reinstall = install_aegis_with_env(&opts, &env).unwrap();
    assert!(reinstall.success);
    for file in &watched {
        assert_eq!(fs::metadata(file).unwrap().modified().unwrap(), old);
    }
    fs::write(release_dir.join("aegisctl"), "another build").unwrap();
    assert!(install_aegis_with_env(&opts, &env).unwrap().success);
    assert_eq!(fs::read_to_string(&watched[0]).unwrap(), "another build");
    let priv_after = privacy::load_privacy_config_with_env(&env);
    assert_eq!(priv_after.clipboard_autoclear_secs, 60);
    assert_eq!(priv_after.bluetooth_auto_off_mins, 5);

    // Nor does it turn on again what the user has turned off
    privacy::save_privacy_config_with_env(&PrivacyConfig::default(), &env).unwrap();
    assert!(install_aegis_with_env(&opts, &env).unwrap().success);
    assert_eq!(
        privacy::load_privacy_config_with_env(&env),
        PrivacyConfig::default()
    );

    // 4. Uninstall with system + purge_config removes Aegis files but PRESERVES oo7 keyring
    let un_opts = UninstallOptions {
        bin_dir: None,
        purge_config: true,
        with_system: true,
        prefer_pkexec: false,
        dry_run: false,
    };
    let un_report = uninstall_aegis_with_env(&un_opts, &env).unwrap();
    assert!(un_report.success);
    assert!(!root.join("home/tester/.local/bin/aegisctl").exists());
    assert!(!root.join("home/tester/.local/bin/aegis-ui").exists());
    assert!(!icon.exists());
    assert!(!catalog.exists());
    assert!(
        !root
            .join("home/tester/.local/share/applications/io.aegis.ControlCenter.desktop")
            .exists()
    );
    assert!(
        !root
            .join("home/tester/.config/systemd/user/aegis-watchd.service")
            .exists()
    );
    assert!(!desktop_menus::dolphin_menus_status_with_env(&env).all_installed);
    assert!(!root.join("etc/sysctl.d/99-aegis-hardening.conf").exists());
    assert!(!root.join(dumps).exists());
    assert!(
        !root
            .join("etc/NetworkManager/conf.d/99-aegis-mac-randomization.conf")
            .exists()
    );
    assert!(
        keyring.exists(),
        "UNINSTALL MUST NEVER DELETE ENCRYPTED OO7 KEYRINGS!"
    );

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn the_old_window_goes_only_when_the_new_one_arrives() {
    let base = unique_temp_dir("aegis-installer-old");
    let root = base.join("sysroot");
    let release_dir = create_mock_release_dir(&base);
    let env = ChrootFsEnv::new(root.clone(), true, Some("tester"));
    let old = [
        root.join("home/tester/.local/bin/aegis-gtk"),
        root.join("home/tester/.local/share/applications/aegis-gtk.desktop"),
    ];
    for file in &old {
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, "old").unwrap();
    }
    let opts = InstallOptions {
        profile: InstallProfile::User,
        from_dir: Some(release_dir.clone()),
        ..Default::default()
    };

    let new = release_dir.join("aegis-ui");
    fs::rename(&new, base.join("aegis-ui")).unwrap();
    assert!(install_aegis_with_env(&opts, &env).unwrap().success);
    assert!(old.iter().all(|file| file.exists()));

    fs::rename(base.join("aegis-ui"), &new).unwrap();
    assert!(install_aegis_with_env(&opts, &env).unwrap().success);
    assert!(!old.iter().any(|file| file.exists()));
    let _ = fs::remove_dir_all(&base);
}
