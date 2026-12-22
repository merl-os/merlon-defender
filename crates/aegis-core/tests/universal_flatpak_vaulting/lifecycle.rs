use super::environment::MockVaultEnv;
use aegis_core::vault_manager::{decrypt_flatpak_app_with_env, encrypt_flatpak_app_with_env};
use std::fs;

const ID: &str = "org.example.Demo";

#[test]
fn missing_process_snapshot_blocks_profile_changes() {
    let env = MockVaultEnv::new("missing-ps");
    env.add_flatpak(ID, "Demo", "1");
    let profile = env.home.join(".var/app").join(ID);
    fs::create_dir_all(&profile).unwrap();
    fs::write(profile.join("marker"), "unchanged").unwrap();
    env.fail_ps();
    for action in [encrypt_flatpak_app_with_env, decrypt_flatpak_app_with_env] {
        let result = action(ID, None, &env);
        assert!(!result.success);
        assert!(result.message.contains("comprobar"), "{}", result.message);
        assert_eq!(
            fs::read_to_string(profile.join("marker")).unwrap(),
            "unchanged"
        );
    }
}

fn register(env: &MockVaultEnv) -> (String, String) {
    let device = env
        .home
        .join(format!(".local/share/plasma-vault/flatpak-{ID}.enc"))
        .display()
        .to_string();
    let mount = env.home.join(".var/app").join(ID).display().to_string();
    fs::write(
        env.home.join(".config/plasmavaultrc"),
        format!("[{device}]\nname=Demo\nmountPoint={mount}\n"),
    )
    .unwrap();
    (device, mount)
}

#[test]
fn desktop_unmount_does_not_mean_app_exit() {
    use aegis_core::vault_manager::close_vault_by_device_with_env as close;
    let env = MockVaultEnv::new("active-after-unmount");
    let (device, _) = register(&env);
    env.set_running(ID, true);
    assert!(!close(&device, &env).success);
    env.set_running(ID, false);
    assert!(close(&device, &env).success);
    env.fail_ps();
    assert!(!close(&device, &env).success);
}

#[test]
fn dbus_acknowledgement_is_not_proof_of_unmount() {
    use aegis_core::{env::SystemEnv, vault_manager::close_vault_by_device_with_env as close};
    let env = MockVaultEnv::new("busy-mount");
    let (device, mount) = register(&env);
    let table = env.root().join("proc/mounts");
    fs::write(&table, format!("{device} {mount} fuse.gocryptfs rw 0 0\n")).unwrap();
    assert!(!close(&device, &env).success);
    fs::remove_file(table).unwrap();
    assert!(!close(&device, &env).success);
}

#[test]
fn inventory_ignores_kde_browser_integration_stubs_but_flags_real_files() {
    use aegis_core::config::AegisConfig;
    use aegis_core::vault_manager::list_flatpak_apps_for_config_with_env;

    let env = MockVaultEnv::new("inventory-kde-stubs");
    let ff = "org.mozilla.firefox";
    env.add_flatpak(ff, "Firefox", "134.0");
    let enc = encrypt_flatpak_app_with_env(ff, Some("MasterPass#2026!".into()), &env);
    assert!(enc.success, "encrypt failed: {}", enc.message);

    // Simulate KDE plasma-browser-integration-flatpak-integrator writing stubs to closed mountpoint.
    let mount = env.home.join(".var/app").join(ff);
    fs::write(
        mount.join("plasma-browser-integration-host"),
        "#!/usr/bin/sh\ngdbus call --dest org.kde.plasma.browser.integration\n",
    )
    .unwrap();
    fs::create_dir_all(mount.join(".mozilla/native-messaging-hosts")).unwrap();
    fs::write(
        mount.join(".mozilla/native-messaging-hosts/org.kde.plasma.browser_integration.json"),
        r#"{"name":"org.kde.plasma.browser_integration","path":"/home/u/.var/app/org.mozilla.firefox/plasma-browser-integration-host"}"#,
    )
    .unwrap();

    let mut cfg = AegisConfig::default();
    let apps = list_flatpak_apps_for_config_with_env(&cfg, &env);
    let item = apps.iter().find(|a| a.app_id == ff).unwrap();
    assert!(
        !item.mount_occupied,
        "KDE browser integration stubs should not flag mount_occupied"
    );

    // Disabling built-in cleanup rules makes them show up as occupied again.
    cfg.vault_mount_clean_builtin = false;
    let apps_strict = list_flatpak_apps_for_config_with_env(&cfg, &env);
    assert!(
        apps_strict
            .iter()
            .find(|a| a.app_id == ff)
            .unwrap()
            .mount_occupied
    );

    // Adding any real unencrypted profile file must flag mount_occupied even with built-ins enabled.
    cfg.vault_mount_clean_builtin = true;
    fs::create_dir_all(mount.join(".mozilla/firefox")).unwrap();
    fs::write(mount.join(".mozilla/firefox/profiles.ini"), "real profile").unwrap();
    let apps_real = list_flatpak_apps_for_config_with_env(&cfg, &env);
    assert!(
        apps_real
            .iter()
            .find(|a| a.app_id == ff)
            .unwrap()
            .mount_occupied
    );
}

#[test]
fn encryption_stops_if_the_app_restarts_the_source_changes_or_the_copy_is_wrong() {
    use super::environment::CopyFault::*;
    for fault in [StartApp, NewData, Corrupt, RefuseCleanup] {
        let env = MockVaultEnv::new("migration-check");
        let id = "org.example.Test";
        env.add_flatpak(id, "Test", "1");
        let app = env.home.join(".var/app").join(id);
        std::fs::create_dir_all(&app).unwrap();
        std::fs::write(app.join("profile"), "valid").unwrap();
        env.set_fault(fault);
        let result =
            super::encrypt_flatpak_app_with_env(id, Some("migration-test-key".into()), &env);
        assert!(!result.success, "{}", result.message);
        if fault == RefuseCleanup {
            let backup = std::fs::read_dir(app.parent().unwrap())
                .unwrap()
                .flatten()
                .find(|e| {
                    e.file_name()
                        .to_string_lossy()
                        .starts_with(".aegis-backup-")
                })
                .unwrap()
                .path();
            assert!(result.message.contains(backup.to_str().unwrap()));
            assert_eq!(std::fs::read(backup.join("profile")).unwrap(), b"valid");
        } else {
            assert_eq!(std::fs::read(app.join("profile")).unwrap(), b"valid");
            if fault == NewData {
                assert_eq!(std::fs::read(app.join("late")).unwrap(), b"new");
            }
            assert!(
                !env.home
                    .join(".local/share/plasma-vault/flatpak-org.example.Test.enc")
                    .exists()
            );
        }
    }
}
