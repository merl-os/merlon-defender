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
