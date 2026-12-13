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
