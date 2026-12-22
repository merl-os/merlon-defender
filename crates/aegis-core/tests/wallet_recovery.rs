use aegis_core::env::{ChrootFsEnv, SystemEnv};
use aegis_core::wallet::{self, recovery};
use std::fs;
use std::os::unix::fs::PermissionsExt;

const MASTER: &str = "  fixture master with spaces  ";
const EXTRA: &str = "separate test recovery key";
const NEW: &str = "new test master password";
const ID: &str = "org.example.Test";
const VALUE: &str = "fixture-secret-not-for-export-in-plaintext";

fn fixture() -> (tempfile::TempDir, ChrootFsEnv) {
    let dir = tempfile::tempdir().unwrap();
    let env = ChrootFsEnv::new(dir.path().into(), true, Some("tester"));
    wallet::store_vault_key_with_env(ID, "Test", VALUE, MASTER, &env).unwrap();
    (dir, env)
}

#[test]
fn recover_after_wallet_loss_without_original_master_or_index() {
    let (dir, env) = fixture();
    let source = wallet::keyring_file_path_with_env(&env);
    let unchanged = fs::read(&source).unwrap();
    let path = dir.path().join("backup.keyring");
    assert!(recovery::export(&env, &path, MASTER, MASTER).is_err());
    assert!(recovery::export(&env, &path, MASTER.trim(), EXTRA).is_err());
    assert!(!path.exists());
    assert_eq!(recovery::export(&env, &path, MASTER, EXTRA).unwrap(), 1);
    assert_eq!(fs::read(&source).unwrap(), unchanged);
    let saved = fs::read(&path).unwrap();
    assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    for secret in [VALUE, MASTER, EXTRA] {
        assert!(!saved.windows(secret.len()).any(|x| x == secret.as_bytes()));
    }
    assert!(recovery::export(&env, &path, MASTER, EXTRA).is_err());
    assert_eq!(saved, fs::read(&path).unwrap());
    assert_eq!(recovery::verify(&path, EXTRA).unwrap(), 1);
    assert!(recovery::verify(&path, MASTER).is_err());
    fs::remove_file(&source).unwrap();
    assert!(wallet::init_wallet_with_env(NEW, &env).is_err());
    env.remove_path(&env.home_dir().join(".local/share/aegis/wallet-index.json"))
        .unwrap();
    let restored = recovery::restore(&env, &path, EXTRA, NEW, false).unwrap();
    assert_eq!(restored.count, 1);
    assert!(restored.previous.is_none());
    assert!(wallet::verify_master_password_with_env(EXTRA, &env).is_err());
    assert!(wallet::is_vault_in_wallet_with_env(ID, &env));
    assert_eq!(
        wallet::get_vault_key_with_env(ID, NEW, &env)
            .unwrap()
            .as_deref(),
        Some(VALUE)
    );
}

#[test]
fn replacement_is_explicit_and_never_drops_newer_enrollments() {
    let (dir, env) = fixture();
    let source = wallet::keyring_file_path_with_env(&env);
    let path = dir.path().join("copy");
    recovery::export(&env, &path, MASTER, EXTRA).unwrap();
    let prior = fs::read(&source).unwrap();
    assert!(recovery::restore(&env, &path, EXTRA, NEW, false).is_err());
    assert!(recovery::restore(&env, &path, MASTER, NEW, true).is_err());
    let truncated = dir.path().join("partial");
    let bytes = fs::read(&path).unwrap();
    fs::write(&truncated, &bytes[..bytes.len() / 2]).unwrap();
    assert!(recovery::restore(&env, &truncated, EXTRA, NEW, true).is_err());
    assert_eq!(fs::read(&source).unwrap(), prior);
    let restored = recovery::restore(&env, &path, EXTRA, NEW, true).unwrap();
    assert_eq!(fs::read(restored.previous.unwrap()).unwrap(), prior);
    wallet::store_vault_key_with_env("Another", "Two", "new fixture", NEW, &env).unwrap();
    assert!(recovery::restore(&env, &path, EXTRA, MASTER, true).is_err());
    assert_eq!(
        wallet::get_vault_key_with_env("Another", NEW, &env)
            .unwrap()
            .as_deref(),
        Some("new fixture")
    );
}
