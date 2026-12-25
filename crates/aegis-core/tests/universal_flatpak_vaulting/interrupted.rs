//! Kills the migration at every stage and checks that no data is lost and that it can be resumed.
use super::environment::{CopyFault, Kill, MockVaultEnv};
use aegis_core::model::ActionOutcome;
use aegis_core::vault_manager::{
    FlatpakAppVaultInfo, FlatpakVaultMode, MigrationStatus, decrypt_flatpak_app_with_env,
    encrypt_flatpak_app_with_env, list_flatpak_apps_with_env,
};
use aegis_core::wallet::{get_vault_key_with_env, wallet_exists_with_env};
use std::collections::BTreeMap;
use std::fs;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};

const ID: &str = "org.example.Test";
const MASTER: &str = "migration-test-key";

type Tree = BTreeMap<PathBuf, String>;

fn tree(root: &Path) -> Tree {
    let mut found = Tree::new();
    let mut pending = vec![root.to_owned()];
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let meta = path.symlink_metadata().unwrap();
            let content = if meta.is_symlink() {
                format!("-> {}", fs::read_link(&path).unwrap().display())
            } else if meta.is_dir() {
                pending.push(path.clone());
                "folder".into()
            } else {
                fs::read_to_string(&path).unwrap()
            };
            found.insert(path.strip_prefix(root).unwrap().to_owned(), content);
        }
    }
    found
}

fn profile(env: &MockVaultEnv) -> PathBuf {
    env.home.join(".var/app").join(ID)
}

fn device(env: &MockVaultEnv) -> PathBuf {
    env.home
        .join(".local/share/plasma-vault")
        .join(format!("flatpak-{ID}.enc"))
}

fn journal(env: &MockVaultEnv) -> PathBuf {
    env.home
        .join(".local/share/plasma-vault")
        .join(format!(".migration-{ID}"))
}

fn encrypted(env: &MockVaultEnv) -> Tree {
    tree(&device(env).join(".sim_cipher_store"))
}

/// Folders that a finished migration must not leave behind.
fn leftovers(env: &MockVaultEnv) -> Vec<PathBuf> {
    [".var/app", ".local/share/plasma-vault"]
        .iter()
        .flat_map(|dir| fs::read_dir(env.home.join(dir)).into_iter().flatten())
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.file_name().unwrap().to_string_lossy().starts_with('.'))
        .collect()
}

fn backup(env: &MockVaultEnv) -> PathBuf {
    leftovers(env)
        .into_iter()
        .find(|path| path.to_string_lossy().contains(".aegis-backup-"))
        .unwrap()
}

fn info(env: &MockVaultEnv) -> FlatpakAppVaultInfo {
    list_flatpak_apps_with_env(env)
        .into_iter()
        .find(|app| app.app_id == ID)
        .unwrap()
}

fn setup(name: &str) -> (MockVaultEnv, Tree) {
    let env = MockVaultEnv::new(name);
    env.add_flatpak(ID, "Test", "1");
    let app = profile(&env);
    fs::create_dir_all(app.join("data/empty")).unwrap();
    fs::create_dir_all(app.join("config")).unwrap();
    fs::write(app.join("data/notes.md"), "irreplaceable").unwrap();
    fs::write(app.join("config/settings.ini"), "theme=dark").unwrap();
    std::os::unix::fs::symlink("data/notes.md", app.join("latest")).unwrap();
    let original = tree(&app);
    (env, original)
}

fn encrypt(env: &MockVaultEnv) -> ActionOutcome {
    encrypt_flatpak_app_with_env(ID, Some(MASTER.into()), env)
}

fn killed(env: &MockVaultEnv, point: Kill) {
    env.kill_at(point);
    let stopped = catch_unwind(AssertUnwindSafe(|| encrypt(env)))
        .expect_err("the migration should not have finished");
    assert_eq!(stopped.downcast_ref::<Kill>(), Some(&point));
}

fn assert_finished(env: &MockVaultEnv, original: &Tree) {
    assert_eq!(&encrypted(env), original);
    assert!(tree(&profile(env)).is_empty());
    assert_eq!(leftovers(env), Vec::<PathBuf>::new());
    let app = info(env);
    assert_eq!(app.mode, FlatpakVaultMode::DirectVault);
    assert_eq!(app.migration, MigrationStatus::None);
    assert!(app.managed_by_wallet);
}

#[test]
fn every_interruption_keeps_the_data_and_can_be_resumed() {
    for point in [
        Kill::Copying,
        Kill::Verifying,
        Kill::Switched,
        Kill::Cleaning,
    ] {
        for reboot in [false, true] {
            let (env, original) = setup("interrupted");
            killed(&env, point);
            if reboot {
                env.reboot();
            }

            let intact = match point {
                Kill::Copying | Kill::Verifying => tree(&profile(&env)),
                Kill::Switched => tree(&backup(&env)),
                Kill::Cleaning => encrypted(&env),
            };
            assert_eq!(intact, original, "{point:?}");
            let app = info(&env);
            assert_eq!(app.migration, MigrationStatus::Interrupted, "{point:?}");
            let usable = point == Kill::Cleaning;
            assert_eq!(app.mode == FlatpakVaultMode::DirectVault, usable);
            let undo = decrypt_flatpak_app_with_env(ID, Some(MASTER.into()), &env);
            assert!(!undo.success && undo.message.contains("half done"));

            let resumed = encrypt(&env);
            assert!(resumed.success, "{point:?}: {}", resumed.message);
            assert_finished(&env, &original);

            let undo = decrypt_flatpak_app_with_env(ID, Some(MASTER.into()), &env);
            assert!(undo.success, "{}", undo.message);
            assert_eq!(tree(&profile(&env)), original);
        }
    }
}

#[test]
fn an_interruption_can_be_followed_by_another() {
    let (env, original) = setup("twice");
    for point in [Kill::Copying, Kill::Switched] {
        killed(&env, point);
        env.reboot();
    }
    // The second attempt already stored the key, so the wallet has to match the final vault.
    assert!(encrypt(&env).success);
    assert_finished(&env, &original);
    let key = get_vault_key_with_env(ID, MASTER, &env).unwrap();
    assert!(key.is_some());
}

#[test]
fn an_application_without_data_can_also_be_resumed() {
    let env = MockVaultEnv::new("no-data");
    env.add_flatpak(ID, "Test", "1");
    killed(&env, Kill::Verifying);
    let resumed = encrypt(&env);
    assert!(resumed.success, "{}", resumed.message);
    assert_finished(&env, &Tree::new());
}

#[test]
fn a_new_profile_created_after_the_switch_is_kept() {
    let (env, original) = setup("new-profile");
    killed(&env, Kill::Switched);
    fs::write(profile(&env).join("fresh"), "written before resuming").unwrap();

    let resumed = encrypt(&env);
    assert!(resumed.success, "{}", resumed.message);
    assert!(resumed.message.contains("new files"));
    assert_eq!(encrypted(&env), original);
    assert_eq!(
        fs::read_to_string(profile(&env).join("fresh")).unwrap(),
        "written before resuming"
    );
    assert!(leftovers(&env).is_empty());
    assert!(info(&env).mount_occupied);
}

#[test]
fn an_original_that_does_not_match_the_vault_returns_to_its_place() {
    let damages: [fn(&MockVaultEnv); 2] = [
        |env| fs::write(backup(env).join("data/notes.md"), "newer").unwrap(),
        |env| fs::remove_dir_all(device(env).join(".sim_cipher_store/data")).unwrap(),
    ];
    for damage in damages {
        let (env, _) = setup("mismatch");
        killed(&env, Kill::Switched);
        damage(&env);
        let expected = tree(&backup(&env));

        let resumed = encrypt(&env);
        assert!(!resumed.success);
        assert!(
            resumed.message.contains("was restored"),
            "{}",
            resumed.message
        );
        assert_eq!(tree(&profile(&env)), expected);
        assert!(!device(&env).exists());
        assert!(leftovers(&env).is_empty());

        assert!(encrypt(&env).success);
        assert_finished(&env, &expected);
    }
}

#[test]
fn a_wrong_password_changes_nothing() {
    let (env, original) = setup("password");
    killed(&env, Kill::Switched);
    let refused = encrypt_flatpak_app_with_env(ID, Some("not-the-password".into()), &env);
    assert!(!refused.success);
    assert_eq!(tree(&backup(&env)), original);
    assert!(device(&env).exists());
    assert!(encrypt(&env).success);
    assert_finished(&env, &original);
}

#[test]
fn a_copy_that_could_not_be_removed_is_cleaned_up_later() {
    let (env, original) = setup("cleanup");
    env.set_fault(CopyFault::RefuseCleanup);
    assert!(!encrypt(&env).success);
    // The vault is ready to use while the copy waits.
    assert_eq!(info(&env).mode, FlatpakVaultMode::DirectVault);
    assert_eq!(info(&env).migration, MigrationStatus::Interrupted);
    env.clear_fault();
    let resumed = encrypt(&env);
    assert!(resumed.success, "{}", resumed.message);
    assert_finished(&env, &original);
}

#[test]
fn a_vault_without_a_stored_key_is_not_reported_as_encrypted() {
    let (env, original) = setup("orphan");
    fs::create_dir_all(device(&env)).unwrap();
    fs::write(device(&env).join("gocryptfs.conf"), "{}").unwrap();
    let app = info(&env);
    assert_eq!(app.mode, FlatpakVaultMode::Unprotected);
    assert_eq!(app.migration, MigrationStatus::Interrupted);

    let refused = encrypt(&env);
    assert!(!refused.success);
    assert!(refused.message.contains("unencrypted"));
    assert_eq!(tree(&profile(&env)), original);
    assert!(device(&env).join("gocryptfs.conf").exists());
}

#[test]
fn a_folder_from_another_origin_is_never_deleted() {
    let (env, original) = setup("foreign");
    killed(&env, Kill::Copying);
    env.reboot();
    fs::rename(device(&env), env.home.join("moved.enc")).unwrap();
    fs::create_dir(device(&env)).unwrap();
    fs::write(device(&env).join("gocryptfs.conf"), "someone else's").unwrap();

    let refused = encrypt(&env);
    assert!(!refused.success);
    assert!(refused.message.contains("does not belong"));
    assert!(device(&env).join("gocryptfs.conf").exists());
    assert_eq!(tree(&profile(&env)), original);
}

#[test]
fn lack_of_space_is_reported_before_touching_anything() {
    let (env, original) = setup("space");
    env.set_free_space(200 * 1024 * 1024);
    let refused = encrypt(&env);
    assert!(!refused.success);
    assert!(refused.message.contains("There is no space"));
    assert_eq!(tree(&profile(&env)), original);
    assert!(!device(&env).exists() && !wallet_exists_with_env(&env));
    assert!(leftovers(&env).is_empty());
}

#[test]
fn only_one_process_can_migrate_an_application() {
    let (env, _) = setup("busy");
    killed(&env, Kill::Copying);
    let other = fs::File::open(journal(&env)).unwrap();
    other.try_lock().unwrap();
    assert_eq!(info(&env).migration, MigrationStatus::Running);
    let refused = encrypt(&env);
    assert!(!refused.success);
    assert!(refused.message.contains("already being encrypted"));
    drop(other);
    assert!(encrypt(&env).success);
}

#[test]
fn an_unfinished_steam_library_is_completed() {
    let env = MockVaultEnv::new("steam-resume");
    let steam = "com.valvesoftware.Steam";
    env.add_flatpak(steam, "Steam", "1");
    let app = env.home.join(".var/app").join(steam);
    let games = app.join("data/Steam/steamapps/common/Game");
    fs::create_dir_all(&games).unwrap();
    fs::write(games.join("a.bin"), "first").unwrap();
    fs::write(games.join("b.bin"), "second").unwrap();

    env.kill_at(Kill::Verifying);
    catch_unwind(AssertUnwindSafe(|| {
        encrypt_flatpak_app_with_env(steam, Some(MASTER.into()), &env)
    }))
    .unwrap_err();
    env.reboot();
    let library = env.home.join("SteamLibrary/common/Game");
    fs::remove_file(library.join("b.bin")).unwrap();
    assert_eq!(fs::read_to_string(games.join("b.bin")).unwrap(), "second");

    let resumed = encrypt_flatpak_app_with_env(steam, Some(MASTER.into()), &env);
    assert!(resumed.success, "{}", resumed.message);
    assert!(resumed.message.contains("SteamLibrary"));
    assert_eq!(fs::read_to_string(library.join("a.bin")).unwrap(), "first");
    assert_eq!(fs::read_to_string(library.join("b.bin")).unwrap(), "second");
    assert!(leftovers(&env).is_empty());
}
