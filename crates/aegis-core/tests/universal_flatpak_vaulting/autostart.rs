//! Login entries must open the vault before the application they start.
use super::environment::MockVaultEnv;
use aegis_core::vault_manager::{
    decrypt_flatpak_app_with_env, encrypt_flatpak_app_with_env, protect_autostart_with_env,
};
use std::fs;
use std::path::{Path, PathBuf};

const APP: &str = "org.example.Chat";
const PASSWORD: &str = "UltraStrongPass!42";
// As written by the desktop portal when the application enables its own setting.
const ENTRY: &str = "[Desktop Entry]\nType=Application\nName=Chat\nX-XDP-Autostart=org.example.Chat\nExec=flatpak run --command=/app/extra/chat org.example.Chat --start-hidden\nX-Flatpak=org.example.Chat\n";

fn entry(env: &MockVaultEnv, name: &str, content: &str) -> PathBuf {
    let dir = env.home.join(".config/autostart");
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join(name);
    fs::write(&path, content).unwrap();
    path
}

fn encrypted(name: &str) -> MockVaultEnv {
    let env = MockVaultEnv::new(name);
    env.add_flatpak(APP, "Chat", "1.0");
    let profile = env.home.join(".var/app").join(APP);
    fs::create_dir_all(&profile).unwrap();
    fs::write(profile.join("session"), "linked").unwrap();
    env
}

fn encrypt(env: &MockVaultEnv) {
    let out = encrypt_flatpak_app_with_env(APP, Some(PASSWORD.into()), env);
    assert!(out.success, "{}", out.message);
}

fn exec(path: &Path) -> String {
    fs::read_to_string(path)
        .unwrap()
        .lines()
        .find_map(|l| l.strip_prefix("Exec=").map(str::to_owned))
        .unwrap()
}

fn wrapped(env: &MockVaultEnv, cmd: &str) -> String {
    let home = env.home.display();
    format!(
        "env VAULT_DEVICE={home}/.local/share/plasma-vault/flatpak-{APP}.enc VAULT_MOUNT={home}/.var/app/{APP} VAULT_NAME={APP} {home}/.local/bin/lanzar-con-boveda {cmd}"
    )
}

#[test]
fn encryption_covers_login_entries_and_decryption_restores_them() {
    let env = encrypted("autostart");
    let chat = entry(&env, "org.example.Chat.desktop", ENTRY);
    let others = [
        "[Desktop Entry]\nExec=flatpak run org.example.ChatExtra\n",
        "[Desktop Entry]\nExec=/usr/bin/tool --profile org.example.Chat\n",
    ]
    .map(|text| {
        let name = format!("other-{}.desktop", text.len());
        (entry(&env, &name, text), text)
    });

    encrypt(&env);
    let original = "flatpak run --command=/app/extra/chat org.example.Chat --start-hidden";
    assert_eq!(
        fs::read_to_string(&chat).unwrap(),
        ENTRY.replace(original, &wrapped(&env, original))
    );
    assert!(protect_autostart_with_env(&env).is_empty());

    let out = decrypt_flatpak_app_with_env(APP, Some(PASSWORD.into()), &env);
    assert!(out.success, "{}", out.message);
    assert_eq!(fs::read_to_string(&chat).unwrap(), ENTRY);
    assert!(protect_autostart_with_env(&env).is_empty());
    for (path, text) in others {
        assert_eq!(fs::read_to_string(path).unwrap(), text);
    }
}

#[test]
fn entries_written_after_encryption_are_covered_whatever_their_name_or_form() {
    let env = encrypted("autostart-later");
    encrypt(&env);
    for (name, cmd) in [
        ("a.desktop", "/usr/bin/flatpak run org.example.Chat//stable"),
        (
            "b.desktop",
            "flatpak run app/org.example.Chat/x86_64/stable",
        ),
        (
            "c.desktop",
            "sh -c \"sleep 5; flatpak run org.example.Chat\"",
        ),
        (
            "d.desktop",
            "/var/lib/flatpak/exports/bin/org.example.Chat --hidden",
        ),
    ] {
        let path = entry(&env, name, &format!("[Desktop Entry]\nExec={cmd}\n"));
        assert_eq!(protect_autostart_with_env(&env).len(), 1, "{cmd}");
        assert_eq!(exec(&path), wrapped(&env, cmd));
    }

    // The application enables its setting again and the portal replaces the entry.
    let path = entry(&env, "a.desktop", ENTRY);
    assert_eq!(protect_autostart_with_env(&env).len(), 1);
    assert!(exec(&path).contains("lanzar-con-boveda"));
}

#[test]
fn a_linked_entry_is_replaced_without_touching_the_exported_file() {
    let env = encrypted("autostart-link");
    encrypt(&env);
    let exported = env.home.join("exported.desktop");
    fs::write(&exported, ENTRY).unwrap();
    let dir = env.home.join(".config/autostart");
    fs::create_dir_all(&dir).unwrap();
    let link = dir.join("chat.desktop");
    std::os::unix::fs::symlink(&exported, &link).unwrap();

    assert_eq!(protect_autostart_with_env(&env).len(), 1);
    assert!(!link.is_symlink());
    assert!(exec(&link).contains("lanzar-con-boveda"));
    assert_eq!(fs::read_to_string(&exported).unwrap(), ENTRY);
}

#[test]
fn entries_are_only_released_once_the_vault_is_gone() {
    let env = encrypted("autostart-gone");
    let chat = entry(&env, "chat.desktop", ENTRY);
    encrypt(&env);
    let protected = fs::read_to_string(&chat).unwrap();
    let rc = env.home.join(".config/plasmavaultrc");

    // Neither an unreadable list nor a missing record is enough while the vault exists.
    fs::rename(&rc, rc.with_extension("old")).unwrap();
    assert!(protect_autostart_with_env(&env).is_empty());
    fs::write(&rc, "[EncryptedDevices]\n").unwrap();
    assert!(protect_autostart_with_env(&env).is_empty());
    assert_eq!(fs::read_to_string(&chat).unwrap(), protected);

    fs::remove_dir_all(
        env.home
            .join(format!(".local/share/plasma-vault/flatpak-{APP}.enc")),
    )
    .unwrap();
    assert_eq!(protect_autostart_with_env(&env).len(), 1);
    assert_eq!(fs::read_to_string(&chat).unwrap(), ENTRY);
}
