#[path = "universal_flatpak_vaulting/autostart.rs"]
mod autostart;
#[path = "universal_flatpak_vaulting/environment.rs"]
mod environment;
#[path = "universal_flatpak_vaulting/interrupted.rs"]
mod interrupted;
#[path = "universal_flatpak_vaulting/lifecycle.rs"]
mod lifecycle;

use aegis_core::config::AegisConfig;
use aegis_core::vault_manager::{
    FlatpakVaultMode, decrypt_flatpak_app_with_env, dismiss_flatpak_suggestion_with_env,
    encrypt_flatpak_app_with_env, list_flatpak_apps_for_config_with_env,
    list_flatpak_apps_with_env, open_vault_by_name_or_app_with_env,
    pending_vault_suggestions_with_env, reset_flatpak_suggestion_with_env,
    resolve_vault_device_with_env, validate_flatpak_id,
};
use aegis_core::wallet::{
    change_master_password_with_env, get_vault_key_with_env, list_wallet_vault_ids_with_env,
    wallet_status_with_env,
};
use environment::MockVaultEnv;
use std::fs;
use std::path::PathBuf;

#[test]
fn validate_flatpak_id_checks_format() {
    assert!(validate_flatpak_id("org.telegram.desktop").is_ok());
    assert!(validate_flatpak_id("md.obsidian.Obsidian").is_ok());
    assert!(validate_flatpak_id("com.valvesoftware.Steam").is_ok());
    assert!(validate_flatpak_id("no_dots").is_err());
    assert!(validate_flatpak_id("../escape").is_err());
    assert!(validate_flatpak_id("org..double").is_err());
    assert!(validate_flatpak_id("bad id with spaces").is_err());
}

#[test]
fn list_flatpak_apps_classifies_direct_and_unprotected() {
    let env = MockVaultEnv::new("classify");
    env.add_flatpak("org.telegram.desktop", "Telegram Desktop", "5.9");
    env.add_flatpak("md.obsidian.Obsidian", "Obsidian", "1.7.7");

    let tg_enc = env
        .home
        .join(".local/share/plasma-vault/flatpak-org.telegram.desktop.enc");
    let tg_mp = env.home.join(".var/app/org.telegram.desktop");
    fs::create_dir_all(&tg_enc).unwrap();
    fs::create_dir_all(&tg_mp).unwrap();
    fs::write(tg_enc.join("gocryptfs.conf"), "{}").unwrap();
    fs::write(
        env.home.join(".config/plasmavaultrc"),
        format!(
            "[{}]\nbackend=gocryptfs\nmountPoint={}\nname=Flatpak: Telegram Desktop\n\n[EncryptedDevices]\n{}=true\n",
            tg_enc.display(),
            tg_mp.display(),
            tg_enc.display()
        ),
    )
    .unwrap();

    let obs_dir = env.home.join(".var/app/md.obsidian.Obsidian/config");
    fs::create_dir_all(&obs_dir).unwrap();
    fs::write(obs_dir.join("notes.md"), "secret markdown notes").unwrap();

    let apps = list_flatpak_apps_with_env(&env);
    assert_eq!(apps.len(), 2);

    assert_eq!(apps[0].app_id, "org.telegram.desktop");
    assert_eq!(apps[0].mode, FlatpakVaultMode::DirectVault);
    assert!(!apps[0].vault_open);

    assert_eq!(apps[1].app_id, "md.obsidian.Obsidian");
    assert_eq!(apps[1].mode, FlatpakVaultMode::Unprotected);
    assert!(apps[1].data_size_bytes > 0);
}

#[test]
fn encrypt_and_decrypt_flatpak_app_full_roundtrip() {
    let env = MockVaultEnv::new("roundtrip");
    env.add_flatpak("md.obsidian.Obsidian", "Obsidian", "1.7.7");

    let work_enc = env.home.join(".local/share/plasma-vault/Work.enc");
    let work_mp = env.home.join("Vaults/Work");
    fs::write(
        env.home.join(".config/plasmavaultrc"),
        format!(
            "[{}]\nbackend=gocryptfs\nmountPoint={}\nname=Work\n\n[EncryptedDevices]\n{}=true\n",
            work_enc.display(),
            work_mp.display(),
            work_enc.display()
        ),
    )
    .unwrap();

    let obs_app_dir = env.home.join(".var/app/md.obsidian.Obsidian");
    fs::create_dir_all(obs_app_dir.join("config/obsidian")).unwrap();
    fs::create_dir_all(obs_app_dir.join("data")).unwrap();
    fs::write(
        obs_app_dir.join("config/obsidian/vault.json"),
        r#"{"secret":"journal-key"}"#,
    )
    .unwrap();
    fs::write(
        obs_app_dir.join("data/notes.md"),
        "# Private Notes\nTop secret",
    )
    .unwrap();

    let enc_res = encrypt_flatpak_app_with_env(
        "md.obsidian.Obsidian",
        Some("UltraStrongPass!42".into()),
        &env,
    );
    assert!(enc_res.success, "encrypt failed: {}", enc_res.message);

    let obs_enc = env
        .home
        .join(".local/share/plasma-vault/flatpak-md.obsidian.Obsidian.enc");
    assert!(obs_enc.join("gocryptfs.conf").exists());
    assert_eq!(
        fs::read_to_string(obs_enc.join(".sim_cipher_store/data/notes.md")).unwrap(),
        "# Private Notes\nTop secret"
    );

    assert!(obs_app_dir.is_dir());
    assert!(fs::read_dir(&obs_app_dir).unwrap().next().is_none());

    let has_backup = fs::read_dir(env.home.join(".var/app"))
        .unwrap()
        .flatten()
        .any(|e| e.file_name().to_string_lossy().contains(".aegis-backup-"));
    assert!(!has_backup);

    let rc = fs::read_to_string(env.home.join(".config/plasmavaultrc")).unwrap();
    assert!(rc.contains(&format!("[{}]", obs_enc.display())));
    assert!(rc.contains(&format!("mountPoint={}", obs_app_dir.display())));
    assert!(rc.contains("name=Flatpak: Obsidian"));
    assert!(rc.contains("name=Work"));

    let desktop = fs::read_to_string(
        env.home
            .join(".local/share/applications/md.obsidian.Obsidian.desktop"),
    )
    .unwrap();
    assert!(desktop.contains("DBusActivatable=false"));
    assert!(desktop.contains(&format!("VAULT_DEVICE={}", obs_enc.display())));
    assert!(desktop.contains(&format!("VAULT_MOUNT={}", obs_app_dir.display())));
    assert!(desktop.contains("lanzar-con-boveda"));

    let apps = list_flatpak_apps_with_env(&env);
    assert_eq!(apps[0].mode, FlatpakVaultMode::DirectVault);
    assert!(apps[0].launcher_wrapped);

    assert_eq!(
        resolve_vault_device_with_env("Work", &env),
        work_enc.to_string_lossy()
    );
    assert_eq!(
        resolve_vault_device_with_env("md.obsidian.Obsidian", &env),
        obs_enc.to_string_lossy()
    );

    let idem = encrypt_flatpak_app_with_env("md.obsidian.Obsidian", None, &env);
    assert!(idem.success);

    let wrong_pw =
        decrypt_flatpak_app_with_env("md.obsidian.Obsidian", Some("WrongPassword".into()), &env);
    assert!(!wrong_pw.success);
    assert!(obs_enc.join("gocryptfs.conf").exists());

    let dec_res = decrypt_flatpak_app_with_env(
        "md.obsidian.Obsidian",
        Some("UltraStrongPass!42".into()),
        &env,
    );
    assert!(dec_res.success, "decrypt failed: {}", dec_res.message);

    assert_eq!(
        fs::read_to_string(obs_app_dir.join("config/obsidian/vault.json")).unwrap(),
        r#"{"secret":"journal-key"}"#
    );
    assert_eq!(
        fs::read_to_string(obs_app_dir.join("data/notes.md")).unwrap(),
        "# Private Notes\nTop secret"
    );
    assert!(!obs_enc.exists());
    assert!(
        !env.home
            .join(".local/share/applications/md.obsidian.Obsidian.desktop")
            .exists()
    );

    let rc_after = fs::read_to_string(env.home.join(".config/plasmavaultrc")).unwrap();
    assert!(!rc_after.contains("flatpak-md.obsidian.Obsidian.enc"));
    assert!(rc_after.contains("name=Work"));
    assert!(rc_after.contains(&format!("{}=true", work_enc.display())));
}

#[test]
fn encrypt_refuses_running_app_and_locked_external_vault() {
    let env = MockVaultEnv::new("guards");
    env.add_flatpak("org.signal.Signal", "Signal", "7.30");
    env.add_flatpak("org.mozilla.firefox", "Firefox", "162.0");
    env.set_running("org.signal.Signal", true);

    let running_res =
        encrypt_flatpak_app_with_env("org.signal.Signal", Some("Pass123!".into()), &env);
    assert!(!running_res.success);
    assert!(running_res.message.contains("Cierra Signal"));

    // Firefox points into ~/Vaults/Privado which is NOT mounted
    let ff_dir = env.home.join(".var/app/org.mozilla.firefox/.mozilla");
    fs::create_dir_all(&ff_dir).unwrap();
    let target = env.home.join("Vaults/Privado/perfiles/mozilla/firefox");
    std::os::unix::fs::symlink(&target, ff_dir.join("firefox")).unwrap();

    let locked_res =
        encrypt_flatpak_app_with_env("org.mozilla.firefox", Some("Pass123!".into()), &env);
    assert!(!locked_res.success);
    assert!(locked_res.message.contains("Abre la bóveda «Privado»"));
}

#[test]
fn encrypt_migrates_legacy_firefox_symlinks_and_cleans_overrides() {
    let env = MockVaultEnv::new("migrate-firefox");
    env.add_flatpak("org.mozilla.firefox", "Firefox", "162.0");

    // Mount external legacy vault ~/Vaults/Privado with Firefox profile & cache
    let priv_mp = env.simulate_mounted_vault("Privado");
    let prof_src = priv_mp.join("perfiles/mozilla/firefox");
    let cache_src = priv_mp.join("cache/mozilla");
    fs::create_dir_all(&prof_src).unwrap();
    fs::create_dir_all(&cache_src).unwrap();
    fs::write(prof_src.join("places.sqlite"), "BOOKMARKS_AND_HISTORY").unwrap();
    fs::write(cache_src.join("cache2.idx"), "CACHE_DATA").unwrap();

    // Seed ~/.var/app/org.mozilla.firefox with legacy symlinks
    let ff_app = env.home.join(".var/app/org.mozilla.firefox");
    fs::create_dir_all(ff_app.join(".mozilla")).unwrap();
    fs::create_dir_all(ff_app.join("cache")).unwrap();
    std::os::unix::fs::symlink(&prof_src, ff_app.join(".mozilla/firefox")).unwrap();
    std::os::unix::fs::symlink(&cache_src, ff_app.join("cache/mozilla")).unwrap();

    // Seed Flatpak override with NVIDIA Wayland vars + old Vaults/Privado paths
    let ov_dir = env.home.join(".local/share/flatpak/overrides");
    fs::create_dir_all(&ov_dir).unwrap();
    fs::write(
        ov_dir.join("org.mozilla.firefox"),
        format!(
            "[Context]\nsockets=!cups;!fallback-x11;!x11;\ndevices=!all;dri;\nfilesystems=!home;xdg-download;{};!host;{};\n\n[Environment]\nNVD_BACKEND=direct\nMOZ_ENABLE_WAYLAND=1\n",
            cache_src.display(),
            priv_mp.join("perfiles/mozilla").display()
        ),
    )
    .unwrap();

    let res = encrypt_flatpak_app_with_env(
        "org.mozilla.firefox",
        Some("FirefoxDirectPass!".into()),
        &env,
    );
    assert!(res.success, "firefox migration failed: {}", res.message);
    assert!(
        res.message
            .contains("Enlaces importados de otras bóvedas · 2")
    );

    let enc = env
        .home
        .join(".local/share/plasma-vault/flatpak-org.mozilla.firefox.enc");
    let migrated_prof = enc.join(".sim_cipher_store/.mozilla/firefox");
    let migrated_cache = enc.join(".sim_cipher_store/cache/mozilla");
    assert!(
        !migrated_prof
            .symlink_metadata()
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert!(
        !migrated_cache
            .symlink_metadata()
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(
        fs::read_to_string(migrated_prof.join("places.sqlite")).unwrap(),
        "BOOKMARKS_AND_HISTORY"
    );
    assert_eq!(
        fs::read_to_string(migrated_cache.join("cache2.idx")).unwrap(),
        "CACHE_DATA"
    );

    // Override cleaned of /Vaults/ while preserving !home, !host, !x11, and NVIDIA env vars
    let ov_after = fs::read_to_string(ov_dir.join("org.mozilla.firefox")).unwrap();
    assert!(!ov_after.contains("/Vaults/"));
    assert!(ov_after.contains("filesystems=!home;xdg-download;!host;"));
    assert!(ov_after.contains("NVD_BACKEND=direct"));
    assert!(ov_after.contains("MOZ_ENABLE_WAYLAND=1"));
}

#[test]
fn encrypt_migrates_legacy_steam_and_rewrites_internal_symlinks() {
    let env = MockVaultEnv::new("migrate-steam");
    env.add_flatpak("com.valvesoftware.Steam", "Steam", "1.0.0.87");

    let steam_vault = env.simulate_mounted_vault("Steam");
    let v_steam = steam_vault.join("Steam");
    let v_dot_steam = steam_vault.join("dot-steam");
    fs::create_dir_all(v_steam.join("steamrt64")).unwrap();
    fs::create_dir_all(v_steam.join("config")).unwrap();
    fs::write(v_steam.join("config/loginusers.vdf"), "STEAM_LOGIN_SESSION").unwrap();
    fs::create_dir_all(&v_dot_steam).unwrap();
    // Internal cross-symlinks created by Steam pointing into ~/Vaults/Steam/Steam
    std::os::unix::fs::symlink(v_steam.join("steamrt64"), v_dot_steam.join("bin64")).unwrap();
    std::os::unix::fs::symlink(format!("{}/", v_steam.display()), v_dot_steam.join("root"))
        .unwrap();

    let app_dir = env.home.join(".var/app/com.valvesoftware.Steam");
    fs::create_dir_all(app_dir.join(".local/share")).unwrap();
    std::os::unix::fs::symlink(&v_steam, app_dir.join(".local/share/Steam")).unwrap();
    std::os::unix::fs::symlink(&v_dot_steam, app_dir.join(".steam")).unwrap();
    std::os::unix::fs::symlink(".local/share", app_dir.join("data")).unwrap();

    // Existing Steam override with ~/Juegos/SteamLibrary + legacy ~/Vaults/Steam
    let ov_dir = env.home.join(".local/share/flatpak/overrides");
    fs::create_dir_all(&ov_dir).unwrap();
    let juegos_lib = env.home.join("Juegos/SteamLibrary");
    fs::write(
        ov_dir.join("com.valvesoftware.Steam"),
        format!(
            "[Context]\ndevices=all;\nfilesystems={};{};!home;!host;\n",
            juegos_lib.display(),
            steam_vault.display()
        ),
    )
    .unwrap();

    let res = encrypt_flatpak_app_with_env(
        "com.valvesoftware.Steam",
        Some("SteamDirectPass!".into()),
        &env,
    );
    assert!(res.success, "steam migration failed: {}", res.message);

    let enc = env
        .home
        .join(".local/share/plasma-vault/flatpak-com.valvesoftware.Steam.enc");
    assert_eq!(
        fs::read_to_string(enc.join(".sim_cipher_store/.local/share/Steam/config/loginusers.vdf"))
            .unwrap(),
        "STEAM_LOGIN_SESSION"
    );
    // Relative symlink `data -> .local/share` preserved
    assert_eq!(
        fs::read_link(enc.join(".sim_cipher_store/data")).unwrap(),
        PathBuf::from(".local/share")
    );
    // Internal cross-symlinks inside .steam rewritten to portable relative symlinks!
    assert_eq!(
        fs::read_link(enc.join(".sim_cipher_store/.steam/bin64")).unwrap(),
        PathBuf::from("../.local/share/Steam/steamrt64")
    );
    assert_eq!(
        fs::read_link(enc.join(".sim_cipher_store/.steam/root")).unwrap(),
        PathBuf::from("../.local/share/Steam")
    );

    // Override preserves ~/Juegos/SteamLibrary and removes ~/Vaults/Steam
    let ov_after = fs::read_to_string(ov_dir.join("com.valvesoftware.Steam")).unwrap();
    assert!(ov_after.contains(&juegos_lib.to_string_lossy().to_string()));
    assert!(!ov_after.contains("/Vaults/"));
}

#[test]
fn encrypt_rollback_preserves_data_on_mount_failure() {
    let env = MockVaultEnv::new("rollback");
    env.add_flatpak("org.keepassxc.KeePassXC", "KeePassXC", "2.7.9");

    let kp_dir = env.home.join(".var/app/org.keepassxc.KeePassXC/data");
    fs::create_dir_all(&kp_dir).unwrap();
    fs::write(kp_dir.join("passwords.kdbx"), "PRECIOUS_KDBX_BYTES").unwrap();

    env.fail_mount_on_call(2);

    let res =
        encrypt_flatpak_app_with_env("org.keepassxc.KeePassXC", Some("StrongPass!".into()), &env);
    assert!(!res.success);
    assert!(res.message.contains("perfil original está intacto"));

    assert_eq!(
        fs::read_to_string(kp_dir.join("passwords.kdbx")).unwrap(),
        "PRECIOUS_KDBX_BYTES"
    );
    let enc_dir = env
        .home
        .join(".local/share/plasma-vault/flatpak-org.keepassxc.KeePassXC.enc");
    assert!(!enc_dir.exists());
}

#[test]
fn steam_fresh_install_keeps_local_steamapps_outside_fuse() {
    let env = MockVaultEnv::new("steam-fresh");
    env.add_flatpak("com.valvesoftware.Steam", "Steam", "1.0.0.87");

    let steam_app = env.home.join(".var/app/com.valvesoftware.Steam");
    let steamapps = steam_app.join("data/Steam/steamapps/common/GTA_VI");
    fs::create_dir_all(&steamapps).unwrap();
    fs::write(steamapps.join("gta6.bin"), "100GB_GAME_DATA").unwrap();
    fs::create_dir_all(steam_app.join("data/Steam/config")).unwrap();
    fs::write(
        steam_app.join("data/Steam/config/loginusers.vdf"),
        "steam_session_token",
    )
    .unwrap();

    let res = encrypt_flatpak_app_with_env(
        "com.valvesoftware.Steam",
        Some("SteamVaultPass!".into()),
        &env,
    );
    assert!(res.success, "steam encrypt failed: {}", res.message);
    assert!(res.message.contains("SteamLibrary"));

    assert_eq!(
        fs::read_to_string(env.home.join("SteamLibrary/common/GTA_VI/gta6.bin")).unwrap(),
        "100GB_GAME_DATA"
    );

    let enc = env
        .home
        .join(".local/share/plasma-vault/flatpak-com.valvesoftware.Steam.enc");
    assert_eq!(
        fs::read_to_string(enc.join(".sim_cipher_store/data/Steam/config/loginusers.vdf")).unwrap(),
        "steam_session_token"
    );
    let link_target = fs::read_link(enc.join(".sim_cipher_store/data/Steam/steamapps")).unwrap();
    assert_eq!(link_target, env.home.join("SteamLibrary"));

    let overrides = env.flatpak_overrides();
    assert!(overrides.iter().any(|args| {
        args.iter()
            .any(|a| a == &format!("--filesystem={}", env.home.join("SteamLibrary").display()))
    }));
}

#[test]
fn sensitive_flatpak_suggestions_and_permanent_dismissal() {
    let env = MockVaultEnv::new("suggestions");
    let cfg = AegisConfig::default();

    env.add_flatpak("org.telegram.desktop", "Telegram Desktop", "5.9");
    env.add_flatpak("com.rtosta.zapzap", "ZapZap", "5.5");
    env.add_flatpak("org.kde.kcalc", "KCalc", "26.08");

    // 1) Telegram & ZapZap are in recommended_vault_flatpaks; KCalc is not
    let pending = pending_vault_suggestions_with_env(&cfg, &env);
    let ids: Vec<&str> = pending.iter().map(|a| a.app_id.as_str()).collect();
    assert_eq!(ids, vec!["org.telegram.desktop", "com.rtosta.zapzap"]);

    // 2) Dismiss ZapZap permanently -> persisted in ~/.config/aegis/vault-suggestions.json
    let dis = dismiss_flatpak_suggestion_with_env("com.rtosta.zapzap", &env);
    assert!(dis.success);
    assert!(
        env.home
            .join(".config/aegis/vault-suggestions.json")
            .exists()
    );

    let pending_after_dismiss = pending_vault_suggestions_with_env(&cfg, &env);
    assert_eq!(pending_after_dismiss.len(), 1);
    assert_eq!(pending_after_dismiss[0].app_id, "org.telegram.desktop");

    let all_apps = list_flatpak_apps_for_config_with_env(&cfg, &env);
    let zap = all_apps
        .iter()
        .find(|a| a.app_id == "com.rtosta.zapzap")
        .unwrap();
    assert!(zap.recommended_to_encrypt);
    assert!(zap.suggestion_dismissed);

    // 3) Encrypting Telegram removes it from pending suggestions automatically
    let enc = encrypt_flatpak_app_with_env("org.telegram.desktop", Some("TgPass!99".into()), &env);
    assert!(enc.success);
    assert!(pending_vault_suggestions_with_env(&cfg, &env).is_empty());

    // 4) Resetting dismissal for ZapZap brings its suggestion back
    let rst = reset_flatpak_suggestion_with_env(Some("com.rtosta.zapzap"), &env);
    assert!(rst.success);
    let pending_after_reset = pending_vault_suggestions_with_env(&cfg, &env);
    assert_eq!(pending_after_reset.len(), 1);
    assert_eq!(pending_after_reset[0].app_id, "com.rtosta.zapzap");
}

#[test]
fn oo7_master_wallet_manages_unique_per_vault_keys_and_master_rotation() {
    let env = MockVaultEnv::new("oo7-wallet");
    env.add_flatpak("md.obsidian.Obsidian", "Obsidian", "1.7.7");
    env.add_flatpak("org.telegram.desktop", "Telegram Desktop", "5.9");

    let obs_dir = env.home.join(".var/app/md.obsidian.Obsidian/data");
    fs::create_dir_all(&obs_dir).unwrap();
    fs::write(obs_dir.join("journal.md"), "SECRET_JOURNAL").unwrap();

    let tg_dir = env.home.join(".var/app/org.telegram.desktop/data");
    fs::create_dir_all(&tg_dir).unwrap();
    fs::write(tg_dir.join("tdata.bin"), "TELEGRAM_CHATS").unwrap();

    let master_v1 = "OneMasterPassword!2026";
    let master_v2 = "RotatedMasterPass!2027";

    // 1) Encrypt both apps using ONLY the single Master Password -> oo7 generates unique 256-bit key per app!
    let r1 = encrypt_flatpak_app_with_env("md.obsidian.Obsidian", Some(master_v1.into()), &env);
    assert!(r1.success, "obsidian encrypt failed: {}", r1.message);
    let r2 = encrypt_flatpak_app_with_env("org.telegram.desktop", Some(master_v1.into()), &env);
    assert!(r2.success, "telegram encrypt failed: {}", r2.message);

    // Wallet status reflects both vaults managed by oo7
    let wst = wallet_status_with_env(&env);
    assert!(wst.initialized);
    assert_eq!(
        wst.managed_vaults,
        vec![
            "md.obsidian.Obsidian".to_string(),
            "org.telegram.desktop".to_string()
        ]
    );

    // Each app received a distinct, high-entropy 43-char random key (NOT the master password!)
    let obs_key = get_vault_key_with_env("md.obsidian.Obsidian", master_v1, &env)
        .unwrap()
        .unwrap();
    let tg_key = get_vault_key_with_env("org.telegram.desktop", master_v1, &env)
        .unwrap()
        .unwrap();
    assert_eq!(obs_key.len(), 43);
    assert_eq!(tg_key.len(), 43);
    assert_ne!(obs_key, master_v1);
    assert_ne!(obs_key, tg_key);

    // 2) Wrong Master Password is rejected immediately by oo7
    let bad_open = open_vault_by_name_or_app_with_env(
        "md.obsidian.Obsidian",
        Some("WrongMaster!".into()),
        &env,
    );
    assert!(!bad_open.success);

    // 3) Correct Master Password unlocks Obsidian via oo7 -> mounts gocryptfs with its unique 256-bit key!
    let good_open =
        open_vault_by_name_or_app_with_env("md.obsidian.Obsidian", Some(master_v1.into()), &env);
    assert!(
        good_open.success,
        "open via oo7 failed: {}",
        good_open.message
    );
    assert_eq!(
        fs::read_to_string(
            env.home
                .join(".var/app/md.obsidian.Obsidian/data/journal.md")
        )
        .unwrap(),
        "SECRET_JOURNAL"
    );

    // 4) Rotate Master Password in oo7 -> re-encrypts both vault keys atomically
    change_master_password_with_env(master_v1, master_v2, &env).unwrap();
    assert!(get_vault_key_with_env("org.telegram.desktop", master_v1, &env).is_err());
    assert_eq!(
        get_vault_key_with_env("org.telegram.desktop", master_v2, &env)
            .unwrap()
            .unwrap(),
        tg_key
    );

    // 5) Decrypting Telegram with the NEW Master Password restores files and removes Telegram from oo7 wallet
    let dec_tg = decrypt_flatpak_app_with_env("org.telegram.desktop", Some(master_v2.into()), &env);
    assert!(
        dec_tg.success,
        "decrypt telegram failed: {}",
        dec_tg.message
    );
    assert_eq!(
        fs::read_to_string(
            env.home
                .join(".var/app/org.telegram.desktop/data/tdata.bin")
        )
        .unwrap(),
        "TELEGRAM_CHATS"
    );
    let remaining = list_wallet_vault_ids_with_env(master_v2, &env).unwrap();
    assert_eq!(remaining, vec!["md.obsidian.Obsidian".to_string()]);
}
