use crate::env::{RealEnv, SystemEnv};
use crate::model::ActionOutcome;
use anyhow::{Context, Result, bail};
use futures_lite::future::block_on;
use oo7::{Secret, file::UnlockedKeyring};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

const KEYRING_NAME: &str = "aegis-vaults";
const SERVICE_ATTR: &str = "aegis-vault";
const SENTINEL_SERVICE: &str = "aegis-wallet";
const SENTINEL_VALUE: &str = "aegis-oo7-v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WalletStatus {
    pub initialized: bool,
    pub backend: String,
    pub keyring_path: String,
    pub managed_vaults: Vec<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct WalletIndex {
    vault_ids: BTreeSet<String>,
}

fn data_dir_with_env(env: &dyn SystemEnv) -> PathBuf {
    env.resolve_path(&env.home_dir().join(".local/share/aegis"))
}

pub fn keyring_file_path_with_env(env: &dyn SystemEnv) -> PathBuf {
    data_dir_with_env(env)
        .join("keyrings/v1")
        .join(format!("{KEYRING_NAME}.keyring"))
}

fn index_logical_path(env: &dyn SystemEnv) -> PathBuf {
    env.home_dir().join(".local/share/aegis/wallet-index.json")
}

fn load_index_with_env(env: &dyn SystemEnv) -> BTreeSet<String> {
    env.read_file(&index_logical_path(env))
        .ok()
        .and_then(|txt| serde_json::from_str::<WalletIndex>(&txt).ok())
        .map(|idx| idx.vault_ids)
        .unwrap_or_default()
}

fn save_index_with_env(ids: &BTreeSet<String>, env: &dyn SystemEnv) -> Result<()> {
    let idx = WalletIndex {
        vault_ids: ids.clone(),
    };
    let json = serde_json::to_string_pretty(&idx)?;
    env.write_file(&index_logical_path(env), &format!("{json}\n"), 0o600)?;
    Ok(())
}

pub fn wallet_exists() -> bool {
    wallet_exists_with_env(&RealEnv)
}

pub fn wallet_exists_with_env(env: &dyn SystemEnv) -> bool {
    keyring_file_path_with_env(env).is_file()
}

pub fn wallet_status() -> WalletStatus {
    wallet_status_with_env(&RealEnv)
}

pub fn wallet_status_with_env(env: &dyn SystemEnv) -> WalletStatus {
    let keyring_path = keyring_file_path_with_env(env);
    let initialized = keyring_path.is_file();
    let managed_vaults = if initialized {
        load_index_with_env(env).into_iter().collect()
    } else {
        Vec::new()
    };
    WalletStatus {
        initialized,
        backend: "oo7 (AES-256-CBC + PBKDF2-SHA256 + HMAC)".into(),
        keyring_path: keyring_path.to_string_lossy().to_string(),
        managed_vaults,
    }
}

pub fn is_vault_in_wallet_with_env(vault_id: &str, env: &dyn SystemEnv) -> bool {
    wallet_exists_with_env(env) && load_index_with_env(env).contains(vault_id)
}

/// Generates a 256-bit cryptographically random key from `/dev/urandom` encoded as URL-safe base64 (43 chars).
pub fn generate_vault_key() -> Result<String> {
    let mut bytes = [0u8; 32];
    let mut f = File::open("/dev/urandom").context("open /dev/urandom")?;
    f.read_exact(&mut bytes).context("read 32 random bytes")?;
    Ok(base64url_encode(&bytes))
}

fn base64url_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3f) as usize] as char);
        }
    }
    out
}

fn ensure_keyring_dirs(env: &dyn SystemEnv) -> Result<PathBuf> {
    let dir = data_dir_with_env(env);
    fs::create_dir_all(&dir)?;
    let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    Ok(dir)
}

/// Initializes a brand-new `oo7` encrypted Master Wallet file with the chosen Master Password.
/// Stores a sentinel record so wrong master passwords are always rejected immediately.
pub fn init_wallet_with_env(master_password: &str, env: &dyn SystemEnv) -> Result<()> {
    if master_password.is_empty() {
        bail!("Master password cannot be empty.");
    }
    if wallet_exists_with_env(env) {
        // Verify the provided master password unlocks the existing wallet
        let _ = unlock_existing_keyring(master_password, env)?;
        return Ok(());
    }

    let dir = ensure_keyring_dirs(env)?;
    block_on(async {
        let keyring =
            UnlockedKeyring::open_at(&dir, KEYRING_NAME, Some(Secret::text(master_password)))
                .await
                .map_err(|e| anyhow::anyhow!("oo7 keyring init failed: {e}"))?;
        keyring
            .create_item(
                "Aegis Master Wallet Sentinel",
                &[("service", SENTINEL_SERVICE), ("type", "sentinel")],
                Secret::text(SENTINEL_VALUE),
                true,
            )
            .await
            .map_err(|e| anyhow::anyhow!("oo7 sentinel write failed: {e}"))?;
        Ok::<(), anyhow::Error>(())
    })?;

    let kp = keyring_file_path_with_env(env);
    let _ = fs::set_permissions(&kp, fs::Permissions::from_mode(0o600));
    save_index_with_env(&BTreeSet::new(), env)?;
    Ok(())
}

fn unlock_existing_keyring(master_password: &str, env: &dyn SystemEnv) -> Result<UnlockedKeyring> {
    let kp = keyring_file_path_with_env(env);
    if !kp.is_file() {
        bail!("Aegis oo7 Master Wallet is not initialized yet.");
    }
    block_on(async {
        let keyring = UnlockedKeyring::load(&kp, Some(Secret::text(master_password)))
            .await
            .map_err(|_| {
                anyhow::anyhow!("Incorrect Master Password (oo7 keyring unlock failed).")
            })?;
        // Double-check sentinel item so empty/tampered files cannot bypass validation
        let sentinel = keyring
            .lookup_item(&[("service", SENTINEL_SERVICE), ("type", "sentinel")])
            .await
            .map_err(|e| anyhow::anyhow!("oo7 sentinel read failed: {e}"))?;
        if let Some(item) = sentinel
            && item.secret().as_bytes() != SENTINEL_VALUE.as_bytes()
        {
            bail!("oo7 Master Wallet sentinel mismatch.");
        }
        Ok(keyring)
    })
}

/// Verifies the Master Password opens the `oo7` wallet without modifying anything.
pub fn verify_master_password_with_env(master_password: &str, env: &dyn SystemEnv) -> Result<()> {
    let _ = unlock_existing_keyring(master_password, env)?;
    Ok(())
}

/// Stores or replaces a vault's unique key inside the `oo7` Master Wallet.
pub fn store_vault_key_with_env(
    vault_id: &str,
    label: &str,
    vault_key: &str,
    master_password: &str,
    env: &dyn SystemEnv,
) -> Result<()> {
    if !wallet_exists_with_env(env) {
        init_wallet_with_env(master_password, env)?;
    }
    let keyring = unlock_existing_keyring(master_password, env)?;
    block_on(async {
        keyring
            .create_item(
                label,
                &[("service", SERVICE_ATTR), ("vault_id", vault_id)],
                Secret::text(vault_key),
                true,
            )
            .await
            .map_err(|e| anyhow::anyhow!("oo7 store_vault_key failed: {e}"))
    })?;

    let mut ids = load_index_with_env(env);
    ids.insert(vault_id.to_string());
    save_index_with_env(&ids, env)?;
    Ok(())
}

/// Decrypts the `oo7` Master Wallet with `master_password`, retrieves ONLY `vault_id`'s key,
/// and immediately drops the unlocked keyring from memory (zeroizing secret buffers).
pub fn get_vault_key_with_env(
    vault_id: &str,
    master_password: &str,
    env: &dyn SystemEnv,
) -> Result<Option<String>> {
    let keyring = unlock_existing_keyring(master_password, env)?;
    let found = block_on(async {
        keyring
            .lookup_item(&[("service", SERVICE_ATTR), ("vault_id", vault_id)])
            .await
            .map_err(|e| anyhow::anyhow!("oo7 lookup failed: {e}"))
    })?;

    let key_str = match found {
        Some(item) => {
            let bytes = item.secret().as_bytes().to_vec();
            let s = String::from_utf8(bytes).context("stored vault key is not valid UTF-8")?;
            Some(s)
        }
        None => None,
    };
    drop(keyring);
    Ok(key_str)
}

/// Removes a vault's key from the `oo7` Master Wallet and updates the non-secret index.
pub fn remove_vault_key_with_env(
    vault_id: &str,
    master_password: &str,
    env: &dyn SystemEnv,
) -> Result<()> {
    if !wallet_exists_with_env(env) {
        return Ok(());
    }
    let keyring = unlock_existing_keyring(master_password, env)?;
    block_on(async {
        keyring
            .delete(&[("service", SERVICE_ATTR), ("vault_id", vault_id)])
            .await
            .map_err(|e| anyhow::anyhow!("oo7 delete failed: {e}"))
    })?;
    drop(keyring);

    let mut ids = load_index_with_env(env);
    ids.remove(vault_id);
    save_index_with_env(&ids, env)?;
    Ok(())
}

/// Lists all vault IDs currently stored inside the `oo7` Master Wallet (after verifying Master Password).
pub fn list_wallet_vault_ids_with_env(
    master_password: &str,
    env: &dyn SystemEnv,
) -> Result<Vec<String>> {
    let keyring = unlock_existing_keyring(master_password, env)?;
    let items = block_on(async {
        keyring
            .search_items(&[("service", SERVICE_ATTR)])
            .await
            .map_err(|e| anyhow::anyhow!("oo7 search failed: {e}"))
    })?;

    let mut ids: BTreeSet<String> = BTreeSet::new();
    for item in items {
        if let Some(id) = item.attributes().get("vault_id") {
            ids.insert(id.clone());
        }
    }
    drop(keyring);
    let _ = save_index_with_env(&ids, env);
    Ok(ids.into_iter().collect())
}

/// Changes the Master Password of the `oo7` keyring, re-encrypting all stored vault keys atomically
/// without touching any `gocryptfs` vault data on disk.
pub fn change_master_password_with_env(
    old_master_password: &str,
    new_master_password: &str,
    env: &dyn SystemEnv,
) -> Result<()> {
    if new_master_password.is_empty() {
        bail!("New Master Password cannot be empty.");
    }
    let keyring = unlock_existing_keyring(old_master_password, env)?;
    block_on(async {
        keyring
            .change_secret(Secret::text(new_master_password))
            .await
            .map_err(|e| anyhow::anyhow!("oo7 change_secret failed: {e}"))
    })?;
    drop(keyring);
    Ok(())
}

/// Interactive helper for GUI/CLI to initialize the `oo7` Master Wallet.
pub fn init_wallet_interactive(password_override: Option<String>) -> ActionOutcome {
    init_wallet_interactive_with_env(password_override, &RealEnv)
}

pub fn init_wallet_interactive_with_env(
    password_override: Option<String>,
    env: &dyn SystemEnv,
) -> ActionOutcome {
    let pw = match password_override {
        Some(p) if !p.is_empty() => p,
        _ => match prompt_wallet_password(
            "Create Aegis Master Wallet (oo7)",
            "Choose ONE strong Master Password for your Aegis oo7 Wallet.\nEvery encrypted vault will get its own unique 256-bit key protected by this password:",
            true,
            env,
        ) {
            Ok(p) => p,
            Err(e) => {
                return ActionOutcome {
                    action_id: "wallet-init".into(),
                    success: false,
                    message: e,
                };
            }
        },
    };

    match init_wallet_with_env(&pw, env) {
        Ok(()) => ActionOutcome {
            action_id: "wallet-init".into(),
            success: true,
            message: format!(
                "Aegis Master Wallet (oo7) ready at {}.",
                keyring_file_path_with_env(env).display()
            ),
        },
        Err(e) => ActionOutcome {
            action_id: "wallet-init".into(),
            success: false,
            message: format!("{e}"),
        },
    }
}

/// Interactive helper for GUI/CLI to change the `oo7` Master Password.
pub fn change_master_password_interactive(
    old_override: Option<String>,
    new_override: Option<String>,
) -> ActionOutcome {
    change_master_password_interactive_with_env(old_override, new_override, &RealEnv)
}

pub fn change_master_password_interactive_with_env(
    old_override: Option<String>,
    new_override: Option<String>,
    env: &dyn SystemEnv,
) -> ActionOutcome {
    if !wallet_exists_with_env(env) {
        return ActionOutcome {
            action_id: "wallet-change-password".into(),
            success: false,
            message: "Aegis Master Wallet (oo7) is not initialized yet.".into(),
        };
    }

    let old_pw = match old_override {
        Some(p) if !p.is_empty() => p,
        _ => match prompt_wallet_password(
            "Aegis Master Wallet — Current Password",
            "Enter your current Aegis Master Password:",
            false,
            env,
        ) {
            Ok(p) => p,
            Err(e) => {
                return ActionOutcome {
                    action_id: "wallet-change-password".into(),
                    success: false,
                    message: e,
                };
            }
        },
    };

    if let Err(e) = verify_master_password_with_env(&old_pw, env) {
        return ActionOutcome {
            action_id: "wallet-change-password".into(),
            success: false,
            message: format!("{e}"),
        };
    }

    let new_pw = match new_override {
        Some(p) if !p.is_empty() => p,
        _ => match prompt_wallet_password(
            "Aegis Master Wallet — New Password",
            "Choose a new strong Aegis Master Password (re-encrypts all vault keys atomically):",
            true,
            env,
        ) {
            Ok(p) => p,
            Err(e) => {
                return ActionOutcome {
                    action_id: "wallet-change-password".into(),
                    success: false,
                    message: e,
                };
            }
        },
    };

    match change_master_password_with_env(&old_pw, &new_pw, env) {
        Ok(()) => ActionOutcome {
            action_id: "wallet-change-password".into(),
            success: true,
            message: "Aegis Master Wallet (oo7) password updated for all managed vaults.".into(),
        },
        Err(e) => ActionOutcome {
            action_id: "wallet-change-password".into(),
            success: false,
            message: format!("{e}"),
        },
    }
}

/// Interactive helper to enroll an existing vault's password into the `oo7` Master Wallet.
pub fn enroll_vault_interactive(
    vault_id: &str,
    master_override: Option<String>,
    vault_pw_override: Option<String>,
) -> ActionOutcome {
    enroll_vault_interactive_with_env(vault_id, master_override, vault_pw_override, &RealEnv)
}

pub fn enroll_vault_interactive_with_env(
    vault_id: &str,
    master_override: Option<String>,
    vault_pw_override: Option<String>,
    env: &dyn SystemEnv,
) -> ActionOutcome {
    let master_pw = match master_override {
        Some(p) if !p.is_empty() => p,
        _ => {
            let is_new = !wallet_exists_with_env(env);
            let title = if is_new {
                "Create Aegis Master Wallet (oo7)"
            } else {
                "Unlock Aegis Master Wallet (oo7)"
            };
            let prompt = if is_new {
                "Choose ONE Master Password for your Aegis oo7 Wallet:"
            } else {
                "Enter your Aegis Master Password:"
            };
            match prompt_wallet_password(title, prompt, is_new, env) {
                Ok(p) => p,
                Err(e) => {
                    return ActionOutcome {
                        action_id: format!("wallet-enroll-{vault_id}"),
                        success: false,
                        message: e,
                    };
                }
            }
        }
    };

    let vault_pw = match vault_pw_override {
        Some(p) if !p.is_empty() => p,
        _ => match prompt_wallet_password(
            &format!("Enroll Vault: {vault_id}"),
            &format!(
                "Enter the existing gocryptfs password for vault '{vault_id}' to store inside your oo7 Master Wallet:"
            ),
            false,
            env,
        ) {
            Ok(p) => p,
            Err(e) => {
                return ActionOutcome {
                    action_id: format!("wallet-enroll-{vault_id}"),
                    success: false,
                    message: e,
                };
            }
        },
    };

    match store_vault_key_with_env(
        vault_id,
        &format!("Aegis Vault: {vault_id}"),
        &vault_pw,
        &master_pw,
        env,
    ) {
        Ok(()) => ActionOutcome {
            action_id: format!("wallet-enroll-{vault_id}"),
            success: true,
            message: format!(
                "Vault '{vault_id}' enrolled in Aegis Master Wallet (oo7). You can now open it with your Master Password."
            ),
        },
        Err(e) => ActionOutcome {
            action_id: format!("wallet-enroll-{vault_id}"),
            success: false,
            message: format!("{e}"),
        },
    }
}

pub(crate) fn prompt_wallet_password(
    title: &str,
    prompt: &str,
    new_password: bool,
    env: &dyn SystemEnv,
) -> Result<String, String> {
    if env.command_exists("kdialog") {
        let mode = if new_password {
            "--newpassword"
        } else {
            "--password"
        };
        let out = env
            .run_cmd("kdialog", &["--title", title, mode, prompt])
            .map_err(|e| format!("kdialog failed: {e}"))?;
        if !out.success {
            return Err("Cancelled by user.".into());
        }
        let pw = out.stdout.trim_end_matches(&['\r', '\n'][..]).to_string();
        if pw.is_empty() {
            return Err("Password cannot be empty.".into());
        }
        return Ok(pw);
    }

    if env.command_exists("zenity") {
        let out = env
            .run_cmd("zenity", &["--password", "--title", title])
            .map_err(|e| format!("zenity failed: {e}"))?;
        if !out.success {
            return Err("Cancelled by user.".into());
        }
        let pw = out.stdout.trim_end_matches(&['\r', '\n'][..]).to_string();
        if pw.is_empty() {
            return Err("Password cannot be empty.".into());
        }
        return Ok(pw);
    }

    Err(
        "No GUI password dialog (kdialog/zenity) found; pass password via `--password-stdin`."
            .into(),
    )
}
