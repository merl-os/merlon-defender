pub mod desktop;
mod interactive;
mod keys;
pub mod recovery;
use crate::env::{RealEnv, SystemEnv};
use anyhow::{Context, Result, bail};
use futures_lite::future::block_on;
pub use interactive::{
    change_master_password_interactive, change_master_password_interactive_with_env,
    enroll_vault_interactive, enroll_vault_interactive_with_env, init_wallet_interactive,
    init_wallet_interactive_with_env, prompt_password_with_env,
};
pub use keys::generate_vault_key;
use oo7::{Secret, file::UnlockedKeyring};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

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
    read_index(env).unwrap_or_default()
}

fn read_index(env: &dyn SystemEnv) -> Result<BTreeSet<String>> {
    let path = env.resolve_path(&index_logical_path(env));
    if !path.try_exists()? {
        return Ok(BTreeSet::new());
    }
    let idx: WalletIndex = serde_json::from_slice(&fs::read(path)?).context(
        "El índice de la cartera está dañado. Comprueba las claves con aegisctl wallet list.",
    )?;
    Ok(idx.vault_ids)
}

fn save_index_with_env(ids: &BTreeSet<String>, env: &dyn SystemEnv) -> Result<()> {
    let idx = WalletIndex {
        vault_ids: ids.clone(),
    };
    let json = serde_json::to_string_pretty(&idx)?;
    crate::local_file::replace(
        &env.resolve_path(&index_logical_path(env)),
        format!("{json}\n").as_bytes(),
    )?;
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

fn ensure_keyring_dirs(env: &dyn SystemEnv) -> Result<PathBuf> {
    let dir = data_dir_with_env(env);
    fs::create_dir_all(&dir)?;
    let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    Ok(dir)
}

fn write_lock(env: &dyn SystemEnv) -> Result<fs::File> {
    let dir = ensure_keyring_dirs(env)?;
    let file = fs::File::open(dir)?;
    file.try_lock()
        .context("La cartera se está actualizando. Inténtalo de nuevo.")?;
    Ok(file)
}

/// Initializes a brand-new `oo7` encrypted Master Wallet file with the chosen Master Password.
/// Stores a sentinel record so wrong master passwords are always rejected immediately.
pub fn init_wallet_with_env(master_password: &str, env: &dyn SystemEnv) -> Result<()> {
    let _lock = write_lock(env)?;
    init_locked(master_password, env)
}

fn init_locked(master_password: &str, env: &dyn SystemEnv) -> Result<()> {
    if master_password.is_empty() {
        bail!("La clave maestra no puede estar vacía.");
    }
    if wallet_exists_with_env(env) {
        // Verify the provided master password unlocks the existing wallet
        let _ = unlock_existing_keyring(master_password, env)?;
        return Ok(());
    }

    if keyring_file_path_with_env(env).is_symlink() || !read_index(env)?.is_empty() {
        bail!(
            "Falta el archivo de la cartera anterior. Restaura su copia antes de crear más bóvedas."
        );
    }
    let dir = ensure_keyring_dirs(env)?;
    block_on(async {
        let keyring =
            UnlockedKeyring::open_at(&dir, KEYRING_NAME, Some(Secret::text(master_password)))
                .await
                .map_err(|e| anyhow::anyhow!("Error al crear la cartera. {e}"))?;
        keyring
            .create_item(
                "Aegis Master Wallet Sentinel",
                &[("service", SENTINEL_SERVICE), ("type", "sentinel")],
                Secret::text(SENTINEL_VALUE),
                true,
            )
            .await
            .map_err(|e| {
                anyhow::anyhow!("Error al guardar la identificación de la cartera. {e}")
            })?;
        Ok::<(), anyhow::Error>(())
    })?;

    let kp = keyring_file_path_with_env(env);
    let _ = fs::set_permissions(&kp, fs::Permissions::from_mode(0o600));
    save_index_with_env(&BTreeSet::new(), env)?;
    Ok(())
}

fn unlock_existing_keyring(master_password: &str, env: &dyn SystemEnv) -> Result<UnlockedKeyring> {
    unlock_file(&keyring_file_path_with_env(env), master_password)
}

fn unlock_file(kp: &Path, master_password: &str) -> Result<UnlockedKeyring> {
    if !kp.is_file() || kp.is_symlink() {
        bail!("Falta la cartera de Aegis o la ruta no es válida.");
    }
    block_on(async {
        let keyring = UnlockedKeyring::load(kp, Some(Secret::text(master_password)))
            .await
            .map_err(|_| {
                anyhow::anyhow!(
                    "No se pudo abrir la cartera. Comprueba la contraseña y el archivo."
                )
            })?;
        // Double-check sentinel item so empty/tampered files cannot bypass validation
        let sentinel = keyring
            .lookup_item(&[("service", SENTINEL_SERVICE), ("type", "sentinel")])
            .await
            .map_err(|e| anyhow::anyhow!("Error al leer la identificación de la cartera. {e}"))?;
        let Some(item) = sentinel else {
            bail!("Falta la identificación de la cartera.");
        };
        if item.secret().as_bytes() != SENTINEL_VALUE.as_bytes() {
            bail!("La identificación de la cartera no coincide.");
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
    let _lock = write_lock(env)?;
    if !wallet_exists_with_env(env) {
        init_locked(master_password, env)?;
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
            .map_err(|e| anyhow::anyhow!("No se pudo guardar la clave en la cartera. {e}"))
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
            .map_err(|e| anyhow::anyhow!("No se pudo consultar la clave. {e}"))
    })?;

    let key_str = match found {
        Some(item) => {
            let bytes = item.secret().as_bytes().to_vec();
            let s = String::from_utf8(bytes)
                .context("La clave guardada contiene caracteres no válidos")?;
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
    let _lock = write_lock(env)?;
    if !wallet_exists_with_env(env) {
        return Ok(());
    }
    let keyring = unlock_existing_keyring(master_password, env)?;
    block_on(async {
        keyring
            .delete(&[("service", SERVICE_ATTR), ("vault_id", vault_id)])
            .await
            .map_err(|e| anyhow::anyhow!("No se pudo retirar la clave. {e}"))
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
    let _lock = write_lock(env)?;
    let keyring = unlock_existing_keyring(master_password, env)?;
    let items = block_on(async {
        keyring
            .search_items(&[("service", SERVICE_ATTR)])
            .await
            .map_err(|e| anyhow::anyhow!("No se pudieron consultar las bóvedas. {e}"))
    })?;

    let mut ids: BTreeSet<String> = BTreeSet::new();
    for item in items {
        if let Some(id) = item.attributes().get("vault_id") {
            ids.insert(id.clone());
        }
    }
    drop(keyring);
    save_index_with_env(&ids, env)?;
    Ok(ids.into_iter().collect())
}

/// Changes the Master Password of the `oo7` keyring, re-encrypting all stored vault keys atomically
/// without touching any `gocryptfs` vault data on disk.
pub fn change_master_password_with_env(
    old_master_password: &str,
    new_master_password: &str,
    env: &dyn SystemEnv,
) -> Result<()> {
    let _lock = write_lock(env)?;
    if new_master_password.is_empty() {
        bail!("La nueva clave maestra no puede estar vacía.");
    }
    let keyring = unlock_existing_keyring(old_master_password, env)?;
    block_on(async {
        keyring
            .change_secret(Secret::text(new_master_password))
            .await
            .map_err(|e| anyhow::anyhow!("No se pudo cambiar la clave maestra. {e}"))
    })?;
    drop(keyring);
    drop(_lock);
    if env.is_live_desktop() && desktop::linked().ok() == Some(true) {
        desktop::link(new_master_password).map_err(|e| {
            anyhow::anyhow!(
                "La clave maestra del llavero oo7 se actualizó, pero falló la sincronización con el llavero del escritorio: {e}"
            )
        })?;
    }
    Ok(())
}
