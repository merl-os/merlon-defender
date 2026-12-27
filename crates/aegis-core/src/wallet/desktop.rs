//! Optional desktop keyring integration. Only vault opening uses this shortcut.
use super::{RealEnv, SystemEnv, get_vault_key_with_env, verify_master_password_with_env};
use crate::l10n::tr;
use anyhow::{Result, ensure};
use futures_lite::future::block_on;
use oo7::{
    Secret,
    dbus::{Collection, Service},
};
use std::process::Command;

const ATTRS: [(&str, &str); 2] = [
    ("application", "io.aegis.ControlCenter"),
    ("purpose", "vault-master-v1"),
];

fn unlocked_local_session(properties: &str) -> bool {
    let has = |prop| properties.lines().any(|line| line == prop);
    has("Active=yes")
        && has("Remote=no")
        && has("LockedHint=no")
        && (has("Type=wayland") || has("Type=x11"))
}

pub(crate) fn available() -> bool {
    if std::env::var_os("SSH_CONNECTION").is_some() || RealEnv.uid() == 0 {
        return false;
    }
    Command::new("/usr/bin/loginctl")
        .args([
            "show-session",
            "auto",
            "-p",
            "Active",
            "-p",
            "Remote",
            "-p",
            "LockedHint",
            "-p",
            "Type",
        ])
        .output()
        .is_ok_and(|o| {
            o.status.success() && unlocked_local_session(&String::from_utf8_lossy(&o.stdout))
        })
        && Command::new("/usr/bin/gdbus")
            .args([
                "call",
                "--session",
                "--timeout",
                "2",
                "--dest",
                "org.freedesktop.ScreenSaver",
                "--object-path",
                "/ScreenSaver",
                "--method",
                "org.freedesktop.ScreenSaver.GetActive",
            ])
            .output()
            .is_ok_and(|o| o.status.success() && o.stdout == b"(false,)\n")
}

async fn collection() -> Result<Collection> {
    ensure!(
        available(),
        tr("Unlock the local graphical session to use the keyring.")
    );
    let service = Service::encrypted().await?;
    let collection = service
        .with_alias("default")
        .await?
        .ok_or_else(|| anyhow::anyhow!(tr("There is no default keyring.")))?;
    ensure!(
        !collection.is_locked().await?,
        tr("The desktop keyring is locked.")
    );
    Ok(collection)
}

pub fn linked() -> Result<bool> {
    block_on(async { Ok(!collection().await?.search_items(&ATTRS).await?.is_empty()) })
}

pub fn link(password: &str) -> Result<()> {
    verify_master_password_with_env(password, &RealEnv)
        .map_err(|_| anyhow::anyhow!(tr("The master key could not be verified.")))?;
    block_on(async {
        collection()
            .await?
            .create_item(
                tr("Security · Vaults"),
                &ATTRS,
                Secret::text(password),
                true,
                None,
            )
            .await?;
        Ok(())
    })
}

pub fn unlink() -> Result<()> {
    // Delete the desktop Secret Service entry BEFORE mutating local autolock config so a
    // locked desktop keyring never leaves `open_on_unlock` cleared while the secret remains.
    block_on(async {
        for item in collection().await?.search_items(&ATTRS).await? {
            item.delete(None).await?;
        }
        Ok::<(), anyhow::Error>(())
    })?;
    // Relinking must never re-enable a previous automatic opening selection.
    let mut cfg = crate::vault_monitor::load_autolock_config();
    if !cfg.open_on_unlock.is_empty() {
        cfg.open_on_unlock.clear();
        crate::vault_monitor::save_autolock_config(&cfg)?;
    }
    Ok(())
}

pub(crate) fn vault_key(id: &str, env: &dyn SystemEnv) -> Option<String> {
    if !env.is_live_desktop() {
        return None;
    }
    let secret = block_on(async {
        let collection = collection().await.ok()?;
        let items = collection.search_items(&ATTRS).await.ok()?;
        let [item] = items.as_slice() else {
            return None;
        };
        if item.is_locked().await.ok()? {
            return None;
        }
        item.secret().await.ok()
    })?;
    let key = get_vault_key_with_env(id, secret.as_str()?, env).ok()??;
    available().then_some(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_explicitly_unlocked_graphical_sessions_are_eligible() {
        let local = "Type=wayland\nActive=yes\nRemote=no\nLockedHint=no\n";
        assert!(unlocked_local_session(local));
        assert!(unlocked_local_session(&local.replace("wayland", "x11")));
        for condition in ["Type=wayland", "Active=yes", "Remote=no", "LockedHint=no"] {
            assert!(!unlocked_local_session(&local.replace(condition, "")));
        }
        assert!(!unlocked_local_session(
            &local.replace("LockedHint=no", "LockedHint=yes")
        ));
        assert!(!unlocked_local_session(
            &local.replace("Remote=no", "Remote=yes")
        ));
    }
}
