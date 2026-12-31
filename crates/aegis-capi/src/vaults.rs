//! Vaults, the applications whose data is in one, and the wallet with their keys.
//! The passwords only go through here: they are neither written down nor in what is answered.
use crate::{Answer, done, flag, text, to_json};
use aegis_core::AegisEngine;
use aegis_core::env::RealEnv;
use aegis_core::shields::vaults::load_vault_state;
use aegis_core::vault_manager::{
    self, FlatpakAppVaultInfo, FlatpakVaultMode,
    access::{self, Mode},
    private, session,
};
use aegis_core::vault_monitor::{self, OpenMode};
use aegis_core::wallet::{self, desktop, recovery};
use serde_json::{Value, json};
use std::path::Path;

/// `None` when it is not something of the vaults.
pub fn dispatch(engine: &AegisEngine, method: &str, args: &Value) -> Option<Answer> {
    Some(match method {
        "vaults" => vaults(engine),
        "set-autolock" => flag(args, "on").and_then(set_autolock),
        "close-vaults" => done(vault_monitor::close_all_open_vaults()),
        "create-vault" => text(args, "name").and_then(|name| {
            let password = password(args, "password")?;
            done(vault_manager::create_vault(name, Some(password)))
        }),
        "open-vault" => text(args, "device")
            .and_then(|device| done(vault_manager::open_vault_by_device(device))),
        // With the `app` that uses it, it is asked to quit first.
        "close-vault" => text(args, "device").and_then(|device| {
            done(match args["app"].as_str() {
                Some(id) => vault_manager::close_after_app_exit(device, id),
                None => vault_manager::close_vault_by_device(device),
            })
        }),
        "set-vault-access" => set_access(args),
        "set-vault-opening" => set_opening(args),
        "review-vault" => text(args, "app").and_then(|id| {
            vault_manager::recovery::review(id)?;
            Ok(Value::Null)
        }),
        "encrypt-app" => text(args, "app").and_then(|id| {
            let password = password(args, "password")?;
            done(vault_manager::encrypt_flatpak_app(id, Some(password)))
        }),
        "decrypt-app" => text(args, "app").and_then(|id| {
            let password = password(args, "password")?;
            done(vault_manager::decrypt_flatpak_app(id, Some(password)))
        }),
        "dismiss-suggestion" => {
            text(args, "app").and_then(|id| done(vault_manager::dismiss_flatpak_suggestion(id)))
        }
        "restore-suggestions" => done(vault_manager::reset_flatpak_suggestion(None)),
        "create-wallet" => password(args, "password")
            .and_then(|password| done(wallet::init_wallet_interactive(Some(password)))),
        "change-wallet-password" => password(args, "password").and_then(|old| {
            let new = password(args, "new")?;
            done(wallet::change_master_password_interactive(
                Some(old),
                Some(new),
            ))
        }),
        // The reason of a failure is not told: it is about the keyring, or the password was wrong.
        "link-wallet" => password(args, "password")
            .map(|password| json!({ "success": desktop::link(&password).is_ok() })),
        "unlink-wallet" => Ok(json!({ "success": desktop::unlink().is_ok() })),
        "export-wallet" => copy(args, |path| {
            let count = recovery::export(
                &RealEnv,
                path,
                &password(args, "password")?,
                &password(args, "new")?,
            );
            Ok(json!({ "count": count.map_err(reason)? }))
        }),
        "check-wallet-copy" => copy(args, |path| {
            let count = recovery::verify(path, &password(args, "password")?);
            Ok(json!({ "count": count.map_err(reason)? }))
        }),
        "restore-wallet" => copy(args, |path| {
            let restored = recovery::restore(
                &RealEnv,
                path,
                &password(args, "password")?,
                &password(args, "new")?,
                flag(args, "replace")?,
            )
            .map_err(reason)?;
            Ok(json!({ "count": restored.count, "previous": restored.previous }))
        }),
        _ => return None,
    })
}

fn password(args: &Value, name: &str) -> Result<String, String> {
    let password = text(args, name)?;
    if password.is_empty() {
        return Err(format!("Empty `{name}`"));
    }
    Ok(password.to_owned())
}

fn reason(error: impl std::fmt::Display) -> String {
    format!("{error:#}")
}

fn copy(args: &Value, work: impl FnOnce(&Path) -> Answer) -> Answer {
    work(Path::new(text(args, "path")?))
}

/// Everything that the page shows, in one go, so that its parts match.
fn vaults(engine: &AegisEngine) -> Answer {
    let wallet = engine.wallet_status();
    let settings = vault_monitor::load_autolock_config();
    let apps = engine
        .flatpak_vault_apps()
        .iter()
        .map(application)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(json!({
        "linked": wallet.initialized.then(|| desktop::linked().ok()).flatten(),
        "opening": wallet.managed_vaults.iter()
            .map(|id| (id.clone(), opening_name(settings.mode(id)).into()))
            .collect::<serde_json::Map<_, _>>(),
        "wallet": wallet,
        "monitor": load_vault_state(&engine.config),
        "apps": apps,
        "idle_seconds": settings.idle_seconds.max(3),
        "grace_seconds": settings.grace_seconds.max(5),
        "last_unlock": session::last_unlock(),
    }))
}

fn application(app: &FlatpakAppVaultInfo) -> Answer {
    let mut json = to_json(app)?;
    json["private_problem"] = private::incompatible_reason(&app.app_id).into();
    // Who can read it is only limited in those whose key is in the wallet.
    if app.managed_by_wallet && app.mode == FlatpakVaultMode::DirectVault {
        json["access"] = access::mode(&app.app_id)
            .map_or("damaged", Mode::label)
            .into();
        json["access_modes"] = access::modes().into_iter().map(Mode::label).collect();
    }
    Ok(json)
}

/// The engine only turns it around: if somebody else has done it already, it stays.
fn set_autolock(on: bool) -> Answer {
    if vault_monitor::load_autolock_config().autolock_enabled == on {
        return Ok(Value::Null);
    }
    done(vault_monitor::toggle_autolock())
}

fn set_access(args: &Value) -> Answer {
    let mode = Mode::parse(text(args, "mode")?)?;
    done(access::change_mode(
        text(args, "device")?,
        text(args, "app")?,
        mode,
        flag(args, "close")?,
    ))
}

const OPENINGS: [(OpenMode, &str); 3] = [
    (OpenMode::OnDemand, "on-demand"),
    (OpenMode::Session, "session"),
    (OpenMode::Manual, "manual"),
];

fn opening_name(mode: OpenMode) -> &'static str {
    OPENINGS
        .iter()
        .find(|(other, _)| *other == mode)
        .map_or("", |(_, name)| name)
}

fn set_opening(args: &Value) -> Answer {
    let (id, wanted) = (text(args, "app")?, text(args, "mode")?);
    let (mode, _) = OPENINGS
        .iter()
        .find(|(_, name)| *name == wanted)
        .ok_or_else(|| format!("Unknown mode `{wanted}`"))?;
    if !wallet::wallet_status()
        .managed_vaults
        .iter()
        .any(|v| v == id)
    {
        return Err(format!("There is no vault of `{id}` in the wallet"));
    }
    let mut settings = vault_monitor::load_autolock_config();
    settings.set_mode(id, *mode);
    vault_monitor::save_autolock_config(&settings).map_err(reason)?;
    Ok(Value::Null)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_password_that_is_missing_or_empty_stops_everything() {
        assert!(password(&json!({}), "password").is_err());
        assert!(password(&json!({ "password": "" }), "password").is_err());
        assert_eq!(
            password(&json!({ "password": " a " }), "password").unwrap(),
            " a "
        );
    }

    #[test]
    fn each_way_to_open_has_its_name() {
        for (mode, name) in OPENINGS {
            assert_eq!(opening_name(mode), name);
        }
    }
}
