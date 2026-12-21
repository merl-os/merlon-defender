use aegis_core::boot_trust::Inventory;
use std::{env, path::PathBuf, thread, time::Duration};

/// Compare once at login and periodically outside the main notification loop.
pub(super) fn watch() {
    let Some(dir) = env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")))
    else {
        return;
    };
    let path = dir.join("aegis/boot-reference.json");
    let mut previous = Vec::new();
    let mut seen = false;
    loop {
        let changes = match Inventory::load(&path) {
            Ok(reference) => {
                seen = true;
                Inventory::collect().changes(&reference)
            }
            Err(e) if !seen && e.kind() == std::io::ErrorKind::NotFound => vec![],
            Err(_) => vec!["Referencia no disponible".into()],
        };
        if !changes.is_empty() && changes != previous {
            let body = if changes[0] == "Referencia no disponible" {
                changes[0].clone()
            } else {
                format!(
                    "{} cambios respecto a la referencia local. Revisa las claves, los módulos y los servicios.",
                    changes.len()
                )
            };
            crate::notifications::notify_page(
                "normal",
                "dialog-warning",
                "Aegis · Integridad del arranque",
                &body,
                "edr",
                true,
            );
        }
        previous = changes;
        thread::sleep(Duration::from_secs(900));
    }
}
