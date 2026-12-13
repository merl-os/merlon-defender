//! A Flatpak can retain its own mount after the desktop mount disappears.
use super::runtime::stopped;
use crate::env::SystemEnv;

fn quit_path(id: &str) -> String {
    format!("/{}", id.replace('.', "/").replace('-', "_"))
}

pub(super) fn ensure_stopped(
    env: &dyn SystemEnv,
    id: &str,
    request_exit: bool,
) -> Result<(), String> {
    if stopped(env, id)? {
        return Ok(());
    }
    if request_exit {
        // Only ask an existing owner to quit. Never activate or force-kill an app.
        let sent = env
            .run_cmd(
                "/usr/bin/busctl",
                &[
                    "--user",
                    "--auto-start=no",
                    "--timeout=3s",
                    "call",
                    id,
                    &quit_path(id),
                    "org.gtk.Actions",
                    "Activate",
                    "sava{sv}",
                    "quit",
                    "0",
                    "0",
                ],
            )
            .is_ok_and(|out| out.success);
        if sent {
            for _ in 0..32 {
                std::thread::sleep(std::time::Duration::from_millis(250));
                if stopped(env, id)? {
                    return Ok(());
                }
            }
        }
    }
    Err(format!(
        "{id} sigue en ejecución. Usa Salir en la aplicación y vuelve a intentarlo."
    ))
}

#[test]
fn flatpak_object_path() {
    assert_eq!(quit_path("org.telegram.desktop"), "/org/telegram/desktop");
    assert_eq!(quit_path("org.example.Test-App"), "/org/example/Test_App");
}
