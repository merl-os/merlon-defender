use super::{AegisDBusMenu, TrayHandle, TraySnapshot, notifier::AegisStatusNotifier};
use aegis_core::trf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use zbus::connection::Builder;

async fn register_with_watcher(conn: &zbus::Connection, service_name: &str) -> bool {
    let res = conn
        .call_method(
            Some("org.kde.StatusNotifierWatcher"),
            "/StatusNotifierWatcher",
            Some("org.kde.StatusNotifierWatcher"),
            "RegisterStatusNotifierItem",
            &(service_name,),
        )
        .await;
    res.is_ok()
}

/// Spawns the KDE System Tray background thread and returns a `TrayHandle` for live updates.
pub fn spawn_tray() -> TrayHandle {
    let state = Arc::new(Mutex::new(TraySnapshot::default()));
    let revision = Arc::new(AtomicU32::new(1));
    let handle = TrayHandle {
        state: Arc::clone(&state),
        revision: Arc::clone(&revision),
    };

    thread::spawn(move || {
        futures_lite::future::block_on(async move {
            let service_name = format!("org.kde.StatusNotifierItem-{}-1", std::process::id());
            let mut backoff_secs = 2u64;
            let conn = loop {
                let sni = AegisStatusNotifier {
                    state: Arc::clone(&state),
                    activation_token: Mutex::new(None),
                };
                let menu = AegisDBusMenu {
                    state: Arc::clone(&state),
                    revision: Arc::clone(&revision),
                };
                let attempt = async {
                    Builder::session()?
                        .name(service_name.as_str())?
                        .serve_at("/StatusNotifierItem", sni)?
                        .serve_at("/MenuBar", menu)?
                        .build()
                        .await
                }
                .await;
                match attempt {
                    Ok(c) => break c,
                    Err(err) => {
                        eprintln!(
                            "{}",
                            trf!(
                                "Security tray: could not connect to the D-Bus session bus ({error}); trying again in {seconds}s…",
                                error = err,
                                seconds = backoff_secs
                            )
                        );
                        thread::sleep(Duration::from_secs(backoff_secs));
                        backoff_secs = (backoff_secs * 2).min(30);
                    }
                }
            };

            // Register with KDE StatusNotifierWatcher (retry while Plasma finishes starting)
            let mut registered = false;
            for _ in 0..10 {
                if register_with_watcher(&conn, &service_name).await {
                    registered = true;
                    break;
                }
                thread::sleep(Duration::from_secs(2));
            }

            let mut last_rev = revision.load(Ordering::SeqCst);
            let mut ticks_since_reregister = 0u32;

            loop {
                thread::sleep(Duration::from_secs(2));
                ticks_since_reregister = ticks_since_reregister.saturating_add(1);

                // Periodically ensure registration if Plasma Shell restarted
                if !registered || ticks_since_reregister >= 30 {
                    registered = register_with_watcher(&conn, &service_name).await;
                    ticks_since_reregister = 0;
                }

                let cur_rev = revision.load(Ordering::SeqCst);
                if cur_rev != last_rev {
                    last_rev = cur_rev;
                    let status_str = state
                        .lock()
                        .map(|s| s.sni_status().to_string())
                        .unwrap_or_else(|_| "Active".into());

                    if let Ok(iface_ref) = conn
                        .object_server()
                        .interface::<_, AegisStatusNotifier>("/StatusNotifierItem")
                        .await
                    {
                        let emitter = iface_ref.signal_emitter();
                        let _ = AegisStatusNotifier::new_icon(emitter).await;
                        let _ = AegisStatusNotifier::new_tool_tip(emitter).await;
                        let _ = AegisStatusNotifier::new_status(emitter, &status_str).await;
                    }
                    if let Ok(menu_ref) = conn
                        .object_server()
                        .interface::<_, AegisDBusMenu>("/MenuBar")
                        .await
                    {
                        let _ =
                            AegisDBusMenu::layout_updated(menu_ref.signal_emitter(), cur_rev, 0)
                                .await;
                    }
                }
            }
        });
    });

    handle
}
