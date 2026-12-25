//! Listen for actual lock-to-unlock transitions without polling the desktop.
use crate::notifications::notify_page;
use aegis_core::vault_manager::session;
use aegis_core::{l10n::tr, trf};
use futures_lite::{StreamExt, future::block_on};
use std::{thread, time::Duration};

fn transition(locked: &mut bool, next: bool) -> bool {
    std::mem::replace(locked, next) && !next
}

async fn listen(service: &str, mut on_unlock: impl FnMut()) -> zbus::Result<()> {
    let bus = zbus::Connection::session().await?;
    let screen =
        zbus::Proxy::new(&bus, service, "/ScreenSaver", "org.freedesktop.ScreenSaver").await?;
    let mut events = screen.receive_signal("ActiveChanged").await?;
    let mut locked: bool = screen.call("GetActive", &()).await?;
    while let Some(signal) = events.next().await {
        let (next,) = signal.body().deserialize::<(bool,)>()?;
        if transition(&mut locked, next) {
            on_unlock();
        }
    }
    Ok(())
}

fn open_vaults() {
    // Let logind settle before checking both the session and KDE again.
    thread::sleep(Duration::from_millis(900));
    let Some(session::UnlockReport {
        opened, skipped, ..
    }) = session::open_selected()
    else {
        return;
    };
    if skipped > 0 {
        notify_page(
            "normal",
            "changes-prevent",
            tr("Security · Vaults"),
            &trf!(
                "Opened: {opened}. Pending: {skipped}. Check the link and the mount point.",
                opened,
                skipped
            ),
            "vaults",
            true,
        );
    }
}

pub(super) fn spawn() {
    thread::spawn(|| {
        loop {
            let _ = block_on(listen("org.freedesktop.ScreenSaver", open_vaults));
            thread::sleep(Duration::from_secs(30));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn does_not_mount_on_startup_or_duplicate_unlock() {
        let mut locked = false;
        let transitions =
            [false, true, true, false, false, true, false].map(|s| transition(&mut locked, s));
        assert_eq!(transitions, [false, false, false, true, false, false, true]);
    }

    // Run with dbus-run-session. The test only owns its dedicated mock name.
    #[test]
    #[ignore = "requires a private session bus"]
    fn unlock_signal_is_delivered_once() {
        use std::sync::mpsc;
        const NAME: &str = "io.aegis.TestScreenLock";
        struct Screen(mpsc::Sender<()>);
        #[zbus::interface(name = "org.freedesktop.ScreenSaver")]
        impl Screen {
            fn get_active(&self) -> bool {
                self.0.send(()).unwrap();
                false
            }
        }
        let (ready, rx) = mpsc::channel();
        let bus = block_on(
            zbus::connection::Builder::session()
                .unwrap()
                .name(NAME)
                .unwrap()
                .serve_at("/ScreenSaver", Screen(ready))
                .unwrap()
                .build(),
        )
        .unwrap();
        let (hit, events) = mpsc::channel();
        thread::spawn(move || {
            let _ = block_on(listen(NAME, move || {
                let _ = hit.send(());
            }));
        });
        rx.recv_timeout(Duration::from_secs(3)).unwrap();
        for locked in [false, true, true, false, false] {
            block_on(bus.emit_signal(
                None::<&str>,
                "/ScreenSaver",
                "org.freedesktop.ScreenSaver",
                "ActiveChanged",
                &(locked,),
            ))
            .unwrap();
        }
        events.recv_timeout(Duration::from_secs(3)).unwrap();
        assert!(events.recv_timeout(Duration::from_millis(200)).is_err());
    }
}
