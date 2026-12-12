use crate::tray;
use aegis_core::sys::run_cmd;
use std::thread;

pub(super) fn shield_to_page(shield_id: &str) -> &'static str {
    match shield_id {
        "network-dns" => "dns",
        "firewalls" => "opensnitch",
        "hardware-firmware" => "firmware",
        "vaults" => "vaults",
        _ => "overview",
    }
}

/// Sends a clickable KDE desktop notification: clicking the notification body (`default`)
/// or the action button (`open`) opens `aegis-ui --page <page>` directly on the relevant view.
pub(super) fn notify_page(
    urgency: &str,
    icon: &str,
    title: &str,
    body: &str,
    page: &'static str,
    action_label: &'static str,
    interactive: bool,
) {
    if !interactive {
        let _ = run_cmd(
            "notify-send",
            &[
                "-a",
                "Aegis Watchdog",
                "-u",
                urgency,
                "-i",
                icon,
                title,
                body,
            ],
        );
        return;
    }

    let urgency = urgency.to_string();
    let icon = icon.to_string();
    let title = title.to_string();
    let body = body.to_string();
    let open_arg = format!("open={action_label}");

    thread::spawn(move || {
        let Ok(out) = run_cmd(
            "notify-send",
            &[
                "-a",
                "Aegis Watchdog",
                "-u",
                &urgency,
                "-i",
                &icon,
                "-A",
                "default=Abrir en Aegis",
                "-A",
                &open_arg,
                &title,
                &body,
            ],
        ) else {
            return;
        };

        let clicked = out.stdout.trim();
        if clicked == "default" || clicked == "open" {
            tray::open_aegis_page(page);
        }
    });
}

pub(super) fn notify(urgency: &str, icon: &str, title: &str, body: &str) {
    notify_page(urgency, icon, title, body, "overview", "Abrir Aegis", true);
}
