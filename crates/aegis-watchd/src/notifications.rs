use crate::tray;
use aegis_core::notices::{self, Notice};
use aegis_core::sys::run_cmd;
use std::os::unix::net::UnixDatagram;
use std::thread;

pub(super) fn shield_to_page(shield_id: &str) -> &'static str {
    match shield_id {
        "network-dns" => "dns",
        "firewalls" => "opensnitch",
        "hardware-firmware" | "system-updates" => "system",
        "vaults" => "vaults",
        _ => "overview",
    }
}

pub(super) fn check_to_page(shield_id: &str, check_id: &str) -> &'static str {
    match check_id {
        "blocky-status" | "dns-leaks" => "dns",
        "warp-tunnel" => "vpn",
        "chrony-nts" => "system",
        id if id.starts_with("opensnitch") || id.contains("firewall") => "opensnitch",
        id if id.starts_with("vault") || id.contains("wallet") => "vaults",
        id if id.starts_with("bios")
            || id.starts_with("hsi")
            || id.contains("secure-boot")
            || id.contains("firmware")
            || id.contains("update") =>
        {
            "system"
        }
        _ => shield_to_page(shield_id),
    }
}

fn ping_foreground(time: i64) -> bool {
    let Some(dir) = notices::runtime_directory() else {
        return false;
    };
    UnixDatagram::unbound()
        .and_then(|socket| {
            socket.set_nonblocking(true)?;
            socket.send_to(&time.to_le_bytes(), dir.join("foreground"))
        })
        .is_ok()
}

pub(super) fn record(
    title: &str,
    body: &str,
    page: &str,
    urgency: &str,
    icon: &str,
    rules: Vec<String>,
) -> (Notice, bool) {
    record_with_meta(title, body, page, urgency, icon, rules, None, Vec::new())
}

#[allow(clippy::too_many_arguments)]
fn record_with_meta(
    title: &str,
    body: &str,
    page: &str,
    urgency: &str,
    icon: &str,
    rules: Vec<String>,
    check_id: Option<&str>,
    edr_ids: Vec<String>,
) -> (Notice, bool) {
    let time = chrono::Local::now().timestamp_micros();
    let critical = urgency == "critical";
    let review = critical
        || matches!(
            icon,
            "security-medium" | "dialog-warning" | "changes-prevent"
        );
    let notice = Notice {
        title: notices::brief(title, 72),
        body: notices::brief(body.lines().next().unwrap_or_default(), 140),
        rules,
        details: body.chars().take(8192).collect(),
        page: page.into(),
        critical,
        review,
        time,
        check_id: check_id.map(ToOwned::to_owned),
        resolved_at: None,
        read: !review,
        edr_ids,
    };

    let Some(dir) = notices::state_directory() else {
        return (notice, false);
    };
    if let Err(err) = notices::save(&dir, notice.clone()) {
        eprintln!("Aegis: {err}");
        return (notice, false);
    }
    let delivered = ping_foreground(notice.time);
    (notice, delivered)
}

/// Logs an OK/recovery event silently into the persistent log without firing a desktop
/// notification or in-app toast (pings the open window with `0` to refresh the list only).
pub(super) fn record_silent(title: &str, body: &str, page: &str, check_id: Option<&str>) {
    let time = chrono::Local::now().timestamp_micros();
    let notice = Notice {
        title: notices::brief(title, 72),
        body: notices::brief(body.lines().next().unwrap_or_default(), 140),
        rules: Vec::new(),
        details: body.chars().take(8192).collect(),
        page: page.into(),
        critical: false,
        review: false,
        time,
        check_id: check_id.map(ToOwned::to_owned),
        resolved_at: Some(time),
        read: true,
        edr_ids: Vec::new(),
    };
    let Some(dir) = notices::state_directory() else {
        return;
    };
    if let Err(err) = notices::save(&dir, notice) {
        eprintln!("Aegis: {err}");
        return;
    }
    let _ = ping_foreground(0);
}

pub(super) fn resolve_check(check_id: &str, page: &str) {
    let now = chrono::Local::now().timestamp_micros();
    if let Some(dir) = notices::state_directory()
        && let Ok(true) = notices::resolve_matching(&dir, Some(check_id), page, now)
    {
        let _ = ping_foreground(0);
    }
}

pub(super) fn notify_page(
    urgency: &str,
    icon: &str,
    title: &str,
    body: &str,
    page: &'static str,
    interactive: bool,
) {
    notify_full(
        urgency,
        icon,
        title,
        body,
        page,
        interactive,
        Vec::new(),
        None,
        Vec::new(),
    );
}

#[allow(clippy::too_many_arguments)]
pub(super) fn notify_edr(
    urgency: &str,
    icon: &str,
    title: &str,
    body: &str,
    page: &'static str,
    interactive: bool,
    rules: Vec<String>,
    edr_ids: Vec<String>,
) {
    notify_full(
        urgency,
        icon,
        title,
        body,
        page,
        interactive,
        rules,
        None,
        edr_ids,
    );
}

#[allow(clippy::too_many_arguments)]
pub(super) fn notify_check(
    urgency: &str,
    icon: &str,
    title: &str,
    body: &str,
    page: &'static str,
    interactive: bool,
    check_id: &str,
) {
    notify_full(
        urgency,
        icon,
        title,
        body,
        page,
        interactive,
        Vec::new(),
        Some(check_id),
        Vec::new(),
    );
}

#[allow(clippy::too_many_arguments)]
pub(super) fn notify_full(
    urgency: &str,
    icon: &str,
    title: &str,
    body: &str,
    page: &'static str,
    interactive: bool,
    rules: Vec<String>,
    check_id: Option<&str>,
    edr_ids: Vec<String>,
) {
    let (notice, delivered) = record_with_meta(
        title, body, page, urgency, icon, rules, check_id, edr_ids,
    );
    if delivered {
        return;
    }
    let title = notice.title;
    let body = notice
        .body
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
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
                "--",
                &title,
                &body,
            ],
        );
        return;
    }

    let urgency = urgency.to_string();
    let icon = icon.to_string();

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
                "open=Ver detalles",
                "--",
                &title,
                &body,
            ],
        ) else {
            return;
        };

        let clicked = out.stdout.trim();
        if clicked == "default" || clicked == "open" {
            tray::open_notice(notice.time, page);
        }
    });
}

pub(super) fn notify(urgency: &str, icon: &str, title: &str, body: &str) {
    notify_page(urgency, icon, title, body, "overview", true);
}
