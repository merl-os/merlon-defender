use crate::ui_helpers::{AppCtx, clear_listbox};
use adw::prelude::*;
use aegis_core::notices::{self, Notice};
use gtk4::{self as gtk, glib};
use libadwaita as adw;
use std::cell::RefCell;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixDatagram;
use std::rc::Rc;

pub const SUMMARY_LIMIT: usize = 5;

pub fn recent() -> Vec<Notice> {
    notices::recent(notices::LOG_LIMIT)
}

pub fn format_time(micros: i64) -> String {
    let Some(t) = chrono::DateTime::from_timestamp_micros(micros) else {
        return "—".into();
    };
    let local = t.with_timezone(&chrono::Local);
    if local.date_naive() == chrono::Local::now().date_naive() {
        local.format("%H:%M:%S").to_string()
    } else {
        local.format("%d/%m %H:%M").to_string()
    }
}

pub fn format_clock(micros: i64) -> String {
    chrono::DateTime::from_timestamp_micros(micros)
        .map(|t| t.with_timezone(&chrono::Local).format("%H:%M").to_string())
        .unwrap_or_default()
}

pub fn unread_activity_count(unread_edr_ids: &[String]) -> (usize, bool) {
    let items = recent();
    let mut unread_notices = 0usize;
    let mut has_critical = false;
    let mut covered_edr_ids = std::collections::HashSet::new();
    for n in &items {
        if n.review && !n.read && n.resolved_at.is_none() {
            unread_notices += 1;
            has_critical |= n.critical;
            for id in &n.edr_ids {
                covered_edr_ids.insert(id.as_str());
            }
        }
    }
    let extra_edr = unread_edr_ids
        .iter()
        .filter(|id| !covered_edr_ids.contains(id.as_str()))
        .count();
    (unread_notices + extra_edr, has_critical)
}

fn page_short_tag(page: &str) -> &'static str {
    match page {
        "edr" => "EDR",
        "dns" => "DNS",
        "vpn" => "VPN",
        "opensnitch" => "FW",
        "vaults" => "BÓV",
        _ => "SIS",
    }
}

fn notice_severity_tag(n: &Notice) -> (&'static str, &'static str, &'static str) {
    if n.critical {
        ("CRIT", "aegis-log-sev-crit", "aegis-log-dot-crit")
    } else if n.review {
        ("WARN", "aegis-log-sev-warn", "aegis-log-dot-warn")
    } else if n.resolved_at.is_some() {
        ("OK", "aegis-log-sev-ok", "aegis-log-dot-accent")
    } else {
        ("INFO", "aegis-log-sev-info", "aegis-log-dot-accent")
    }
}

pub fn populate_summary(list: &gtk::ListBox, limit: usize) {
    clear_listbox(list);
    let items = recent();
    if items.is_empty() {
        let empty = gtk::Label::new(Some("Sin actividad registrada todavía"));
        empty.add_css_class("dim-label");
        empty.set_halign(gtk::Align::Start);
        empty.set_margin_top(10);
        empty.set_margin_bottom(10);
        empty.set_margin_start(4);
        let row = gtk::ListBoxRow::builder()
            .selectable(false)
            .activatable(false)
            .child(&empty)
            .build();
        list.append(&row);
        return;
    }

    for n in items.into_iter().take(limit) {
        let unread = n.review && !n.read && n.resolved_at.is_none();
        let (sev_txt, sev_css, dot_css) = notice_severity_tag(&n);

        let line = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        line.add_css_class("aegis-log-row");
        line.set_valign(gtk::Align::Center);

        let dot = gtk::Box::new(gtk::Orientation::Horizontal, 0);
        dot.add_css_class("aegis-log-dot");
        dot.add_css_class(if unread {
            dot_css
        } else {
            "aegis-log-dot-empty"
        });
        dot.set_valign(gtk::Align::Center);
        line.append(&dot);

        let stamp = gtk::Label::new(Some(&format_time(n.time)));
        stamp.add_css_class("aegis-log-time");
        stamp.set_width_chars(11);
        stamp.set_xalign(0.0);
        line.append(&stamp);

        let sev = gtk::Label::new(Some(sev_txt));
        sev.add_css_class("aegis-log-sev");
        sev.add_css_class(sev_css);
        sev.set_width_chars(4);
        line.append(&sev);

        let src = gtk::Label::new(Some(page_short_tag(&n.page)));
        src.add_css_class("aegis-log-src");
        src.set_width_chars(3);
        src.set_xalign(0.0);
        line.append(&src);

        let title = gtk::Label::builder()
            .label(&n.title)
            .xalign(0.0)
            .ellipsize(gtk::pango::EllipsizeMode::End)
            .single_line_mode(true)
            .build();
        title.add_css_class("aegis-log-msg");
        if unread {
            title.add_css_class("aegis-log-msg-unread");
        }
        line.append(&title);

        if !n.body.is_empty() && n.body != n.title {
            let body = gtk::Label::builder()
                .label(&format!("· {}", n.body))
                .xalign(0.0)
                .ellipsize(gtk::pango::EllipsizeMode::End)
                .single_line_mode(true)
                .hexpand(true)
                .build();
            body.add_css_class("aegis-log-sub");
            line.append(&body);
        }

        let row = gtk::ListBoxRow::builder()
            .activatable(true)
            .selectable(false)
            .child(&line)
            .build();
        row.set_widget_name(&n.time.to_string());
        list.append(&row);
    }
}

pub fn summary(ctx: &AppCtx, page: &adw::PreferencesPage) -> gtk::ListBox {
    let group = adw::PreferencesGroup::new();
    group.set_title("Actividad reciente");

    let all_btn = gtk::Button::with_label("Ver registro");
    all_btn.add_css_class("flat");
    all_btn.set_valign(gtk::Align::Center);
    let c = ctx.clone();
    all_btn.connect_clicked(move |_| c.navigate_to("activity"));
    group.set_header_suffix(Some(&all_btn));

    let list = gtk::ListBox::new();
    list.set_selection_mode(gtk::SelectionMode::None);
    list.add_css_class("aegis-flat-summary");
    let c_act = ctx.clone();
    list.connect_row_activated(move |_, row| {
        if let Ok(time) = row.widget_name().parse::<i64>() {
            c_act.open_notice(time);
        }
    });
    group.add(&list);
    page.add(&group);
    populate_summary(&list, SUMMARY_LIMIT);
    list
}

/// Listens on `$XDG_RUNTIME_DIR/aegis-notices/foreground` while the window is active so new
/// watchd notifications appear as in-app toasts and update Overview, Activity & sidebar badges.
pub fn install_listener(ctx: &AppCtx, on_update: Rc<dyn Fn()>) {
    let source = Rc::new(RefCell::new(None::<glib::SourceId>));
    let c = ctx.clone();
    ctx.window.connect_is_active_notify(move |window| {
        if let Some(id) = source.borrow_mut().take() {
            id.remove();
        }
        if !window.is_active() {
            return;
        }
        on_update();
        let Some(dir) = notices::runtime_directory() else {
            return;
        };
        let path = dir.join("foreground");
        let _ = std::fs::create_dir_all(&dir);
        let _ = std::fs::remove_file(&path);
        let Ok(socket) = UnixDatagram::bind(path) else {
            return;
        };
        if socket.set_nonblocking(true).is_err() {
            return;
        }
        let context = c.clone();
        let notify_cb = Rc::clone(&on_update);
        let id = glib::source::unix_fd_add_local(
            socket.as_raw_fd(),
            glib::IOCondition::IN,
            move |_, _| {
                let mut bytes = [0; 8];
                if let Ok(8) = socket.recv(&mut bytes) {
                    let time = i64::from_le_bytes(bytes);
                    context.invalidate_audit();
                    notify_cb();
                    if time != 0
                        && let Some(n) = recent().into_iter().find(|n| n.time == time)
                    {
                        let toast = adw::Toast::builder()
                            .use_markup(false)
                            .title(format!("{} · {}", n.title, n.body))
                            .button_label("Ver detalle")
                            .timeout(8)
                            .build();
                        let c2 = context.clone();
                        toast.connect_button_clicked(move |_| c2.open_notice(time));
                        context.toast_overlay.add_toast(toast);
                    }
                }
                glib::ControlFlow::Continue
            },
        );
        source.replace(Some(id));
    });
}
