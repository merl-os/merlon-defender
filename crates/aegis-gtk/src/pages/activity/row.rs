use super::model::{LogEntry, format_resolved};
use crate::pages::edr::read_state;
use crate::ui_helpers::AppCtx;
use adw::prelude::*;
use aegis_core::l10n::tr;
use aegis_core::notices as core_notices;
use gtk4 as gtk;
use libadwaita as adw;

pub fn mark_entry_read(entry: &LogEntry) {
    if let Some(time) = entry.notice_time
        && let Some(dir) = core_notices::state_directory()
    {
        let _ = core_notices::mark_read(&dir, &[time], true);
    }
    if let Some(ref live) = entry.edr_live {
        let _ = read_state::set(
            &read_state::path(),
            std::slice::from_ref(&live.read_key),
            true,
        );
    }
}

pub fn build_empty_row(all_read: bool) -> gtk::ListBoxRow {
    let empty = gtk::Label::new(Some(if all_read {
        tr("Nothing unread")
    } else {
        tr("No entries for this filter")
    }));
    empty.add_css_class("dim-label");
    empty.set_margin_top(28);
    empty.set_margin_bottom(28);
    gtk::ListBoxRow::builder()
        .selectable(false)
        .activatable(false)
        .child(&empty)
        .build()
}

pub fn confirm_clear_log(ctx: &AppCtx, on_cleared: impl Fn() + 'static) {
    let dialog = adw::AlertDialog::new(
        Some(tr("Clear the Security log?")),
        Some(tr(
            "The alerts, warnings and changes saved on disk will be deleted. The live DNS and firewall events are read straight from the system.",
        )),
    );
    dialog.add_response("cancel", tr("Cancel"));
    dialog.add_response("clear", tr("Clear the log"));
    dialog.set_response_appearance("clear", adw::ResponseAppearance::Destructive);
    dialog.set_default_response(Some("cancel"));
    dialog.set_close_response("cancel");

    let c2 = ctx.clone();
    let on_cleared = std::rc::Rc::new(on_cleared);
    dialog.connect_response(None, move |_, resp| {
        if resp == "clear" {
            let c3 = c2.clone();
            let cb = std::rc::Rc::clone(&on_cleared);
            c2.spawn_bg(
                || {
                    let _ = core_notices::clear_default();
                    let _ = aegis_core::history::clear();
                },
                move |()| {
                    cb();
                    c3.refresh_badges();
                    c3.toast(tr("Log cleared"));
                },
            );
        }
    });
    dialog.present(Some(&ctx.window));
}

pub fn build_log_row(entry: &LogEntry) -> gtk::ListBoxRow {
    let line = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    line.add_css_class("aegis-log-row");
    line.set_valign(gtk::Align::Center);

    let dot = gtk::Box::new(gtk::Orientation::Horizontal, 0);
    dot.add_css_class("aegis-log-dot");
    dot.add_css_class(if entry.unread {
        entry.severity.dot_css()
    } else {
        "aegis-log-dot-empty"
    });
    dot.set_valign(gtk::Align::Center);
    line.append(&dot);

    let time_lbl = gtk::Label::new(Some(&entry.time_label));
    time_lbl.add_css_class("aegis-log-time");
    time_lbl.set_width_chars(11);
    time_lbl.set_xalign(0.0);
    line.append(&time_lbl);

    let sev_lbl = gtk::Label::new(Some(entry.severity.short_label()));
    sev_lbl.add_css_class("aegis-log-sev");
    sev_lbl.add_css_class(entry.severity.css_class());
    sev_lbl.set_width_chars(4);
    sev_lbl.set_valign(gtk::Align::Center);
    line.append(&sev_lbl);

    let src_lbl = gtk::Label::new(Some(entry.source.short_label()));
    src_lbl.add_css_class("aegis-log-src");
    src_lbl.set_width_chars(3);
    src_lbl.set_xalign(0.0);
    line.append(&src_lbl);

    let msg_box = gtk::Box::new(gtk::Orientation::Horizontal, 6);
    msg_box.set_hexpand(true);

    let title_lbl = gtk::Label::builder()
        .label(&entry.title)
        .xalign(0.0)
        .ellipsize(gtk::pango::EllipsizeMode::End)
        .single_line_mode(true)
        .build();
    title_lbl.add_css_class("aegis-log-msg");
    if entry.unread {
        title_lbl.add_css_class("aegis-log-msg-unread");
    }
    msg_box.append(&title_lbl);

    if !entry.summary.is_empty() {
        let sub_lbl = gtk::Label::builder()
            .label(&format!("· {}", entry.summary))
            .xalign(0.0)
            .ellipsize(gtk::pango::EllipsizeMode::End)
            .single_line_mode(true)
            .hexpand(true)
            .build();
        sub_lbl.add_css_class("aegis-log-sub");
        msg_box.append(&sub_lbl);
    }
    line.append(&msg_box);

    if let Some(res) = entry.resolved_at {
        let res_lbl = gtk::Label::new(Some(&format_resolved(res)));
        res_lbl.add_css_class("caption");
        res_lbl.add_css_class("dim-label");
        res_lbl.set_valign(gtk::Align::Center);
        line.append(&res_lbl);
    }

    gtk::ListBoxRow::builder().child(&line).build()
}
