use crate::ui_helpers::{AppCtx, clear_listbox, status_pill};
use adw::prelude::*;
use gtk4 as gtk;
use libadwaita as adw;

pub(super) fn attach(page: &adw::PreferencesPage) -> impl Fn(&AppCtx) + 'static {
    let group = adw::PreferencesGroup::new();
    group.set_title("Historial de operaciones");
    group.set_description(Some("Últimas 10 operaciones locales de Aegis"));
    let list = gtk::ListBox::new();
    list.add_css_class("boxed-list");
    list.set_selection_mode(gtk::SelectionMode::None);
    group.add(&list);
    page.add(&group);

    move |ctx| {
        let list = list.clone();
        ctx.spawn_bg(
            || aegis_core::history::recent(10),
            move |result| {
                clear_listbox(&list);
                let entries = match result {
                    Ok(entries) if !entries.is_empty() => entries,
                    other => {
                        let row = adw::ActionRow::builder().use_markup(false).build();
                        row.set_title(if other.is_err() {
                            "No se pudo leer el historial"
                        } else {
                            "Sin operaciones recientes"
                        });
                        list.append(&row);
                        return;
                    }
                };
                for entry in entries {
                    let row = adw::ActionRow::builder().use_markup(false).build();
                    row.set_title(entry.operation.label());
                    let time = entry.timestamp.with_timezone(&chrono::Local);
                    row.set_subtitle(&format!(
                        "{} · {:?}",
                        time.format("%d/%m/%Y %H:%M:%S"),
                        entry.origin
                    ));
                    let (label, css) = if entry.success {
                        ("OK", "aegis-pill-ok")
                    } else {
                        ("Error", "aegis-pill-err")
                    };
                    row.add_suffix(&status_pill(label, css));
                    list.append(&row);
                }
            },
        );
    }
}
