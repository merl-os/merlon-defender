use crate::ui_helpers::{AppCtx, RefreshSlot, clear_listbox};
use adw::prelude::*;
use aegis_core::edr::{self, EdrStatus};
use gtk4 as gtk;
use libadwaita as adw;
use std::rc::Rc;

pub(super) fn render(alerts_list: &gtk::ListBox, st: &EdrStatus, ctx: &AppCtx, rh: &RefreshSlot) {
    // Alerts list
    clear_listbox(alerts_list);
    if st.recent_alerts.is_empty() {
        let ok_row = adw::ActionRow::builder().use_markup(false).build();
        ok_row.set_title("Sin actividad sospechosa detectada");
        ok_row.set_subtitle("La última comprobación no encontró alertas");
        ok_row.add_prefix(&gtk::Image::from_icon_name("security-high-symbolic"));
        alerts_list.append(&ok_row);
    } else {
        for alert in &st.recent_alerts {
            let row = adw::ExpanderRow::builder().use_markup(false).build();
            row.set_title(&alert.summary);
            row.set_subtitle(&format!("{} · {}", alert.timestamp, alert.rule_id));
            let detail = adw::ActionRow::builder()
                .use_markup(false)
                .title("Detalles del evento")
                .subtitle(format!("{} · {}", alert.detail, alert.recommended_action))
                .build();
            row.add_row(&detail);
            // Stored events may outlive the process and its PID can be reused.
            if !matches!(alert.source, edr::EdrSource::LiveHeuristic) {
                alerts_list.append(&row);
                continue;
            }
            let actions = adw::ActionRow::builder()
                .use_markup(false)
                .title(&alert.process_name)
                .build();

            if let Some(pid) = alert.pid {
                let kill_btn = gtk::Button::with_label(&format!("Finalizar PID {pid}"));
                kill_btn.add_css_class("destructive-action");
                kill_btn.set_valign(gtk::Align::Center);
                let c2 = ctx.clone();
                let rh2 = Rc::clone(rh);
                kill_btn.connect_clicked(move |b| {
                    b.set_sensitive(false);
                    let c3 = c2.clone();
                    let rh3 = Rc::clone(&rh2);
                    c2.spawn_action(
                        move || edr::kill_suspicious_pid(pid),
                        move |out| {
                            c3.toast(&out.message);
                            if let Some(ref f) = *rh3.borrow() {
                                f();
                            }
                        },
                    );
                });
                actions.add_suffix(&kill_btn);
            }

            let ign_btn = gtk::Button::with_label("Permitir");
            ign_btn.set_valign(gtk::Align::Center);
            let pname = alert.process_name.clone();
            let c2 = ctx.clone();
            let rh2 = Rc::clone(rh);
            ign_btn.connect_clicked(move |_| {
                let p = pname.clone();
                let c3 = c2.clone();
                let rh3 = Rc::clone(&rh2);
                c2.spawn_action(
                    move || edr::add_ignored_process(&p),
                    move |out| {
                        c3.toast(&out.message);
                        if let Some(ref f) = *rh3.borrow() {
                            f();
                        }
                    },
                );
            });
            actions.add_suffix(&ign_btn);
            row.add_row(&actions);
            alerts_list.append(&row);
        }
    }
}
