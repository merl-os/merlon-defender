use crate::diagnostics::value_text;
use crate::ui_helpers::{AppCtx, RefreshSlot, clear_listbox};
use adw::prelude::*;
use aegis_core::dns_config::{self, DnsLiveState};
use gtk4 as gtk;
use libadwaita as adw;
use std::rc::Rc;
use std::sync::Arc;

pub(super) fn render_recent_blocks(
    list: &gtk::ListBox,
    st: &DnsLiveState,
    ctx: &AppCtx,
    refresh_holder: &RefreshSlot,
    switch_tab: &Rc<dyn Fn(&str)>,
) {
    clear_listbox(list);
    let flt = &st.settings.filtering;

    if !st.blocky_service_active {
        let row = adw::ActionRow::builder()
            .use_markup(false)
            .title("Blocky no está activo")
            .subtitle("El registro de dominios bloqueados solo está disponible con el proxy local Blocky.")
            .build();
        list.append(&row);
        return;
    }

    if st.settings.resolution.log_privacy {
        let row = adw::ActionRow::builder()
            .use_markup(false)
            .title("Dominios ocultos por privacidad de registros")
            .subtitle("Has activado log.privacy en Resolución DNS · Ajustes avanzados.")
            .build();
        list.append(&row);
        return;
    }

    if !flt.has_active_sources() {
        let row = adw::ActionRow::builder()
            .use_markup(false)
            .title("El filtrado local está desactivado")
            .subtitle("Actívalo en la sub-pestaña «Filtrado» si quieres bloquear anuncios, rastreadores o malware.")
            .build();
        let btn = gtk::Button::with_label("Configurar filtrado");
        btn.set_valign(gtk::Align::Center);
        let sw = Rc::clone(switch_tab);
        btn.connect_clicked(move |_| sw("filtering"));
        row.add_suffix(&btn);
        list.append(&row);
        return;
    }

    if st.recent_blocked.is_empty() {
        let row = adw::ActionRow::builder()
            .use_markup(false)
            .title("Sin dominios bloqueados recientes")
            .subtitle("Cuando Blocky bloquee un rastreador o anuncio aparecerá aquí.")
            .build();
        list.append(&row);
        return;
    }

    for entry in &st.recent_blocked {
        let row = adw::ActionRow::builder()
            .use_markup(false)
            .title(&entry.domain)
            .subtitle(&format!(
                "{} · {}",
                entry.timestamp,
                pretty_group(entry.group.as_deref(), &entry.reason)
            ))
            .build();

        let already_allowed = flt
            .allowlist
            .iter()
            .any(|d| d.eq_ignore_ascii_case(&entry.domain));
        if already_allowed {
            row.add_suffix(&value_text("Permitido"));
        } else {
            let allow_btn = gtk::Button::with_label("Permitir");
            allow_btn.set_valign(gtk::Align::Center);
            allow_btn.set_tooltip_text(Some("Añadir a la lista de permitidos y recargar"));
            let dom = entry.domain.clone();
            let c = ctx.clone();
            let rh = Rc::clone(refresh_holder);
            allow_btn.connect_clicked(move |b| {
                b.set_sensitive(false);
                let target = dom.clone();
                let eng = Arc::clone(&c.engine);
                let c2 = c.clone();
                let rh2 = Rc::clone(&rh);
                let b2 = b.clone();
                c.toast(&format!("Permitiendo «{target}» vía Polkit…"));
                c.spawn_action(
                    move || dns_config::allow_domain(&target, &eng.config, true),
                    move |out| {
                        b2.set_sensitive(true);
                        c2.toast(&out.message);
                        if let Some(ref f) = *rh2.borrow() {
                            f();
                        }
                    },
                );
            });
            row.add_suffix(&allow_btn);
        }
        list.append(&row);
    }
}

fn pretty_group(group: Option<&str>, fallback: &str) -> String {
    match group {
        Some("curated" | "strict") => "Lista curada".into(),
        Some("security") => "Antimalware (TIF)".into(),
        Some("custom") => "Lista personalizada".into(),
        Some("manual") => "Bloqueo manual".into(),
        Some(other) => format!("Lista: {other}"),
        None => fallback.to_string(),
    }
}
