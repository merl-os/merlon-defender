use crate::ui_helpers::{AppCtx, status_pill};
use adw::prelude::*;
use aegis_core::dns_config::{
    self, BlockyStatus, DnsLiveState, DnsMode, DnsProtocol, DnsProvider, DnsSettings, FilterLevel,
};
use gtk4 as gtk;
use libadwaita as adw;
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::Arc;

pub struct DnsPage {
    pub widget: adw::PreferencesPage,
    refresh_fn: Rc<dyn Fn()>,
}

impl DnsPage {
    pub fn build(ctx: AppCtx) -> Self {
        let page = adw::PreferencesPage::new();
        page.set_title("DNS y Blocky");
        page.set_icon_name(Some("network-server-symbolic"));

        let live_state: Rc<RefCell<Option<DnsLiveState>>> = Rc::new(RefCell::new(None));
        let syncing = Rc::new(Cell::new(false));
        let health = crate::diagnostics::HealthBanner::attach(
            &page,
            ctx.clone(),
            "dns",
            crate::audit_cache::View::Dns,
        );

        // 1. Live Status & Quick Controls
        let status_group = adw::PreferencesGroup::new();
        status_group.set_title("Estado en vivo del proxy DNS");

        let status_row = adw::ActionRow::builder().use_markup(false).build();
        status_row.set_title("Blocky Local Proxy");
        status_row.set_subtitle("Consultando estado...");

        let badge_box = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        badge_box.set_valign(gtk::Align::Center);
        status_row.add_suffix(&badge_box);

        let quick_row = adw::ActionRow::builder().use_markup(false).build();
        quick_row.set_title("Controles rápidos");
        quick_row.set_subtitle(
            "Desactivar Blocky cambia automáticamente a DoT directo para no cortar internet",
        );

        let q_btns = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        q_btns.set_valign(gtk::Align::Center);
        let btn_toggle_blocky = gtk::Button::with_label("Desactivar Blocky");
        let btn_pause_resume = gtk::Button::with_label("Pausar 5m");
        let btn_refresh_lists = gtk::Button::with_label("Recargar listas");
        q_btns.append(&btn_pause_resume);
        q_btns.append(&btn_refresh_lists);
        q_btns.append(&btn_toggle_blocky);
        quick_row.add_suffix(&q_btns);

        status_group.add(&status_row);
        status_group.add(&quick_row);
        page.add(&status_group);

        // 2. DNS Mode & Transport
        let transport_group = adw::PreferencesGroup::new();
        transport_group.set_title("Modo DNS y transporte cifrado");
        transport_group.set_description(Some(
            "Elige cómo resuelve DNS el sistema y qué protocolo cifrado usa Blocky hacia internet",
        ));

        let mode_labels: Vec<&str> = DnsMode::ALL.iter().map(|m| m.label()).collect();
        let mode_row = adw::ComboRow::builder().use_markup(false).build();
        mode_row.set_title("Modo de resolución DNS");
        mode_row.set_subtitle("Blocky local, DoT directo con systemd-resolved o DHCP del router");
        mode_row.set_model(Some(&gtk::StringList::new(&mode_labels)));

        let proto_labels: Vec<&str> = DnsProtocol::ALL.iter().map(|p| p.label()).collect();
        let proto_row = adw::ComboRow::builder().use_markup(false).build();
        proto_row.set_title("Protocolo cifrado (Blocky)");
        proto_row.set_subtitle(
            "DoH+DoT usa parallel_best; Solo DoH funciona si el puerto 853 está bloqueado",
        );
        proto_row.set_model(Some(&gtk::StringList::new(&proto_labels)));

        let prov_labels: Vec<String> = DnsProvider::ALL
            .iter()
            .map(|p| format!("{} — {}", p.label(), p.description()))
            .collect();
        let prov_refs: Vec<&str> = prov_labels.iter().map(|s| s.as_str()).collect();
        let provider_row = adw::ComboRow::builder().use_markup(false).build();
        provider_row.set_title("Proveedor DNS upstream");
        provider_row.set_subtitle("Proveedores verificados con soporte DoH/DoT y bootstrap seguro");
        provider_row.set_model(Some(&gtk::StringList::new(&prov_refs)));

        transport_group.add(&mode_row);
        transport_group.add(&proto_row);
        transport_group.add(&provider_row);
        page.add(&transport_group);

        // 3. HaGeZi Filtering & Privacy
        let filter_group = adw::PreferencesGroup::new();
        filter_group.set_title("Filtrado HaGeZi y privacidad");
        filter_group.set_description(Some(
            "Bloqueo de anuncios, rastreadores, telemetría y malware manteniendo tu allowlist local",
        ));

        let filter_labels: Vec<String> = FilterLevel::ALL
            .iter()
            .map(|f| format!("{} — {}", f.label(), f.description()))
            .collect();
        let filter_refs: Vec<&str> = filter_labels.iter().map(|s| s.as_str()).collect();
        let filter_row = adw::ComboRow::builder().use_markup(false).build();
        filter_row.set_title("Nivel de filtrado HaGeZi");
        filter_row.set_subtitle("Se aplica cuando el modo activo es Blocky Local Proxy");
        filter_row.set_model(Some(&gtk::StringList::new(&filter_refs)));

        let privacy_row = adw::SwitchRow::builder().use_markup(false).build();
        privacy_row.set_title("Ocultar dominios en logs (log.privacy)");
        privacy_row
            .set_subtitle("Ofusca los dominios consultados en los registros locales de Blocky");

        filter_group.add(&filter_row);
        filter_group.add(&privacy_row);
        page.add(&filter_group);

        // 4. Apply / Reset Bar
        let apply_group = adw::PreferencesGroup::new();
        let apply_row = adw::ActionRow::builder().use_markup(false).build();
        apply_row.set_title("Aplicar configuración DNS");
        apply_row.set_subtitle(
            "Actualiza /etc/blocky/config.yml, systemd-resolved y NetworkManager en una sola petición Polkit",
        );

        let action_box = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        action_box.set_valign(gtk::Align::Center);
        let btn_reset = gtk::Button::with_label("Restablecer");
        let btn_apply = gtk::Button::with_label("Aplicar cambios");
        btn_apply.add_css_class("suggested-action");
        action_box.append(&btn_reset);
        action_box.append(&btn_apply);
        apply_row.add_suffix(&action_box);
        apply_group.add(&apply_row);
        page.add(&apply_group);

        // Helper to sync widgets from a DnsLiveState
        let apply_state_to_ui = {
            let status_row = status_row.clone();
            let badge_box = badge_box.clone();
            let btn_toggle_blocky = btn_toggle_blocky.clone();
            let btn_pause_resume = btn_pause_resume.clone();
            let btn_refresh_lists = btn_refresh_lists.clone();
            let mode_row = mode_row.clone();
            let proto_row = proto_row.clone();
            let provider_row = provider_row.clone();
            let filter_row = filter_row.clone();
            let privacy_row = privacy_row.clone();
            let syncing = Rc::clone(&syncing);

            Rc::new(move |st: &DnsLiveState| {
                syncing.set(true);

                while let Some(ch) = badge_box.first_child() {
                    badge_box.remove(&ch);
                }
                let (b_txt, b_css) = match st.blocky_status() {
                    BlockyStatus::Filtering => ("ACTIVO · FILTRANDO", "aegis-pill-ok"),
                    BlockyStatus::Paused => ("ACTIVO · PAUSADO", "aegis-pill-warn"),
                    BlockyStatus::ActiveUnknown => ("ACTIVO", "aegis-pill-accent"),
                    BlockyStatus::Stopped => ("BLOCKY DETENIDO", "aegis-pill-muted"),
                };
                badge_box.append(&status_pill(b_txt, b_css));

                status_row.set_title(st.settings.mode.label());
                status_row.set_subtitle(&format!(
                    "DNS resolved: {} · Proveedor: {} · Filtro: {}",
                    st.active_resolved_dns,
                    st.settings.provider.label(),
                    st.settings.filter_level.label()
                ));

                if st.blocky_service_active {
                    btn_toggle_blocky.set_label("Desactivar Blocky");
                    btn_toggle_blocky.add_css_class("destructive-action");
                    btn_toggle_blocky.remove_css_class("suggested-action");
                    btn_pause_resume.set_visible(true);
                    btn_refresh_lists.set_visible(true);
                    if st.blocky_status() == BlockyStatus::Paused {
                        btn_pause_resume.set_label("Reanudar bloqueo");
                    } else {
                        btn_pause_resume.set_label("Pausar 5 min");
                    }
                } else {
                    btn_toggle_blocky.set_label("Activar Blocky");
                    btn_toggle_blocky.remove_css_class("destructive-action");
                    btn_toggle_blocky.add_css_class("suggested-action");
                    btn_pause_resume.set_visible(false);
                    btn_refresh_lists.set_visible(false);
                }

                let m_idx = DnsMode::ALL
                    .iter()
                    .position(|m| *m == st.settings.mode)
                    .unwrap_or(0) as u32;
                let p_idx = DnsProtocol::ALL
                    .iter()
                    .position(|p| *p == st.settings.protocol)
                    .unwrap_or(0) as u32;
                let prov_idx = DnsProvider::ALL
                    .iter()
                    .position(|p| *p == st.settings.provider)
                    .unwrap_or(0) as u32;
                let f_idx = FilterLevel::ALL
                    .iter()
                    .position(|f| *f == st.settings.filter_level)
                    .unwrap_or(0) as u32;

                mode_row.set_selected(m_idx);
                proto_row.set_selected(p_idx);
                provider_row.set_selected(prov_idx);
                filter_row.set_selected(f_idx);
                privacy_row.set_active(st.settings.log_privacy);

                let is_blocky = st.settings.mode == DnsMode::Blocky;
                let is_dhcp = st.settings.mode == DnsMode::SystemDhcp;
                proto_row.set_sensitive(is_blocky);
                filter_row.set_sensitive(is_blocky);
                privacy_row.set_sensitive(is_blocky);
                provider_row.set_sensitive(!is_dhcp);

                syncing.set(false);
            })
        };

        // Update row sensitivity dynamically when mode dropdown changes
        {
            let proto_row = proto_row.clone();
            let provider_row = provider_row.clone();
            let filter_row = filter_row.clone();
            let privacy_row = privacy_row.clone();
            let syncing = Rc::clone(&syncing);
            mode_row.connect_selected_notify(move |cb| {
                if syncing.get() {
                    return;
                }
                let mode = DnsMode::ALL
                    .get(cb.selected() as usize)
                    .copied()
                    .unwrap_or(DnsMode::Blocky);
                let is_blocky = mode == DnsMode::Blocky;
                let is_dhcp = mode == DnsMode::SystemDhcp;
                proto_row.set_sensitive(is_blocky);
                filter_row.set_sensitive(is_blocky);
                privacy_row.set_sensitive(is_blocky);
                provider_row.set_sensitive(!is_dhcp);
            });
        }

        let refresh_holder: crate::ui_helpers::RefreshSlot = Rc::new(RefCell::new(None));
        // Refresh closure
        let refresh_fn: Rc<dyn Fn()> = {
            let loader = crate::ui_helpers::PageLoader::new(&page);
            let ctx = ctx.clone();
            let live_state = Rc::clone(&live_state);
            let apply_ui = Rc::clone(&apply_state_to_ui);
            let health = health.clone();
            let rh = Rc::clone(&refresh_holder);
            Rc::new(move || {
                health.refresh(&ctx, rh.borrow().clone());
                let eng = Arc::clone(&ctx.engine);
                let ls = Rc::clone(&live_state);
                let ui = Rc::clone(&apply_ui);
                loader.load(
                    &ctx,
                    move || eng.dns_state(),
                    move |st| {
                        ui(&st);
                        *ls.borrow_mut() = Some(st);
                    },
                );
            })
        };
        *refresh_holder.borrow_mut() = Some(Rc::clone(&refresh_fn));

        // Quick toggle Blocky (enable/disable safely)
        {
            let ctx = ctx.clone();
            let live_state = Rc::clone(&live_state);
            let rf = Rc::clone(&refresh_fn);
            btn_toggle_blocky.connect_clicked(move |btn| {
                let Some(st) = live_state.borrow().clone() else {
                    return;
                };
                btn.set_sensitive(false);
                let mut target = st.settings.clone();
                target.mode = if st.blocky_service_active {
                    DnsMode::DirectDot
                } else {
                    DnsMode::Blocky
                };
                let eng = Arc::clone(&ctx.engine);
                let c2 = ctx.clone();
                let rf2 = Rc::clone(&rf);
                let b2 = btn.clone();
                ctx.toast(if st.blocky_service_active {
                    "Desactivando Blocky de forma segura (cambiando a DoT directo)..."
                } else {
                    "Activando Blocky DNS Proxy..."
                });
                ctx.spawn_action(
                    move || dns_config::apply_dns_settings(&target, &eng.config, true),
                    move |out| {
                        b2.set_sensitive(true);
                        c2.toast(&out.message);
                        rf2();
                    },
                );
            });
        }

        // Pause 5m / Resume
        {
            let ctx = ctx.clone();
            let live_state = Rc::clone(&live_state);
            let rf = Rc::clone(&refresh_fn);
            btn_pause_resume.connect_clicked(move |btn| {
                let Some(paused) = live_state
                    .borrow()
                    .as_ref()
                    .map(|s| s.blocky_status() == BlockyStatus::Paused)
                else {
                    return;
                };
                btn.set_sensitive(false);
                let act_id = if paused {
                    "blocky-resume"
                } else {
                    "blocky-pause-5m"
                };
                let eng = Arc::clone(&ctx.engine);
                let c2 = ctx.clone();
                let rf2 = Rc::clone(&rf);
                let b2 = btn.clone();
                ctx.spawn_action(
                    move || eng.execute_action(act_id, false),
                    move |out| {
                        b2.set_sensitive(true);
                        c2.toast(&out.message);
                        rf2();
                    },
                );
            });
        }

        // Refresh blocklists
        {
            let ctx = ctx.clone();
            let rf = Rc::clone(&refresh_fn);
            btn_refresh_lists.connect_clicked(move |btn| {
                btn.set_sensitive(false);
                let eng = Arc::clone(&ctx.engine);
                let c2 = ctx.clone();
                let rf2 = Rc::clone(&rf);
                let b2 = btn.clone();
                ctx.toast("Recargando listas de filtrado HaGeZi...");
                ctx.spawn_action(
                    move || eng.execute_action("blocky-refresh", false),
                    move |out| {
                        b2.set_sensitive(true);
                        c2.toast(&out.message);
                        rf2();
                    },
                );
            });
        }

        // Reset button
        {
            let live_state = Rc::clone(&live_state);
            let apply_ui = Rc::clone(&apply_state_to_ui);
            btn_reset.connect_clicked(move |_| {
                let Some(st) = live_state.borrow().clone() else {
                    return;
                };
                apply_ui(&st);
            });
        }

        // Apply settings button
        {
            let ctx = ctx.clone();
            let mode_row = mode_row.clone();
            let proto_row = proto_row.clone();
            let provider_row = provider_row.clone();
            let filter_row = filter_row.clone();
            let privacy_row = privacy_row.clone();
            let live_state = Rc::clone(&live_state);
            let rf = Rc::clone(&refresh_fn);
            btn_apply.connect_clicked(move |btn| {
                btn.set_sensitive(false);
                let ede_enabled = live_state
                    .borrow()
                    .as_ref()
                    .map(|s| s.settings.ede_enabled)
                    .unwrap_or(true);
                let settings = DnsSettings {
                    mode: DnsMode::ALL
                        .get(mode_row.selected() as usize)
                        .copied()
                        .unwrap_or(DnsMode::Blocky),
                    protocol: DnsProtocol::ALL
                        .get(proto_row.selected() as usize)
                        .copied()
                        .unwrap_or(DnsProtocol::DohAndDot),
                    provider: DnsProvider::ALL
                        .get(provider_row.selected() as usize)
                        .copied()
                        .unwrap_or(DnsProvider::Quad9AndDns4Eu),
                    filter_level: FilterLevel::ALL
                        .get(filter_row.selected() as usize)
                        .copied()
                        .unwrap_or(FilterLevel::ProPlus),
                    log_privacy: privacy_row.is_active(),
                    ede_enabled,
                };
                let eng = Arc::clone(&ctx.engine);
                let c2 = ctx.clone();
                let rf2 = Rc::clone(&rf);
                let b2 = btn.clone();
                ctx.toast("Aplicando configuración DNS vía Polkit...");
                ctx.spawn_action(
                    move || dns_config::apply_dns_settings(&settings, &eng.config, true),
                    move |out| {
                        b2.set_sensitive(true);
                        c2.toast(&out.message);
                        rf2();
                    },
                );
            });
        }

        Self {
            widget: page,
            refresh_fn,
        }
    }

    pub fn refresh(&self) {
        (self.refresh_fn)();
    }
}
