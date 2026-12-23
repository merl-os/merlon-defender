use super::recent::render_recent_blocks;
use crate::ui_helpers::{AppCtx, RefreshSlot, clear_box, status_pill};
use adw::prelude::*;
use aegis_core::dns_config::{self, BlockyStatus, DnsLiveState, DnsMode};
use gtk4 as gtk;
use libadwaita as adw;
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;

#[derive(Clone)]
pub(super) struct Panel {
    ctx: AppCtx,
    refresh_holder: RefreshSlot,
    switch_tab: Rc<dyn Fn(&str)>,
    hero_icon: gtk::Image,
    hero_row: adw::ActionRow,
    hero_badge: gtk::Box,
    row_resolution: adw::ActionRow,
    res_badge: gtk::Box,
    row_upstream: adw::ActionRow,
    row_leaks: adw::ActionRow,
    leaks_badge: gtk::Box,
    row_filtering: adw::ActionRow,
    filter_badge: gtk::Box,
    btn_toggle_blocky: gtk::Button,
    filter_controls_row: adw::ActionRow,
    btn_pause_5m: gtk::Button,
    btn_pause_15m: gtk::Button,
    btn_resume: gtk::Button,
    btn_refresh_lists: gtk::Button,
    blocked_list: gtk::ListBox,
}

impl Panel {
    pub(super) fn build(
        page: &adw::PreferencesPage,
        ctx: AppCtx,
        live_state: Rc<RefCell<Option<DnsLiveState>>>,
        refresh_holder: RefreshSlot,
        switch_tab: Rc<dyn Fn(&str)>,
    ) -> Self {
        // 1. Hero status card
        let hero_group = adw::PreferencesGroup::new();
        hero_group.set_title("Estado actual");

        let hero_row = adw::ActionRow::builder()
            .use_markup(false)
            .title("Comprobando DNS…")
            .subtitle("Leyendo estado en vivo de Blocky, systemd-resolved y NetworkManager")
            .build();
        let hero_icon = gtk::Image::from_icon_name("network-server-symbolic");
        hero_icon.set_pixel_size(36);
        hero_row.add_prefix(&hero_icon);

        let hero_badge = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        hero_badge.set_valign(gtk::Align::Center);
        hero_row.add_suffix(&hero_badge);
        hero_group.add(&hero_row);
        page.add(&hero_group);

        // 2. Clear 4-row live breakdown
        let summary_group = adw::PreferencesGroup::new();
        summary_group.set_title("Resumen en vivo");
        summary_group.set_description(Some(
            "Resolución DNS, cifrado, fugas de red y filtrado mostrados de forma independiente",
        ));

        let row_resolution = adw::ActionRow::builder()
            .use_markup(false)
            .title("Resolución DNS")
            .subtitle("Consultando…")
            .activatable(true)
            .build();
        row_resolution.add_prefix(&gtk::Image::from_icon_name("network-workgroup-symbolic"));
        let res_badge = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        res_badge.set_valign(gtk::Align::Center);
        row_resolution.add_suffix(&res_badge);
        row_resolution.add_suffix(&gtk::Image::from_icon_name("go-next-symbolic"));
        {
            let sw = Rc::clone(&switch_tab);
            row_resolution.connect_activated(move |_| sw("resolution"));
        }

        let row_upstream = adw::ActionRow::builder()
            .use_markup(false)
            .title("Cifrado y proveedor DNS")
            .subtitle("Consultando…")
            .activatable(true)
            .build();
        row_upstream.add_prefix(&gtk::Image::from_icon_name("channel-secure-symbolic"));
        row_upstream.add_suffix(&gtk::Image::from_icon_name("go-next-symbolic"));
        {
            let sw = Rc::clone(&switch_tab);
            row_upstream.connect_activated(move |_| sw("resolution"));
        }

        let row_leaks = adw::ActionRow::builder()
            .use_markup(false)
            .title("Protección contra fugas DNS")
            .subtitle("Comprobando resolvectl y NetworkManager…")
            .build();
        row_leaks.add_prefix(&gtk::Image::from_icon_name("security-medium-symbolic"));
        let leaks_badge = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        leaks_badge.set_valign(gtk::Align::Center);
        row_leaks.add_suffix(&leaks_badge);

        let row_filtering = adw::ActionRow::builder()
            .use_markup(false)
            .title("Filtrado de dominios")
            .subtitle("Consultando…")
            .activatable(true)
            .build();
        row_filtering.add_prefix(&gtk::Image::from_icon_name("security-high-symbolic"));
        let filter_badge = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        filter_badge.set_valign(gtk::Align::Center);
        row_filtering.add_suffix(&filter_badge);
        row_filtering.add_suffix(&gtk::Image::from_icon_name("go-next-symbolic"));
        {
            let sw = Rc::clone(&switch_tab);
            row_filtering.connect_activated(move |_| sw("filtering"));
        }

        summary_group.add(&row_resolution);
        summary_group.add(&row_upstream);
        summary_group.add(&row_leaks);
        summary_group.add(&row_filtering);
        page.add(&summary_group);

        // 3. Quick Controls
        let controls_group = adw::PreferencesGroup::new();
        controls_group.set_title("Controles rápidos");

        let proxy_row = adw::ActionRow::builder()
            .use_markup(false)
            .title("Proxy local Blocky")
            .subtitle(
                "Desactivar Blocky cambia de forma segura a DoT directo para no interrumpir internet",
            )
            .build();
        let btn_toggle_blocky = gtk::Button::with_label("Desactivar Blocky");
        btn_toggle_blocky.set_valign(gtk::Align::Center);
        proxy_row.add_suffix(&btn_toggle_blocky);

        let filter_controls_row = adw::ActionRow::builder()
            .use_markup(false)
            .title("Filtrado en vivo")
            .subtitle("Pausa temporalmente el bloqueo o recarga las listas configuradas sin reiniciar la red")
            .visible(false)
            .build();
        let f_btns = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        f_btns.set_valign(gtk::Align::Center);
        let btn_pause_5m = gtk::Button::with_label("Pausar 5 min");
        let btn_pause_15m = gtk::Button::with_label("Pausar 15 min");
        let btn_resume = gtk::Button::with_label("Reanudar bloqueo");
        btn_resume.add_css_class("suggested-action");
        let btn_refresh_lists = gtk::Button::with_label("Recargar listas");
        f_btns.append(&btn_pause_5m);
        f_btns.append(&btn_pause_15m);
        f_btns.append(&btn_resume);
        f_btns.append(&btn_refresh_lists);
        filter_controls_row.add_suffix(&f_btns);

        controls_group.add(&proxy_row);
        controls_group.add(&filter_controls_row);
        page.add(&controls_group);

        // 4. Recent blocked domains with 1-click Allow
        let blocked_group = adw::PreferencesGroup::new();
        blocked_group.set_title("Últimos dominios bloqueados");
        blocked_group.set_description(Some(
            "Si una web o aplicación falla por un bloqueo, puedes permitir el dominio en un clic",
        ));
        let btn_open_activity = gtk::Button::with_label("Ver en Actividad");
        btn_open_activity.add_css_class("flat");
        btn_open_activity.set_valign(gtk::Align::Center);
        {
            let c = ctx.clone();
            btn_open_activity.connect_clicked(move |_| c.navigate_to("activity"));
        }
        blocked_group.set_header_suffix(Some(&btn_open_activity));

        let blocked_list = gtk::ListBox::new();
        blocked_list.add_css_class("boxed-list");
        blocked_list.set_selection_mode(gtk::SelectionMode::None);
        blocked_group.add(&blocked_list);
        page.add(&blocked_group);

        // Wire toggle Blocky (preserving filtering untouched!)
        {
            let c = ctx.clone();
            let ls = Rc::clone(&live_state);
            let rh = Rc::clone(&refresh_holder);
            btn_toggle_blocky.connect_clicked(move |btn| {
                let Some(st) = ls.borrow().clone() else {
                    return;
                };
                btn.set_sensitive(false);
                let mut target = st.settings.resolution.clone();
                target.mode = if st.blocky_service_active {
                    DnsMode::DirectDot
                } else {
                    DnsMode::Blocky
                };
                let eng = Arc::clone(&c.engine);
                let c2 = c.clone();
                let rh2 = Rc::clone(&rh);
                let b2 = btn.clone();
                c.toast(if st.blocky_service_active {
                    "Desactivando Blocky de forma segura (cambiando a DoT directo)…"
                } else {
                    "Activando Blocky DNS Proxy…"
                });
                c.spawn_action(
                    move || dns_config::apply_dns_resolution(&target, &eng.config, true),
                    move |out| {
                        b2.set_sensitive(true);
                        c2.toast(&out.message);
                        c2.refresh_badges();
                        if let Some(ref f) = *rh2.borrow() {
                            f();
                        }
                    },
                );
            });
        }

        // Wire pause 5m / 15m / resume / refresh actions
        let wire_action = |btn: &gtk::Button, act_id: &'static str, toast_msg: &'static str| {
            let c = ctx.clone();
            let rh = Rc::clone(&refresh_holder);
            btn.connect_clicked(move |b| {
                b.set_sensitive(false);
                if !toast_msg.is_empty() {
                    c.toast(toast_msg);
                }
                let eng = Arc::clone(&c.engine);
                let c2 = c.clone();
                let rh2 = Rc::clone(&rh);
                let b2 = b.clone();
                c.spawn_action(
                    move || eng.execute_action(act_id, false),
                    move |out| {
                        b2.set_sensitive(true);
                        c2.toast(&out.message);
                        c2.refresh_badges();
                        if let Some(ref f) = *rh2.borrow() {
                            f();
                        }
                    },
                );
            });
        };
        wire_action(&btn_pause_5m, "blocky-pause-5m", "");
        wire_action(&btn_pause_15m, "blocky-pause-15m", "");
        wire_action(&btn_resume, "blocky-resume", "");
        wire_action(
            &btn_refresh_lists,
            "blocky-refresh",
            "Recargando listas de filtrado DNS…",
        );

        Self {
            ctx,
            refresh_holder,
            switch_tab,
            hero_icon,
            hero_row,
            hero_badge,
            row_resolution,
            res_badge,
            row_upstream,
            row_leaks,
            leaks_badge,
            row_filtering,
            filter_badge,
            btn_toggle_blocky,
            filter_controls_row,
            btn_pause_5m,
            btn_pause_15m,
            btn_resume,
            btn_refresh_lists,
            blocked_list,
        }
    }

    pub(super) fn render(&self, st: &DnsLiveState) {
        let mode = st.settings.resolution.mode;
        let status = st.blocky_status();

        // 1. Hero status
        clear_box(&self.hero_badge);
        let (headline, sub, pill_txt, pill_css, icon_name, icon_cls) = match (mode, status) {
            (DnsMode::Blocky, BlockyStatus::Filtering) => (
                "DNS cifrado y filtrado activo",
                format!(
                    "{} · Filtrado: {}",
                    st.settings.resolution.upstream.summary_label(),
                    st.settings.filtering.summary_label()
                ),
                "ACTIVO · FILTRANDO",
                "aegis-pill-ok",
                "security-high-symbolic",
                "success",
            ),
            (DnsMode::Blocky, BlockyStatus::Disabled) => (
                "DNS cifrado activo (sin filtrado local)",
                format!(
                    "Blocky cifra y cachea consultas con {} · El filtrado de dominios está desactivado",
                    st.settings.resolution.upstream.summary_label()
                ),
                "SOLO CIFRADO",
                "aegis-pill-ok",
                "channel-secure-symbolic",
                "success",
            ),
            (DnsMode::Blocky, BlockyStatus::Paused) => {
                let remaining = st
                    .blocky_runtime
                    .as_ref()
                    .and_then(|r| r.auto_enable_in_secs)
                    .map(format_remaining)
                    .unwrap_or_else(|| "temporalmente".into());
                (
                    "Filtrado DNS en pausa",
                    format!("El DNS sigue cifrado, pero el bloqueo está pausado ({remaining})"),
                    "EN PAUSA",
                    "aegis-pill-warn",
                    "media-playback-pause-symbolic",
                    "warning",
                )
            }
            (DnsMode::Blocky, BlockyStatus::ActiveUnknown) => (
                "Proxy Blocky activo (API sin respuesta)",
                "El servicio está en marcha, pero no se pudo leer el estado del filtrado".into(),
                "REVISAR API",
                "aegis-pill-warn",
                "dialog-warning-symbolic",
                "warning",
            ),
            (DnsMode::Blocky, BlockyStatus::Stopped) => (
                "Proxy Blocky detenido",
                "El modo Blocky está configurado, pero el servicio blocky.service no está activo"
                    .into(),
                "DETENIDO",
                "aegis-pill-err",
                "dialog-error-symbolic",
                "error",
            ),
            (DnsMode::DirectDot, _) => (
                "DNS cifrado directo (DoT)",
                format!(
                    "systemd-resolved cifra las consultas hacia {} · Blocky desactivado",
                    st.settings.resolution.upstream.summary_label()
                ),
                "DOT DIRECTO",
                "aegis-pill-ok",
                "channel-secure-symbolic",
                "success",
            ),
            (DnsMode::SystemDhcp, _) => (
                "DNS automático del router / ISP",
                "Las consultas DNS usan la red local sin cifrado ni filtrado de Aegis".into(),
                "SIN CIFRAR",
                "aegis-pill-warn",
                "dialog-warning-symbolic",
                "warning",
            ),
        };

        self.hero_row.set_title(headline);
        self.hero_row.set_subtitle(&sub);
        self.hero_icon.set_icon_name(Some(icon_name));
        self.hero_icon.set_css_classes(&[icon_cls]);
        self.hero_badge.append(&status_pill(pill_txt, pill_css));

        // 2. Breakdown rows
        clear_box(&self.res_badge);
        let svc_text = match mode {
            DnsMode::Blocky => {
                if st.blocky_service_active {
                    self.res_badge
                        .append(&status_pill("Blocky activo", "aegis-pill-ok"));
                    "blocky.service en ejecución"
                } else {
                    self.res_badge
                        .append(&status_pill("Detenido", "aegis-pill-err"));
                    "blocky.service detenido"
                }
            }
            DnsMode::DirectDot => {
                if st.resolved_active {
                    self.res_badge
                        .append(&status_pill("resolved activo", "aegis-pill-ok"));
                    "systemd-resolved en ejecución"
                } else {
                    self.res_badge
                        .append(&status_pill("Detenido", "aegis-pill-err"));
                    "systemd-resolved detenido"
                }
            }
            DnsMode::SystemDhcp => {
                self.res_badge
                    .append(&status_pill("Automático", "aegis-pill-muted"));
                "Gestionado por NetworkManager / DHCP"
            }
        };
        self.row_resolution.set_subtitle(&format!(
            "{} · {svc_text} · DNS activo: {}",
            mode.label(),
            st.active_resolved_dns
        ));

        let upstream_sub = match mode {
            DnsMode::Blocky => format!(
                "{} · {}",
                st.settings.resolution.protocol.label(),
                st.settings.resolution.upstream.summary_label()
            ),
            DnsMode::DirectDot => format!(
                "DNS-over-TLS (puerto 853) · {}",
                st.settings.resolution.upstream.summary_label()
            ),
            DnsMode::SystemDhcp => {
                "Sin cifrado (usa los servidores DNS asignados por tu router o ISP)".into()
            }
        };
        self.row_upstream.set_subtitle(&upstream_sub);

        clear_box(&self.leaks_badge);
        let rt = &st.resolved_runtime;
        if mode == DnsMode::SystemDhcp {
            self.leaks_badge
                .append(&status_pill("SIN CIFRAR", "aegis-pill-warn"));
            self.row_leaks.set_subtitle(
                "Modo DHCP activo: NetworkManager entrega el DNS del router directamente",
            );
        } else if !rt.leaked_links.is_empty() {
            self.leaks_badge
                .append(&status_pill("FUGA DETECTADA", "aegis-pill-err"));
            self.row_leaks.set_subtitle(&format!(
                "DNS por interfaz detectado en resolvectl: {}",
                rt.leaked_links.join(", ")
            ));
        } else if rt.query_ok && rt.nm_leak_protection {
            self.leaks_badge
                .append(&status_pill("PROTEGIDO", "aegis-pill-ok"));
            self.row_leaks.set_subtitle(
                "Sin servidores DNS por interfaz en resolvectl · NetworkManager bloqueado contra fugas",
            );
        } else if rt.nm_leak_protection {
            self.leaks_badge
                .append(&status_pill("CONFIGURADO", "aegis-pill-accent"));
            self.row_leaks.set_subtitle(
                "Protección de NetworkManager activa (no se pudo consultar resolvectl)",
            );
        } else {
            self.leaks_badge
                .append(&status_pill("REVISAR", "aegis-pill-warn"));
            self.row_leaks.set_subtitle(
                "Falta la regla de bloqueo de DNS en NetworkManager (/etc/NetworkManager/conf.d/10-blocky-dns.conf)",
            );
        }

        clear_box(&self.filter_badge);
        let flt = &st.settings.filtering;
        let extras = format!(
            "{} permitidos · {} bloqueos manuales",
            flt.allowlist.len(),
            flt.manual_denylist.len()
        );
        if mode != DnsMode::Blocky {
            self.filter_badge
                .append(&status_pill("INACTIVO", "aegis-pill-muted"));
            self.row_filtering.set_subtitle(&format!(
                "Requiere Blocky · Preferencia guardada: {} ({extras})",
                flt.summary_label()
            ));
        } else if !flt.enabled {
            self.filter_badge
                .append(&status_pill("DESACTIVADO", "aegis-pill-muted"));
            self.row_filtering
                .set_subtitle(&format!("Desactivado por el usuario (opcional) · {extras}"));
        } else if status == BlockyStatus::Paused {
            self.filter_badge
                .append(&status_pill("EN PAUSA", "aegis-pill-warn"));
            self.row_filtering
                .set_subtitle(&format!("{} · {extras}", flt.summary_label()));
        } else if flt.has_active_sources() {
            self.filter_badge
                .append(&status_pill("ACTIVO", "aegis-pill-ok"));
            self.row_filtering
                .set_subtitle(&format!("{} · {extras}", flt.summary_label()));
        } else {
            self.filter_badge
                .append(&status_pill("SIN LISTAS", "aegis-pill-warn"));
            self.row_filtering.set_subtitle(
                "Filtrado activado, pero no has seleccionado ninguna lista ni bloqueo manual",
            );
        }

        // 3. Quick controls visibility
        if st.blocky_service_active {
            self.btn_toggle_blocky.set_label("Desactivar Blocky");
            self.btn_toggle_blocky.add_css_class("destructive-action");
            self.btn_toggle_blocky.remove_css_class("suggested-action");
        } else {
            self.btn_toggle_blocky.set_label("Activar Blocky");
            self.btn_toggle_blocky
                .remove_css_class("destructive-action");
            self.btn_toggle_blocky.add_css_class("suggested-action");
        }

        let show_filter_ctrls = st.blocky_service_active && flt.has_active_sources();
        self.filter_controls_row.set_visible(show_filter_ctrls);
        if show_filter_ctrls {
            let paused = status == BlockyStatus::Paused;
            self.btn_pause_5m.set_visible(!paused);
            self.btn_pause_15m.set_visible(!paused);
            self.btn_resume.set_visible(paused);
            self.btn_refresh_lists.set_visible(true);
        }

        // 4. Recent blocked domains
        render_recent_blocks(
            &self.blocked_list,
            st,
            &self.ctx,
            &self.refresh_holder,
            &self.switch_tab,
        );
    }
}

fn format_remaining(secs: u64) -> String {
    if secs >= 60 {
        let mins = secs.div_ceil(60);
        format!("quedan ~{mins} min")
    } else {
        format!("quedan {secs} s")
    }
}
