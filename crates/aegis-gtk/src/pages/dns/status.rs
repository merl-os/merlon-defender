use super::recent::render_recent_blocks;
use crate::diagnostics::{row_status, summary_color};
use crate::ui_helpers::{AppCtx, RefreshSlot, set_css_class};
use adw::prelude::*;
use aegis_core::dns_config::{self, BlockyStatus, DnsLiveState, DnsMode};
use aegis_core::model::Severity;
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
    row_resolution: adw::ActionRow,
    res_status: gtk::Box,
    row_upstream: adw::ActionRow,
    row_leaks: adw::ActionRow,
    leaks_status: gtk::Box,
    row_filtering: adw::ActionRow,
    filter_status: gtk::Box,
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
        let res_status = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        row_resolution.add_suffix(&res_status);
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
        let leaks_status = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        row_leaks.add_suffix(&leaks_status);

        let row_filtering = adw::ActionRow::builder()
            .use_markup(false)
            .title("Filtrado de dominios")
            .subtitle("Consultando…")
            .activatable(true)
            .build();
        row_filtering.add_prefix(&gtk::Image::from_icon_name("security-high-symbolic"));
        let filter_status = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        row_filtering.add_suffix(&filter_status);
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
            .subtitle("No reinicia la red")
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
            row_resolution,
            res_status,
            row_upstream,
            row_leaks,
            leaks_status,
            row_filtering,
            filter_status,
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
        let (headline, sub, icon_name, severity) = match (mode, status) {
            (DnsMode::Blocky, BlockyStatus::Filtering) => (
                "DNS cifrado y filtrado activo",
                format!(
                    "{} · Filtrado: {}",
                    st.settings.resolution.upstream.summary_label(),
                    st.settings.filtering.summary_label()
                ),
                "security-high-symbolic",
                Severity::Ok,
            ),
            (DnsMode::Blocky, BlockyStatus::Disabled) => (
                "DNS cifrado activo (sin filtrado local)",
                format!(
                    "Blocky cifra y cachea consultas con {} · El filtrado de dominios está desactivado",
                    st.settings.resolution.upstream.summary_label()
                ),
                "channel-secure-symbolic",
                Severity::Ok,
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
                    "media-playback-pause-symbolic",
                    Severity::Warn,
                )
            }
            (DnsMode::Blocky, BlockyStatus::ActiveUnknown) => (
                "Proxy Blocky activo (API sin respuesta)",
                "El servicio está en marcha, pero no se pudo leer el estado del filtrado".into(),
                "dialog-warning-symbolic",
                Severity::Warn,
            ),
            (DnsMode::Blocky, BlockyStatus::Stopped) => (
                "Proxy Blocky detenido",
                "El modo Blocky está configurado, pero el servicio blocky.service no está activo"
                    .into(),
                "dialog-error-symbolic",
                Severity::Critical,
            ),
            (DnsMode::DirectDot, _) => (
                "DNS cifrado directo (DoT)",
                format!(
                    "systemd-resolved cifra las consultas hacia {} · Blocky desactivado",
                    st.settings.resolution.upstream.summary_label()
                ),
                "channel-secure-symbolic",
                Severity::Ok,
            ),
            (DnsMode::SystemDhcp, _) => (
                "DNS automático del router / ISP",
                "Las consultas DNS usan la red local sin cifrado ni filtrado de Aegis".into(),
                "dialog-warning-symbolic",
                Severity::Warn,
            ),
        };

        self.hero_row.set_title(headline);
        self.hero_row.set_subtitle(&sub);
        self.hero_icon.set_icon_name(Some(icon_name));
        self.hero_icon
            .set_css_classes(&[summary_color(severity).unwrap_or("dim-label")]);

        // 2. Breakdown rows
        let (text, severity) = match mode {
            DnsMode::Blocky if !st.blocky_service_active => ("Detenida", Severity::Critical),
            DnsMode::DirectDot if !st.resolved_active => ("Detenida", Severity::Critical),
            DnsMode::SystemDhcp => ("Automática", Severity::Ok),
            _ => ("Activa", Severity::Ok),
        };
        row_status(&self.res_status, text, severity);
        self.row_resolution.set_subtitle(&format!(
            "{} · DNS activo: {}",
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

        let rt = &st.resolved_runtime;
        if mode == DnsMode::SystemDhcp {
            row_status(&self.leaks_status, "Sin cifrar", Severity::Warn);
            self.row_leaks.set_subtitle(
                "Modo DHCP activo: NetworkManager entrega el DNS del router directamente",
            );
        } else if !rt.leaked_links.is_empty() {
            row_status(&self.leaks_status, "Fuga detectada", Severity::Critical);
            self.row_leaks.set_subtitle(&format!(
                "DNS por interfaz detectado en resolvectl: {}",
                rt.leaked_links.join(", ")
            ));
        } else if rt.query_ok && rt.nm_leak_protection {
            row_status(&self.leaks_status, "Protegida", Severity::Ok);
            self.row_leaks.set_subtitle(
                "Sin servidores DNS por interfaz en resolvectl · NetworkManager bloqueado contra fugas",
            );
        } else if rt.nm_leak_protection {
            row_status(&self.leaks_status, "Sin verificar", Severity::Unknown);
            self.row_leaks.set_subtitle(
                "Protección de NetworkManager activa (no se pudo consultar resolvectl)",
            );
        } else {
            row_status(&self.leaks_status, "Por revisar", Severity::Warn);
            self.row_leaks.set_subtitle(
                "Falta la regla de bloqueo de DNS en NetworkManager (/etc/NetworkManager/conf.d/10-blocky-dns.conf)",
            );
        }

        let flt = &st.settings.filtering;
        let sources = match flt.allowlist.len() {
            0 => flt.summary_label(),
            1 => format!("{} · 1 dominio permitido", flt.summary_label()),
            n => format!("{} · {n} dominios permitidos", flt.summary_label()),
        };
        if mode != DnsMode::Blocky {
            row_status(&self.filter_status, "Inactivo", Severity::NotApplicable);
            self.row_filtering.set_subtitle(&format!(
                "Requiere Blocky · Preferencia guardada: {sources}"
            ));
        } else if !flt.enabled {
            row_status(&self.filter_status, "Desactivado", Severity::NotApplicable);
            self.row_filtering
                .set_subtitle("Opcional: bloquea anuncios, rastreadores y malware");
        } else if status == BlockyStatus::Stopped && flt.has_active_sources() {
            row_status(&self.filter_status, "Sin filtrar", Severity::Warn);
            self.row_filtering.set_subtitle(&sources);
        } else if status == BlockyStatus::Paused {
            row_status(&self.filter_status, "En pausa", Severity::Warn);
            self.row_filtering.set_subtitle(&sources);
        } else if status == BlockyStatus::ActiveUnknown && flt.has_active_sources() {
            row_status(&self.filter_status, "Sin verificar", Severity::Unknown);
            self.row_filtering.set_subtitle(&sources);
        } else if flt.has_active_sources() {
            row_status(&self.filter_status, "Activo", Severity::Ok);
            self.row_filtering.set_subtitle(&sources);
        } else {
            row_status(&self.filter_status, "Sin listas", Severity::Warn);
            self.row_filtering.set_subtitle(
                "Filtrado activado, pero no has seleccionado ninguna lista ni bloqueo manual",
            );
        }

        // 3. Quick controls visibility
        self.btn_toggle_blocky
            .set_label(if st.blocky_service_active {
                "Desactivar Blocky"
            } else {
                "Activar Blocky"
            });
        set_css_class(
            &self.btn_toggle_blocky,
            "suggested-action",
            mode == DnsMode::Blocky && !st.blocky_service_active,
        );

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
