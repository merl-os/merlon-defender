use crate::ui_helpers::{AppCtx, RefreshSlot};
use adw::prelude::*;
use aegis_core::dns_config::{
    self, CuratedDnsProvider, CustomUpstream, DnsFilteringSettings, DnsMode, DnsProtocol,
    DnsResolutionSettings, DnsSettings, DnsUpstream, validate_dns_settings,
};
use gtk4 as gtk;
use libadwaita as adw;
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::Arc;

#[derive(Clone)]
pub(super) struct Panel {
    saved: Rc<RefCell<Option<DnsResolutionSettings>>>,
    syncing: Rc<Cell<bool>>,
    mode_row: adw::ComboRow,
    proto_row: adw::ComboRow,
    upstream_group: adw::PreferencesGroup,
    upstream_kind_row: adw::ComboRow,
    primary_row: adw::ComboRow,
    secondary_row: adw::ComboRow,
    provider_info_row: adw::ActionRow,
    custom_doh_row: adw::EntryRow,
    custom_dot_row: adw::EntryRow,
    custom_ips_row: adw::EntryRow,
    validation_row: adw::ActionRow,
    privacy_row: adw::SwitchRow,
    ede_row: adw::SwitchRow,
    apply_row: adw::ActionRow,
    btn_reset: gtk::Button,
    btn_apply: gtk::Button,
    notify_dirty: Rc<dyn Fn()>,
}

impl Panel {
    pub(super) fn build(
        page: &adw::PreferencesPage,
        ctx: AppCtx,
        refresh_holder: RefreshSlot,
        notify_dirty: Rc<dyn Fn()>,
    ) -> Self {
        let saved: Rc<RefCell<Option<DnsResolutionSettings>>> = Rc::new(RefCell::new(None));
        let syncing = Rc::new(Cell::new(false));

        // 1. Mode & Transport
        let transport_group = adw::PreferencesGroup::new();
        transport_group.set_title("Modo de resolución y transporte");
        transport_group.set_description(Some(
            "Define cómo resuelve DNS el equipo. El filtrado de dominios se configura aparte en «Filtrado».",
        ));

        let mode_labels: Vec<&str> = DnsMode::ALL.iter().map(|m| m.label()).collect();
        let mode_row = adw::ComboRow::builder()
            .use_markup(false)
            .title("Modo de resolución")
            .subtitle(DnsMode::Blocky.description())
            .model(&gtk::StringList::new(&mode_labels))
            .build();

        let proto_labels: Vec<&str> = DnsProtocol::ALL.iter().map(|p| p.label()).collect();
        let proto_row = adw::ComboRow::builder()
            .use_markup(false)
            .title("Protocolo cifrado en Blocky")
            .subtitle(
                "DoH + DoT elige el más rápido en paralelo; Solo DoH funciona si la red bloquea el puerto 853",
            )
            .model(&gtk::StringList::new(&proto_labels))
            .build();

        transport_group.add(&mode_row);
        transport_group.add(&proto_row);
        page.add(&transport_group);

        // 2. Upstream DNS Providers (curated primary+secondary OR custom)
        let upstream_group = adw::PreferencesGroup::new();
        upstream_group.set_title("Servidores DNS upstream");
        upstream_group.set_description(Some(
            "Elige uno o dos proveedores verificados para redundancia, o configura tu propio servidor DoH/DoT",
        ));

        let upstream_kind_row = adw::ComboRow::builder()
            .use_markup(false)
            .title("Tipo de servidor DNS")
            .subtitle("Usa proveedores verificados o un servidor cifrado personalizado")
            .model(&gtk::StringList::new(&[
                "Catálogo verificado (1 o 2 proveedores)",
                "Servidor DoH / DoT personalizado",
            ]))
            .build();

        let curated_labels: Vec<String> = CuratedDnsProvider::ALL
            .iter()
            .map(|p| format!("{} · {}", p.label(), p.filter_badge()))
            .collect();
        let curated_refs: Vec<&str> = curated_labels.iter().map(String::as_str).collect();
        let primary_row = adw::ComboRow::builder()
            .use_markup(false)
            .title("Proveedor principal")
            .model(&gtk::StringList::new(&curated_refs))
            .build();

        let mut sec_labels = vec!["Ninguno (solo proveedor principal)".to_string()];
        sec_labels.extend(curated_labels.iter().cloned());
        let sec_refs: Vec<&str> = sec_labels.iter().map(String::as_str).collect();
        let secondary_row = adw::ComboRow::builder()
            .use_markup(false)
            .title("Proveedor secundario (redundancia opcional)")
            .subtitle("Si el principal tarda o falla, Blocky / resolved usa el secundario")
            .model(&gtk::StringList::new(&sec_refs))
            .build();

        let provider_info_row = adw::ActionRow::builder()
            .use_markup(false)
            .title("Detalle del proveedor seleccionado")
            .subtitle(CuratedDnsProvider::Quad9.description())
            .build();
        provider_info_row.add_prefix(&gtk::Image::from_icon_name("dialog-information-symbolic"));

        let custom_doh_row = adw::EntryRow::builder()
            .title("URL DoH pública (ej. https://dns.ejemplo.org/dns-query)")
            .visible(false)
            .build();
        let custom_dot_row = adw::EntryRow::builder()
            .title("Hostname TLS para DoT (ej. dns.ejemplo.org)")
            .visible(false)
            .build();
        let custom_ips_row = adw::EntryRow::builder()
            .title("IPv4 públicas (1 o 2 separadas por coma, ej. 9.9.9.9, 149.112.112.112)")
            .visible(false)
            .build();

        let validation_row = adw::ActionRow::builder()
            .use_markup(false)
            .title("Revisa los datos del servidor personalizado")
            .visible(false)
            .build();
        let warn_icon = gtk::Image::from_icon_name("dialog-warning-symbolic");
        warn_icon.add_css_class("warning");
        validation_row.add_prefix(&warn_icon);

        upstream_group.add(&upstream_kind_row);
        upstream_group.add(&primary_row);
        upstream_group.add(&secondary_row);
        upstream_group.add(&provider_info_row);
        upstream_group.add(&custom_doh_row);
        upstream_group.add(&custom_dot_row);
        upstream_group.add(&custom_ips_row);
        upstream_group.add(&validation_row);
        page.add(&upstream_group);

        // 3. Advanced technical options (collapsed by default)
        let adv_group = adw::PreferencesGroup::new();
        let adv_exp = adw::ExpanderRow::builder()
            .use_markup(false)
            .title("Ajustes avanzados de Blocky")
            .subtitle("Privacidad de registros locales y errores DNS extendidos")
            .expanded(false)
            .build();

        let privacy_row = adw::SwitchRow::builder()
            .use_markup(false)
            .title("Ocultar dominios en registros locales (log.privacy)")
            .subtitle("Ofusca los nombres consultados en journalctl; ocultará la lista de últimos bloqueos")
            .build();

        let ede_row = adw::SwitchRow::builder()
            .use_markup(false)
            .title("Errores DNS extendidos (RFC 8914 · EDE)")
            .subtitle("Incluye códigos de diagnóstico detallados cuando falla una resolución DNS")
            .build();

        adv_exp.add_row(&privacy_row);
        adv_exp.add_row(&ede_row);
        adv_group.add(&adv_exp);
        page.add(&adv_group);

        // 4. Independent Apply Bar
        let apply_group = adw::PreferencesGroup::new();
        let apply_row = adw::ActionRow::builder()
            .use_markup(false)
            .title("Guardar resolución DNS")
            .subtitle("Sin cambios pendientes")
            .build();

        let btns = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        btns.set_valign(gtk::Align::Center);
        let btn_reset = gtk::Button::with_label("Restablecer");
        let btn_apply = gtk::Button::with_label("Aplicar resolución DNS");
        btn_apply.add_css_class("suggested-action");
        btn_reset.set_sensitive(false);
        btn_apply.set_sensitive(false);
        btns.append(&btn_reset);
        btns.append(&btn_apply);
        apply_row.add_suffix(&btns);
        apply_group.add(&apply_row);
        page.add(&apply_group);

        let panel = Self {
            saved,
            syncing,
            mode_row,
            proto_row,
            upstream_group,
            upstream_kind_row,
            primary_row,
            secondary_row,
            provider_info_row,
            custom_doh_row,
            custom_dot_row,
            custom_ips_row,
            validation_row,
            privacy_row,
            ede_row,
            apply_row,
            btn_reset,
            btn_apply,
            notify_dirty,
        };

        panel.connect_signals(ctx, refresh_holder);
        panel
    }

    fn connect_signals(&self, ctx: AppCtx, refresh_holder: RefreshSlot) {
        let on_change = {
            let p = self.clone();
            move || {
                if p.syncing.get() {
                    return;
                }
                p.refresh_controls_state();
            }
        };

        {
            let f = on_change.clone();
            self.mode_row.connect_selected_notify(move |_| f());
        }
        {
            let f = on_change.clone();
            self.proto_row.connect_selected_notify(move |_| f());
        }
        {
            let f = on_change.clone();
            self.upstream_kind_row.connect_selected_notify(move |_| f());
        }
        {
            let f = on_change.clone();
            self.primary_row.connect_selected_notify(move |_| f());
        }
        {
            let f = on_change.clone();
            self.secondary_row.connect_selected_notify(move |_| f());
        }
        {
            let f = on_change.clone();
            self.custom_doh_row.connect_changed(move |_| f());
        }
        {
            let f = on_change.clone();
            self.custom_dot_row.connect_changed(move |_| f());
        }
        {
            let f = on_change.clone();
            self.custom_ips_row.connect_changed(move |_| f());
        }
        {
            let f = on_change.clone();
            self.privacy_row.connect_active_notify(move |_| f());
        }
        {
            let f = on_change.clone();
            self.ede_row.connect_active_notify(move |_| f());
        }

        // Reset button
        {
            let p = self.clone();
            self.btn_reset.connect_clicked(move |_| {
                let current = p.saved.borrow().clone();
                if let Some(st) = current {
                    p.load_into_widgets(&st);
                    p.refresh_controls_state();
                }
            });
        }

        // Apply resolution button
        {
            let p = self.clone();
            self.btn_apply.connect_clicked(move |btn| {
                let draft = p.read_draft();
                let check = DnsSettings {
                    resolution: draft.clone(),
                    filtering: DnsFilteringSettings::disabled(),
                };
                if let Err(msg) = validate_dns_settings(&check) {
                    ctx.toast(&msg);
                    return;
                }
                btn.set_sensitive(false);
                let eng = Arc::clone(&ctx.engine);
                let c2 = ctx.clone();
                let rh = Rc::clone(&refresh_holder);
                let b2 = btn.clone();
                let p2 = p.clone();
                ctx.toast("Aplicando resolución DNS vía Polkit…");
                ctx.spawn_action(
                    move || dns_config::apply_dns_resolution(&draft, &eng.config, true),
                    move |out| {
                        b2.set_sensitive(true);
                        c2.toast(&out.message);
                        if out.success {
                            *p2.saved.borrow_mut() = None;
                        }
                        c2.refresh_badges();
                        if let Some(ref f) = *rh.borrow() {
                            f();
                        }
                    },
                );
            });
        }
    }

    pub(super) fn sync_from_live(&self, incoming: &DnsResolutionSettings) {
        let should_reload = {
            let prev = self.saved.borrow();
            prev.is_none() || (!self.is_dirty() && prev.as_ref() != Some(incoming))
        };
        if should_reload {
            *self.saved.borrow_mut() = Some(incoming.clone());
            self.load_into_widgets(incoming);
        }
        self.refresh_controls_state();
    }

    pub(super) fn is_dirty(&self) -> bool {
        let Some(ref saved) = *self.saved.borrow() else {
            return false;
        };
        &self.read_draft() != saved
    }

    fn load_into_widgets(&self, res: &DnsResolutionSettings) {
        self.syncing.set(true);

        let m_idx = DnsMode::ALL
            .iter()
            .position(|m| *m == res.mode)
            .unwrap_or(0) as u32;
        let p_idx = DnsProtocol::ALL
            .iter()
            .position(|p| *p == res.protocol)
            .unwrap_or(0) as u32;
        self.mode_row.set_selected(m_idx);
        self.proto_row.set_selected(p_idx);

        match &res.upstream {
            DnsUpstream::Curated { primary, secondary } => {
                self.upstream_kind_row.set_selected(0);
                let p1 = CuratedDnsProvider::ALL
                    .iter()
                    .position(|p| p == primary)
                    .unwrap_or(0) as u32;
                let p2 = secondary
                    .and_then(|s| CuratedDnsProvider::ALL.iter().position(|p| *p == s))
                    .map(|idx| idx as u32 + 1)
                    .unwrap_or(0);
                self.primary_row.set_selected(p1);
                self.secondary_row.set_selected(p2);
                self.custom_doh_row.set_text("");
                self.custom_dot_row.set_text("");
                self.custom_ips_row.set_text("");
            }
            DnsUpstream::Custom(c) => {
                self.upstream_kind_row.set_selected(1);
                self.custom_doh_row
                    .set_text(c.doh_url.as_deref().unwrap_or(""));
                self.custom_dot_row
                    .set_text(c.dot_hostname.as_deref().unwrap_or(""));
                self.custom_ips_row.set_text(&c.ipv4_addrs.join(", "));
            }
        }

        self.privacy_row.set_active(res.log_privacy);
        self.ede_row.set_active(res.ede_enabled);

        self.syncing.set(false);
    }

    fn read_draft(&self) -> DnsResolutionSettings {
        let mode = DnsMode::ALL
            .get(self.mode_row.selected() as usize)
            .copied()
            .unwrap_or(DnsMode::Blocky);
        let protocol = DnsProtocol::ALL
            .get(self.proto_row.selected() as usize)
            .copied()
            .unwrap_or(DnsProtocol::DohAndDot);

        let upstream = if self.upstream_kind_row.selected() == 1 {
            let doh = self.custom_doh_row.text().trim().to_string();
            let dot = self.custom_dot_row.text().trim().to_string();
            let ips: Vec<String> = self
                .custom_ips_row
                .text()
                .split([',', ' '])
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .collect();
            DnsUpstream::Custom(CustomUpstream {
                doh_url: (!doh.is_empty()).then_some(doh),
                dot_hostname: (!dot.is_empty()).then_some(dot),
                ipv4_addrs: ips,
            })
        } else {
            let primary = CuratedDnsProvider::ALL
                .get(self.primary_row.selected() as usize)
                .copied()
                .unwrap_or(CuratedDnsProvider::Quad9);
            let sec_sel = self.secondary_row.selected() as usize;
            let secondary = if sec_sel == 0 {
                None
            } else {
                CuratedDnsProvider::ALL.get(sec_sel - 1).copied()
            };
            DnsUpstream::Curated { primary, secondary }
        };

        DnsResolutionSettings {
            mode,
            protocol,
            upstream,
            log_privacy: self.privacy_row.is_active(),
            ede_enabled: self.ede_row.is_active(),
        }
    }

    fn refresh_controls_state(&self) {
        let draft = self.read_draft();
        let is_blocky = draft.mode == DnsMode::Blocky;
        let is_dhcp = draft.mode == DnsMode::SystemDhcp;
        let is_custom = matches!(draft.upstream, DnsUpstream::Custom(_));

        self.mode_row.set_subtitle(draft.mode.description());
        self.proto_row.set_sensitive(is_blocky);
        self.upstream_group.set_sensitive(!is_dhcp);
        self.privacy_row.set_sensitive(is_blocky);
        self.ede_row.set_sensitive(is_blocky);

        self.primary_row.set_visible(!is_custom);
        self.secondary_row.set_visible(!is_custom);
        self.provider_info_row.set_visible(!is_custom);

        self.custom_doh_row.set_visible(is_custom);
        self.custom_dot_row.set_visible(is_custom);
        self.custom_ips_row.set_visible(is_custom);

        if let DnsUpstream::Curated { primary, secondary } = draft.upstream {
            let desc = match secondary {
                Some(sec) if sec != primary => format!(
                    "Principal: {} — {}\nSecundario: {} — {}",
                    primary.label(),
                    primary.description(),
                    sec.label(),
                    sec.description()
                ),
                _ => format!("{} — {}", primary.label(), primary.description()),
            };
            self.provider_info_row.set_subtitle(&desc);
        }

        let check = DnsSettings {
            resolution: draft.clone(),
            filtering: DnsFilteringSettings::disabled(),
        };
        let validation_err = if is_dhcp {
            None
        } else {
            validate_dns_settings(&check).err()
        };
        if let Some(ref err) = validation_err {
            self.validation_row.set_subtitle(err);
            self.validation_row.set_visible(true);
        } else {
            self.validation_row.set_visible(false);
        }

        let dirty = self.is_dirty();
        self.btn_reset.set_sensitive(dirty);
        self.btn_apply
            .set_sensitive(dirty && validation_err.is_none());
        self.apply_row.set_subtitle(if !dirty {
            "Sin cambios pendientes"
        } else if validation_err.is_some() {
            "Corrige los campos marcados antes de aplicar"
        } else {
            "Cambios pendientes en Resolución DNS · Tu configuración de Filtrado se conservará"
        });
        (self.notify_dirty)();
    }
}
