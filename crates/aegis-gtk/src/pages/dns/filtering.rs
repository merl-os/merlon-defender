use super::lists::{PromptListSpec, build_list_group, prompt_add_item, render_removable_list};
use crate::ui_helpers::{AppCtx, RefreshSlot};
use adw::prelude::*;
use aegis_core::dns_config::{
    self, CuratedBlocklist, DnsFilteringSettings, DnsMode, FilterProvider, MAX_CUSTOM_LISTS,
    MAX_DOMAIN_ENTRIES, validate_domain_entry, validate_public_https_url,
};
use gtk4 as gtk;
use libadwaita as adw;
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::Arc;

#[derive(Clone)]
pub(super) struct Panel {
    ctx: AppCtx,
    saved: Rc<RefCell<Option<DnsFilteringSettings>>>,
    draft: Rc<RefCell<DnsFilteringSettings>>,
    syncing: Rc<Cell<bool>>,
    mode_notice_group: adw::PreferencesGroup,
    mode_notice_row: adw::ActionRow,
    sw_enabled: adw::SwitchRow,
    lists_group: adw::PreferencesGroup,
    provider_row: adw::ComboRow,
    level_row: adw::ComboRow,
    level_choices: Rc<RefCell<Vec<CuratedBlocklist>>>,
    sw_tif: adw::SwitchRow,
    custom_group: adw::PreferencesGroup,
    custom_list: gtk::ListBox,
    allow_list: gtk::ListBox,
    deny_list: gtk::ListBox,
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
        let saved: Rc<RefCell<Option<DnsFilteringSettings>>> = Rc::new(RefCell::new(None));
        let draft: Rc<RefCell<DnsFilteringSettings>> =
            Rc::new(RefCell::new(DnsFilteringSettings::default()));
        let syncing = Rc::new(Cell::new(false));
        let level_choices: Rc<RefCell<Vec<CuratedBlocklist>>> = Rc::new(RefCell::new(Vec::new()));

        // 0. Info notice when Blocky is not the active DNS mode
        let mode_notice_group = adw::PreferencesGroup::new();
        mode_notice_group.set_visible(false);
        let mode_notice_row = adw::ActionRow::builder()
            .use_markup(false)
            .title("El filtrado local requiere el proxy Blocky")
            .subtitle("Puedes preparar tus listas aquí; se aplicarán en cuanto actives Blocky.")
            .build();
        mode_notice_row.add_prefix(&gtk::Image::from_icon_name("dialog-information-symbolic"));
        let btn_enable_blocky = gtk::Button::with_label("Activar Blocky");
        btn_enable_blocky.add_css_class("suggested-action");
        btn_enable_blocky.set_valign(gtk::Align::Center);
        mode_notice_row.add_suffix(&btn_enable_blocky);
        mode_notice_group.add(&mode_notice_row);
        page.add(&mode_notice_group);

        // 1. Optional master toggle
        let master_group = adw::PreferencesGroup::new();
        master_group.set_title("Filtrado DNS local (opcional)");
        master_group.set_description(Some(
            "El bloqueo de dominios es totalmente opcional e independiente del DNS cifrado. Desactivarlo conserva tus listas guardadas.",
        ));
        let sw_enabled = adw::SwitchRow::builder()
            .use_markup(false)
            .title("Activar filtrado de dominios en Blocky")
            .subtitle(
                "Bloquea anuncios, rastreadores, telemetría o malware según las fuentes elegidas",
            )
            .build();
        master_group.add(&sw_enabled);
        page.add(&master_group);

        // 2. Curated blocklist provider + level + independent Threat Intel
        let lists_group = adw::PreferencesGroup::new();
        lists_group.set_title("Proveedor de listas y protección antimalware");
        lists_group.set_description(Some(
            "HaGeZi no es obligatorio: puedes elegir otro proveedor curado, usar solo antimalware o solo listas propias",
        ));

        let prov_labels: Vec<&str> = FilterProvider::ALL.iter().map(|p| p.label()).collect();
        let provider_row = adw::ComboRow::builder()
            .use_markup(false)
            .title("Proveedor de listas curadas")
            .subtitle(FilterProvider::HaGeZi.description())
            .model(&gtk::StringList::new(&prov_labels))
            .build();

        let level_row = adw::ComboRow::builder()
            .use_markup(false)
            .title("Perfil / nivel de filtrado")
            .subtitle("")
            .build();

        let sw_tif = adw::SwitchRow::builder()
            .use_markup(false)
            .title("Protección antimalware y phishing (HaGeZi TIF)")
            .subtitle(
                "Capa independiente contra malware, phishing y estafas; combinable con cualquier proveedor o usable por sí sola",
            )
            .build();

        lists_group.add(&provider_row);
        lists_group.add(&level_row);
        lists_group.add(&sw_tif);
        page.add(&lists_group);

        // 3-5. Custom HTTPS lists, Allowlist, and Manual Denylist
        let (custom_group, btn_add_url, custom_list) = build_list_group(
            page,
            "Listas HTTPS personalizadas",
            "Añade hasta 10 listas públicas por HTTPS (formato dominios, hosts o Adblock compatible con Blocky)",
            "+ Añadir URL",
        );
        let (_, btn_add_allow, allow_list) = build_list_group(
            page,
            "Dominios permitidos (Allowlist)",
            "Dominios siempre permitidos en /etc/blocky/allowlist.txt aunque aparezcan en alguna lista de bloqueo",
            "+ Permitir dominio",
        );
        let (_, btn_add_deny, deny_list) = build_list_group(
            page,
            "Dominios bloqueados manualmente (Denylist)",
            "Dominios propios que Blocky bloqueará siempre que el filtrado local esté activado",
            "+ Bloquear dominio",
        );

        // 6. Independent Apply Bar
        let apply_group = adw::PreferencesGroup::new();
        let apply_row = adw::ActionRow::builder()
            .use_markup(false)
            .title("Guardar filtrado y excepciones")
            .subtitle("Sin cambios pendientes")
            .build();
        let btns = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        btns.set_valign(gtk::Align::Center);
        let btn_reset = gtk::Button::with_label("Restablecer");
        let btn_apply = gtk::Button::with_label("Aplicar filtrado");
        btn_apply.add_css_class("suggested-action");
        btn_reset.set_sensitive(false);
        btn_apply.set_sensitive(false);
        btns.append(&btn_reset);
        btns.append(&btn_apply);
        apply_row.add_suffix(&btns);
        apply_group.add(&apply_row);
        page.add(&apply_group);

        let panel = Self {
            ctx: ctx.clone(),
            saved,
            draft,
            syncing,
            mode_notice_group,
            mode_notice_row,
            sw_enabled,
            lists_group,
            provider_row,
            level_row,
            level_choices,
            sw_tif,
            custom_group,
            custom_list,
            allow_list,
            deny_list,
            apply_row,
            btn_reset,
            btn_apply,
            notify_dirty,
        };

        panel.connect_signals(
            btn_enable_blocky,
            btn_add_url,
            btn_add_allow,
            btn_add_deny,
            refresh_holder,
        );
        panel
    }

    fn connect_signals(
        &self,
        btn_enable_blocky: gtk::Button,
        btn_add_url: gtk::Button,
        btn_add_allow: gtk::Button,
        btn_add_deny: gtk::Button,
        refresh_holder: RefreshSlot,
    ) {
        // Quick "Activar Blocky" button on notice banner
        {
            let ctx = self.ctx.clone();
            let rh = Rc::clone(&refresh_holder);
            btn_enable_blocky.connect_clicked(move |btn| {
                btn.set_sensitive(false);
                let eng = Arc::clone(&ctx.engine);
                let c2 = ctx.clone();
                let rh2 = Rc::clone(&rh);
                let b2 = btn.clone();
                ctx.toast("Activando proxy local Blocky vía Polkit…");
                ctx.spawn_action(
                    move || {
                        let mut res = eng.dns_state().settings.resolution;
                        res.mode = DnsMode::Blocky;
                        dns_config::apply_dns_resolution(&res, &eng.config, true)
                    },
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

        // Master enable switch
        {
            let p = self.clone();
            self.sw_enabled.connect_active_notify(move |sw| {
                if p.syncing.get() {
                    return;
                }
                p.draft.borrow_mut().enabled = sw.is_active();
                p.refresh_ui_state();
            });
        }

        // Curated provider changed
        {
            let p = self.clone();
            self.provider_row.connect_selected_notify(move |cb| {
                if p.syncing.get() {
                    return;
                }
                let prov = FilterProvider::ALL
                    .get(cb.selected() as usize)
                    .copied()
                    .unwrap_or(FilterProvider::None);
                let next_list = {
                    let current = p.draft.borrow().curated;
                    if current.is_some_and(|c| c.provider() == prov) {
                        current
                    } else {
                        prov.default_list()
                    }
                };
                p.draft.borrow_mut().curated = next_list;
                p.populate_level_dropdown(prov, next_list);
                p.refresh_ui_state();
            });
        }

        // Level changed
        {
            let p = self.clone();
            self.level_row.connect_selected_notify(move |cb| {
                if p.syncing.get() {
                    return;
                }
                let selected = p
                    .level_choices
                    .borrow()
                    .get(cb.selected() as usize)
                    .copied();
                p.draft.borrow_mut().curated = selected;
                p.refresh_ui_state();
            });
        }

        // Independent TIF switch
        {
            let p = self.clone();
            self.sw_tif.connect_active_notify(move |sw| {
                if p.syncing.get() {
                    return;
                }
                p.draft.borrow_mut().threat_intel = sw.is_active();
                p.refresh_ui_state();
            });
        }

        // Add custom HTTPS URL
        {
            let p = self.clone();
            btn_add_url.connect_clicked(move |_| {
                let len = p.draft.borrow().custom_lists.len();
                let p2 = p.clone();
                prompt_add_item(
                    &p.ctx,
                    len,
                    PromptListSpec {
                        limit: MAX_CUSTOM_LISTS,
                        limit_msg: "Ya alcanzaste el límite de 10 listas personalizadas.",
                        heading: "Añadir lista HTTPS personalizada",
                        body: "Introduce una URL HTTPS pública en formato de dominios, hosts o Adblock compatible con Blocky.",
                        placeholder: "https://ejemplo.org/lista-dominios.txt",
                        confirm_label: "Añadir lista",
                        dup_msg: "Esa lista personalizada ya está añadida.",
                    },
                    validate_public_https_url,
                    move |url| {
                        let mut d = p2.draft.borrow_mut();
                        if d.custom_lists.contains(&url) {
                            return false;
                        }
                        d.custom_lists.push(url);
                        drop(d);
                        p2.render_lists();
                        p2.refresh_ui_state();
                        true
                    },
                );
            });
        }

        // Add allowlist domain
        {
            let p = self.clone();
            btn_add_allow.connect_clicked(move |_| {
                let len = p.draft.borrow().allowlist.len();
                let p2 = p.clone();
                prompt_add_item(
                    &p.ctx,
                    len,
                    PromptListSpec {
                        limit: MAX_DOMAIN_ENTRIES,
                        limit_msg: "Se alcanzó el límite de dominios permitidos.",
                        heading: "Permitir dominio (Allowlist)",
                        body: "El dominio y sus subdominios nunca serán bloqueados por Blocky.",
                        placeholder: "Ej. analytics.ejemplo.com",
                        confirm_label: "Permitir",
                        dup_msg: "Ese dominio ya está en la lista de permitidos.",
                    },
                    validate_domain_entry,
                    move |dom| {
                        let mut d = p2.draft.borrow_mut();
                        if d.allowlist.contains(&dom) {
                            return false;
                        }
                        d.allowlist.push(dom);
                        drop(d);
                        p2.render_lists();
                        p2.refresh_ui_state();
                        true
                    },
                );
            });
        }

        // Add manual denylist domain
        {
            let p = self.clone();
            btn_add_deny.connect_clicked(move |_| {
                let len = p.draft.borrow().manual_denylist.len();
                let p2 = p.clone();
                prompt_add_item(
                    &p.ctx,
                    len,
                    PromptListSpec {
                        limit: MAX_DOMAIN_ENTRIES,
                        limit_msg: "Se alcanzó el límite de bloqueos manuales.",
                        heading: "Bloquear dominio manualmente",
                        body: "El dominio y sus subdominios se bloquearán cuando el filtrado local esté activo.",
                        placeholder: "Ej. tracker.ejemplo.com",
                        confirm_label: "Bloquear",
                        dup_msg: "Ese dominio ya está en la lista de bloqueos manuales.",
                    },
                    validate_domain_entry,
                    move |dom| {
                        let mut d = p2.draft.borrow_mut();
                        if d.manual_denylist.contains(&dom) {
                            return false;
                        }
                        d.manual_denylist.push(dom);
                        drop(d);
                        p2.render_lists();
                        p2.refresh_ui_state();
                        true
                    },
                );
            });
        }

        // Reset button
        {
            let p = self.clone();
            self.btn_reset.connect_clicked(move |_| {
                let saved = p.saved.borrow().clone();
                if let Some(st) = saved {
                    *p.draft.borrow_mut() = st.clone();
                    p.load_into_widgets(&st);
                    p.render_lists();
                    p.refresh_ui_state();
                }
            });
        }

        // Apply filtering button (independent of Resolution DNS!)
        {
            let p = self.clone();
            let rh = Rc::clone(&refresh_holder);
            self.btn_apply.connect_clicked(move |btn| {
                let filtering = p.draft.borrow().clone();
                btn.set_sensitive(false);
                let eng = Arc::clone(&p.ctx.engine);
                let c2 = p.ctx.clone();
                let rh2 = Rc::clone(&rh);
                let b2 = btn.clone();
                let p2 = p.clone();
                p.ctx.toast("Aplicando filtrado DNS en Blocky vía Polkit…");
                p.ctx.spawn_action(
                    move || dns_config::apply_dns_filtering(&filtering, &eng.config, true),
                    move |out| {
                        b2.set_sensitive(true);
                        c2.toast(&out.message);
                        if out.success {
                            *p2.saved.borrow_mut() = None;
                        }
                        c2.refresh_badges();
                        if let Some(ref f) = *rh2.borrow() {
                            f();
                        }
                    },
                );
            });
        }
    }

    pub(super) fn sync_from_live(&self, incoming: &DnsFilteringSettings, active_mode: DnsMode) {
        self.mode_notice_group
            .set_visible(active_mode != DnsMode::Blocky);
        if active_mode != DnsMode::Blocky {
            self.mode_notice_row.set_subtitle(&format!(
                "Ahora usas «{}». Puedes dejar configuradas tus listas aquí y activar Blocky cuando quieras.",
                active_mode.label()
            ));
        }
        let should_reload = {
            let prev = self.saved.borrow();
            prev.is_none() || (!self.is_dirty() && prev.as_ref() != Some(incoming))
        };
        if should_reload {
            *self.saved.borrow_mut() = Some(incoming.clone());
            *self.draft.borrow_mut() = incoming.clone();
            self.load_into_widgets(incoming);
            self.render_lists();
        }
        self.refresh_ui_state();
    }

    pub(super) fn is_dirty(&self) -> bool {
        let Some(ref saved) = *self.saved.borrow() else {
            return false;
        };
        &*self.draft.borrow() != saved
    }

    fn load_into_widgets(&self, flt: &DnsFilteringSettings) {
        self.syncing.set(true);
        self.sw_enabled.set_active(flt.enabled);
        let prov = flt.provider();
        let prov_idx = FilterProvider::ALL
            .iter()
            .position(|p| *p == prov)
            .unwrap_or(0) as u32;
        self.provider_row.set_selected(prov_idx);
        self.populate_level_dropdown(prov, flt.curated);
        self.sw_tif.set_active(flt.threat_intel);
        self.syncing.set(false);
    }

    fn populate_level_dropdown(&self, prov: FilterProvider, selected: Option<CuratedBlocklist>) {
        let prev_sync = self.syncing.get();
        self.syncing.set(true);
        let choices = prov.lists();
        *self.level_choices.borrow_mut() = choices.to_vec();
        if choices.is_empty() {
            self.level_row.set_visible(false);
        } else {
            let labels: Vec<&str> = choices.iter().map(|c| c.level_label()).collect();
            self.level_row
                .set_model(Some(&gtk::StringList::new(&labels)));
            let idx = selected
                .and_then(|sel| choices.iter().position(|c| *c == sel))
                .unwrap_or(0) as u32;
            self.level_row.set_selected(idx);
            self.level_row.set_visible(choices.len() > 1);
        }
        self.syncing.set(prev_sync);
    }

    fn remove_from(&self, idx: usize, getter: fn(&mut DnsFilteringSettings) -> &mut Vec<String>) {
        let mut d = self.draft.borrow_mut();
        let list = getter(&mut d);
        if idx < list.len() {
            list.remove(idx);
        }
        drop(d);
        self.render_lists();
        self.refresh_ui_state();
    }

    fn render_lists(&self) {
        let current = self.draft.borrow().clone();
        let p_custom = self.clone();
        render_removable_list(
            &self.custom_list,
            &current.custom_lists,
            "Sin listas personalizadas",
            "Pulsa «+ Añadir URL» para añadir una lista HTTPS propia",
            Some("Lista HTTPS personalizada"),
            None,
            "Eliminar lista",
            move |idx| p_custom.remove_from(idx, |d| &mut d.custom_lists),
        );
        let p_allow = self.clone();
        render_removable_list(
            &self.allow_list,
            &current.allowlist,
            "Sin dominios en la lista de permitidos",
            "Añade un dominio aquí si alguna lista bloquea un servicio que necesitas",
            None,
            Some(("PERMITIDO", "aegis-pill-ok")),
            "Quitar de permitidos",
            move |idx| p_allow.remove_from(idx, |d| &mut d.allowlist),
        );
        let p_deny = self.clone();
        render_removable_list(
            &self.deny_list,
            &current.manual_denylist,
            "Sin dominios bloqueados manualmente",
            "Añade dominios concretos que quieras bloquear siempre en Blocky",
            None,
            Some(("BLOQUEADO", "aegis-pill-err")),
            "Quitar bloqueo manual",
            move |idx| p_deny.remove_from(idx, |d| &mut d.manual_denylist),
        );
    }

    fn refresh_ui_state(&self) {
        let draft = self.draft.borrow().clone();
        self.lists_group.set_sensitive(draft.enabled);
        self.custom_group.set_sensitive(draft.enabled);

        let prov = draft.provider();
        self.provider_row.set_subtitle(prov.description());
        if let Some(curated) = draft.curated {
            self.level_row.set_subtitle(curated.description());
        } else {
            self.level_row.set_subtitle("");
        }

        let dirty = self.is_dirty();
        self.btn_reset.set_sensitive(dirty);
        self.btn_apply.set_sensitive(dirty);
        self.apply_row.set_subtitle(if !dirty {
            "Sin cambios pendientes"
        } else if draft.enabled && !draft.has_active_sources() {
            "Aviso: filtrado activado sin fuentes seleccionadas · Solo se recargará Blocky"
        } else {
            "Cambios pendientes en Filtrado · Solo se recargará Blocky sin reiniciar la red"
        });
        (self.notify_dirty)();
    }
}
