use super::instant::Instant;
use super::lists::{PromptListSpec, build_list_group, prompt_add_item, render_removable_list};
use crate::ui_helpers::{AppCtx, RefreshSlot};
use adw::prelude::*;
use aegis_core::dns_config::{
    self, CuratedBlocklist, DnsFilteringSettings, DnsMode, FilterProvider, MAX_CUSTOM_LISTS,
    MAX_DOMAIN_ENTRIES, validate_domain_entry, validate_public_https_url,
};
use aegis_core::{
    l10n::{mark, tr},
    trf,
};
use gtk4 as gtk;
use libadwaita as adw;
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::Arc;

const ENABLED_SUBTITLE: &str =
    mark("Blocks ads, trackers, telemetry or malware, depending on the chosen sources");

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
    instant: Instant,
}

impl Panel {
    pub(super) fn build(
        page: &adw::PreferencesPage,
        ctx: AppCtx,
        refresh_holder: RefreshSlot,
        instant: Instant,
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
            .title(tr("Local filtering requires the Blocky proxy"))
            .subtitle(tr("You can prepare your lists here; they will be applied as soon as you turn Blocky on."))
            .build();
        mode_notice_row.add_prefix(&gtk::Image::from_icon_name("dialog-information-symbolic"));
        let btn_enable_blocky = gtk::Button::with_label(tr("Turn on Blocky"));
        btn_enable_blocky.add_css_class("suggested-action");
        btn_enable_blocky.set_valign(gtk::Align::Center);
        mode_notice_row.add_suffix(&btn_enable_blocky);
        mode_notice_group.add(&mode_notice_row);
        page.add(&mode_notice_group);

        // 1. Optional master toggle
        let master_group = adw::PreferencesGroup::new();
        master_group.set_title(tr("Local DNS filtering (optional)"));
        master_group.set_description(Some(
            tr("Blocking domains is entirely optional and independent of encrypted DNS. Turning it off keeps your saved lists."),
        ));
        let sw_enabled = adw::SwitchRow::builder()
            .use_markup(false)
            .title(tr("Turn on domain filtering in Blocky"))
            .subtitle(tr(ENABLED_SUBTITLE))
            .build();
        master_group.add(&sw_enabled);
        page.add(&master_group);

        // 2. Curated blocklist provider + level + independent Threat Intel
        let lists_group = adw::PreferencesGroup::new();
        lists_group.set_title(tr("Provider of lists and malware protection"));
        lists_group.set_description(Some(
            tr("HaGeZi is not mandatory: you can choose another curated provider, use only malware protection, or only your own lists"),
        ));

        let prov_labels: Vec<&str> = FilterProvider::ALL.iter().map(|p| p.label()).collect();
        let provider_row = adw::ComboRow::builder()
            .use_markup(false)
            .title(tr("Provider of curated lists"))
            .subtitle(FilterProvider::HaGeZi.description())
            .model(&gtk::StringList::new(&prov_labels))
            .build();

        let level_row = adw::ComboRow::builder()
            .use_markup(false)
            .title(tr("Filtering profile / level"))
            .subtitle("")
            .build();

        let sw_tif = adw::SwitchRow::builder()
            .use_markup(false)
            .title(tr("Malware and phishing protection (HaGeZi TIF)"))
            .subtitle(
                tr("Independent layer against malware, phishing and scams; it can be combined with any provider or used alone"),
            )
            .build();

        lists_group.add(&provider_row);
        lists_group.add(&level_row);
        lists_group.add(&sw_tif);
        page.add(&lists_group);

        // 3-5. Custom HTTPS lists, Allowlist, and Manual Denylist
        let (custom_group, btn_add_url, custom_list) = build_list_group(
            page,
            tr("Custom HTTPS lists"),
            tr(
                "Add up to 10 public HTTPS lists (domains, hosts or Adblock format compatible with Blocky)",
            ),
            tr("+ Add URL"),
        );
        let (_, btn_add_allow, allow_list) = build_list_group(
            page,
            tr("Allowed domains (allowlist)"),
            tr(
                "Domains always allowed in /etc/blocky/allowlist.txt even if they are in a blocklist",
            ),
            tr("+ Allow domain"),
        );
        let (_, btn_add_deny, deny_list) = build_list_group(
            page,
            tr("Manually blocked domains (denylist)"),
            tr("Domains of your own that Blocky always blocks while local filtering is on"),
            tr("+ Block domain"),
        );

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
            instant,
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
                ctx.toast(tr("Turning on the local Blocky proxy through Polkit…"));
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
                p.changed();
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
                p.changed();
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
                p.changed();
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
                p.changed();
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
                        limit_msg: tr("You have already reached the limit of 10 custom lists."),
                        heading: tr("Add a custom HTTPS list"),
                        body: tr("Enter a public HTTPS URL in domains, hosts or Adblock format compatible with Blocky."),
                        placeholder: "https://ejemplo.org/lista-dominios.txt",
                        confirm_label: tr("Add list"),
                        dup_msg: tr("That custom list is already added."),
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
                        p2.changed();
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
                        limit_msg: tr("The limit of allowed domains has been reached."),
                        heading: tr("Allow domain (allowlist)"),
                        body: tr("Blocky will never block the domain or its subdomains."),
                        placeholder: tr("E.g. analytics.example.com"),
                        confirm_label: tr("Allow"),
                        dup_msg: tr("That domain is already in the allowlist."),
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
                        p2.changed();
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
                        limit_msg: tr("The limit of manual blocks has been reached."),
                        heading: tr("Block domain manually"),
                        body: tr("The domain and its subdomains are blocked while local filtering is on."),
                        placeholder: tr("E.g. tracker.example.com"),
                        confirm_label: tr("Lock"),
                        dup_msg: tr("That domain is already in the list of manual blocks."),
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
                        p2.changed();
                        true
                    },
                );
            });
        }
    }

    fn changed(&self) {
        self.refresh_ui_state();
        let pending = self.clone();
        let done = self.clone();
        self.instant.schedule(
            move || pending.pending(),
            dns_config::apply_dns_filtering,
            move |requested, accepted| {
                if accepted {
                    done.saved.replace(Some(requested));
                    if done.pending().is_some() {
                        done.changed();
                    }
                } else if let Some(saved) = done.saved.borrow().clone() {
                    done.load(&saved);
                    done.refresh_ui_state();
                }
            },
        );
    }

    /// The edited settings, once they differ from the system.
    fn pending(&self) -> Option<DnsFilteringSettings> {
        self.is_dirty().then(|| self.draft.borrow().clone())
    }

    fn load(&self, settings: &DnsFilteringSettings) {
        self.draft.replace(settings.clone());
        self.load_into_widgets(settings);
        self.render_lists();
    }

    pub(super) fn sync_from_live(&self, incoming: &DnsFilteringSettings, active_mode: DnsMode) {
        self.mode_notice_group
            .set_visible(active_mode != DnsMode::Blocky);
        if active_mode != DnsMode::Blocky {
            self.mode_notice_row.set_subtitle(&trf!(
                "You are now using “{mode}”. You can leave your lists set up here and turn on Blocky whenever you want.",
                mode = active_mode.label()
            ));
        }
        let should_reload = {
            let prev = self.saved.borrow();
            prev.is_none() || (!self.is_dirty() && prev.as_ref() != Some(incoming))
        };
        if should_reload {
            *self.saved.borrow_mut() = Some(incoming.clone());
            self.load(incoming);
        }
        self.refresh_ui_state();
    }

    fn is_dirty(&self) -> bool {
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
        self.changed();
    }

    fn render_lists(&self) {
        let current = self.draft.borrow().clone();
        let p_custom = self.clone();
        render_removable_list(
            &self.custom_list,
            &current.custom_lists,
            tr("No custom lists"),
            tr("Press “+ Add URL” to add an HTTPS list of your own"),
            Some(tr("Custom HTTPS list")),
            tr("Remove list"),
            move |idx| p_custom.remove_from(idx, |d| &mut d.custom_lists),
        );
        let p_allow = self.clone();
        render_removable_list(
            &self.allow_list,
            &current.allowlist,
            tr("No domains in the allowlist"),
            tr("Add a domain here if a list blocks a service that you need"),
            None,
            tr("Remove from the allowed ones"),
            move |idx| p_allow.remove_from(idx, |d| &mut d.allowlist),
        );
        let p_deny = self.clone();
        render_removable_list(
            &self.deny_list,
            &current.manual_denylist,
            tr("No manually blocked domains"),
            tr("Add specific domains that you always want to block in Blocky"),
            None,
            tr("Remove manual block"),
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

        self.sw_enabled
            .set_subtitle(if draft.enabled && !draft.has_active_sources() {
                tr("Nothing is blocked yet: choose a provider or add your own lists")
            } else {
                tr(ENABLED_SUBTITLE)
            });
    }
}
