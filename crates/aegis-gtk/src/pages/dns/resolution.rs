use super::instant::Instant;
use crate::ui_helpers::set_css_class;
use adw::prelude::*;
use aegis_core::dns_config::{
    self, CuratedDnsProvider, CustomUpstream, DnsFilteringSettings, DnsMode, DnsProtocol,
    DnsResolutionSettings, DnsSettings, DnsUpstream, validate_dns_settings,
};
use aegis_core::{l10n::tr, trf};
use gtk4 as gtk;
use libadwaita as adw;
use std::cell::{Cell, RefCell};
use std::rc::Rc;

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
    /// Confirmed DoH URL, DoT host name and addresses. The rows may hold unconfirmed text.
    custom_text: Rc<RefCell<[String; 3]>>,
    validation_row: adw::ActionRow,
    validation_icon: gtk::Image,
    privacy_row: adw::SwitchRow,
    ede_row: adw::SwitchRow,
    instant: Instant,
}

impl Panel {
    pub(super) fn build(page: &adw::PreferencesPage, instant: Instant) -> Self {
        let saved: Rc<RefCell<Option<DnsResolutionSettings>>> = Rc::new(RefCell::new(None));
        let syncing = Rc::new(Cell::new(false));

        // 1. Mode & Transport
        let transport_group = adw::PreferencesGroup::new();
        transport_group.set_title(tr("Resolution mode and transport"));
        transport_group.set_description(Some(
            tr("Sets how the computer resolves DNS. Domain filtering is set up separately in “Filtering”."),
        ));

        let mode_labels: Vec<&str> = DnsMode::ALL.iter().map(|m| m.label()).collect();
        let mode_row = adw::ComboRow::builder()
            .use_markup(false)
            .title(tr("Resolution mode"))
            .subtitle(DnsMode::Blocky.description())
            .model(&gtk::StringList::new(&mode_labels))
            .build();

        let proto_labels: Vec<&str> = DnsProtocol::ALL.iter().map(|p| p.label()).collect();
        let proto_row = adw::ComboRow::builder()
            .use_markup(false)
            .title(tr("Encrypted protocol in Blocky"))
            .subtitle(
                tr("DoH + DoT picks the fastest in parallel; DoH only works if the network blocks port 853"),
            )
            .model(&gtk::StringList::new(&proto_labels))
            .build();

        transport_group.add(&mode_row);
        transport_group.add(&proto_row);
        page.add(&transport_group);

        // 2. Upstream DNS Providers (curated primary+secondary OR custom)
        let upstream_group = adw::PreferencesGroup::new();
        upstream_group.set_title(tr("Upstream DNS servers"));
        upstream_group.set_description(Some(
            tr("Choose one or two verified providers for redundancy, or set up your own DoH/DoT server"),
        ));

        let upstream_kind_row = adw::ComboRow::builder()
            .use_markup(false)
            .title(tr("Type of DNS server"))
            .subtitle(tr("Use verified providers or a custom encrypted server"))
            .model(&gtk::StringList::new(&[
                tr("Verified catalog (1 or 2 providers)"),
                tr("Custom DoH / DoT server"),
            ]))
            .build();

        let curated_labels: Vec<String> = CuratedDnsProvider::ALL
            .iter()
            .map(|p| format!("{} · {}", p.label(), p.filter_badge()))
            .collect();
        let curated_refs: Vec<&str> = curated_labels.iter().map(String::as_str).collect();
        let primary_row = adw::ComboRow::builder()
            .use_markup(false)
            .title(tr("Main provider"))
            .model(&gtk::StringList::new(&curated_refs))
            .build();

        let mut sec_labels = vec![tr("None (main provider only)").to_string()];
        sec_labels.extend(curated_labels.iter().cloned());
        let sec_refs: Vec<&str> = sec_labels.iter().map(String::as_str).collect();
        let secondary_row = adw::ComboRow::builder()
            .use_markup(false)
            .title(tr("Second provider (optional redundancy)"))
            .subtitle(tr(
                "If the main one is slow or fails, Blocky / resolved uses the second one",
            ))
            .model(&gtk::StringList::new(&sec_refs))
            .build();

        let provider_info_row = adw::ActionRow::builder()
            .use_markup(false)
            .title(tr("Detail of the selected provider"))
            .subtitle(CuratedDnsProvider::Quad9.description())
            .build();
        provider_info_row.add_prefix(&gtk::Image::from_icon_name("dialog-information-symbolic"));

        let custom_doh_row = adw::EntryRow::builder()
            .title(tr(
                "Public DoH URL (e.g. https://dns.example.org/dns-query)",
            ))
            .show_apply_button(true)
            .visible(false)
            .build();
        let custom_dot_row = adw::EntryRow::builder()
            .title(tr("TLS hostname for DoT (e.g. dns.example.org)"))
            .show_apply_button(true)
            .visible(false)
            .build();
        let custom_ips_row = adw::EntryRow::builder()
            .title(tr(
                "Public IPv4 addresses (1 or 2 separated by commas, e.g. 9.9.9.9, 149.112.112.112)",
            ))
            .show_apply_button(true)
            .visible(false)
            .build();

        let validation_row = adw::ActionRow::builder()
            .use_markup(false)
            .title(tr("This change has not been applied yet"))
            .visible(false)
            .build();
        let validation_icon = gtk::Image::from_icon_name("dialog-warning-symbolic");
        validation_row.add_prefix(&validation_icon);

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
            .title(tr("Advanced Blocky settings"))
            .subtitle(tr("Privacy of local logs and extended DNS errors"))
            .expanded(false)
            .build();

        let privacy_row = adw::SwitchRow::builder()
            .use_markup(false)
            .title(tr("Hide domains in local logs (log.privacy)"))
            .subtitle(tr(
                "Obscures the names looked up in journalctl; it hides the list of last blocks",
            ))
            .build();

        let ede_row = adw::SwitchRow::builder()
            .use_markup(false)
            .title(tr("Extended DNS errors (RFC 8914 · EDE)"))
            .subtitle(tr(
                "Includes detailed diagnostic codes when a DNS resolution fails",
            ))
            .build();

        adv_exp.add_row(&privacy_row);
        adv_exp.add_row(&ede_row);
        adv_group.add(&adv_exp);
        page.add(&adv_group);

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
            custom_text: Rc::default(),
            validation_row,
            validation_icon,
            privacy_row,
            ede_row,
            instant,
        };

        panel.connect_signals();
        panel
    }

    fn connect_signals(&self) {
        for row in [
            &self.mode_row,
            &self.proto_row,
            &self.upstream_kind_row,
            &self.primary_row,
            &self.secondary_row,
        ] {
            let p = self.clone();
            row.connect_selected_notify(move |_| p.changed());
        }
        for row in [&self.privacy_row, &self.ede_row] {
            let p = self.clone();
            row.connect_active_notify(move |_| p.changed());
        }
        // Text only counts once it is confirmed with Enter or the button in the row.
        for (index, row) in self.custom_rows().into_iter().enumerate() {
            let p = self.clone();
            row.connect_apply(move |row| {
                p.custom_text.borrow_mut()[index] = row.text().trim().to_string();
                p.changed();
            });
        }
    }

    fn custom_rows(&self) -> [&adw::EntryRow; 3] {
        [
            &self.custom_doh_row,
            &self.custom_dot_row,
            &self.custom_ips_row,
        ]
    }

    fn changed(&self) {
        if self.syncing.get() {
            return;
        }
        self.refresh_controls_state();
        let pending = self.clone();
        let done = self.clone();
        self.instant.schedule(
            move || pending.pending(),
            dns_config::apply_dns_resolution,
            move |requested, accepted| {
                if accepted {
                    done.saved.replace(Some(requested));
                    if done.pending().is_some() {
                        done.changed();
                    }
                } else if let Some(saved) = done.saved.borrow().clone() {
                    done.load_into_widgets(&saved);
                    done.refresh_controls_state();
                }
            },
        );
    }

    /// The edited settings, once they differ from the system and are complete.
    fn pending(&self) -> Option<DnsResolutionSettings> {
        let draft = self.read_draft();
        (self.is_dirty() && draft_error(&draft).is_none()).then_some(draft)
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

    fn is_dirty(&self) -> bool {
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
            }
            DnsUpstream::Custom(c) => {
                self.upstream_kind_row.set_selected(1);
                let text = [
                    c.doh_url.clone().unwrap_or_default(),
                    c.dot_hostname.clone().unwrap_or_default(),
                    c.ipv4_addrs.join(", "),
                ];
                for (row, value) in self.custom_rows().into_iter().zip(&text) {
                    row.set_text(value);
                }
                self.custom_text.replace(text);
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
            let [doh, dot, ips] = self.custom_text.borrow().clone();
            let ips: Vec<String> = ips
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
                Some(sec) if sec != primary => trf!(
                    "Main: {primary} — {about}\nSecond: {second} — {about2}",
                    primary = primary.label(),
                    about = primary.description(),
                    second = sec.label(),
                    about2 = sec.description()
                ),
                _ => format!("{} — {}", primary.label(), primary.description()),
            };
            self.provider_info_row.set_subtitle(&desc);
        }

        if let Some(err) = draft_error(&draft) {
            self.validation_row.set_subtitle(&err);
            self.validation_row.set_visible(true);
            // An empty form still waits for its first value, so it is not a mistake.
            let started = self
                .custom_text
                .borrow()
                .iter()
                .any(|text| !text.is_empty());
            set_css_class(&self.validation_icon, "warning", !is_custom || started);
        } else {
            self.validation_row.set_visible(false);
        }
    }
}

/// Why these settings cannot be applied yet.
fn draft_error(draft: &DnsResolutionSettings) -> Option<String> {
    if draft.mode == DnsMode::SystemDhcp {
        return None;
    }
    validate_dns_settings(&DnsSettings {
        resolution: draft.clone(),
        filtering: DnsFilteringSettings::disabled(),
    })
    .err()
}
