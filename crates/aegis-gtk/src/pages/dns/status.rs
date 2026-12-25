use super::recent::render_recent_blocks;
use crate::diagnostics::{row_status, summary_color};
use crate::ui_helpers::{AppCtx, RefreshSlot, set_css_class};
use adw::prelude::*;
use aegis_core::dns_config::{self, BlockyStatus, DnsLiveState, DnsMode};
use aegis_core::model::Severity;
use aegis_core::{
    l10n::{tr, trc},
    trf, trn,
};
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
        hero_group.set_title(tr("Current status"));

        let hero_row = adw::ActionRow::builder()
            .use_markup(false)
            .title(tr("Checking DNS…"))
            .subtitle(tr(
                "Reading the live status of Blocky, systemd-resolved and NetworkManager",
            ))
            .build();
        let hero_icon = gtk::Image::from_icon_name("network-server-symbolic");
        hero_icon.set_pixel_size(36);
        hero_row.add_prefix(&hero_icon);

        hero_group.add(&hero_row);
        page.add(&hero_group);

        // 2. Clear 4-row live breakdown
        let summary_group = adw::PreferencesGroup::new();
        summary_group.set_title(tr("Live summary"));
        summary_group.set_description(Some(tr(
            "DNS resolution, encryption, network leaks and filtering, shown separately",
        )));

        let row_resolution = adw::ActionRow::builder()
            .use_markup(false)
            .title(tr("DNS resolution"))
            .subtitle(tr("Checking…"))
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
            .title(tr("Encryption and DNS provider"))
            .subtitle(tr("Checking…"))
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
            .title(tr("Protection against DNS leaks"))
            .subtitle(tr("Checking resolvectl and NetworkManager…"))
            .build();
        row_leaks.add_prefix(&gtk::Image::from_icon_name("security-medium-symbolic"));
        let leaks_status = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        row_leaks.add_suffix(&leaks_status);

        let row_filtering = adw::ActionRow::builder()
            .use_markup(false)
            .title(tr("Domain filtering"))
            .subtitle(tr("Checking…"))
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
        controls_group.set_title(tr("Quick controls"));

        let proxy_row = adw::ActionRow::builder()
            .use_markup(false)
            .title(tr("Local Blocky proxy"))
            .subtitle(
                tr("Turning Blocky off switches safely to direct DoT, so that the internet is not interrupted"),
            )
            .build();
        let btn_toggle_blocky = gtk::Button::with_label(tr("Turn off Blocky"));
        btn_toggle_blocky.set_valign(gtk::Align::Center);
        proxy_row.add_suffix(&btn_toggle_blocky);

        let filter_controls_row = adw::ActionRow::builder()
            .use_markup(false)
            .title(tr("Live filtering"))
            .subtitle(tr("Does not restart the network"))
            .visible(false)
            .build();
        let f_btns = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        f_btns.set_valign(gtk::Align::Center);
        let btn_pause_5m = gtk::Button::with_label(tr("Pause 5 min"));
        let btn_pause_15m = gtk::Button::with_label(tr("Pause 15 min"));
        let btn_resume = gtk::Button::with_label(tr("Resume blocking"));
        btn_resume.add_css_class("suggested-action");
        let btn_refresh_lists = gtk::Button::with_label(tr("Reload lists"));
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
        blocked_group.set_title(tr("Last blocked domains"));
        blocked_group.set_description(Some(
            tr("If a website or an application fails because of a block, you can allow the domain with one click"),
        ));
        let btn_open_activity = gtk::Button::with_label(tr("See in Activity"));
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
                    tr("Turning Blocky off safely (switching to direct DoT)…")
                } else {
                    tr("Turning on the Blocky DNS proxy…")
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
            tr("Reloading the DNS filtering lists…"),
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
                tr("Encrypted DNS and filtering active"),
                trf!(
                    "{provider} · Filtering: {filter}",
                    provider = st.settings.resolution.upstream.summary_label(),
                    filter = st.settings.filtering.summary_label()
                ),
                "security-high-symbolic",
                Severity::Ok,
            ),
            (DnsMode::Blocky, BlockyStatus::Disabled) => (
                tr("Encrypted DNS active (without local filtering)"),
                trf!(
                    "Blocky encrypts and caches lookups with {provider} · Domain filtering is off",
                    provider = st.settings.resolution.upstream.summary_label()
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
                    .unwrap_or_else(|| tr("temporarily").into());
                (
                    tr("DNS filtering paused"),
                    trf!(
                        "DNS is still encrypted, but blocking is paused ({remaining})",
                        remaining
                    ),
                    "media-playback-pause-symbolic",
                    Severity::Warn,
                )
            }
            (DnsMode::Blocky, BlockyStatus::ActiveUnknown) => (
                tr("Blocky proxy active (its API does not answer)"),
                tr("The service is running, but the status of the filtering could not be read")
                    .into(),
                "dialog-warning-symbolic",
                Severity::Warn,
            ),
            (DnsMode::Blocky, BlockyStatus::Stopped) => (
                tr("Blocky proxy stopped"),
                tr("The Blocky mode is set, but the service blocky.service is not active").into(),
                "dialog-error-symbolic",
                Severity::Critical,
            ),
            (DnsMode::DirectDot, _) => (
                tr("Direct encrypted DNS (DoT)"),
                trf!(
                    "systemd-resolved encrypts the lookups to {provider} · Blocky off",
                    provider = st.settings.resolution.upstream.summary_label()
                ),
                "channel-secure-symbolic",
                Severity::Ok,
            ),
            (DnsMode::SystemDhcp, _) => (
                tr("Automatic DNS of the router / ISP"),
                tr("DNS lookups use the local network, without encryption or filtering").into(),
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
            DnsMode::Blocky if !st.blocky_service_active => {
                (trc("DNS resolution", "Stopped"), Severity::Critical)
            }
            DnsMode::DirectDot if !st.resolved_active => {
                (trc("DNS resolution", "Stopped"), Severity::Critical)
            }
            DnsMode::SystemDhcp => (tr("Automatic"), Severity::Ok),
            _ => (trc("DNS resolution", "Active"), Severity::Ok),
        };
        row_status(&self.res_status, text, severity);
        self.row_resolution.set_subtitle(&trf!(
            "{mode} · Active DNS: {server}",
            mode = mode.label(),
            server = st.active_resolved_dns
        ));

        let upstream_sub = match mode {
            DnsMode::Blocky => format!(
                "{} · {}",
                st.settings.resolution.protocol.label(),
                st.settings.resolution.upstream.summary_label()
            ),
            DnsMode::DirectDot => trf!(
                "DNS-over-TLS (port 853) · {provider}",
                provider = st.settings.resolution.upstream.summary_label()
            ),
            DnsMode::SystemDhcp => {
                tr("No encryption (uses the DNS servers assigned by your router or ISP)").into()
            }
        };
        self.row_upstream.set_subtitle(&upstream_sub);

        let rt = &st.resolved_runtime;
        if mode == DnsMode::SystemDhcp {
            row_status(&self.leaks_status, tr("Not encrypted"), Severity::Warn);
            self.row_leaks.set_subtitle(tr(
                "DHCP mode active: NetworkManager passes on the DNS of the router directly",
            ));
        } else if !rt.leaked_links.is_empty() {
            row_status(&self.leaks_status, tr("Leak found"), Severity::Critical);
            self.row_leaks.set_subtitle(&trf!(
                "DNS per interface found in resolvectl: {links}",
                links = rt.leaked_links.join(", ")
            ));
        } else if rt.query_ok && rt.nm_leak_protection {
            row_status(&self.leaks_status, tr("Protected"), Severity::Ok);
            self.row_leaks.set_subtitle(tr(
                "No DNS servers per interface in resolvectl · NetworkManager locked against leaks",
            ));
        } else if rt.nm_leak_protection {
            row_status(&self.leaks_status, tr("Not verified"), Severity::Unknown);
            self.row_leaks.set_subtitle(tr(
                "NetworkManager protection active (resolvectl could not be read)",
            ));
        } else {
            row_status(&self.leaks_status, tr("To review"), Severity::Warn);
            self.row_leaks.set_subtitle(
                tr("The rule that blocks DNS in NetworkManager is missing (/etc/NetworkManager/conf.d/10-blocky-dns.conf)"),
            );
        }

        let flt = &st.settings.filtering;
        let sources = match flt.allowlist.len() {
            0 => flt.summary_label(),
            n => format!(
                "{} · {}",
                flt.summary_label(),
                trn!(n, "1 allowed domain", "{n} allowed domains")
            ),
        };
        if mode != DnsMode::Blocky {
            row_status(&self.filter_status, tr("Inactive"), Severity::NotApplicable);
            self.row_filtering.set_subtitle(&trf!(
                "Requires Blocky · Saved preference: {sources}",
                sources
            ));
        } else if !flt.enabled {
            row_status(&self.filter_status, tr("Off"), Severity::NotApplicable);
            self.row_filtering
                .set_subtitle(tr("Optional: blocks ads, trackers and malware"));
        } else if status == BlockyStatus::Stopped && flt.has_active_sources() {
            row_status(&self.filter_status, tr("Not filtered"), Severity::Warn);
            self.row_filtering.set_subtitle(&sources);
        } else if status == BlockyStatus::Paused {
            row_status(&self.filter_status, tr("Paused"), Severity::Warn);
            self.row_filtering.set_subtitle(&sources);
        } else if status == BlockyStatus::ActiveUnknown && flt.has_active_sources() {
            row_status(&self.filter_status, tr("Not verified"), Severity::Unknown);
            self.row_filtering.set_subtitle(&sources);
        } else if flt.has_active_sources() {
            row_status(&self.filter_status, tr("Active"), Severity::Ok);
            self.row_filtering.set_subtitle(&sources);
        } else {
            row_status(&self.filter_status, tr("No lists"), Severity::Warn);
            self.row_filtering.set_subtitle(tr(
                "Filtering is on, but you have not selected any list or manual block",
            ));
        }

        // 3. Quick controls visibility
        self.btn_toggle_blocky
            .set_label(if st.blocky_service_active {
                tr("Turn off Blocky")
            } else {
                tr("Turn on Blocky")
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
        trf!("~{minutes} min left", minutes = mins)
    } else {
        trf!("{seconds} s left", seconds = secs)
    }
}
