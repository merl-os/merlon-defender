use crate::diagnostics::{severity_icon, status_text, value_text};
use crate::ui_helpers::{AppCtx, clear_box, clear_listbox, set_css_class};
use adw::prelude::*;
use aegis_core::model::Severity;
use aegis_core::opensnitch_config::{
    self, OpenSnitchAction, OpenSnitchDuration, OpenSnitchFirewallBackend, OpenSnitchLiveState,
    OpenSnitchLogLevel, OpenSnitchSettings, ProcMonitorMethod, RuleKind,
};
use aegis_core::{
    l10n::{tr, trc},
    trf, trn,
};
use gtk4 as gtk;
use libadwaita as adw;
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::Arc;

pub struct OpenSnitchPage {
    pub widget: adw::PreferencesPage,
    refresh_fn: Rc<dyn Fn()>,
}

impl OpenSnitchPage {
    pub fn build(ctx: AppCtx) -> Self {
        let page = adw::PreferencesPage::new();
        page.set_title(tr("OpenSnitch firewall"));
        page.set_icon_name(Some("security-medium-symbolic"));

        let live_state: Rc<RefCell<Option<OpenSnitchLiveState>>> = Rc::new(RefCell::new(None));
        let syncing = Rc::new(Cell::new(false));
        let health = crate::diagnostics::HealthBanner::attach(
            &page,
            ctx.clone(),
            "opensnitch",
            crate::audit_cache::View::OpenSnitch,
        );

        // 1. Daemon & UI Status
        let status_group = adw::PreferencesGroup::new();
        status_group.set_title(tr("Firewall for outgoing applications (OpenSnitch)"));

        let status_row = adw::ActionRow::builder().use_markup(false).build();
        status_row.set_title(tr("Connection filtering"));
        status_row.set_subtitle(tr("Checking the status…"));
        let daemon_status = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        let btn_toggle_daemon = gtk::Button::with_label(tr("Turn off"));
        btn_toggle_daemon.set_valign(gtk::Align::Center);
        status_row.add_suffix(&daemon_status);
        status_row.add_suffix(&btn_toggle_daemon);

        let ui_row = adw::ActionRow::builder().use_markup(false).build();
        ui_row.set_title(tr("OpenSnitch window"));
        let ui_status = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        let btn_open_ui = gtk::Button::with_label(tr("Open"));
        btn_open_ui.set_valign(gtk::Align::Center);
        ui_row.add_suffix(&ui_status);
        ui_row.add_suffix(&btn_open_ui);

        let boot_row = adw::SwitchRow::builder().use_markup(false).build();
        boot_row.set_title(tr("Start OpenSnitch with the system"));
        boot_row.set_subtitle(tr("Turns the systemd service on or off at login"));

        let warp_warn_row = adw::ActionRow::builder().use_markup(false).build();
        warp_warn_row.set_title(tr("The VPN may be blocked"));
        warp_warn_row.set_subtitle(
            tr("/etc/opensnitchd/system-fw.json does not seem to exclude the WARP endpoint; using Deny could block the tunnel"),
        );
        warp_warn_row.add_prefix(&severity_icon(Severity::Critical));
        warp_warn_row.set_visible(false);

        status_group.add(&status_row);
        status_group.add(&ui_row);
        status_group.add(&boot_row);
        status_group.add(&warp_warn_row);
        page.add(&status_group);

        // 2. General Policy & Engine
        let policy_group = adw::PreferencesGroup::new();
        policy_group.set_title(tr("Default policy and engine"));
        policy_group.set_description(Some(tr(
            "Edits /etc/opensnitchd/default-config.json without losing server or TLS options",
        )));

        let act_labels: Vec<&str> = OpenSnitchAction::ALL.iter().map(|a| a.label()).collect();
        let action_row = adw::ComboRow::builder().use_markup(false).build();
        action_row.set_title(tr("Default action (DefaultAction)"));
        action_row.set_subtitle(tr(
            "What to do when a connection matches no rule or the window is closed",
        ));
        action_row.set_model(Some(&gtk::StringList::new(&act_labels)));

        let dur_labels: Vec<&str> = OpenSnitchDuration::ALL.iter().map(|d| d.label()).collect();
        let duration_row = adw::ComboRow::builder().use_markup(false).build();
        duration_row.set_title(tr("Default duration (DefaultDuration)"));
        duration_row.set_subtitle(tr("Duration applied to automatic or fallback decisions"));
        duration_row.set_model(Some(&gtk::StringList::new(&dur_labels)));

        let mon_labels: Vec<&str> = ProcMonitorMethod::ALL.iter().map(|m| m.label()).collect();
        let monitor_row = adw::ComboRow::builder().use_markup(false).build();
        monitor_row.set_title(tr("Process monitor"));
        monitor_row.set_subtitle(tr(
            "eBPF is the fastest and most reliable method on modern Linux kernels",
        ));
        monitor_row.set_model(Some(&gtk::StringList::new(&mon_labels)));

        let fw_labels: Vec<&str> = OpenSnitchFirewallBackend::ALL
            .iter()
            .map(|f| f.label())
            .collect();
        let backend_row = adw::ComboRow::builder().use_markup(false).build();
        backend_row.set_title(tr("Packet filtering backend"));
        backend_row.set_model(Some(&gtk::StringList::new(&fw_labels)));

        let log_labels: Vec<&str> = OpenSnitchLogLevel::ALL.iter().map(|l| l.label()).collect();
        let log_row = adw::ComboRow::builder().use_markup(false).build();
        log_row.set_title(tr("Log level (LogLevel)"));
        log_row.set_model(Some(&gtk::StringList::new(&log_labels)));

        policy_group.add(&action_row);
        policy_group.add(&duration_row);
        policy_group.add(&monitor_row);
        policy_group.add(&backend_row);
        policy_group.add(&log_row);
        page.add(&policy_group);

        // 3. Security Toggles & Apply Bar
        let toggles_group = adw::PreferencesGroup::new();
        toggles_group.set_title(tr("Advanced security options"));

        let unknown_row = adw::SwitchRow::builder().use_markup(false).build();
        unknown_row.set_title(tr("Intercept unknown processes (InterceptUnknown)"));
        unknown_row.set_subtitle(tr(
            "Applies the default action when the source PID cannot be identified",
        ));

        let queue_row = adw::SwitchRow::builder().use_markup(false).build();
        queue_row.set_title(tr("NFQUEUE overflow bypass (QueueBypass)"));
        queue_row.set_subtitle(
            tr("Keeps the internet from freezing if the kernel queue fills up under heavy load (recommended)"),
        );

        let checksum_row = adw::SwitchRow::builder().use_markup(false).build();
        checksum_row.set_title(tr("Verify SHA256 checksums of binaries (EnableChecksums)"));
        checksum_row.set_subtitle(
            tr("Protection against tampering (after updating packages, binaries have to be approved again)"),
        );

        let flush_row = adw::SwitchRow::builder().use_markup(false).build();
        flush_row.set_title(tr("Restart connections at startup (FlushConnsOnStart)"));
        flush_row.set_subtitle(tr(
            "Evaluates open connections immediately when the daemon starts",
        ));

        let apply_row = adw::ActionRow::builder().use_markup(false).build();
        apply_row.set_title(tr("Save and restart OpenSnitch"));
        apply_row.set_subtitle(tr(
            "Applies the configuration and restarts the service in a single Polkit request",
        ));
        let btns = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        btns.set_valign(gtk::Align::Center);
        let btn_reset = gtk::Button::with_label(tr("Reset"));
        let btn_apply = gtk::Button::with_label(tr("Apply changes"));
        btn_apply.add_css_class("suggested-action");
        btns.append(&btn_reset);
        btns.append(&btn_apply);
        apply_row.add_suffix(&btns);

        toggles_group.add(&unknown_row);
        toggles_group.add(&queue_row);
        toggles_group.add(&checksum_row);
        toggles_group.add(&flush_row);
        toggles_group.add(&apply_row);
        page.add(&toggles_group);

        // 4. Saved Rules group
        let rules_group = adw::PreferencesGroup::new();
        rules_group.set_title(tr("Saved rules (/etc/opensnitchd/rules/)"));
        rules_group.set_description(Some(
            tr("To edit the fine conditions of a rule open OpenSnitch UI; here you can review or delete rules"),
        ));
        let rules_list = gtk::ListBox::new();
        rules_list.add_css_class("boxed-list");
        rules_list.set_selection_mode(gtk::SelectionMode::None);
        rules_group.add(&rules_list);
        page.add(&rules_group);

        let read_settings: Rc<dyn Fn() -> OpenSnitchSettings> = {
            let action_row = action_row.clone();
            let duration_row = duration_row.clone();
            let monitor_row = monitor_row.clone();
            let backend_row = backend_row.clone();
            let log_row = log_row.clone();
            let unknown_row = unknown_row.clone();
            let queue_row = queue_row.clone();
            let checksum_row = checksum_row.clone();
            let flush_row = flush_row.clone();
            Rc::new(move || OpenSnitchSettings {
                default_action: OpenSnitchAction::ALL
                    .get(action_row.selected() as usize)
                    .copied()
                    .unwrap_or(OpenSnitchAction::Deny),
                default_duration: OpenSnitchDuration::ALL
                    .get(duration_row.selected() as usize)
                    .copied()
                    .unwrap_or(OpenSnitchDuration::Once),
                intercept_unknown: unknown_row.is_active(),
                proc_monitor_method: ProcMonitorMethod::ALL
                    .get(monitor_row.selected() as usize)
                    .copied()
                    .unwrap_or(ProcMonitorMethod::Ebpf),
                firewall_backend: OpenSnitchFirewallBackend::ALL
                    .get(backend_row.selected() as usize)
                    .copied()
                    .unwrap_or(OpenSnitchFirewallBackend::Nftables),
                queue_bypass: queue_row.is_active(),
                enable_checksums: checksum_row.is_active(),
                flush_conns_on_start: flush_row.is_active(),
                log_level: OpenSnitchLogLevel::ALL
                    .get(log_row.selected() as usize)
                    .copied()
                    .unwrap_or(OpenSnitchLogLevel::Important),
            })
        };

        // Only offer to apply when the form differs from what is saved, or nothing is saved yet.
        let update_pending: Rc<dyn Fn()> = {
            let live_state = Rc::clone(&live_state);
            let read_settings = Rc::clone(&read_settings);
            let apply_row = apply_row.clone();
            let btn_reset = btn_reset.clone();
            let btn_apply = btn_apply.clone();
            Rc::new(move || {
                let live = live_state.borrow();
                let Some(st) = live.as_ref() else {
                    return;
                };
                let edited = read_settings() != st.settings;
                btn_reset.set_sensitive(edited);
                btn_apply.set_sensitive(edited || !st.config_present);
                apply_row.set_subtitle(if edited || !st.config_present {
                    tr("Applies the configuration and restarts the service in a single Polkit request")
                } else {
                    tr("No pending changes")
                });
            })
        };
        for row in [
            &action_row,
            &duration_row,
            &monitor_row,
            &backend_row,
            &log_row,
        ] {
            let update = Rc::clone(&update_pending);
            let syncing = Rc::clone(&syncing);
            row.connect_selected_notify(move |_| {
                if !syncing.get() {
                    update();
                }
            });
        }
        for row in [&unknown_row, &queue_row, &checksum_row, &flush_row] {
            let update = Rc::clone(&update_pending);
            let syncing = Rc::clone(&syncing);
            row.connect_active_notify(move |_| {
                if !syncing.get() {
                    update();
                }
            });
        }

        let refresh_holder: crate::ui_helpers::RefreshSlot = Rc::new(RefCell::new(None));

        let render_state = {
            let ctx = ctx.clone();
            let status_row = status_row.clone();
            let daemon_status = daemon_status.clone();
            let ui_row = ui_row.clone();
            let ui_status = ui_status.clone();
            let btn_open_ui = btn_open_ui.clone();
            let btn_toggle_daemon = btn_toggle_daemon.clone();
            let boot_row = boot_row.clone();
            let warp_warn_row = warp_warn_row.clone();
            let action_row = action_row.clone();
            let duration_row = duration_row.clone();
            let monitor_row = monitor_row.clone();
            let backend_row = backend_row.clone();
            let log_row = log_row.clone();
            let unknown_row = unknown_row.clone();
            let queue_row = queue_row.clone();
            let checksum_row = checksum_row.clone();
            let flush_row = flush_row.clone();
            let rules_list = rules_list.clone();
            let syncing = Rc::clone(&syncing);
            let rh = Rc::clone(&refresh_holder);

            Rc::new(move |st: &OpenSnitchLiveState| {
                syncing.set(true);

                clear_box(&daemon_status);
                daemon_status.append(&if st.daemon_active {
                    status_text(tr("Active"), Severity::Ok)
                } else {
                    status_text(tr("Stopped"), Severity::Critical)
                });
                status_row.set_subtitle(&format!(
                    "{} · {}",
                    st.service_unit,
                    trn!(st.rules.len(), "1 saved rule", "{n} saved rules")
                ));
                btn_toggle_daemon.set_label(if st.daemon_active {
                    tr("Turn off")
                } else {
                    tr("Turn on")
                });
                set_css_class(&btn_toggle_daemon, "suggested-action", !st.daemon_active);

                // Without the window, only the default action decides on new connections.
                clear_box(&ui_status);
                let unattended = st.daemon_active && !st.ui_running;
                ui_status.append(&match (st.ui_running, unattended) {
                    (true, _) => value_text(trc("window", "Open")).upcast::<gtk::Widget>(),
                    (_, true) => status_text(tr("Closed"), Severity::Warn).upcast(),
                    _ => value_text(tr("Closed")).upcast(),
                });
                ui_row.set_subtitle(if unattended {
                    tr("Open it to decide about new connections. The default action is applied now.")
                } else {
                    tr("It asks what to do with each new connection.")
                });
                set_css_class(&btn_open_ui, "suggested-action", unattended);

                boot_row.set_active(st.enabled_at_boot);
                warp_warn_row.set_visible(
                    !st.warp_exclusion_ok && st.settings.default_action != OpenSnitchAction::Allow,
                );

                action_row.set_selected(
                    OpenSnitchAction::ALL
                        .iter()
                        .position(|a| *a == st.settings.default_action)
                        .unwrap_or(0) as u32,
                );
                duration_row.set_selected(
                    OpenSnitchDuration::ALL
                        .iter()
                        .position(|d| *d == st.settings.default_duration)
                        .unwrap_or(0) as u32,
                );
                monitor_row.set_selected(
                    ProcMonitorMethod::ALL
                        .iter()
                        .position(|m| *m == st.settings.proc_monitor_method)
                        .unwrap_or(0) as u32,
                );
                backend_row.set_selected(
                    OpenSnitchFirewallBackend::ALL
                        .iter()
                        .position(|f| *f == st.settings.firewall_backend)
                        .unwrap_or(0) as u32,
                );
                log_row.set_selected(
                    OpenSnitchLogLevel::ALL
                        .iter()
                        .position(|l| *l == st.settings.log_level)
                        .unwrap_or(2) as u32,
                );

                unknown_row.set_active(st.settings.intercept_unknown);
                queue_row.set_active(st.settings.queue_bypass);
                checksum_row.set_active(st.settings.enable_checksums);
                flush_row.set_active(st.settings.flush_conns_on_start);

                clear_listbox(&rules_list);
                if st.rules.is_empty() {
                    let row = adw::ActionRow::builder().use_markup(false).build();
                    row.set_title(tr("There are no saved rules"));
                    rules_list.append(&row);
                } else {
                    for rule in &st.rules {
                        let row = adw::ActionRow::builder().use_markup(false).build();
                        row.set_title(&rule.display_name);
                        row.set_subtitle(&rule.filename);
                        row.add_suffix(&value_text(match rule.kind {
                            RuleKind::Allow => tr("Allow"),
                            RuleKind::Deny => tr("Deny"),
                            RuleKind::System => tr("System"),
                        }));

                        if rule.kind != RuleKind::System {
                            let del_btn = gtk::Button::from_icon_name("user-trash-symbolic");
                            del_btn.add_css_class("flat");
                            del_btn.set_valign(gtk::Align::Center);
                            del_btn.set_tooltip_text(Some(tr("Delete rule")));
                            let fname = rule.filename.clone();
                            let c2 = ctx.clone();
                            let rh2 = Rc::clone(&rh);
                            del_btn.connect_clicked(move |b| {
                                b.set_sensitive(false);
                                let f = fname.clone();
                                let c3 = c2.clone();
                                let rh3 = Rc::clone(&rh2);
                                c2.toast(&trf!(
                                    "Deleting the rule {name} through Polkit…",
                                    name = f
                                ));
                                c2.spawn_action(
                                    move || opensnitch_config::delete_opensnitch_rule(&f, true),
                                    move |out| {
                                        c3.toast(&out.message);
                                        if let Some(ref rf) = *rh3.borrow() {
                                            rf();
                                        }
                                    },
                                );
                            });
                            row.add_suffix(&del_btn);
                        }
                        rules_list.append(&row);
                    }
                }

                syncing.set(false);
            })
        };

        let refresh_fn: Rc<dyn Fn()> = {
            let loader = crate::ui_helpers::PageLoader::new(&page);
            let ctx = ctx.clone();
            let live_state = Rc::clone(&live_state);
            let render_state = Rc::clone(&render_state);
            let update_pending = Rc::clone(&update_pending);
            let health = health.clone();
            let rh = Rc::clone(&refresh_holder);
            Rc::new(move || {
                health.refresh(&ctx, rh.borrow().clone());
                let eng = Arc::clone(&ctx.engine);
                let ls = Rc::clone(&live_state);
                let rs = Rc::clone(&render_state);
                let up = Rc::clone(&update_pending);
                loader.load(
                    &ctx,
                    move || eng.opensnitch_state(),
                    move |st| {
                        rs(&st);
                        *ls.borrow_mut() = Some(st);
                        up();
                    },
                );
            })
        };
        *refresh_holder.borrow_mut() = Some(Rc::clone(&refresh_fn));

        // OpenSnitch UI launch button
        {
            let ctx = ctx.clone();
            let rf = Rc::clone(&refresh_fn);
            btn_open_ui.connect_clicked(move |_| {
                let c2 = ctx.clone();
                let rf2 = Rc::clone(&rf);
                ctx.spawn_action(opensnitch_config::launch_opensnitch_ui, move |out| {
                    c2.toast(&out.message);
                    rf2();
                });
            });
        }

        // Start / Stop daemon button
        {
            let ctx = ctx.clone();
            let live_state = Rc::clone(&live_state);
            let rf = Rc::clone(&refresh_fn);
            btn_toggle_daemon.connect_clicked(move |btn| {
                let Some(verb) = live_state
                    .borrow()
                    .as_ref()
                    .map(|s| if s.daemon_active { "stop" } else { "start" })
                else {
                    return;
                };
                btn.set_sensitive(false);
                let c2 = ctx.clone();
                let rf2 = Rc::clone(&rf);
                let b2 = btn.clone();
                ctx.toast(if verb == "start" {
                    tr("Starting OpenSnitch through Polkit…")
                } else {
                    tr("Stopping OpenSnitch through Polkit…")
                });
                ctx.spawn_action(
                    move || opensnitch_config::control_opensnitch_service(verb, true),
                    move |out| {
                        b2.set_sensitive(true);
                        c2.toast(&out.message);
                        rf2();
                    },
                );
            });
        }

        // Boot auto-start toggle
        {
            let ctx = ctx.clone();
            let syncing = Rc::clone(&syncing);
            let rf = Rc::clone(&refresh_fn);
            boot_row.connect_active_notify(move |sw| {
                if syncing.get() {
                    return;
                }
                let verb = if sw.is_active() { "enable" } else { "disable" };
                let c2 = ctx.clone();
                let rf2 = Rc::clone(&rf);
                ctx.toast(tr("Updating the startup of OpenSnitch through Polkit…"));
                ctx.spawn_action(
                    move || opensnitch_config::control_opensnitch_service(verb, true),
                    move |out| {
                        c2.toast(&out.message);
                        rf2();
                    },
                );
            });
        }

        // Reset button
        {
            let live_state = Rc::clone(&live_state);
            let render_state = Rc::clone(&render_state);
            let update_pending = Rc::clone(&update_pending);
            btn_reset.connect_clicked(move |_| {
                let Some(st) = live_state.borrow().clone() else {
                    return;
                };
                render_state(&st);
                update_pending();
            });
        }

        // Apply settings button
        {
            let ctx = ctx.clone();
            let rf = Rc::clone(&refresh_fn);
            btn_apply.connect_clicked(move |btn| {
                btn.set_sensitive(false);
                let settings = read_settings();
                let c2 = ctx.clone();
                let rf2 = Rc::clone(&rf);
                let b2 = btn.clone();
                ctx.toast(tr("Saving the OpenSnitch configuration through Polkit…"));
                ctx.spawn_action(
                    move || opensnitch_config::apply_opensnitch_settings(&settings, true),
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
