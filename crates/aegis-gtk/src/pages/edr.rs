use crate::diagnostics::severity_icon;
use crate::notices;
use crate::posture::{SensorAction, count_unread_edr, sensor_issues};
use crate::ui_helpers::{AppCtx, clear_listbox};
use adw::prelude::*;
use aegis_core::edr::{self, EdrConfig, EdrStatus};
use aegis_core::{l10n::tr, trf};
mod actions;
mod boot;
mod browser;
mod lsm;
pub(crate) mod read_state;
mod self_test;
mod sensors;
use aegis_core::services::{self, ServiceAction, ServiceScope};
use gtk4 as gtk;
use libadwaita as adw;
use sensors::Sensors;
use std::cell::{Cell, RefCell};
use std::collections::HashSet;
use std::rc::Rc;
use std::sync::Arc;

pub struct EdrPage {
    pub widget: adw::PreferencesPage,
    refresh_fn: Rc<dyn Fn()>,
}

impl EdrPage {
    pub fn build(ctx: AppCtx) -> Self {
        let page = adw::PreferencesPage::new();
        page.set_title(tr("Real-time protection"));
        page.set_icon_name(Some("security-high-symbolic"));

        let live_state: Rc<RefCell<Option<EdrStatus>>> = Rc::new(RefCell::new(None));
        let syncing = Rc::new(Cell::new(false));
        let refresh_holder: crate::ui_helpers::RefreshSlot = Rc::new(RefCell::new(None));

        // 1. Sensor health & real-time monitor posture (100% sensor-focused; alerts live in Actividad)
        let posture_group = adw::PreferencesGroup::new();

        let posture_row = adw::ActionRow::builder().use_markup(false).build();
        posture_row.set_title(tr("Sensor status"));
        posture_row.set_subtitle(tr("Checking the sensors…"));
        let shield = gtk::Image::from_icon_name("security-high-symbolic");
        shield.set_pixel_size(40);
        posture_row.add_prefix(&shield);
        let btn_selftest = gtk::Button::with_label(tr("Test the detection"));
        btn_selftest.set_tooltip_text(Some(tr(
            "See what Security checks before starting the tests",
        )));
        btn_selftest.set_valign(gtk::Align::Center);
        posture_row.add_suffix(&btn_selftest);
        posture_group.add(&posture_row);

        let cards = gtk::Box::new(gtk::Orientation::Horizontal, 12);
        cards.set_homogeneous(true);
        cards.set_margin_top(12);
        let metric = |icon_names: &[&str], title: &str| {
            let content = gtk::Box::new(gtk::Orientation::Vertical, 5);
            let line = gtk::Box::new(gtk::Orientation::Horizontal, 8);
            line.set_halign(gtk::Align::Center);
            let icon = gtk::Image::from_gicon(&gtk::gio::ThemedIcon::from_names(icon_names));
            icon.set_pixel_size(32);
            icon.set_valign(gtk::Align::Center);
            line.append(&icon);
            let value = gtk::Label::new(Some("—"));
            value.add_css_class("title-1");
            line.append(&value);
            content.append(&line);
            let label = gtk::Label::new(Some(title));
            label.set_wrap(true);
            label.set_justify(gtk::Justification::Center);
            content.append(&label);
            (content, value)
        };
        // Breeze and Adwaita use different names for the bell.
        let (activity, unread) = metric(
            &[
                "notifications-symbolic",
                "preferences-system-notifications-symbolic",
                "dialog-warning-symbolic",
            ],
            tr("Unread alerts"),
        );
        let alerts = gtk::Button::builder()
            .child(&activity)
            .tooltip_text(tr("See in Activity and alerts"))
            .build();
        let c = ctx.clone();
        alerts.connect_clicked(move |_| c.navigate_to("activity-edr"));
        let (detection_card, enabled) =
            metric(&["security-high-symbolic"], tr("Active detections"));
        let (exception_card, excluded) = metric(
            &["notifications-disabled-symbolic", "list-remove-symbolic"],
            tr("Exceptions"),
        );
        let show_rules = gtk::ToggleButton::builder().child(&detection_card).build();
        let show_exceptions = gtk::ToggleButton::builder().child(&exception_card).build();
        show_exceptions.set_group(Some(&show_rules));
        for card in [
            show_rules.upcast_ref::<gtk::Button>(),
            show_exceptions.upcast_ref(),
            &alerts,
        ] {
            card.add_css_class("aegis-protection-card");
            cards.append(card);
        }
        posture_group.add(&cards);
        page.add(&posture_group);
        let attention = adw::PreferencesGroup::new();
        attention.set_title(tr("Needs your attention"));
        attention.set_visible(false);
        let problems = gtk::ListBox::new();
        problems.add_css_class("boxed-list");
        problems.set_selection_mode(gtk::SelectionMode::None);
        attention.add(&problems);
        page.add(&attention);
        let (browser_group, browser_status) = browser::group(&ctx, refresh_holder.clone());
        page.add(&browser_group);
        let (boot_group, boot_controls) = boot::group(refresh_holder.clone());
        page.add(&boot_group);

        // 2. Configurable Detection Rules (7 toggles — instant, no root)
        let rules = adw::PreferencesGroup::new();
        rules.set_title(tr("What Security watches"));
        let detection = |title: &str, example: &str, code: &str| {
            let row = adw::SwitchRow::builder()
                .use_markup(false)
                .title(title)
                .subtitle(example)
                .build();
            row.set_tooltip_text(Some(code));
            rules.add(&row);
            row
        };
        let sw_r1 = detection(
            tr("Data of other applications"),
            tr("An application tries to read the vault of another."),
            "AEGIS-EDR-001",
        );
        let sw_r2 = detection(
            tr("Password wallet"),
            tr("An unauthorized program reads the wallet."),
            "AEGIS-EDR-002",
        );
        let sw_r3 = detection(
            tr("Hidden programs"),
            tr("A program runs from memory or from a deleted file."),
            "AEGIS-EDR-003",
        );
        let sw_r4 = detection(
            tr("Changes in the terminal"),
            tr("A command tries to capture your administrator password."),
            "AEGIS-EDR-004",
        );
        let sw_r5 = detection(
            tr("Automatic startup"),
            tr("A program adds suspicious commands to the login."),
            "AEGIS-EDR-005",
        );
        let sw_r6 = detection(
            tr("Keys and credentials"),
            tr("An unexpected process reads your access keys to servers or cloud services."),
            "AEGIS-EDR-006",
        );
        let sw_r7 = detection(
            tr("Hidden sending of data"),
            tr("The domain name lookups show unusual patterns."),
            "AEGIS-EDR-007",
        );

        // 4. Allowlist
        let allow_group = adw::PreferencesGroup::new();
        allow_group.set_title(tr("Process exceptions"));
        allow_group.set_description(Some(tr("Silencing alerts does not authorize reading credentials. Set those permissions in the browser shield.")));
        let btn_add_ignore = gtk::Button::with_label(tr("Add process"));
        btn_add_ignore.set_valign(gtk::Align::Center);
        allow_group.set_header_suffix(Some(&btn_add_ignore));
        let allow_list = gtk::ListBox::new();
        allow_list.add_css_class("boxed-list");
        allow_list.set_selection_mode(gtk::SelectionMode::None);
        allow_group.add(&allow_list);

        // 5. Kernel Sensors (Layer 1 auditd + Layer 2 Tetragon eBPF)
        let sensors = Sensors::new();
        let settings = adw::PreferencesGroup::new();
        settings.add(&sensors.advanced);
        page.add(&settings);
        show_rules.set_active(true);
        show_rules
            .bind_property("active", &rules, "visible")
            .sync_create()
            .build();
        show_exceptions
            .bind_property("active", &allow_group, "visible")
            .sync_create()
            .build();
        page.add(&rules);
        page.add(&allow_group);

        let render_state = {
            let ctx = ctx.clone();
            let syncing = Rc::clone(&syncing);
            let rh = Rc::clone(&refresh_holder);
            let posture_row = posture_row.clone();

            let sensors = sensors.clone();
            let allow_list = allow_list.clone();
            let sw_r1 = sw_r1.clone();
            let sw_r2 = sw_r2.clone();
            let sw_r3 = sw_r3.clone();
            let sw_r4 = sw_r4.clone();
            let sw_r5 = sw_r5.clone();
            let sw_r6 = sw_r6.clone();
            let sw_r7 = sw_r7.clone();
            Rc::new(move |st: &EdrStatus, unread_edr: usize| {
                syncing.set(true);

                let issues = sensor_issues(st);
                let count = st.config.enabled_rule_count();
                enabled.set_text(&format!("{count} / 7"));
                excluded.set_text(&st.config.ignored_processes.len().to_string());
                unread.set_text(&unread_edr.to_string());
                if unread_edr > 0 {
                    unread.add_css_class("warning");
                } else {
                    unread.remove_css_class("warning");
                }
                let healthy = issues.is_empty();
                shield.set_icon_name(Some(if healthy {
                    "security-high-symbolic"
                } else {
                    "dialog-warning-symbolic"
                }));
                shield.set_css_classes(&[if healthy { "success" } else { "warning" }]);
                posture_row.set_title(if !st.watchd_active {
                    tr("Monitor stopped")
                } else if count == 0 {
                    tr("Detection off")
                } else if healthy {
                    tr("Protection active")
                } else {
                    tr("Protection with warnings")
                });
                let mode = if st.tetragon_active
                    && st.tetragon_policy_installed
                    && st.tetragon_enforce_sigkill
                {
                    tr("Automatic blocking set up")
                } else {
                    tr("Alert mode")
                };
                browser_status.update(st.browser_shield.as_ref(), st.tetragon_active);
                posture_row.set_subtitle(&trf!("General rules · {mode}", mode));
                attention.set_visible(!healthy);
                clear_listbox(&problems);
                sensors.update(st, &issues);
                for issue in issues {
                    let row = adw::ActionRow::builder()
                        .use_markup(false)
                        .title(&issue.title)
                        .subtitle(&issue.detail)
                        .build();
                    row.add_prefix(&severity_icon(issue.severity));
                    let button = gtk::Button::new();
                    button.set_valign(gtk::Align::Center);
                    let sensor = match issue.action {
                        SensorAction::StartMonitor | SensorAction::Rules => None,
                        SensorAction::Processes => Some(tr("Check sensor")),
                        SensorAction::Audit => Some(tr("See rules")),
                        SensorAction::Restart => Some(tr("See options")),
                    };
                    if let Some(label) = sensor {
                        button.set_label(label);
                        let sensors = sensors.clone();
                        let action = issue.action.clone();
                        button.connect_clicked(move |_| sensors.reveal(&action));
                    } else if issue.action == SensorAction::Rules {
                        button.set_label(tr("Choose detections"));
                        let tab = show_rules.clone();
                        let first = sw_r1.clone();
                        button.connect_clicked(move |_| {
                            tab.set_active(true);
                            first.grab_focus();
                        });
                    } else {
                        button.set_label(tr("Start monitor"));
                        button.add_css_class("suggested-action");
                        let c = ctx.clone();
                        let refresh = Rc::clone(&rh);
                        button.connect_clicked(move |btn| {
                            btn.set_sensitive(false);
                            let c2 = c.clone();
                            let refresh = Rc::clone(&refresh);
                            c.spawn_action(
                                || {
                                    services::control_service(
                                        "aegis-watchd.service",
                                        ServiceScope::User,
                                        ServiceAction::Start,
                                        false,
                                    )
                                },
                                move |out| {
                                    c2.toast(&out.message);
                                    if let Some(f) = refresh.borrow().as_ref() {
                                        f();
                                    }
                                },
                            );
                        });
                    }
                    row.add_suffix(&button);
                    row.set_activatable_widget(Some(&button));
                    problems.append(&row);
                }
                // Rule switches
                sw_r1.set_active(st.config.rule_cross_vault);
                sw_r2.set_active(st.config.rule_wallet_access);
                sw_r3.set_active(st.config.rule_fileless_exec);
                sw_r4.set_active(st.config.rule_shell_hijack);
                sw_r5.set_active(st.config.rule_persistence);
                sw_r6.set_active(st.config.rule_credentials);
                sw_r7.set_active(st.config.rule_dns_exfil);

                // Allowlist
                clear_listbox(&allow_list);
                if st.config.ignored_processes.is_empty() {
                    let row = adw::ActionRow::builder().use_markup(false).build();
                    row.set_title(tr("No ignored processes"));
                    row.set_subtitle(tr(
                        "Add a process name only if you need to silence a false positive",
                    ));
                    allow_list.append(&row);
                } else {
                    for pname in &st.config.ignored_processes {
                        let row = adw::ActionRow::builder().use_markup(false).build();
                        row.set_title(pname);
                        let del = gtk::Button::from_icon_name("user-trash-symbolic");
                        del.add_css_class("flat");
                        del.set_valign(gtk::Align::Center);
                        let p = pname.clone();
                        let c2 = ctx.clone();
                        let rh2 = Rc::clone(&rh);
                        del.connect_clicked(move |_| {
                            let name = p.clone();
                            let c3 = c2.clone();
                            let rh3 = Rc::clone(&rh2);
                            c2.spawn_action(
                                move || edr::remove_ignored_process(&name),
                                move |out| {
                                    c3.toast(&out.message);
                                    if let Some(ref f) = *rh3.borrow() {
                                        f();
                                    }
                                },
                            );
                        });
                        row.add_suffix(&del);
                        allow_list.append(&row);
                    }
                }

                syncing.set(false);
            })
        };

        let refresh_fn: Rc<dyn Fn()> = {
            let loader = crate::ui_helpers::PageLoader::new(&page);
            let ctx = ctx.clone();
            let ls = Rc::clone(&live_state);
            let rs = Rc::clone(&render_state);
            Rc::new(move || {
                let eng = Arc::clone(&ctx.engine);
                let ls2 = Rc::clone(&ls);
                let rs2 = Rc::clone(&rs);
                let boot_controls = boot_controls.clone();
                loader.load(
                    &ctx,
                    move || {
                        let st = eng.edr_status();
                        let persisted = notices::recent();
                        let marks: HashSet<String> = read_state::load(&read_state::path())
                            .unwrap_or_default()
                            .into_iter()
                            .collect();
                        let unread_edr = count_unread_edr(&persisted, &st.recent_alerts, &marks);
                        (st, unread_edr, boot::collect())
                    },
                    move |(st, unread_edr, overview)| {
                        boot_controls.update(overview);
                        rs2(&st, unread_edr);
                        *ls2.borrow_mut() = Some(st);
                    },
                );
            })
        };
        *refresh_holder.borrow_mut() = Some(Rc::clone(&refresh_fn));

        // Helper to save config on any switch toggle (updates live_state optimistically so rapid toggles never clobber each other)
        let wire_cfg_switch = |sw: &adw::SwitchRow, updater: fn(&mut EdrConfig, bool)| {
            let ctx = ctx.clone();
            let ls = Rc::clone(&live_state);
            let syncing = Rc::clone(&syncing);
            let rf = Rc::clone(&refresh_fn);
            sw.connect_active_notify(move |s| {
                if syncing.get() {
                    return;
                }
                let cfg = {
                    let mut state = ls.borrow_mut();
                    let Some(st) = state.as_mut() else {
                        return;
                    };
                    updater(&mut st.config, s.is_active());
                    st.config.clone()
                };
                let c2 = ctx.clone();
                let rf2 = Rc::clone(&rf);
                ctx.spawn_action(
                    move || edr::save_edr_config(&cfg),
                    move |out| {
                        c2.toast(&out.message);
                        rf2();
                    },
                );
            });
        };

        wire_cfg_switch(&sw_r1, |c, v| c.rule_cross_vault = v);
        wire_cfg_switch(&sw_r2, |c, v| c.rule_wallet_access = v);
        wire_cfg_switch(&sw_r3, |c, v| c.rule_fileless_exec = v);
        wire_cfg_switch(&sw_r4, |c, v| c.rule_shell_hijack = v);
        wire_cfg_switch(&sw_r5, |c, v| c.rule_persistence = v);
        wire_cfg_switch(&sw_r6, |c, v| c.rule_credentials = v);
        wire_cfg_switch(&sw_r7, |c, v| c.rule_dns_exfil = v);
        wire_cfg_switch(&sensors.enforce, |c, v| c.tetragon_enforce_sigkill = v);

        sensors.lsm.connect(&ctx, &refresh_fn);
        actions::Buttons {
            test: btn_selftest,
            ignore: btn_add_ignore,
            install: sensors.install,
            remove: sensors.remove,
            deploy: sensors.deploy,
            service: sensors.service,
        }
        .connect(&ctx, live_state, &refresh_fn);

        Self {
            widget: page,
            refresh_fn,
        }
    }

    pub fn refresh(&self) {
        (self.refresh_fn)();
    }
}
