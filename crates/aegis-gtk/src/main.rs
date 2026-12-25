mod admin_lock;
mod audit_cache;
mod diagnostics;
mod navigation;
mod notices;
mod pages;
mod posture;
mod sidebar;
mod ui_helpers;

use adw::prelude::*;
use aegis_core::AegisEngine;
use aegis_core::l10n::tr;
use aegis_core::model::Severity;
use gtk4 as gtk;
use gtk4::gio;
use libadwaita as adw;
use navigation::{Route, parse_cli_from_args, resolve_route};
use pages::activity::ActivityPage;
use pages::connections::ConnectionsPage;
use pages::dns::DnsPage;
use pages::edr::{EdrPage, read_state};
use pages::opensnitch::OpenSnitchPage;
use pages::overview::OverviewPage;
use pages::system::SystemPage;
use pages::vaults::VaultsPage;
use pages::vpn::VpnPage;
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;
use ui_helpers::{AEGIS_GTK_CSS, AppCtx};

const APP_ID: &str = "io.aegis.ControlCenter";

struct WindowHandle {
    ctx: AppCtx,
    window: adw::ApplicationWindow,
    navigate: Rc<dyn Fn(Route)>,
    open_notice: Rc<dyn Fn(i64)>,
    minimized: Rc<std::cell::Cell<bool>>,
}

fn build_main_window(app: &adw::Application, initial_route: Route) -> WindowHandle {
    // Follow KDE Plasma light/dark color scheme automatically via XDG Desktop Portal
    adw::StyleManager::default().set_color_scheme(adw::ColorScheme::Default);

    // Load subtle semantic CSS (adapts to light & dark automatically)
    if let Some(display) = gtk::gdk::Display::default() {
        let provider = gtk::CssProvider::new();
        provider.load_from_string(AEGIS_GTK_CSS);
        gtk::style_context_add_provider_for_display(
            &display,
            &provider,
            gtk::STYLE_PROVIDER_PRIORITY_APPLICATION,
        );
    }

    let config = aegis_core::config::AegisConfig::load_report(&aegis_core::env::RealEnv);
    let engine = Arc::new(AegisEngine::new(config.config));
    let window = adw::ApplicationWindow::builder()
        .application(app)
        .title(tr("Security"))
        .default_width(1140)
        .default_height(780)
        .build();

    let toast_overlay = adw::ToastOverlay::new();
    let ctx = AppCtx::new(engine, window.clone(), toast_overlay.clone());

    // Content stack (9 focused sections)
    let stack = gtk::Stack::new();
    stack.set_hhomogeneous(false);
    stack.set_transition_type(gtk::StackTransitionType::Crossfade);
    stack.set_transition_duration(140);

    let overview_page = Rc::new(OverviewPage::build(ctx.clone()));
    let activity_page = Rc::new(ActivityPage::build(ctx.clone()));
    let edr_page = Rc::new(EdrPage::build(ctx.clone()));
    let vaults_page = Rc::new(VaultsPage::build(ctx.clone()));
    let connections_page = Rc::new(ConnectionsPage::build(ctx.clone()));
    let dns_page = Rc::new(DnsPage::build(ctx.clone()));
    let vpn_page = Rc::new(VpnPage::build(ctx.clone()));
    let opensnitch_page = Rc::new(OpenSnitchPage::build(ctx.clone()));
    let system_page = Rc::new(SystemPage::build(ctx.clone()));

    stack.add_named(&overview_page.widget, Some("overview"));
    stack.add_named(&activity_page.widget, Some("activity"));
    stack.add_named(&edr_page.widget, Some("edr"));
    stack.add_named(&vaults_page.widget, Some("vaults"));
    stack.add_named(&connections_page.widget, Some("connections"));
    stack.add_named(&dns_page.widget, Some("dns"));
    stack.add_named(&vpn_page.widget, Some("vpn"));
    stack.add_named(&opensnitch_page.widget, Some("opensnitch"));
    stack.add_named(&system_page.widget, Some("system"));

    toast_overlay.set_child(Some(&stack));

    // Clean Content HeaderBar (no redundant bell icon; live badges live in the sidebar)
    let content_title = adw::WindowTitle::new(tr("Overview"), "");
    let content_header = adw::HeaderBar::new();
    content_header.set_title_widget(Some(&content_title));

    let refresh_btn = gtk::Button::from_icon_name("view-refresh-symbolic");
    refresh_btn.set_tooltip_text(Some(tr("Refresh this section")));
    content_header.pack_end(&refresh_btn);
    content_header.pack_end(dns_page.lock.widget());

    let content_toolbar = adw::ToolbarView::new();
    content_toolbar.add_top_bar(&content_header);
    if !config.diagnostics.is_empty() {
        let details = config
            .diagnostics
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("\n\n");
        let banner = adw::Banner::builder()
            .title(tr("Some Security settings were not applied"))
            .button_label(tr("See details"))
            .revealed(true)
            .build();
        let parent = window.downgrade();
        banner.connect_button_clicked(move |_| {
            if let Some(window) = parent.upgrade() {
                let dialog = adw::AlertDialog::new(Some(tr("Security settings")), Some(&details));
                dialog.set_body_use_markup(false);
                dialog.add_response("close", tr("Close"));
                dialog.present(Some(&window));
            }
        });
        content_toolbar.add_top_bar(&banner);
    }
    content_toolbar.set_content(Some(&toast_overlay));

    let content_nav_page = adw::NavigationPage::builder()
        .title(tr("Overview"))
        .child(&content_toolbar)
        .build();

    // Sidebar
    let sidebar_header = adw::HeaderBar::new();
    sidebar_header.set_show_end_title_buttons(false);
    sidebar_header.set_title_widget(Some(&adw::WindowTitle::new(tr("Security"), "")));

    let sidebar_box = gtk::Box::new(gtk::Orientation::Vertical, 0);
    let search = gtk::SearchEntry::new();
    search.set_placeholder_text(Some(tr("Find a section")));
    search.set_margin_start(12);
    search.set_margin_end(12);
    search.set_margin_top(6);
    search.set_margin_bottom(4);
    search.set_search_delay(0);
    let sidebar = Rc::new(sidebar::build(&sidebar_box, &search));

    let sidebar_scroll = gtk::ScrolledWindow::builder()
        .hscrollbar_policy(gtk::PolicyType::Never)
        .child(&sidebar_box)
        .vexpand(true)
        .build();

    let sidebar_toolbar = adw::ToolbarView::new();
    sidebar_toolbar.add_top_bar(&sidebar_header);
    sidebar_toolbar.add_top_bar(&search);
    sidebar_toolbar.set_content(Some(&sidebar_scroll));

    let sidebar_nav_page = adw::NavigationPage::builder()
        .title(tr("Security"))
        .child(&sidebar_toolbar)
        .build();

    let split_view = adw::NavigationSplitView::new();
    split_view.set_sidebar(Some(&sidebar_nav_page));
    split_view.set_content(Some(&content_nav_page));
    split_view.set_min_sidebar_width(240.0);
    split_view.set_max_sidebar_width(256.0);
    window.set_size_request(420, 480);
    let compact = adw::Breakpoint::new(adw::BreakpointCondition::new_length(
        adw::BreakpointConditionLengthType::MaxWidth,
        860.0,
        adw::LengthUnit::Sp,
    ));
    compact.add_setter(&split_view, "collapsed", Some(&true.to_value()));
    window.add_breakpoint(compact);
    // Only the last breakpoint that matches applies, so this one repeats the setter above.
    let narrow = adw::Breakpoint::new(adw::BreakpointCondition::new_length(
        adw::BreakpointConditionLengthType::MaxWidth,
        520.0,
        adw::LengthUnit::Sp,
    ));
    narrow.add_setter(&split_view, "collapsed", Some(&true.to_value()));
    narrow.add_setter(dns_page.lock.label(), "visible", Some(&false.to_value()));
    window.add_breakpoint(narrow);

    window.set_content(Some(&split_view));

    // Live sidebar badge updater (uses cached audit + session notices + unread EDR alerts)
    let refresh_badges: Rc<dyn Fn()> = {
        let ctx = ctx.clone();
        let sb = Rc::clone(&sidebar);
        Rc::new(move || {
            let sb_shield = Rc::clone(&sb);
            ctx.inspect(audit_cache::View::Badges, move |snap| {
                let counts = diagnostics::count_by_page(&snap);
                for page in ["dns", "vpn", "opensnitch", "vaults", "system"] {
                    if let Some(&(n, sev)) = counts.get(page) {
                        sb_shield.set_badge(page, n, sev);
                    } else {
                        sb_shield.set_badge(page, 0, Severity::Ok);
                    }
                }
            });

            let sb_edr = Rc::clone(&sb);
            let eng = Arc::clone(&ctx.engine);
            ctx.spawn_bg(
                move || {
                    let st = eng.edr_status();
                    let persisted = notices::recent();
                    let marks: std::collections::HashSet<String> =
                        read_state::load(&read_state::path())
                            .unwrap_or_default()
                            .into_iter()
                            .collect();
                    let unread =
                        posture::collect_unread_alerts(&persisted, &st.recent_alerts, &marks);
                    let sensors = posture::sensor_issues(&st);
                    let unread_count = unread.len();
                    let unread_crit = unread.iter().any(|a| a.severity == Severity::Critical);
                    let sensor_count = sensors.len();
                    let sensor_crit = sensors.iter().any(|s| s.severity == Severity::Critical);
                    (unread_count, unread_crit, sensor_count, sensor_crit)
                },
                move |(unread_count, unread_crit, sensor_count, sensor_crit)| {
                    let act_sev = if unread_crit {
                        Severity::Critical
                    } else {
                        Severity::Warn
                    };
                    sb_edr.set_badge("activity", unread_count, act_sev);

                    let edr_sev = if sensor_crit {
                        Severity::Critical
                    } else {
                        Severity::Warn
                    };
                    sb_edr.set_badge("edr", sensor_count, edr_sev);
                },
            );
        })
    };

    {
        let rb = Rc::clone(&refresh_badges);
        ctx.set_badge_refresher(move || rb());
    }

    let refresh_page: Rc<dyn Fn(&str)> = {
        let ov = Rc::clone(&overview_page);
        let ac = Rc::clone(&activity_page);
        let ed = Rc::clone(&edr_page);
        let va = Rc::clone(&vaults_page);
        let co = Rc::clone(&connections_page);
        let dn = Rc::clone(&dns_page);
        let vp = Rc::clone(&vpn_page);
        let os = Rc::clone(&opensnitch_page);
        let sy = Rc::clone(&system_page);
        let rb = Rc::clone(&refresh_badges);
        Rc::new(move |id: &str| {
            rb();
            match id {
                "overview" => ov.refresh(),
                "activity" => ac.refresh(),
                "edr" => ed.refresh(),
                "vaults" => va.refresh(),
                "connections" => co.refresh(),
                "dns" => dn.refresh(),
                "vpn" => vp.refresh(),
                "opensnitch" => os.refresh(),
                "system" => sy.refresh(),
                _ => {}
            }
        })
    };

    let navigate: Rc<dyn Fn(Route)> = {
        let stack = stack.clone();
        let content_title = content_title.clone();
        let content_nav_page = content_nav_page.clone();
        let split_view = split_view.clone();
        let sb = Rc::clone(&sidebar);
        let ac = Rc::clone(&activity_page);
        let sy = Rc::clone(&system_page);
        let dns_header = dns_page.lock.widget().clone();
        let refresh_page = Rc::clone(&refresh_page);

        Rc::new(move |route: Route| {
            for lb in &sb.lists {
                lb.unselect_all();
            }
            if let Some(row) = sb.rows.get(route.page)
                && let Some(parent_lb) =
                    row.parent().and_then(|p| p.downcast::<gtk::ListBox>().ok())
            {
                parent_lb.select_row(Some(row));
            }

            if route.page == "system"
                && let Some(sub) = route.subtab
            {
                sy.select_tab(sub);
            } else if route.page == "activity"
                && let Some(sub) = route.subtab
            {
                ac.select_tab(sub);
            }

            ac.set_visible_page(route.page == "activity");
            dns_header.set_visible(route.page == "dns");
            stack.set_visible_child_name(route.page);
            let title = sb.titles.get(route.page).copied().unwrap_or(tr("Security"));
            content_title.set_title(title);
            content_nav_page.set_title(title);
            split_view.set_show_content(true);
            refresh_page(route.page);
        })
    };

    let open_notice: Rc<dyn Fn(i64)> = {
        let nav = Rc::clone(&navigate);
        let ac = Rc::clone(&activity_page);
        let rb = Rc::clone(&refresh_badges);
        Rc::new(move |time: i64| {
            nav(Route {
                page: "activity",
                subtab: Some("alerts"),
            });
            ac.focus_notice(time);
            rb();
        })
    };

    {
        let nav = Rc::clone(&navigate);
        ctx.set_navigator(move |raw| nav(resolve_route(raw)));
    }
    {
        let on = Rc::clone(&open_notice);
        ctx.set_notice_opener(move |time| on(time));
    }

    // Install foreground notice socket listener (updates Overview, Activity & sidebar badges)
    {
        let ov_notices = overview_page.notices.clone();
        let ov = Rc::clone(&overview_page);
        let ac = Rc::clone(&activity_page);
        let rb = Rc::clone(&refresh_badges);
        let st = stack.clone();
        notices::install_listener(
            &ctx,
            Rc::new(move || {
                notices::populate_summary(&ov_notices, notices::SUMMARY_LIMIT);
                ov.rerender_notices();
                rb();
                if st.visible_child_name().as_deref() == Some("activity") {
                    ac.refresh_alerts_only();
                }
            }),
        );
    }

    // Sidebar search activation
    {
        let nav = Rc::clone(&navigate);
        let sb = Rc::clone(&sidebar);
        search.connect_activate(move |entry| {
            for list in &sb.lists {
                let mut index = 0;
                while let Some(row) = list.row_at_index(index) {
                    if row.is_visible() {
                        nav(resolve_route(row.widget_name().as_str()));
                        entry.set_text("");
                        return;
                    }
                    index += 1;
                }
            }
        });
    }

    // Wire sidebar clicks
    for lb in &sidebar.lists {
        let nav = Rc::clone(&navigate);
        let field = search.clone();
        lb.connect_row_activated(move |_, row| {
            field.set_text("");
            nav(resolve_route(row.widget_name().as_str()));
        });
    }

    // Wire refresh button
    {
        let stack = stack.clone();
        let refresh_page = Rc::clone(&refresh_page);
        let ctx = ctx.clone();
        refresh_btn.connect_clicked(move |_| {
            if let Some(id) = stack.visible_child_name() {
                ctx.invalidate_audit();
                refresh_page(id.as_str());
                ctx.toast(tr("Refreshing the status of the system…"));
            }
        });
    }

    let minimized = Rc::new(std::cell::Cell::new(false));
    {
        let min = Rc::clone(&minimized);
        window.connect_is_active_notify(move |w| {
            if w.is_active() {
                min.set(false);
            }
        });
    }

    // Select initial page
    navigate(initial_route);
    // Otherwise the first sidebar row takes the initial focus and also looks selected.
    if let Some(row) = sidebar.rows.get(initial_route.page) {
        gtk::prelude::GtkWindowExt::set_focus(&window, Some(row));
    }
    window.present();

    WindowHandle {
        ctx,
        window,
        navigate,
        open_notice,
        minimized,
    }
}

fn main() -> gtk::glib::ExitCode {
    let app = adw::Application::builder()
        .application_id(APP_ID)
        .flags(gio::ApplicationFlags::HANDLES_COMMAND_LINE)
        .build();

    let handle_slot: Rc<RefCell<Option<WindowHandle>>> = Rc::new(RefCell::new(None));

    let slot_cl = Rc::clone(&handle_slot);
    app.connect_command_line(move |app, cmdline| {
        let args = cmdline.arguments();
        let (requested_route, toggle) = parse_cli_from_args(&args);

        let mut slot = slot_cl.borrow_mut();
        if let Some(ref handle) = *slot {
            if toggle {
                if handle.window.is_active() {
                    handle.minimized.set(false);
                }
                if !handle.minimized.get() {
                    handle.minimized.set(true);
                    handle.window.minimize();
                } else {
                    handle.minimized.set(false);
                    if let Some(route) = requested_route
                        && route.page == "edr"
                    {
                        (handle.navigate)(route);
                    }
                    handle.window.present();
                }
            } else {
                handle.minimized.set(false);
                if let Some(route) = requested_route {
                    handle.ctx.invalidate_audit();
                    (handle.navigate)(route);
                }
                handle.window.present();
            }
        } else {
            let initial = requested_route.unwrap_or(Route {
                page: "overview",
                subtab: None,
            });
            *slot = Some(build_main_window(app, initial));
        }
        if let Some(time) = args
            .windows(2)
            .find(|a| a[0] == "--notice")
            .and_then(|a| a[1].to_str()?.parse().ok())
            && let Some(handle) = slot.as_ref()
        {
            (handle.open_notice)(time);
        }
        0
    });

    app.run()
}
