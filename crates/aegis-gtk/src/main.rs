mod audit_cache;
mod navigation;
mod pages;
mod sidebar;
mod ui_helpers;

use adw::prelude::*;
use aegis_core::AegisEngine;
use gtk4 as gtk;
use gtk4::gio;
use libadwaita as adw;
use pages::dns::DnsPage;
use pages::edr::EdrPage;
use pages::firmware::{FirmwarePage, PlanPage};
use pages::opensnitch::OpenSnitchPage;
use pages::overview::{ActivityPage, OverviewPage};
use pages::services::ServicesPage;
use pages::vaults::VaultsPage;
use pages::vpn::VpnPage;
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;
use ui_helpers::{AEGIS_GTK_CSS, AppCtx};

const APP_ID: &str = "io.aegis.ControlCenter";

use navigation::{normalize_page_id, parse_cli_from_args};

struct WindowHandle {
    window: adw::ApplicationWindow,
    navigate: Rc<dyn Fn(&str)>,
}

fn build_main_window(app: &adw::Application, initial_page: &str) -> WindowHandle {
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
        .title("Aegis")
        .default_width(1140)
        .default_height(780)
        .build();

    let toast_overlay = adw::ToastOverlay::new();
    let ctx = AppCtx::new(engine, window.clone(), toast_overlay.clone());

    // Content stack
    let stack = gtk::Stack::new();
    stack.set_hhomogeneous(false);
    stack.set_transition_type(gtk::StackTransitionType::Crossfade);
    stack.set_transition_duration(140);

    // Build all pages
    let overview_page = Rc::new(OverviewPage::build(ctx.clone()));
    let activity_page = Rc::new(ActivityPage::build(ctx.clone()));
    let dns_page = Rc::new(DnsPage::build(ctx.clone()));
    let vpn_page = Rc::new(VpnPage::build(ctx.clone()));
    let opensnitch_page = Rc::new(OpenSnitchPage::build(ctx.clone()));
    let edr_page = Rc::new(EdrPage::build(ctx.clone()));
    let vaults_page = Rc::new(VaultsPage::build(ctx.clone()));
    let services_page = Rc::new(ServicesPage::build(ctx.clone()));
    let firmware_page = Rc::new(FirmwarePage::build(ctx.clone()));
    let plan_page = Rc::new(PlanPage::build(ctx.clone()));

    stack.add_named(&overview_page.widget, Some("overview"));
    stack.add_named(&activity_page.widget, Some("activity"));
    stack.add_named(&dns_page.widget, Some("dns"));
    stack.add_named(&vpn_page.widget, Some("vpn"));
    stack.add_named(&opensnitch_page.widget, Some("opensnitch"));
    stack.add_named(&edr_page.widget, Some("edr"));
    stack.add_named(&vaults_page.widget, Some("vaults"));
    stack.add_named(&services_page.widget, Some("services"));
    stack.add_named(&firmware_page.widget, Some("firmware"));
    stack.add_named(&plan_page.widget, Some("plan"));

    toast_overlay.set_child(Some(&stack));

    // Content HeaderBar + ToolbarView
    let content_title = adw::WindowTitle::new("Resumen", "");
    let content_header = adw::HeaderBar::new();
    content_header.set_title_widget(Some(&content_title));

    let refresh_btn = gtk::Button::from_icon_name("view-refresh-symbolic");
    refresh_btn.set_tooltip_text(Some("Actualizar esta sección"));
    content_header.pack_end(&refresh_btn);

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
            .title("Algunos ajustes de Aegis no se aplicaron")
            .button_label("Ver detalles")
            .revealed(true)
            .build();
        let parent = window.downgrade();
        banner.connect_button_clicked(move |_| {
            if let Some(window) = parent.upgrade() {
                let dialog = adw::AlertDialog::new(Some("Configuración de Aegis"), Some(&details));
                dialog.set_body_use_markup(false);
                dialog.add_response("close", "Cerrar");
                dialog.present(Some(&window));
            }
        });
        content_toolbar.add_top_bar(&banner);
    }
    content_toolbar.set_content(Some(&toast_overlay));

    let content_nav_page = adw::NavigationPage::builder()
        .title("Resumen")
        .child(&content_toolbar)
        .build();

    // Sidebar (GNOME Settings grouped style)
    let sidebar_header = adw::HeaderBar::new();
    sidebar_header.set_show_end_title_buttons(false);
    sidebar_header.set_title_widget(Some(&adw::WindowTitle::new("Aegis", "Centro de seguridad")));

    let sidebar_box = gtk::Box::new(gtk::Orientation::Vertical, 0);
    let search = gtk::SearchEntry::new();
    search.set_placeholder_text(Some("Buscar sección"));
    search.set_margin_start(12);
    search.set_margin_end(12);
    search.set_margin_top(6);
    search.set_margin_bottom(4);
    search.set_search_delay(0);
    let sidebar::Sidebar {
        rows: row_map,
        titles: title_map,
        lists: listboxes,
    } = sidebar::build(&sidebar_box, &search);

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
        .title("Aegis")
        .child(&sidebar_toolbar)
        .build();

    let split_view = adw::NavigationSplitView::new();
    split_view.set_sidebar(Some(&sidebar_nav_page));
    split_view.set_content(Some(&content_nav_page));
    split_view.set_min_sidebar_width(232.0);
    split_view.set_max_sidebar_width(244.0);
    window.set_size_request(420, 480);
    let compact = adw::Breakpoint::new(adw::BreakpointCondition::new_length(
        adw::BreakpointConditionLengthType::MaxWidth,
        860.0,
        adw::LengthUnit::Sp,
    ));
    compact.add_setter(&split_view, "collapsed", Some(&true.to_value()));
    window.add_breakpoint(compact);

    window.set_content(Some(&split_view));

    // Navigation triggers the initial refresh, including on startup.
    let refresh_page: Rc<dyn Fn(&str)> = {
        let ov = Rc::clone(&overview_page);
        let ac = Rc::clone(&activity_page);
        let dn = Rc::clone(&dns_page);
        let vp = Rc::clone(&vpn_page);
        let os = Rc::clone(&opensnitch_page);
        let ed = Rc::clone(&edr_page);
        let va = Rc::clone(&vaults_page);
        let sv = Rc::clone(&services_page);
        let fw = Rc::clone(&firmware_page);
        let pl = Rc::clone(&plan_page);
        Rc::new(move |id: &str| match id {
            "overview" => ov.refresh(),
            "activity" => ac.refresh(),
            "dns" => dn.refresh(),
            "vpn" => vp.refresh(),
            "opensnitch" => os.refresh(),
            "edr" => ed.refresh(),
            "vaults" => va.refresh(),
            "services" => sv.refresh(),
            "firmware" => fw.refresh(),
            "plan" => pl.refresh(),
            _ => {}
        })
    };

    // Unified navigation closure (clears selection in sibling section listboxes + switches stack)
    let listboxes_rc = Rc::new(listboxes);
    let row_map_rc = Rc::new(row_map);

    let navigate: Rc<dyn Fn(&str)> = {
        let stack = stack.clone();
        let content_title = content_title.clone();
        let content_nav_page = content_nav_page.clone();
        let split_view = split_view.clone();
        let listboxes_rc = Rc::clone(&listboxes_rc);
        let row_map_rc = Rc::clone(&row_map_rc);
        let refresh_page = Rc::clone(&refresh_page);

        Rc::new(move |raw_id: &str| {
            let id = normalize_page_id(raw_id);
            for lb in listboxes_rc.iter() {
                lb.unselect_all();
            }
            if let Some(row) = row_map_rc.get(id)
                && let Some(parent_lb) =
                    row.parent().and_then(|p| p.downcast::<gtk::ListBox>().ok())
            {
                parent_lb.select_row(Some(row));
            }

            stack.set_visible_child_name(id);
            let title = title_map.get(id).copied().unwrap_or("Aegis");
            content_title.set_title(title);
            content_nav_page.set_title(title);
            split_view.set_show_content(true);
            refresh_page(id);
        })
    };

    {
        let nav = Rc::clone(&navigate);
        let lists = Rc::clone(&listboxes_rc);
        search.connect_activate(move |entry| {
            for list in lists.iter() {
                let mut index = 0;
                while let Some(row) = list.row_at_index(index) {
                    if row.is_visible() {
                        nav(row.widget_name().as_str());
                        entry.set_text("");
                        return;
                    }
                    index += 1;
                }
            }
        });
    }

    // Wire sidebar clicks
    for lb in listboxes_rc.iter() {
        let nav = Rc::clone(&navigate);
        let field = search.clone();
        lb.connect_row_activated(move |_, row| {
            field.set_text("");
            nav(row.widget_name().as_str());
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
                ctx.toast("Actualizando estado del sistema...");
            }
        });
    }

    // Open the corresponding settings from the overview.
    {
        let nav = Rc::clone(&navigate);
        ctx.set_navigator(move |id| nav(id));
    }

    // Select initial page
    navigate(initial_page);
    window.present();

    WindowHandle { window, navigate }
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
        let requested_page = parse_cli_from_args(&args).0;

        let mut slot = slot_cl.borrow_mut();
        if let Some(ref handle) = *slot {
            if let Some(page) = requested_page {
                (handle.navigate)(page);
            }
            handle.window.present();
        } else {
            let initial = requested_page.unwrap_or("overview");
            *slot = Some(build_main_window(app, initial));
        }
        0
    });

    app.run()
}
