use crate::ui_helpers::{AppCtx, clear_listbox, status_pill};
use aegis_core::services::{
    self, ServiceAction, ServiceScope, ServicesReport,
};
use adw::prelude::*;
use gtk4 as gtk;
use libadwaita as adw;
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;

#[derive(Clone, Copy, PartialEq, Eq)]
enum StateFilter {
    Active,
    Boot,
    Security,
    Failed,
    All,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ScopeFilter {
    All,
    System,
    User,
}

pub struct ServicesPage {
    pub widget: adw::PreferencesPage,
    refresh_fn: Rc<dyn Fn()>,
}

impl ServicesPage {
    pub fn build(ctx: AppCtx) -> Self {
        let page = adw::PreferencesPage::new();
        page.set_title("Servicios y Daemons");
        page.set_icon_name(Some("system-run-symbolic"));

        let cached_report: Rc<RefCell<Option<ServicesReport>>> = Rc::new(RefCell::new(None));
        let state_filter = Rc::new(RefCell::new(StateFilter::Active));
        let scope_filter = Rc::new(RefCell::new(ScopeFilter::All));
        let search_query = Rc::new(RefCell::new(String::new()));

        // Filter controls group
        let filter_group = adw::PreferencesGroup::new();
        filter_group.set_title("Visor de servicios systemd (Sistema y Usuario)");

        let search_row = adw::ActionRow::builder().use_markup(false).build();
        search_row.set_title("Buscar servicio o descripción");
        let search_entry = gtk::SearchEntry::new();
        search_entry.set_placeholder_text(Some("Ej. blocky, warp, smb, opensnitch..."));
        search_entry.set_valign(gtk::Align::Center);
        search_entry.set_width_chars(28);
        search_row.add_suffix(&search_entry);

        let filters_row = adw::ActionRow::builder().use_markup(false).build();
        filters_row.set_title("Filtros rápidos");
        let filter_controls = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        filter_controls.set_valign(gtk::Align::Center);

        let scope_combo = gtk::DropDown::from_strings(&["Todos", "Sistema", "Usuario"]);
        let state_combo = gtk::DropDown::from_strings(&[
            "Activos",
            "Arranque (Boot)",
            "Seguridad",
            "Fallidos",
            "Todos",
        ]);
        filter_controls.append(&scope_combo);
        filter_controls.append(&state_combo);
        filters_row.add_suffix(&filter_controls);

        filter_group.add(&search_row);
        filter_group.add(&filters_row);
        page.add(&filter_group);

        // Services list
        let list_group = adw::PreferencesGroup::new();
        list_group.set_title("Servicios");
        let list = gtk::ListBox::new();
        list.add_css_class("boxed-list");
        list.set_selection_mode(gtk::SelectionMode::None);
        list_group.add(&list);
        page.add(&list_group);

        let refresh_holder: Rc<RefCell<Option<Rc<dyn Fn()>>>> = Rc::new(RefCell::new(None));

        let render_filtered = {
            let ctx = ctx.clone();
            let cached_report = Rc::clone(&cached_report);
            let state_filter = Rc::clone(&state_filter);
            let scope_filter = Rc::clone(&scope_filter);
            let search_query = Rc::clone(&search_query);
            let list_group = list_group.clone();
            let list = list.clone();
            let rh = Rc::clone(&refresh_holder);

            Rc::new(move || {
                let report = cached_report.borrow();
                let Some(rep) = report.as_ref() else { return };
                let stf = *state_filter.borrow();
                let scf = *scope_filter.borrow();
                let q = search_query.borrow().to_lowercase();

                let items: Vec<_> = rep
                    .services
                    .iter()
                    .filter(|s| match scf {
                        ScopeFilter::All => true,
                        ScopeFilter::System => s.scope == ServiceScope::System,
                        ScopeFilter::User => s.scope == ServiceScope::User,
                    })
                    .filter(|s| match stf {
                        StateFilter::Active => s.active_state == "active",
                        StateFilter::Boot => s.starts_on_boot,
                        StateFilter::Security => s.is_security_service,
                        StateFilter::Failed => s.active_state == "failed",
                        StateFilter::All => true,
                    })
                    .filter(|s| {
                        q.is_empty()
                            || s.unit.to_lowercase().contains(&q)
                            || s.description.to_lowercase().contains(&q)
                    })
                    .take(120)
                    .collect();

                list_group.set_title(&format!(
                    "Servicios mostrados: {} (Activos: {} · Arranque: {} · Fallidos: {})",
                    items.len(),
                    rep.summary.active_count,
                    rep.summary.boot_enabled_count,
                    rep.summary.failed_count
                ));

                clear_listbox(&list);
                if items.is_empty() {
                    let row = adw::ActionRow::builder().use_markup(false).build();
                    row.set_title("No hay servicios que coincidan con el filtro");
                    list.append(&row);
                    return;
                }

                for svc in items {
                    let row = adw::ActionRow::builder().use_markup(false).build();
                    row.set_title(&svc.unit);
                    row.set_subtitle(&format!(
                        "{} · {} · arranque: {}",
                        svc.scope.label(),
                        svc.description,
                        svc.unit_file_state
                    ));

                    let (st_lbl, st_css) = if svc.active_state == "active" {
                        ("ACTIVO", "aegis-pill-ok")
                    } else if svc.active_state == "failed" {
                        ("FALLIDO", "aegis-pill-err")
                    } else {
                        ("INACTIVO", "aegis-pill-muted")
                    };
                    row.add_suffix(&status_pill(st_lbl, st_css));
                    if svc.starts_on_boot {
                        row.add_suffix(&status_pill("BOOT", "aegis-pill-accent"));
                    }

                    let btn_box = gtk::Box::new(gtk::Orientation::Horizontal, 4);
                    btn_box.set_valign(gtk::Align::Center);

                    let toggle_act = if svc.active_state == "active" {
                        ServiceAction::Stop
                    } else {
                        ServiceAction::Start
                    };
                    let btn_toggle = gtk::Button::with_label(if svc.active_state == "active" {
                        "Detener"
                    } else {
                        "Iniciar"
                    });
                    let unit1 = svc.unit.clone();
                    let scope1 = svc.scope;
                    let c2 = ctx.clone();
                    let rh2 = Rc::clone(&rh);
                    btn_toggle.connect_clicked(move |b| {
                        b.set_sensitive(false);
                        let u = unit1.clone();
                        let c3 = c2.clone();
                        let rh3 = Rc::clone(&rh2);
                        c2.toast(&format!("{} {}...", toggle_act.label(), u));
                        c2.spawn_action(
                            move || services::control_service(&u, scope1, toggle_act, true),
                            move |out| {
                                c3.toast(&out.message);
                                if let Some(ref f) = *rh3.borrow() {
                                    f();
                                }
                            },
                        );
                    });

                    let btn_restart = gtk::Button::from_icon_name("view-refresh-symbolic");
                    btn_restart.set_tooltip_text(Some("Reiniciar servicio"));
                    btn_restart.add_css_class("flat");
                    let unit2 = svc.unit.clone();
                    let scope2 = svc.scope;
                    let c3 = ctx.clone();
                    let rh3 = Rc::clone(&rh);
                    btn_restart.connect_clicked(move |b| {
                        b.set_sensitive(false);
                        let u = unit2.clone();
                        let c4 = c3.clone();
                        let rh4 = Rc::clone(&rh3);
                        c3.toast(&format!("Reiniciando {}...", u));
                        c3.spawn_action(
                            move || {
                                services::control_service(&u, scope2, ServiceAction::Restart, true)
                            },
                            move |out| {
                                c4.toast(&out.message);
                                if let Some(ref f) = *rh4.borrow() {
                                    f();
                                }
                            },
                        );
                    });

                    btn_box.append(&btn_toggle);
                    btn_box.append(&btn_restart);
                    row.add_suffix(&btn_box);
                    list.append(&row);
                }
            })
        };

        let refresh_fn: Rc<dyn Fn()> = {
            let loader = crate::ui_helpers::PageLoader::new(&page);
            let ctx = ctx.clone();
            let cached_report = Rc::clone(&cached_report);
            let render_filtered = Rc::clone(&render_filtered);
            Rc::new(move || {
                let eng = Arc::clone(&ctx.engine);
                let cr = Rc::clone(&cached_report);
                let rf = Rc::clone(&render_filtered);
                loader.load(
                    &ctx,
                    move || eng.list_services(),
                    move |rep| {
                        *cr.borrow_mut() = Some(rep);
                        rf();
                    },
                );
            })
        };
        *refresh_holder.borrow_mut() = Some(Rc::clone(&refresh_fn));

        // Wire search & dropdown filters
        {
            let sq = Rc::clone(&search_query);
            let rf = Rc::clone(&render_filtered);
            search_entry.connect_search_changed(move |entry| {
                *sq.borrow_mut() = entry.text().to_string();
                rf();
            });
        }
        {
            let scf = Rc::clone(&scope_filter);
            let rf = Rc::clone(&render_filtered);
            scope_combo.connect_selected_notify(move |dd| {
                *scf.borrow_mut() = match dd.selected() {
                    1 => ScopeFilter::System,
                    2 => ScopeFilter::User,
                    _ => ScopeFilter::All,
                };
                rf();
            });
        }
        {
            let stf = Rc::clone(&state_filter);
            let rf = Rc::clone(&render_filtered);
            state_combo.connect_selected_notify(move |dd| {
                *stf.borrow_mut() = match dd.selected() {
                    0 => StateFilter::Active,
                    1 => StateFilter::Boot,
                    2 => StateFilter::Security,
                    3 => StateFilter::Failed,
                    _ => StateFilter::All,
                };
                rf();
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
