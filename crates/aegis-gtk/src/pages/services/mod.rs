mod detail;

use crate::ui_helpers::{AppCtx, clear_listbox};
use adw::prelude::*;
use aegis_core::services::{ServiceInfo, ServiceScope, ServicesReport, StateFilter};
use aegis_core::{
    l10n::{mark, tr},
    trf,
};
use detail::{ServiceDetailPanel, build_service_row};
use gtk4 as gtk;
use libadwaita as adw;
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::Arc;

const STATE_CHIPS: &[(StateFilter, &str)] = &[
    (StateFilter::Active, mark("Running")),
    (StateFilter::Boot, mark("Startup")),
    (StateFilter::Security, mark("Security")),
    (StateFilter::Failed, mark("Failed")),
    (StateFilter::All, mark("All")),
];

pub struct ServicesPage {
    pub widget: gtk::Box,
    refresh_fn: Rc<dyn Fn()>,
}

impl ServicesPage {
    pub fn build(ctx: AppCtx) -> Self {
        let root = gtk::Box::new(gtk::Orientation::Vertical, 0);
        root.set_vexpand(true);

        let cached_report: Rc<RefCell<Option<ServicesReport>>> = Rc::new(RefCell::new(None));
        let visible_services: Rc<RefCell<Vec<ServiceInfo>>> = Rc::new(RefCell::new(Vec::new()));
        let state_filter = Rc::new(Cell::new(StateFilter::Active));
        let scope_filter: Rc<Cell<Option<ServiceScope>>> = Rc::new(Cell::new(None));
        let search_query = Rc::new(RefCell::new(String::new()));
        let selected_key: Rc<RefCell<Option<(ServiceScope, String)>>> = Rc::new(RefCell::new(None));
        let rebuilding = Rc::new(Cell::new(false));
        let refresh_holder: crate::ui_helpers::RefreshSlot = Rc::new(RefCell::new(None));

        // Compact full-width toolbar matching ActivityPage
        let toolbar = gtk::Box::new(gtk::Orientation::Vertical, 8);
        toolbar.add_css_class("aegis-log-toolbar");

        let row_top = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        let search_entry = gtk::SearchEntry::new();
        search_entry.set_placeholder_text(Some(tr(
            "Find a service or a description (blocky, warp, smb…)",
        )));
        search_entry.set_hexpand(true);

        let scope_combo =
            gtk::DropDown::from_strings(&[tr("Scope: all"), tr("System"), tr("User")]);
        scope_combo.set_valign(gtk::Align::Center);

        row_top.append(&search_entry);
        row_top.append(&scope_combo);

        let row_chips = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        let chips_box = gtk::Box::new(gtk::Orientation::Horizontal, 4);
        let mut first_chip: Option<gtk::ToggleButton> = None;
        let mut chip_buttons: Vec<(StateFilter, gtk::ToggleButton)> = Vec::new();
        for &(filter, label) in STATE_CHIPS {
            let btn = gtk::ToggleButton::with_label(tr(label));
            btn.add_css_class("flat");
            btn.add_css_class("aegis-chip");
            if let Some(ref head) = first_chip {
                btn.set_group(Some(head));
            } else {
                btn.set_active(true);
                first_chip = Some(btn.clone());
            }
            chips_box.append(&btn);
            chip_buttons.push((filter, btn));
        }

        let chips_scroll = gtk::ScrolledWindow::builder()
            .hscrollbar_policy(gtk::PolicyType::Automatic)
            .vscrollbar_policy(gtk::PolicyType::Never)
            .hexpand(true)
            .child(&chips_box)
            .build();

        let count_label = gtk::Label::new(Some(tr("Loading services…")));
        count_label.add_css_class("caption");
        count_label.add_css_class("dim-label");
        count_label.set_valign(gtk::Align::Center);

        row_chips.append(&chips_scroll);
        row_chips.append(&count_label);

        toolbar.append(&row_top);
        toolbar.append(&row_chips);
        root.append(&toolbar);

        // Flat dense list on top + DevTools-style detail & control drawer on bottom
        let list = gtk::ListBox::new();
        list.add_css_class("aegis-log-list");
        list.set_selection_mode(gtk::SelectionMode::Single);

        let list_scroll = gtk::ScrolledWindow::builder()
            .hscrollbar_policy(gtk::PolicyType::Never)
            .vscrollbar_policy(gtk::PolicyType::Automatic)
            .vexpand(true)
            .child(&list)
            .build();

        let detail = Rc::new(ServiceDetailPanel::build(
            ctx.clone(),
            Rc::clone(&refresh_holder),
        ));

        let paned = gtk::Paned::new(gtk::Orientation::Vertical);
        paned.set_vexpand(true);
        paned.set_start_child(Some(&list_scroll));
        paned.set_end_child(Some(&detail.widget));
        paned.set_resize_start_child(true);
        paned.set_shrink_start_child(false);
        paned.set_resize_end_child(false);
        paned.set_shrink_end_child(true);
        root.append(&paned);

        let render_filtered: Rc<dyn Fn()> = {
            let cached_report = Rc::clone(&cached_report);
            let visible_services = Rc::clone(&visible_services);
            let state_filter = Rc::clone(&state_filter);
            let scope_filter = Rc::clone(&scope_filter);
            let search_query = Rc::clone(&search_query);
            let selected_key = Rc::clone(&selected_key);
            let rebuilding = Rc::clone(&rebuilding);
            let count_label = count_label.clone();
            let list = list.clone();
            let detail = Rc::clone(&detail);

            Rc::new(move || {
                let report = cached_report.borrow();
                let Some(rep) = report.as_ref() else { return };

                rebuilding.set(true);
                clear_listbox(&list);

                let stf = state_filter.get();
                let scf = scope_filter.get();
                let items: Vec<ServiceInfo> = rep
                    .filtered(scf, stf, &search_query.borrow())
                    .take(200)
                    .cloned()
                    .collect();

                count_label.set_text(&trf!(
                    "{count} shown · Active: {active} · At startup: {boot} · Failed: {failed}",
                    count = items.len(),
                    active = rep.summary.active_count,
                    boot = rep.summary.boot_enabled_count,
                    failed = rep.summary.failed_count
                ));

                if items.is_empty() {
                    let empty = gtk::Label::new(Some(tr("No services for this filter")));
                    empty.add_css_class("dim-label");
                    empty.set_margin_top(28);
                    empty.set_margin_bottom(28);
                    let row = gtk::ListBoxRow::builder()
                        .selectable(false)
                        .activatable(false)
                        .child(&empty)
                        .build();
                    list.append(&row);
                    visible_services.borrow_mut().clear();
                    detail.hide();
                    rebuilding.set(false);
                    return;
                }

                let target = selected_key.borrow().clone();
                let mut row_to_select: Option<(gtk::ListBoxRow, ServiceInfo)> = None;

                for svc in &items {
                    let row = build_service_row(svc);
                    if target.as_ref() == Some(&(svc.scope, svc.unit.clone())) {
                        row_to_select = Some((row.clone(), svc.clone()));
                    }
                    list.append(&row);
                }

                *visible_services.borrow_mut() = items;

                if let Some((row, svc)) = row_to_select {
                    list.select_row(Some(&row));
                    detail.show(&svc);
                } else if target.is_some() {
                    detail.hide();
                }

                rebuilding.set(false);
            })
        };

        let refresh_fn: Rc<dyn Fn()> = {
            let ctx = ctx.clone();
            let cached_report = Rc::clone(&cached_report);
            let render_filtered = Rc::clone(&render_filtered);
            let generation = Rc::new(Cell::new(0u64));
            Rc::new(move || {
                let req = generation.get() + 1;
                generation.set(req);
                let g = Rc::clone(&generation);
                let eng = Arc::clone(&ctx.engine);
                let cr = Rc::clone(&cached_report);
                let rf = Rc::clone(&render_filtered);
                ctx.spawn_bg(
                    move || eng.list_services(),
                    move |rep| {
                        if g.get() != req {
                            return;
                        }
                        *cr.borrow_mut() = Some(rep);
                        rf();
                    },
                );
            })
        };
        *refresh_holder.borrow_mut() = Some(Rc::clone(&refresh_fn));

        {
            let visible = Rc::clone(&visible_services);
            let sel_key = Rc::clone(&selected_key);
            let rebuilding = Rc::clone(&rebuilding);
            let detail = Rc::clone(&detail);
            list.connect_row_selected(move |_, opt_row| {
                if rebuilding.get() {
                    return;
                }
                let Some(row) = opt_row else {
                    *sel_key.borrow_mut() = None;
                    detail.hide();
                    return;
                };
                let idx = row.index();
                if idx < 0 {
                    return;
                }
                if let Some(svc) = visible.borrow().get(idx as usize).cloned() {
                    *sel_key.borrow_mut() = Some((svc.scope, svc.unit.clone()));
                    detail.show(&svc);
                }
            });
        }

        {
            let list = list.clone();
            let sel_key = Rc::clone(&selected_key);
            let rebuilding = Rc::clone(&rebuilding);
            detail.set_on_close(move || {
                rebuilding.set(true);
                *sel_key.borrow_mut() = None;
                list.unselect_all();
                rebuilding.set(false);
            });
        }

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
                scf.set(match dd.selected() {
                    1 => Some(ServiceScope::System),
                    2 => Some(ServiceScope::User),
                    _ => None,
                });
                rf();
            });
        }
        for (filter, btn) in chip_buttons {
            let stf = Rc::clone(&state_filter);
            let rf = Rc::clone(&render_filtered);
            btn.connect_toggled(move |b| {
                if b.is_active() {
                    stf.set(filter);
                    rf();
                }
            });
        }

        Self {
            widget: root,
            refresh_fn,
        }
    }

    pub fn refresh(&self) {
        (self.refresh_fn)();
    }
}
