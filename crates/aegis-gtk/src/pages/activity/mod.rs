mod detail_panel;
mod filter;
mod model;
mod row;

use crate::notices;
use crate::pages::edr::read_state;
use crate::ui_helpers::{AppCtx, clear_listbox};
use adw::prelude::*;
use aegis_core::edr::EdrAlert;
use aegis_core::history::Entry as HistoryEntry;
use aegis_core::model::ActivityEvent;
use aegis_core::notices as core_notices;
use detail_panel::DetailPanel;
use filter::{FilterKind, filter_entries};
use gtk4::{self as gtk, glib};
use libadwaita as adw;
use model::{LogEntry, LogSeverity, merge_timeline};
use row::{build_log_row, confirm_clear_log, mark_entry_read};
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::sync::Arc;

#[derive(Default)]
struct CachedData {
    edr_alerts: Vec<EdrAlert>,
    history: Vec<HistoryEntry>,
    live_events: Vec<ActivityEvent>,
}

pub struct ActivityPage {
    pub widget: gtk::Box,
    filter_buttons: HashMap<FilterKind, gtk::ToggleButton>,
    filter_kind: Rc<Cell<FilterKind>>,
    selected_id: Rc<RefCell<Option<String>>>,
    refresh_fn: Rc<dyn Fn(bool)>,
    sync_timer: Rc<dyn Fn()>,
    is_visible_page: Rc<Cell<bool>>,
    timer_id: Rc<RefCell<Option<glib::SourceId>>>,
}

impl ActivityPage {
    pub fn build(ctx: AppCtx) -> Self {
        let root = gtk::Box::new(gtk::Orientation::Vertical, 0);
        root.set_vexpand(true);

        let filter_kind = Rc::new(Cell::new(FilterKind::Relevant));
        let severity_filter: Rc<Cell<Option<LogSeverity>>> = Rc::new(Cell::new(None));
        let search_query = Rc::new(RefCell::new(String::new()));
        let show_technical = Rc::new(Cell::new(false));
        let paused = Rc::new(Cell::new(false));
        let is_visible_page = Rc::new(Cell::new(false));
        let timer_id: Rc<RefCell<Option<glib::SourceId>>> = Rc::new(RefCell::new(None));
        let cached = Rc::new(RefCell::new(CachedData::default()));
        let visible_entries: Rc<RefCell<Vec<LogEntry>>> = Rc::new(RefCell::new(Vec::new()));
        let selected_id: Rc<RefCell<Option<String>>> = Rc::new(RefCell::new(None));
        let rebuilding = Rc::new(Cell::new(false));

        // Compact full-width toolbar (2 clean rows, no cards)
        let toolbar = gtk::Box::new(gtk::Orientation::Vertical, 8);
        toolbar.add_css_class("aegis-log-toolbar");

        let row_top = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        let search = gtk::SearchEntry::new();
        search.set_placeholder_text(Some("Filtrar por texto, dominio, proceso o código…"));
        search.set_hexpand(true);

        let sev_combo = gtk::DropDown::from_strings(&[
            "Severidad: todas",
            "Crítico",
            "Aviso",
            "OK",
            "Info",
        ]);
        sev_combo.set_valign(gtk::Align::Center);

        let tech_toggle = gtk::ToggleButton::with_label("Técnico");
        tech_toggle.add_css_class("flat");
        tech_toggle.set_tooltip_text(Some(
            "Mostrar mensajes internos de los demonios (DNS y cortafuegos)",
        ));

        let btn_pause = gtk::Button::with_label("Pausar");
        btn_pause.add_css_class("flat");
        btn_pause.set_tooltip_text(Some("Pausar o reanudar la actualización en vivo (5s)"));
        btn_pause.set_visible(false);

        let btn_mark_all = gtk::Button::with_label("Marcar todo leído");
        btn_mark_all.add_css_class("flat");

        let btn_clear = gtk::Button::with_label("Limpiar");
        btn_clear.add_css_class("flat");
        btn_clear.set_tooltip_text(Some("Vaciar el registro persistente de Aegis"));

        row_top.append(&search);
        row_top.append(&sev_combo);
        row_top.append(&tech_toggle);
        row_top.append(&btn_pause);
        row_top.append(&btn_mark_all);
        row_top.append(&btn_clear);

        let row_chips = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        let chips_box = gtk::Box::new(gtk::Orientation::Horizontal, 4);
        let mut filter_buttons = HashMap::new();
        let mut first_chip: Option<gtk::ToggleButton> = None;
        for &(kind, label) in FilterKind::ALL_CHIPS {
            let btn = gtk::ToggleButton::with_label(label);
            btn.add_css_class("flat");
            btn.add_css_class("aegis-chip");
            if let Some(ref group_head) = first_chip {
                btn.set_group(Some(group_head));
            } else {
                btn.set_active(true);
                first_chip = Some(btn.clone());
            }
            chips_box.append(&btn);
            filter_buttons.insert(kind, btn);
        }

        let chips_scroll = gtk::ScrolledWindow::builder()
            .hscrollbar_policy(gtk::PolicyType::Automatic)
            .vscrollbar_policy(gtk::PolicyType::Never)
            .hexpand(true)
            .child(&chips_box)
            .build();

        let count_label = gtk::Label::new(None);
        count_label.add_css_class("caption");
        count_label.add_css_class("dim-label");
        count_label.set_valign(gtk::Align::Center);

        row_chips.append(&chips_scroll);
        row_chips.append(&count_label);

        toolbar.append(&row_top);
        toolbar.append(&row_chips);
        root.append(&toolbar);

        // Main split: dense 1-line flat log list on top + DevTools-style detail drawer on bottom
        let list = gtk::ListBox::new();
        list.add_css_class("aegis-log-list");
        list.set_selection_mode(gtk::SelectionMode::Single);

        let list_scroll = gtk::ScrolledWindow::builder()
            .hscrollbar_policy(gtk::PolicyType::Never)
            .vscrollbar_policy(gtk::PolicyType::Automatic)
            .vexpand(true)
            .child(&list)
            .build();

        let detail = Rc::new(DetailPanel::build(ctx.clone()));

        let paned = gtk::Paned::new(gtk::Orientation::Vertical);
        paned.set_vexpand(true);
        paned.set_start_child(Some(&list_scroll));
        paned.set_end_child(Some(&detail.widget));
        paned.set_resize_start_child(true);
        paned.set_shrink_start_child(false);
        paned.set_resize_end_child(false);
        paned.set_shrink_end_child(true);
        root.append(&paned);

        // Render unified list from disk notices + cached background sources
        let render_list: Rc<dyn Fn()> = {
            let list = list.clone();
            let count_label = count_label.clone();
            let detail = Rc::clone(&detail);
            let cached = Rc::clone(&cached);
            let visible_entries = Rc::clone(&visible_entries);
            let selected_id = Rc::clone(&selected_id);
            let rebuilding = Rc::clone(&rebuilding);
            let filter_kind = Rc::clone(&filter_kind);
            let severity_filter = Rc::clone(&severity_filter);
            let search_query = Rc::clone(&search_query);
            let show_technical = Rc::clone(&show_technical);
            let btn_pause = btn_pause.clone();

            Rc::new(move || {
                rebuilding.set(true);
                clear_listbox(&list);

                let fk = filter_kind.get();
                btn_pause.set_visible(fk.includes_live_stream());

                let persisted = notices::recent();
                let marks: HashSet<String> = read_state::load(&read_state::path())
                    .unwrap_or_default()
                    .into_iter()
                    .collect();
                let data = cached.borrow();
                let merged = merge_timeline(
                    &persisted,
                    &data.edr_alerts,
                    &marks,
                    &data.history,
                    &data.live_events,
                );
                let query = search_query.borrow().clone();
                let filtered = filter_entries(
                    &merged,
                    fk,
                    severity_filter.get(),
                    &query,
                    show_technical.get(),
                );

                let count_text = if filtered.hidden_technical > 0 {
                    format!(
                        "{} entradas · {} técnicos ocultos",
                        filtered.items.len(),
                        filtered.hidden_technical
                    )
                } else {
                    format!("{} entradas", filtered.items.len())
                };
                count_label.set_text(&count_text);

                let owned: Vec<LogEntry> = filtered.items.into_iter().cloned().collect();
                if owned.is_empty() {
                    let msg = if filtered.hidden_technical > 0 {
                        format!(
                            "Sin entradas visibles ({} técnicos ocultos; activa «Técnico» para verlos)",
                            filtered.hidden_technical
                        )
                    } else {
                        "Sin entradas para este filtro".into()
                    };
                    let empty = gtk::Label::new(Some(&msg));
                    empty.add_css_class("dim-label");
                    empty.set_margin_top(28);
                    empty.set_margin_bottom(28);
                    let row = gtk::ListBoxRow::builder()
                        .selectable(false)
                        .activatable(false)
                        .child(&empty)
                        .build();
                    list.append(&row);
                    visible_entries.borrow_mut().clear();
                    detail.hide();
                    rebuilding.set(false);
                    return;
                }

                let target_id = selected_id.borrow().clone();
                let mut row_to_select: Option<(gtk::ListBoxRow, LogEntry)> = None;

                for entry in &owned {
                    let row = build_log_row(entry);
                    if target_id.as_deref() == Some(entry.id.as_str()) {
                        row_to_select = Some((row.clone(), entry.clone()));
                    }
                    list.append(&row);
                }

                *visible_entries.borrow_mut() = owned;

                if let Some((row, entry)) = row_to_select {
                    list.select_row(Some(&row));
                    detail.show(&entry);
                } else if target_id.is_some() {
                    detail.hide();
                }

                rebuilding.set(false);
            })
        };

        // Background loader: `include_live` controls whether Blocky/OpenSnitch/Vaults are refreshed
        let refresh_fn: Rc<dyn Fn(bool)> = {
            let ctx = ctx.clone();
            let cached = Rc::clone(&cached);
            let render = Rc::clone(&render_list);
            Rc::new(move |include_live: bool| {
                // Render persisted notices + current cache immediately
                render();

                let eng = Arc::clone(&ctx.engine);
                let cached_cl = Rc::clone(&cached);
                let render_cl = Rc::clone(&render);
                ctx.spawn_bg(
                    move || {
                        let edr = eng.edr_status().recent_alerts;
                        let history = aegis_core::history::recent(200).unwrap_or_default();
                        let live = include_live.then(|| eng.collect_activity(100));
                        (edr, history, live)
                    },
                    move |(edr, history, live)| {
                        {
                            let mut d = cached_cl.borrow_mut();
                            d.edr_alerts = edr;
                            d.history = history;
                            if let Some(ev) = live {
                                d.live_events = ev;
                            }
                        }
                        render_cl();
                    },
                );
            })
        };

        // Auto-refresh timer (5s) ONLY when page is visible, window active, not paused,
        // and the active filter includes live daemon streams.
        let sync_timer: Rc<dyn Fn()> = {
            let timer_id = Rc::clone(&timer_id);
            let is_visible = Rc::clone(&is_visible_page);
            let window = ctx.window.clone();
            let fk = Rc::clone(&filter_kind);
            let paused = Rc::clone(&paused);
            let refresh = Rc::clone(&refresh_fn);
            Rc::new(move || {
                let should_run = is_visible.get()
                    && window.is_active()
                    && !paused.get()
                    && fk.get().includes_live_stream();
                if should_run {
                    if timer_id.borrow().is_none() {
                        let is_vis = Rc::clone(&is_visible);
                        let win = window.clone();
                        let fk2 = Rc::clone(&fk);
                        let p2 = Rc::clone(&paused);
                        let rf = Rc::clone(&refresh);
                        let tid = Rc::clone(&timer_id);
                        let id = glib::timeout_add_seconds_local(5, move || {
                            if is_vis.get()
                                && win.is_active()
                                && !p2.get()
                                && fk2.get().includes_live_stream()
                            {
                                rf(true);
                                glib::ControlFlow::Continue
                            } else {
                                tid.borrow_mut().take();
                                glib::ControlFlow::Break
                            }
                        });
                        *timer_id.borrow_mut() = Some(id);
                    }
                } else if let Some(id) = timer_id.borrow_mut().take() {
                    id.remove();
                }
            })
        };

        // Row selection -> open bottom detail panel + auto-mark read
        {
            let ctx = ctx.clone();
            let visible = Rc::clone(&visible_entries);
            let sel_id = Rc::clone(&selected_id);
            let rebuilding = Rc::clone(&rebuilding);
            let detail = Rc::clone(&detail);
            let render = Rc::clone(&render_list);
            list.connect_row_selected(move |_, opt_row| {
                if rebuilding.get() {
                    return;
                }
                let Some(row) = opt_row else {
                    *sel_id.borrow_mut() = None;
                    detail.hide();
                    return;
                };
                let idx = row.index();
                if idx < 0 {
                    return;
                }
                let entry = visible.borrow().get(idx as usize).cloned();
                let Some(mut entry) = entry else {
                    return;
                };
                *sel_id.borrow_mut() = Some(entry.id.clone());

                if entry.unread {
                    mark_entry_read(&entry);
                    entry.unread = false;
                    ctx.refresh_badges();
                    render();
                }
                detail.show(&entry);
            });
        }

        // Detail panel close & post-action callbacks
        {
            let list = list.clone();
            let sel_id = Rc::clone(&selected_id);
            let rebuilding = Rc::clone(&rebuilding);
            detail.set_on_close(move || {
                rebuilding.set(true);
                *sel_id.borrow_mut() = None;
                list.unselect_all();
                rebuilding.set(false);
            });
        }
        {
            let rf = Rc::clone(&refresh_fn);
            let fk = Rc::clone(&filter_kind);
            detail.set_on_mutated(move || rf(fk.get().includes_live_stream()));
        }

        // Wire filter chips
        for (&kind, btn) in &filter_buttons {
            let fk = Rc::clone(&filter_kind);
            let render = Rc::clone(&render_list);
            let refresh = Rc::clone(&refresh_fn);
            let sync = Rc::clone(&sync_timer);
            let cached = Rc::clone(&cached);
            btn.connect_toggled(move |b| {
                if b.is_active() {
                    fk.set(kind);
                    if kind.includes_live_stream() && cached.borrow().live_events.is_empty() {
                        refresh(true);
                    } else {
                        render();
                    }
                    sync();
                }
            });
        }

        // Severity filter
        {
            let sev_f = Rc::clone(&severity_filter);
            let render = Rc::clone(&render_list);
            sev_combo.connect_selected_notify(move |dd| {
                sev_f.set(match dd.selected() {
                    1 => Some(LogSeverity::Critical),
                    2 => Some(LogSeverity::Warn),
                    3 => Some(LogSeverity::Ok),
                    4 => Some(LogSeverity::Info),
                    _ => None,
                });
                render();
            });
        }

        // Search input
        {
            let q = Rc::clone(&search_query);
            let render = Rc::clone(&render_list);
            search.connect_search_changed(move |entry| {
                *q.borrow_mut() = entry.text().to_string();
                render();
            });
        }

        // Technical daemon chatter toggle
        {
            let tech = Rc::clone(&show_technical);
            let render = Rc::clone(&render_list);
            tech_toggle.connect_toggled(move |btn| {
                tech.set(btn.is_active());
                render();
            });
        }

        // Pause / Resume live 5s polling
        {
            let paused = Rc::clone(&paused);
            let sync = Rc::clone(&sync_timer);
            let rf = Rc::clone(&refresh_fn);
            btn_pause.connect_clicked(move |btn| {
                let next = !paused.get();
                paused.set(next);
                btn.set_label(if next { "Reanudar" } else { "Pausar" });
                if !next {
                    rf(true);
                }
                sync();
            });
        }

        // Mark all read
        {
            let ctx = ctx.clone();
            let cached = Rc::clone(&cached);
            let render = Rc::clone(&render_list);
            btn_mark_all.connect_clicked(move |_| {
                if let Some(dir) = core_notices::state_directory() {
                    let times: Vec<i64> = notices::recent().into_iter().map(|n| n.time).collect();
                    let _ = core_notices::mark_read(&dir, &times, true);
                }
                let keys: Vec<String> = cached
                    .borrow()
                    .edr_alerts
                    .iter()
                    .map(read_state::key)
                    .collect();
                if !keys.is_empty() {
                    let _ = read_state::set(&read_state::path(), &keys, true);
                }
                ctx.toast("Todo marcado como leído");
                ctx.refresh_badges();
                render();
            });
        }

        // Clear persistent log with confirmation dialog
        {
            let ctx = ctx.clone();
            let cached = Rc::clone(&cached);
            let sel_id = Rc::clone(&selected_id);
            let detail = Rc::clone(&detail);
            let render = Rc::clone(&render_list);
            btn_clear.connect_clicked(move |_| {
                let cached2 = Rc::clone(&cached);
                let sel2 = Rc::clone(&sel_id);
                let det2 = Rc::clone(&detail);
                let ren2 = Rc::clone(&render);
                confirm_clear_log(&ctx, move || {
                    cached2.borrow_mut().history.clear();
                    *sel2.borrow_mut() = None;
                    det2.hide();
                    ren2();
                });
            });
        }

        // Sync live timer when window gains/loses focus
        {
            let sync = Rc::clone(&sync_timer);
            ctx.window.connect_is_active_notify(move |_| sync());
        }

        Self {
            widget: root,
            filter_buttons,
            filter_kind,
            selected_id,
            refresh_fn,
            sync_timer,
            is_visible_page,
            timer_id,
        }
    }

    pub fn set_visible_page(&self, visible: bool) {
        self.is_visible_page.set(visible);
        if !visible {
            if let Some(id) = self.timer_id.borrow_mut().take() {
                id.remove();
            }
        } else {
            (self.sync_timer)();
        }
    }

    pub fn select_tab(&self, tab: &str) {
        let kind = match tab {
            "events" | "all" => FilterKind::All,
            "history" | "changes" => FilterKind::Changes,
            _ => FilterKind::Relevant,
        };
        if let Some(btn) = self.filter_buttons.get(&kind) {
            btn.set_active(true);
        }
    }

    pub fn focus_notice(&self, time: i64) {
        *self.selected_id.borrow_mut() = Some(format!("notice:{time}"));
        if self.filter_kind.get() == FilterKind::Changes
            && let Some(btn) = self.filter_buttons.get(&FilterKind::Relevant)
        {
            btn.set_active(true);
        }
        if let Some(dir) = core_notices::state_directory() {
            let _ = core_notices::mark_read(&dir, &[time], true);
        }
        (self.refresh_fn)(self.filter_kind.get().includes_live_stream());
    }

    pub fn refresh(&self) {
        (self.refresh_fn)(self.filter_kind.get().includes_live_stream());
    }

    pub fn refresh_alerts_only(&self) {
        (self.refresh_fn)(false);
    }
}
