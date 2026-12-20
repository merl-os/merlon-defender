mod attention;

use crate::diagnostics::{
    area_meta, check_detail_es, check_remediation_es, check_title_es, page_label, severity_pill,
    severity_priority,
};
use crate::notices;
use crate::pages::edr::read_state;
use crate::posture::compute_posture;
use crate::ui_helpers::{AppCtx, clear_listbox, status_pill};
use adw::prelude::*;
use aegis_core::edr::EdrStatus;
use aegis_core::model::{ReviewCounts, Severity, SystemSnapshot};
use aegis_core::report;
use attention::{build_sensors_area_row, populate_attention_list, wire_attention_activation};
use gtk4 as gtk;
use libadwaita as adw;
use std::cell::{Cell, RefCell};
use std::collections::HashSet;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;

struct MetricCard {
    number: gtk::Label,
    target: Rc<RefCell<&'static str>>,
}

impl MetricCard {
    fn build(parent: &gtk::Box, title: &str, default_target: &'static str, ctx: &AppCtx) -> Self {
        let btn = gtk::Button::new();
        btn.add_css_class("flat");
        btn.add_css_class("aegis-metric-btn");
        let card = gtk::Box::new(gtk::Orientation::Vertical, 3);
        card.add_css_class("card");
        card.add_css_class("aegis-metric");
        let number = gtk::Label::new(Some("—"));
        number.add_css_class("title-1");
        number.add_css_class("dim-label");
        card.append(&number);
        let label = gtk::Label::new(Some(title));
        label.add_css_class("caption");
        card.append(&label);
        btn.set_child(Some(&card));

        let target = Rc::new(RefCell::new(default_target));
        let t_cl = Rc::clone(&target);
        let c = ctx.clone();
        btn.connect_clicked(move |_| c.navigate_to(*t_cl.borrow()));
        parent.append(&btn);
        Self { number, target }
    }

    fn update(&self, count: usize, style: &str, next_target: &'static str) {
        self.number.set_text(&count.to_string());
        for cls in ["error", "warning", "accent", "success", "dim-label"] {
            self.number.remove_css_class(cls);
        }
        self.number.add_css_class(style);
        *self.target.borrow_mut() = next_target;
    }
}

pub struct OverviewPage {
    pub notices: gtk::ListBox,
    pub widget: adw::PreferencesPage,
    refresh_fn: Rc<dyn Fn()>,
    rerender_fn: Rc<dyn Fn()>,
}

impl OverviewPage {
    pub fn build(ctx: AppCtx) -> Self {
        let page = adw::PreferencesPage::new();
        page.set_title("Resumen");
        page.set_icon_name(Some("view-grid-symbolic"));

        // 1. Unified Global Status & Real-Type Synchronized Metrics
        let state_group = adw::PreferencesGroup::new();
        state_group.set_title("Estado del equipo");

        let state_row = adw::ActionRow::builder().use_markup(false).build();
        state_row.set_title("Cargando auditoría…");
        state_row.set_subtitle("Analizando escudos y sensores del sistema");

        let shield_icon = gtk::Image::from_icon_name("security-medium-symbolic");
        shield_icon.set_pixel_size(36);
        state_row.add_prefix(&shield_icon);

        let badge_box = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        badge_box.set_valign(gtk::Align::Center);
        state_row.add_suffix(&badge_box);

        let export = gtk::MenuButton::builder().label("Exportar").build();
        export.set_tooltip_text(Some("Exportar el informe de seguridad"));
        let menu = gtk::Popover::new();
        let formats = gtk::Box::new(gtk::Orientation::Vertical, 2);
        for (label, json) in [("Informe Markdown", false), ("Datos JSON", true)] {
            let item = gtk::Button::with_label(label);
            item.add_css_class("flat");
            let popover = menu.downgrade();
            let context = ctx.clone();
            item.connect_clicked(move |_| {
                if let Some(menu) = popover.upgrade() {
                    menu.popdown();
                }
                export_report_async(context.clone(), json);
            });
            formats.append(&item);
        }
        menu.set_child(Some(&formats));
        export.set_popover(Some(&menu));
        state_group.set_header_suffix(Some(&export));

        state_group.add(&state_row);

        let metrics = gtk::Box::new(gtk::Orientation::Horizontal, 10);
        metrics.set_homogeneous(true);
        let card_alerts = MetricCard::build(&metrics, "Alertas sin leer", "activity-alerts", &ctx);
        let card_posture = MetricCard::build(&metrics, "Escudos y sensores", "edr", &ctx);
        let card_unverified = MetricCard::build(&metrics, "Sin verificar", "system", &ctx);
        state_group.add(&metrics);
        page.add(&state_group);

        // 2. Flat, unambiguous "Requiere tu atención" list (hidden when everything is clean)
        let attention_group = adw::PreferencesGroup::new();
        attention_group.set_title("Requiere tu atención");
        attention_group.set_description(Some(
            "Fallos de sensores o escudos y alertas sin leer pendientes ahora mismo",
        ));
        attention_group.set_visible(false);
        let attention_list = gtk::ListBox::new();
        attention_list.add_css_class("aegis-flat-summary");
        attention_list.set_selection_mode(gtk::SelectionMode::None);
        wire_attention_activation(&attention_list, &ctx);
        attention_group.add(&attention_list);
        page.add(&attention_group);

        // 3. Recent unified log preview (flat lines linking directly into Activity)
        let notices_list = crate::notices::summary(&ctx, &page);

        // 4. Protection by area (6 shield areas + Sensors & EDR)
        let shields_group = adw::PreferencesGroup::new();
        shields_group.set_title("Protección por área");
        shields_group.set_description(Some(
            "Despliega un área para consultar todas sus comprobaciones y acciones disponibles.",
        ));
        let shields_list = gtk::ListBox::new();
        shields_list.add_css_class("boxed-list");
        shields_list.set_selection_mode(gtk::SelectionMode::None);
        shields_group.add(&shields_list);
        page.add(&shields_group);

        let refresh_holder: crate::ui_helpers::RefreshSlot = Rc::new(RefCell::new(None));
        let latest_snap: Rc<RefCell<Option<SystemSnapshot>>> = Rc::new(RefCell::new(None));
        let latest_edr: Rc<RefCell<Option<EdrStatus>>> = Rc::new(RefCell::new(None));
        let latest_marks: Rc<RefCell<HashSet<String>>> = Rc::new(RefCell::new(HashSet::new()));
        let generation = Rc::new(Cell::new(0u64));

        // Single synchronized render function — guarantees hero, counters, "Requiere tu atención",
        // and "Protección por área" NEVER contradict each other.
        let render_all: Rc<dyn Fn()> = {
            let ctx = ctx.clone();
            let latest_snap = Rc::clone(&latest_snap);
            let latest_edr = Rc::clone(&latest_edr);
            let latest_marks = Rc::clone(&latest_marks);
            let state_row = state_row.clone();
            let shield_icon = shield_icon.clone();
            let badge_box = badge_box.clone();
            let attention_group = attention_group.clone();
            let attention_list = attention_list.clone();
            let shields_list = shields_list.clone();
            let r_holder = Rc::clone(&refresh_holder);

            Rc::new(move || {
                let snap_ref = latest_snap.borrow();
                let edr_ref = latest_edr.borrow();
                if snap_ref.is_none() && edr_ref.is_none() {
                    return;
                }
                let persisted = notices::recent();
                let marks = latest_marks.borrow();
                let posture = compute_posture(snap_ref.as_ref(), edr_ref.as_ref(), &persisted, &marks);

                // Hero status
                state_row.set_title(&posture.hero_title);
                shield_icon.set_icon_name(Some(match posture.overall_severity {
                    Severity::Critical => "security-low-symbolic",
                    Severity::Ok => "security-high-symbolic",
                    _ => "security-medium-symbolic",
                }));
                if let Some(ref snap) = *snap_ref {
                    state_row.set_subtitle(&format!(
                        "{} · {} comprobaciones realizadas",
                        snap.platform.hostname, snap.coverage.evaluated
                    ));
                    state_row.set_tooltip_text(Some(&format!(
                        "Kernel {} · {} · {}",
                        snap.platform.kernel,
                        snap.platform.inbound_firewall.label(),
                        snap.platform.mac_system.label()
                    )));
                    card_unverified.number.set_tooltip_text(Some(&format!(
                        "{} sin datos · {} errores",
                        snap.coverage.unknown, snap.coverage.errors
                    )));
                }

                while let Some(ch) = badge_box.first_child() {
                    badge_box.remove(&ch);
                }
                let (lbl, css) = match posture.overall_severity {
                    Severity::Unknown => ("Sin verificar", "aegis-pill-muted"),
                    other => severity_pill(other),
                };
                badge_box.append(&status_pill(lbl, css));

                // Synchronized 3 real-type metrics
                let alerts_count = posture.unread_alerts.len();
                let alerts_style = if posture.unread_alerts_critical() {
                    "error"
                } else if alerts_count > 0 {
                    "warning"
                } else {
                    "dim-label"
                };
                card_alerts.update(alerts_count, alerts_style, posture.alerts_route);

                let posture_count = posture.posture_issues_count();
                let posture_style = if posture.posture_issues_critical() {
                    "error"
                } else if posture_count > 0 {
                    "warning"
                } else {
                    "dim-label"
                };
                card_posture.update(posture_count, posture_style, posture.first_posture_target);

                let unv_style = if posture.unverified_count > 0 {
                    "accent"
                } else {
                    "dim-label"
                };
                card_unverified.update(posture.unverified_count, unv_style, "system");

                // Flat "Requiere tu atención"
                populate_attention_list(
                    &ctx,
                    &attention_group,
                    &attention_list,
                    &posture,
                    &r_holder,
                );

                // Complete "Protección por área" (6 shields + Sensors & EDR)
                clear_listbox(&shields_list);
                let mut area_rows: Vec<(u8, adw::ExpanderRow)> = Vec::new();

                if let Some(ref edr) = *edr_ref {
                    let (sev, row) = build_sensors_area_row(&ctx, edr, &posture.sensor_issues);
                    area_rows.push((severity_priority(sev), row));
                }

                if let Some(ref snap) = *snap_ref {
                    for shield in &snap.shields {
                        let mut shield = shield.clone();
                        let exp = adw::ExpanderRow::builder().use_markup(false).build();
                        let (name, icon, target) = area_meta(&shield.id, &shield.name);
                        exp.set_title(name);
                        exp.add_prefix(&gtk::Image::from_icon_name(icon));
                        if let Some(target) = target {
                            let link = adw::ActionRow::builder()
                                .title(&format!("Abrir {}", page_label(target)))
                                .activatable(true)
                                .build();
                            link.add_suffix(&gtk::Image::from_icon_name("go-next-symbolic"));
                            let context = ctx.clone();
                            link.connect_activated(move |_| context.navigate_to(target));
                            exp.add_row(&link);
                        }

                        let (s_lbl, s_css) = severity_pill(shield.status);
                        let counts = ReviewCounts::from_reports(std::slice::from_ref(&shield));
                        let mut label = if counts.pending() > 0 {
                            format!("{} por revisar", counts.pending())
                        } else {
                            s_lbl.to_string()
                        };
                        if counts.incomplete > 0 {
                            label = if counts.pending() > 0 {
                                format!("{label} · {} sin verificar", counts.incomplete)
                            } else {
                                format!("{} sin verificar", counts.incomplete)
                            };
                        }
                        exp.add_suffix(&status_pill(&label, s_css));
                        shield
                            .checks
                            .sort_by_key(|check| severity_priority(check.status));
                        for check in shield.checks {
                            let crow = adw::ActionRow::builder().use_markup(false).build();
                            crow.set_title(check_title_es(&check.id, &check.title));
                            let detail = check_detail_es(&check);
                            let subtitle = match check_remediation_es(&check) {
                                Some(rem) => format!("{detail} — Sugerencia: {rem}"),
                                None => detail,
                            };
                            crow.set_subtitle(&subtitle);
                            let (c_lbl, c_css) = severity_pill(check.status);
                            crow.add_suffix(&status_pill(c_lbl, c_css));
                            exp.add_row(&crow);
                        }

                        for action in shield.actions {
                            let btn = gtk::Button::with_label(&action.label);
                            btn.set_tooltip_text(Some(&action.description));
                            let act_id = action.id.clone();
                            let c2 = ctx.clone();
                            let rh = Rc::clone(&r_holder);
                            btn.connect_clicked(move |b| {
                                b.set_sensitive(false);
                                c2.toast(&format!("Ejecutando {}…", act_id));
                                let eng2 = Arc::clone(&c2.engine);
                                let id = act_id.clone();
                                let c3 = c2.clone();
                                let b2 = b.clone();
                                let rh2 = Rc::clone(&rh);
                                c2.spawn_action(
                                    move || eng2.execute_action(&id, true),
                                    move |out| {
                                        b2.set_sensitive(true);
                                        c3.toast(&out.message);
                                        c3.refresh_badges();
                                        if let Some(ref f) = *rh2.borrow() {
                                            f();
                                        }
                                    },
                                );
                            });
                            let row = adw::ActionRow::builder().use_markup(false).build();
                            row.set_title(&action.description);
                            btn.set_valign(gtk::Align::Center);
                            row.add_suffix(&btn);
                            exp.add_row(&row);
                        }

                        area_rows.push((severity_priority(shield.status), exp));
                    }
                }

                area_rows.sort_by_key(|(prio, _)| *prio);
                for (_, row) in area_rows {
                    shields_list.append(&row);
                }
            })
        };

        let notices_for_refresh = notices_list.clone();
        let refresh_fn: Rc<dyn Fn()> = {
            let ctx = ctx.clone();
            let latest_snap = Rc::clone(&latest_snap);
            let latest_edr = Rc::clone(&latest_edr);
            let latest_marks = Rc::clone(&latest_marks);
            let generation = Rc::clone(&generation);
            let render_all = Rc::clone(&render_all);

            Rc::new(move || {
                notices::populate_summary(&notices_for_refresh, notices::SUMMARY_LIMIT);

                let request = generation.get() + 1;
                generation.set(request);
                let gen_cl = Rc::clone(&generation);
                let engine = Arc::clone(&ctx.engine);
                let edr_slot = Rc::clone(&latest_edr);
                let marks_slot = Rc::clone(&latest_marks);
                let render_edr = Rc::clone(&render_all);
                ctx.spawn_bg(
                    move || {
                        let status = engine.edr_status();
                        let marks: HashSet<String> = read_state::load(&read_state::path())
                            .unwrap_or_default()
                            .into_iter()
                            .collect();
                        (status, marks)
                    },
                    move |(status, marks)| {
                        if gen_cl.get() != request {
                            return;
                        }
                        *edr_slot.borrow_mut() = Some(status);
                        *marks_slot.borrow_mut() = marks;
                        render_edr();
                    },
                );

                let snap_slot = Rc::clone(&latest_snap);
                let render_snap = Rc::clone(&render_all);
                ctx.inspect(crate::audit_cache::View::Overview, move |snap| {
                    *snap_slot.borrow_mut() = Some(snap);
                    render_snap();
                });
            })
        };

        *refresh_holder.borrow_mut() = Some(Rc::clone(&refresh_fn));

        Self {
            notices: notices_list,
            widget: page,
            refresh_fn,
            rerender_fn: render_all,
        }
    }

    pub fn refresh(&self) {
        (self.refresh_fn)();
    }

    /// Re-renders posture immediately when notices or read marks change without re-running audit.
    pub fn rerender_notices(&self) {
        (self.rerender_fn)();
    }
}

fn export_report_async(ctx: AppCtx, as_json: bool) {
    let eng = Arc::clone(&ctx.engine);
    let c2 = ctx.clone();
    ctx.spawn_bg(
        move || -> Result<PathBuf, String> {
            let snap = eng.inspect();
            let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
            let dir = {
                let dl = PathBuf::from(&home).join("Descargas");
                let dl_en = PathBuf::from(&home).join("Downloads");
                if dl.is_dir() {
                    dl
                } else if dl_en.is_dir() {
                    dl_en
                } else {
                    PathBuf::from(&home)
                }
            };
            let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S");
            let ext = if as_json { "json" } else { "md" };
            let path = dir.join(format!("aegis-report-{stamp}.{ext}"));
            let content = if as_json {
                serde_json::to_string_pretty(&snap).unwrap_or_default()
            } else {
                let bios = eng.inspect_bios();
                report::to_markdown(&snap, Some(&bios))
            };
            std::fs::write(&path, content).map_err(|e| e.to_string())?;
            Ok(path)
        },
        move |res| match res {
            Ok(p) => c2.toast(&format!("Informe exportado en {}", p.display())),
            Err(e) => c2.toast(&format!("Error al exportar informe: {e}")),
        },
    );
}
