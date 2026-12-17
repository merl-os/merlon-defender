use crate::diagnostics::{
    area_meta, check_detail_es, check_target_page, check_title_es, page_label,
    quick_action_for_check, severity_pill, severity_priority,
};
use crate::ui_helpers::{AppCtx, clear_listbox, status_pill};
use adw::prelude::*;
use aegis_core::model::{CheckResult, ReviewCounts, Severity};
use aegis_core::report;
use gtk4 as gtk;
use libadwaita as adw;
use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;

fn metric_button(
    parent: &gtk::Box,
    title: &str,
    style: &str,
    target: &'static str,
    ctx: &AppCtx,
) -> gtk::Label {
    let btn = gtk::Button::new();
    btn.add_css_class("flat");
    btn.add_css_class("aegis-metric-btn");
    let card = gtk::Box::new(gtk::Orientation::Vertical, 3);
    card.add_css_class("card");
    card.add_css_class("aegis-metric");
    let number = gtk::Label::new(Some("—"));
    number.add_css_class("title-1");
    number.add_css_class(style);
    card.append(&number);
    let label = gtk::Label::new(Some(title));
    label.add_css_class("caption");
    card.append(&label);
    btn.set_child(Some(&card));
    let c = ctx.clone();
    btn.connect_clicked(move |_| c.navigate_to(target));
    parent.append(&btn);
    number
}

pub struct OverviewPage {
    pub notices: gtk::ListBox,
    pub widget: adw::PreferencesPage,
    refresh_fn: Rc<dyn Fn()>,
}

impl OverviewPage {
    pub fn build(ctx: AppCtx) -> Self {
        let page = adw::PreferencesPage::new();
        page.set_title("Resumen");
        page.set_icon_name(Some("view-grid-symbolic"));

        // 1. Global Status & Clickable Metrics
        let state_group = adw::PreferencesGroup::new();
        state_group.set_title("Estado del equipo");

        let state_row = adw::ActionRow::builder().use_markup(false).build();
        state_row.set_title("Cargando auditoría…");
        state_row.set_subtitle("Analizando escudos del sistema");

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
        let critical = metric_button(&metrics, "Riesgos críticos", "error", "activity", &ctx);
        let warnings = metric_button(&metrics, "Avisos activos", "warning", "activity", &ctx);
        let incomplete = metric_button(&metrics, "Sin verificar", "accent", "system", &ctx);
        state_group.add(&metrics);
        page.add(&state_group);

        // 2. Action-oriented "Requiere tu atención" group (hidden when everything is healthy)
        let attention_group = adw::PreferencesGroup::new();
        attention_group.set_title("Requiere tu atención");
        attention_group.set_description(Some(
            "Elementos con avisos o riesgos detectados ahora mismo, listos para revisar",
        ));
        attention_group.set_visible(false);
        let attention_list = gtk::ListBox::new();
        attention_list.add_css_class("boxed-list");
        attention_list.set_selection_mode(gtk::SelectionMode::None);
        attention_group.add(&attention_list);
        page.add(&attention_group);

        // 3. Recent unified log preview (flat lines linking directly into Activity)
        let notices = crate::notices::summary(&ctx, &page);

        // 4. Protection by area (translated to Spanish)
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
        let refresh_holder_inner = Rc::clone(&refresh_holder);
        let edr_attention_row: Rc<RefCell<Option<adw::ActionRow>>> = Rc::new(RefCell::new(None));
        let generation = Rc::new(std::cell::Cell::new(0u64));

        let notices_for_refresh = notices.clone();
        let refresh_fn: Rc<dyn Fn()> = Rc::new(move || {
            let c = ctx.clone();
            crate::notices::populate_summary(&notices_for_refresh, crate::notices::SUMMARY_LIMIT);

            // Check EDR sensor status + alerts in background
            let generation = generation.clone();
            let request = generation.get() + 1;
            generation.set(request);
            let engine = Arc::clone(&ctx.engine);
            let att_group = attention_group.clone();
            let att_list = attention_list.clone();
            let edr_slot = Rc::clone(&edr_attention_row);
            let c_edr = c.clone();
            ctx.spawn_bg(
                move || engine.edr_status(),
                move |status| {
                    if generation.get() != request {
                        return;
                    }
                    if let Some(old) = edr_slot.borrow_mut().take() {
                        att_list.remove(&old);
                    }
                    let count = status.recent_alerts.len();
                    let mut notes = Vec::new();
                    if !status.watchd_active {
                        notes.push(
                            "El monitor en segundo plano (aegis-watchd) está detenido".to_owned(),
                        );
                    }
                    if status.tetragon_active
                        && status.tetragon_log != aegis_core::edr::EventLogStatus::Readable
                    {
                        notes.push("Sin acceso al registro de eventos de Tetragon".to_owned());
                    }
                    if count > 0 {
                        notes.push(format!(
                            "{count} alerta(s) EDR reciente(s) pendiente(s) de revisión"
                        ));
                    }
                    if !notes.is_empty() {
                        let row = adw::ActionRow::builder()
                            .use_markup(false)
                            .title(if count > 0 {
                                "Alertas del detector de amenazas (EDR)"
                            } else {
                                "Sensores de amenazas"
                            })
                            .subtitle(&notes.join(" · "))
                            .activatable(true)
                            .build();
                        let icon = gtk::Image::from_icon_name(if count > 0 {
                            "dialog-error-symbolic"
                        } else {
                            "dialog-warning-symbolic"
                        });
                        icon.add_css_class(if count > 0 { "error" } else { "warning" });
                        row.add_prefix(&icon);
                        row.add_suffix(&status_pill(
                            if count > 0 { "EDR" } else { "AVISO" },
                            if count > 0 {
                                "aegis-pill-err"
                            } else {
                                "aegis-pill-warn"
                            },
                        ));
                        row.add_suffix(&gtk::Image::from_icon_name("go-next-symbolic"));
                        let target = if count > 0 { "activity" } else { "edr" };
                        let nav = c_edr.clone();
                        row.connect_activated(move |_| nav.navigate_to(target));
                        att_list.prepend(&row);
                        *edr_slot.borrow_mut() = Some(row);
                        att_group.set_visible(true);
                    } else if att_list.first_child().is_none() {
                        att_group.set_visible(false);
                    }
                },
            );

            let incomplete = incomplete.clone();
            let warnings = warnings.clone();
            let critical = critical.clone();
            let state_row = state_row.clone();
            let shield_icon = shield_icon.clone();
            let badge_box = badge_box.clone();
            let shields_list = shields_list.clone();
            let att_group = attention_group.clone();
            let att_list = attention_list.clone();
            let edr_slot = Rc::clone(&edr_attention_row);
            let r_holder = Rc::clone(&refresh_holder_inner);

            let c_inner = c.clone();
            c.inspect(crate::audit_cache::View::Overview, move |snap| {
                let reviews = ReviewCounts::from_reports(&snap.shields);
                let label = if snap.coverage.applicable() == 0 {
                    "Sin comprobaciones aplicables".into()
                } else {
                    reviews.label()
                };
                state_row.set_title(&label);
                shield_icon.set_icon_name(Some(match snap.overall_status {
                    Severity::Critical => "security-low-symbolic",
                    Severity::Ok if reviews.incomplete == 0 => "security-high-symbolic",
                    _ => "security-medium-symbolic",
                }));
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
                incomplete.set_text(&reviews.incomplete.to_string());
                incomplete.set_tooltip_text(Some(&format!(
                    "{} sin datos · {} errores",
                    snap.coverage.unknown, snap.coverage.errors
                )));
                warnings.set_text(&reviews.warnings.to_string());
                critical.set_text(&reviews.critical.to_string());

                while let Some(ch) = badge_box.first_child() {
                    badge_box.remove(&ch);
                }
                let (lbl, css) = severity_pill(snap.overall_status);
                badge_box.append(&status_pill(lbl, css));

                // Rebuild "Requiere tu atención" shield rows (preserving any EDR row at top)
                let saved_edr = edr_slot.borrow().clone();
                clear_listbox(&att_list);
                if let Some(ref erow) = saved_edr {
                    att_list.append(erow);
                }

                let mut pending_checks: Vec<(&'static str, CheckResult)> = snap
                    .shields
                    .iter()
                    .filter(|s| s.applicable)
                    .flat_map(|s| {
                        s.checks
                            .iter()
                            .filter(|chk| matches!(chk.status, Severity::Critical | Severity::Warn))
                            .map(move |chk| (check_target_page(&s.id, &chk.id), chk.clone()))
                    })
                    .collect();
                pending_checks.sort_by_key(|(_, chk)| severity_priority(chk.status));

                for (target, chk) in &pending_checks {
                    let row = adw::ActionRow::builder().use_markup(false).build();
                    row.set_title(check_title_es(&chk.id, &chk.title));
                    let detail = check_detail_es(chk);
                    row.set_subtitle(&format!("{} · {detail}", page_label(target)));
                    let icon = gtk::Image::from_icon_name(if chk.status == Severity::Critical {
                        "dialog-error-symbolic"
                    } else {
                        "dialog-warning-symbolic"
                    });
                    icon.add_css_class(if chk.status == Severity::Critical {
                        "error"
                    } else {
                        "warning"
                    });
                    row.add_prefix(&icon);

                    if let Some((btn_lbl, act_id)) = quick_action_for_check(&chk.id) {
                        let btn = gtk::Button::with_label(btn_lbl);
                        btn.set_valign(gtk::Align::Center);
                        btn.add_css_class("suggested-action");
                        let c2 = c_inner.clone();
                        let rh = Rc::clone(&r_holder);
                        btn.connect_clicked(move |b| {
                            b.set_sensitive(false);
                            let eng = Arc::clone(&c2.engine);
                            let c3 = c2.clone();
                            let b2 = b.clone();
                            let rh2 = Rc::clone(&rh);
                            c2.spawn_action(
                                move || eng.execute_action(act_id, true),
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
                        row.add_suffix(&btn);
                    }

                    let (c_lbl, c_css) = severity_pill(chk.status);
                    row.add_suffix(&status_pill(c_lbl, c_css));
                    row.set_activatable(true);
                    row.add_suffix(&gtk::Image::from_icon_name("go-next-symbolic"));
                    let nav = c_inner.clone();
                    let dest = *target;
                    row.connect_activated(move |_| nav.navigate_to(dest));
                    att_list.append(&row);
                }
                att_group.set_visible(att_list.first_child().is_some());

                // Rebuild Protection by Area list
                clear_listbox(&shields_list);
                let mut shields = snap.shields;
                shields.sort_by_key(|s| severity_priority(s.status));
                for mut shield in shields {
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
                        let context = c_inner.clone();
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
                        let subtitle = match check.remediation {
                            Some(ref rem) if !rem.is_empty() => {
                                format!("{detail} — Sugerencia: {rem}")
                            }
                            _ => detail,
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
                        let c2 = c_inner.clone();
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

                    shields_list.append(&exp);
                }
            });
        });

        *refresh_holder.borrow_mut() = Some(Rc::clone(&refresh_fn));

        Self {
            notices,
            widget: page,
            refresh_fn,
        }
    }

    pub fn refresh(&self) {
        (self.refresh_fn)();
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
