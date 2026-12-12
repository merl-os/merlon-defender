use crate::ui_helpers::{AppCtx, clear_listbox, status_pill};
use adw::prelude::*;
use aegis_core::model::{ActivitySource, Severity};
use aegis_core::report;
use gtk4 as gtk;
use libadwaita as adw;
use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;

fn metric(parent: &gtk::Box, title: &str, style: &str) -> gtk::Label {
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
    parent.append(&card);
    number
}

fn priority(status: Severity) -> u8 {
    match status {
        Severity::Critical => 0,
        Severity::Warn => 1,
        Severity::Error | Severity::Unknown => 2,
        Severity::Ok => 3,
        Severity::NotApplicable => 4,
    }
}

fn area<'a>(id: &str, fallback: &'a str) -> (&'a str, &'static str, Option<&'static str>) {
    match id {
        "network-dns" => ("Red y DNS", "network-server-symbolic", Some("dns")),
        "firewalls" => (
            "Cortafuegos",
            "security-medium-symbolic",
            Some("opensnitch"),
        ),
        "hardware-firmware" => ("Hardware y firmware", "computer-symbolic", Some("firmware")),
        "vaults" => (
            "Bóvedas y datos",
            "changes-prevent-symbolic",
            Some("vaults"),
        ),
        "isolation" => (
            "Aislamiento de aplicaciones",
            "application-x-executable-symbolic",
            None,
        ),
        "system-updates" => (
            "Sistema y actualizaciones",
            "software-update-available-symbolic",
            None,
        ),
        _ => (fallback, "security-high-symbolic", None),
    }
}

pub struct OverviewPage {
    pub widget: adw::PreferencesPage,
    refresh_fn: Rc<dyn Fn()>,
}

impl OverviewPage {
    pub fn build(ctx: AppCtx) -> Self {
        let page = adw::PreferencesPage::new();
        page.set_title("Resumen");
        page.set_icon_name(Some("security-high-symbolic"));

        // 1. Score & Quick Jump group
        let score_group = adw::PreferencesGroup::new();
        score_group.set_title("Estado del equipo");

        let score_row = adw::ActionRow::builder().use_markup(false).build();
        score_row.set_title("Cargando auditoría...");
        score_row.set_subtitle("Analizando escudos del sistema");

        let score_label = gtk::Label::new(Some("--/100"));
        score_label.add_css_class("aegis-score");
        score_label.set_valign(gtk::Align::Center);
        score_row.add_prefix(&score_label);

        let badge_box = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        badge_box.set_valign(gtk::Align::Center);
        score_row.add_suffix(&badge_box);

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
        score_group.set_header_suffix(Some(&export));

        score_group.add(&score_row);
        page.add(&score_group);

        let metrics = gtk::Box::new(gtk::Orientation::Horizontal, 10);
        metrics.set_homogeneous(true);
        let coverage = metric(&metrics, "Cobertura", "accent");
        let warnings = metric(&metrics, "Avisos", "warning");
        let critical = metric(&metrics, "Críticos", "error");
        score_group.add(&metrics);

        let shortcuts = gtk::Box::new(gtk::Orientation::Horizontal, 10);
        shortcuts.set_homogeneous(true);
        shortcuts.set_margin_top(12);
        for (label, target) in [("Revisar amenazas", "edr"), ("Ver plan", "plan")] {
            let button = gtk::Button::with_label(label);
            if target == "edr" {
                button.add_css_class("suggested-action");
            }
            let context = ctx.clone();
            button.connect_clicked(move |_| context.navigate_to(target));
            shortcuts.append(&button);
        }
        score_group.add(&shortcuts);

        // 2. Modular Shields group (dynamic ListBox inside PreferencesGroup)
        let shields_group = adw::PreferencesGroup::new();
        shields_group.set_title("Protección por área");
        shields_group.set_description(Some(
            "Despliega un área para consultar los resultados y las acciones disponibles.",
        ));
        let shields_list = gtk::ListBox::new();
        shields_list.add_css_class("boxed-list");
        shields_list.set_selection_mode(gtk::SelectionMode::None);
        shields_group.add(&shields_list);
        page.add(&shields_group);

        let refresh_holder: crate::ui_helpers::RefreshSlot = Rc::new(RefCell::new(None));
        let refresh_holder_inner = Rc::clone(&refresh_holder);

        let refresh_fn: Rc<dyn Fn()> = Rc::new(move || {
            let c = ctx.clone();
            let coverage = coverage.clone();
            let warnings = warnings.clone();
            let critical = critical.clone();
            let score_row = score_row.clone();
            let score_label = score_label.clone();
            let badge_box = badge_box.clone();
            let shields_list = shields_list.clone();
            let r_holder = Rc::clone(&refresh_holder_inner);

            let c_inner = c.clone();
            c.inspect(crate::audit_cache::View::Overview, move |snap| {
                score_label.set_text(&aegis_core::model::score_label(snap.overall_score));
                score_row.set_title(&format!(
                    "{} · {}",
                    snap.platform.hostname,
                    snap.platform.distro_kind.label()
                ));
                score_row.set_subtitle(&format!(
                    "Kernel {} · {} · {}",
                    snap.platform.kernel,
                    snap.platform.inbound_firewall.label(),
                    snap.platform.mac_system.label()
                ));
                coverage.set_text(&format!(
                    "{}/{}",
                    snap.coverage.evaluated,
                    snap.coverage.applicable()
                ));
                coverage.set_tooltip_text(Some(&format!(
                    "{} sin datos · {} errores · {} no aplicables",
                    snap.coverage.unknown, snap.coverage.errors, snap.coverage.not_applicable
                )));
                let counts = |severity| {
                    snap.shields
                        .iter()
                        .flat_map(|s| &s.checks)
                        .filter(|check| check.status == severity)
                        .count()
                        .to_string()
                };
                warnings.set_text(&counts(Severity::Warn));
                critical.set_text(&counts(Severity::Critical));

                while let Some(ch) = badge_box.first_child() {
                    badge_box.remove(&ch);
                }
                let (lbl, css) = severity_pill(snap.overall_status);
                badge_box.append(&status_pill(lbl, css));

                clear_listbox(&shields_list);
                let mut shields = snap.shields;
                shields.sort_by_key(|s| priority(s.status));
                for shield in shields {
                    let exp = adw::ExpanderRow::builder().use_markup(false).build();
                    let (name, icon, target) = area(&shield.id, &shield.name);
                    exp.set_title(name);
                    exp.add_prefix(&gtk::Image::from_icon_name(icon));
                    if let Some(target) = target {
                        let link = adw::ActionRow::builder()
                            .title("Abrir configuración")
                            .activatable(true)
                            .build();
                        link.add_suffix(&gtk::Image::from_icon_name("go-next-symbolic"));
                        let context = c_inner.clone();
                        link.connect_activated(move |_| context.navigate_to(target));
                        exp.add_row(&link);
                    }

                    let (s_lbl, s_css) = severity_pill(shield.status);
                    let pill = status_pill(
                        &format!("{} · {s_lbl}", aegis_core::model::score_label(shield.score)),
                        s_css,
                    );
                    exp.add_suffix(&pill);

                    for check in shield.checks {
                        let crow = adw::ActionRow::builder().use_markup(false).build();
                        crow.set_title(&check.title);
                        let subtitle = match check.remediation {
                            Some(rem) => format!("{} — Sugerencia: {rem}", check.detail),
                            None => check.detail,
                        };
                        crow.set_subtitle(&subtitle);
                        let (c_lbl, c_css) = severity_pill(check.status);
                        crow.add_suffix(&status_pill(c_lbl, c_css));
                        exp.add_row(&crow);
                    }

                    if !shield.actions.is_empty() {
                        for action in shield.actions {
                            let btn = gtk::Button::with_label(&action.label);
                            btn.set_tooltip_text(Some(&action.description));
                            let act_id = action.id.clone();
                            let c2 = c_inner.clone();
                            let rh = Rc::clone(&r_holder);
                            btn.connect_clicked(move |b| {
                                b.set_sensitive(false);
                                c2.toast(&format!("Ejecutando {}...", act_id));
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
                    }

                    shields_list.append(&exp);
                }
            });
        });

        *refresh_holder.borrow_mut() = Some(Rc::clone(&refresh_fn));

        Self {
            widget: page,
            refresh_fn,
        }
    }

    pub fn refresh(&self) {
        (self.refresh_fn)();
    }
}

pub struct ActivityPage {
    pub widget: adw::PreferencesPage,
    refresh_fn: Rc<dyn Fn()>,
}

impl ActivityPage {
    pub fn build(ctx: AppCtx) -> Self {
        let page = adw::PreferencesPage::new();
        page.set_title("Actividad en vivo");
        page.set_icon_name(Some("view-list-symbolic"));

        let filter_state: Rc<RefCell<Option<ActivitySource>>> = Rc::new(RefCell::new(None));

        let group = adw::PreferencesGroup::new();
        group.set_title("Eventos recientes de seguridad");
        group.set_description(Some(
            "Bloqueos DNS de Blocky, eventos de OpenSnitch y accesos activos en bóvedas cifradas",
        ));

        let filter_box = gtk::Box::new(gtk::Orientation::Horizontal, 4);
        filter_box.add_css_class("linked");
        filter_box.set_valign(gtk::Align::Center);

        let b_all = gtk::ToggleButton::with_label("Todos");
        b_all.set_active(true);
        let b_edr = gtk::ToggleButton::with_label("EDR");
        b_edr.set_group(Some(&b_all));
        let b_blocky = gtk::ToggleButton::with_label("Blocky");
        b_blocky.set_group(Some(&b_all));
        let b_os = gtk::ToggleButton::with_label("OpenSnitch");
        b_os.set_group(Some(&b_all));
        let b_vault = gtk::ToggleButton::with_label("Bóvedas");
        b_vault.set_group(Some(&b_all));

        filter_box.append(&b_all);
        filter_box.append(&b_edr);
        filter_box.append(&b_blocky);
        filter_box.append(&b_os);
        filter_box.append(&b_vault);
        group.set_header_suffix(Some(&filter_box));

        let list = gtk::ListBox::new();
        list.add_css_class("boxed-list");
        list.set_selection_mode(gtk::SelectionMode::None);
        group.add(&list);
        page.add(&group);

        let refresh_history = super::history::attach(&page);
        let fs = Rc::clone(&filter_state);
        let refresh_fn: Rc<dyn Fn()> = Rc::new(move || {
            let eng = Arc::clone(&ctx.engine);
            let list = list.clone();
            let active_filter = *fs.borrow();
            refresh_history(&ctx);
            ctx.spawn_bg(
                move || eng.collect_activity(60),
                move |events| {
                    clear_listbox(&list);
                    let filtered: Vec<_> = events
                        .into_iter()
                        .filter(|ev| match active_filter {
                            None => true,
                            Some(src) => ev.source == src,
                        })
                        .collect();

                    if filtered.is_empty() {
                        let empty = adw::ActionRow::builder().use_markup(false).build();
                        empty.set_title("Sin eventos recientes para este filtro");
                        empty.set_subtitle(
                            "Los eventos de Blocky, OpenSnitch y Bóvedas aparecerán aquí al actualizar",
                        );
                        list.append(&empty);
                        return;
                    }

                    for ev in filtered {
                        let row = adw::ActionRow::builder().use_markup(false).build();
                        row.set_title(&ev.summary);
                        row.set_subtitle(&format!("{} · {}", ev.timestamp, ev.detail));
                        let (_, css) = severity_pill(ev.severity);
                        row.add_suffix(&status_pill(ev.source.label(), css));
                        list.append(&row);
                    }
                },
            );
        });

        let wire_filter = |btn: &gtk::ToggleButton, src: Option<ActivitySource>| {
            let fs2 = Rc::clone(&filter_state);
            let rf = Rc::clone(&refresh_fn);
            btn.connect_toggled(move |b| {
                if b.is_active() {
                    *fs2.borrow_mut() = src;
                    rf();
                }
            });
        };
        wire_filter(&b_all, None);
        wire_filter(&b_edr, Some(ActivitySource::Edr));
        wire_filter(&b_blocky, Some(ActivitySource::Blocky));
        wire_filter(&b_os, Some(ActivitySource::OpenSnitch));
        wire_filter(&b_vault, Some(ActivitySource::Vault));

        Self {
            widget: page,
            refresh_fn,
        }
    }

    pub fn refresh(&self) {
        (self.refresh_fn)();
    }
}

fn severity_pill(sev: Severity) -> (&'static str, &'static str) {
    match sev {
        Severity::Ok => ("OK", "aegis-pill-ok"),
        Severity::Warn => ("AVISO", "aegis-pill-warn"),
        Severity::Critical => ("CRÍTICO", "aegis-pill-err"),
        Severity::Unknown => ("Sin datos", "aegis-pill-muted"),
        Severity::Error => ("Error", "aegis-pill-muted"),
        Severity::NotApplicable => ("N/A", "aegis-pill-muted"),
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
