use crate::ui_helpers::{AppCtx, clear_listbox, status_pill};
use aegis_core::model::{ActivitySource, Severity};
use aegis_core::report;
use adw::prelude::*;
use gtk4 as gtk;
use libadwaita as adw;
use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;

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
        score_group.set_title("Estado general de seguridad");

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

        let export_md_btn = gtk::Button::with_label("Exportar Markdown");
        export_md_btn.set_valign(gtk::Align::Center);
        let export_json_btn = gtk::Button::with_label("JSON");
        export_json_btn.set_valign(gtk::Align::Center);
        let hdr_actions = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        hdr_actions.append(&export_md_btn);
        hdr_actions.append(&export_json_btn);
        score_group.set_header_suffix(Some(&hdr_actions));

        score_group.add(&score_row);
        page.add(&score_group);

        // Quick access cards to configuration tools
        let quick_group = adw::PreferencesGroup::new();
        quick_group.set_title("Accesos rápidos de configuración");
        let quick_items = [
            (
                "DNS y Blocky",
                "Protocolo DoH/DoT, proveedor cifrado y nivel de filtrado HaGeZi",
                "network-server-symbolic",
                "dns",
            ),
            (
                "VPN Global y Excepciones",
                "Activar/desactivar WARP, política de arranque y excepciones por app o IP",
                "network-vpn-symbolic",
                "vpn",
            ),
            (
                "OpenSnitch Firewall",
                "Control de salida por aplicación, política por defecto y motor eBPF",
                "security-medium-symbolic",
                "opensnitch",
            ),
            (
                "Bóvedas y Flatpaks",
                "Cartera maestra oo7 y cifrado transparente gocryptfs por aplicación",
                "changes-prevent-symbolic",
                "vaults",
            ),
        ];
        for (title, sub, icon, target) in quick_items {
            let row = adw::ActionRow::builder().use_markup(false).build();
            row.set_title(title);
            row.set_subtitle(sub);
            row.set_activatable(true);
            row.add_prefix(&gtk::Image::from_icon_name(icon));
            row.add_suffix(&gtk::Image::from_icon_name("go-next-symbolic"));
            let c = ctx.clone();
            row.connect_activated(move |_| c.navigate_to(target));
            quick_group.add(&row);
        }
        page.add(&quick_group);

        // 2. Modular Shields group (dynamic ListBox inside PreferencesGroup)
        let shields_group = adw::PreferencesGroup::new();
        shields_group.set_title("Escudos de seguridad");
        shields_group.set_description(Some(
            "Despliega cualquier escudo para ver el detalle de cada comprobación y ejecutar acciones",
        ));
        let shields_list = gtk::ListBox::new();
        shields_list.add_css_class("boxed-list");
        shields_list.set_selection_mode(gtk::SelectionMode::None);
        shields_group.add(&shields_list);
        page.add(&shields_group);

        // Export handlers
        {
            let c = ctx.clone();
            export_md_btn.connect_clicked(move |_| export_report_async(c.clone(), false));
        }
        {
            let c = ctx.clone();
            export_json_btn.connect_clicked(move |_| export_report_async(c.clone(), true));
        }

        let refresh_holder: Rc<RefCell<Option<Rc<dyn Fn()>>>> = Rc::new(RefCell::new(None));
        let refresh_holder_inner = Rc::clone(&refresh_holder);

        let refresh_fn: Rc<dyn Fn()> = Rc::new(move || {
            let c = ctx.clone();
            let score_row = score_row.clone();
            let score_label = score_label.clone();
            let badge_box = badge_box.clone();
            let shields_list = shields_list.clone();
            let r_holder = Rc::clone(&refresh_holder_inner);

            let c_inner = c.clone();
            c.inspect(
                crate::audit_cache::View::Overview,
                move |snap| {
                    score_label.set_text(&aegis_core::model::score_label(snap.overall_score));
                    score_row.set_title(&format!(
                        "{} · {}",
                        snap.platform.hostname, snap.platform.distro_kind.label()
                    ));
                    score_row.set_subtitle(&format!(
                        "{} · Kernel {} · FW: {} · MAC: {} · Cobertura: {}/{} · Sin datos: {} · Errores: {}",
                        snap.platform.os_pretty,
                        snap.platform.kernel,
                        snap.platform.inbound_firewall.label(),
                        snap.platform.mac_system.label(),
                        snap.coverage.evaluated, snap.coverage.applicable(),
                        snap.coverage.unknown, snap.coverage.errors
                    ));

                    while let Some(ch) = badge_box.first_child() {
                        badge_box.remove(&ch);
                    }
                    let (lbl, css) = severity_pill(snap.overall_status);
                    badge_box.append(&status_pill(lbl, css));

                    clear_listbox(&shields_list);
                    for shield in snap.shields {
                        let exp = adw::ExpanderRow::builder().use_markup(false).build();
                        exp.set_title(&shield.name);
                        exp.set_subtitle(&shield.tagline);

                        let (s_lbl, s_css) = severity_pill(shield.status);
                        let pill = status_pill(&format!("{} · {s_lbl}", aegis_core::model::score_label(shield.score)), s_css);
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
                            let act_row = adw::ActionRow::builder().use_markup(false).build();
                            act_row.set_title("Acciones rápidas");
                            let btn_box = gtk::Box::new(gtk::Orientation::Horizontal, 6);
                            btn_box.set_valign(gtk::Align::Center);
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
                                btn_box.append(&btn);
                            }
                            act_row.add_suffix(&btn_box);
                            exp.add_row(&act_row);
                        }

                        shields_list.append(&exp);
                    }
                },
            );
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
