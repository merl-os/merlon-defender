use crate::notices;
use crate::posture::{SensorAction, count_unread_edr, sensor_issues};
use crate::ui_helpers::{AppCtx, clear_listbox, status_pill};
use adw::prelude::*;
use aegis_core::edr::{self, EdrConfig, EdrStatus};
mod actions;
mod boot;
mod browser;
mod lsm;
pub(crate) mod read_state;
mod self_test;
use aegis_core::services::{self, ServiceAction, ServiceScope};
use gtk4 as gtk;
use libadwaita as adw;
use lsm::LsmControls;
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
        page.set_title("Protección en tiempo real");
        page.set_icon_name(Some("security-high-symbolic"));

        let live_state: Rc<RefCell<Option<EdrStatus>>> = Rc::new(RefCell::new(None));
        let syncing = Rc::new(Cell::new(false));
        let refresh_holder: crate::ui_helpers::RefreshSlot = Rc::new(RefCell::new(None));

        // 1. Sensor health & real-time monitor posture (100% sensor-focused; alerts live in Actividad)
        let posture_group = adw::PreferencesGroup::new();

        let posture_row = adw::ActionRow::builder().use_markup(false).build();
        posture_row.set_title("Estado de sensores");
        posture_row.set_subtitle("Comprobando sensores…");
        let shield = gtk::Image::from_icon_name("security-high-symbolic");
        shield.set_pixel_size(40);
        posture_row.add_prefix(&shield);
        let btn_selftest = gtk::Button::with_label("Probar detección");
        btn_selftest.set_tooltip_text(Some("Ver qué comprueba Aegis antes de iniciar las pruebas"));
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
            "Alertas sin leer",
        );
        let alerts = gtk::Button::builder()
            .child(&activity)
            .tooltip_text("Ver en Actividad y alertas")
            .build();
        let c = ctx.clone();
        alerts.connect_clicked(move |_| c.navigate_to("activity-edr"));
        let (detection_card, enabled) = metric(&["security-high-symbolic"], "Detecciones activas");
        let (exception_card, excluded) = metric(
            &["notifications-disabled-symbolic", "list-remove-symbolic"],
            "Excepciones",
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
        let kernel_group = adw::ExpanderRow::new();
        kernel_group.set_title("Detalles técnicos");
        kernel_group.add_row(
            &adw::ActionRow::builder()
                .title("Sensores del sistema")
                .subtitle(
                    "Registro de actividad · auditd\nVigilancia de procesos · Tetragon (eBPF)",
                )
                .build(),
        );
        let lsm = LsmControls::new(&kernel_group);
        page.add(&posture_group);
        let attention = adw::PreferencesGroup::new();
        attention.set_title("Requiere tu atención");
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
        rules.set_title("Qué vigila Aegis");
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
            "Datos de otras aplicaciones",
            "Una aplicación intenta leer la bóveda de otra.",
            "AEGIS-EDR-001",
        );
        let sw_r2 = detection(
            "Cartera de contraseñas",
            "Un programa sin autorización lee la cartera de Aegis.",
            "AEGIS-EDR-002",
        );
        let sw_r3 = detection(
            "Programas ocultos",
            "Un programa se ejecuta desde la memoria o desde un archivo eliminado.",
            "AEGIS-EDR-003",
        );
        let sw_r4 = detection(
            "Cambios en la terminal",
            "Un comando intenta interceptar tu contraseña de administrador.",
            "AEGIS-EDR-004",
        );
        let sw_r5 = detection(
            "Inicio automático",
            "Un programa añade comandos sospechosos al inicio de sesión.",
            "AEGIS-EDR-005",
        );
        let sw_r6 = detection(
            "Claves y credenciales",
            "Un proceso inesperado lee tus claves de acceso a servidores o servicios en la nube.",
            "AEGIS-EDR-006",
        );
        let sw_r7 = detection(
            "Envío oculto de datos",
            "Las consultas de nombres de dominio muestran patrones inusuales.",
            "AEGIS-EDR-007",
        );

        // 4. Allowlist
        let allow_group = adw::PreferencesGroup::new();
        allow_group.set_title("Excepciones de procesos");
        allow_group.set_description(Some("Silenciar avisos no autoriza a leer credenciales. Configura esos permisos en el escudo del navegador."));
        let btn_add_ignore = gtk::Button::with_label("Añadir proceso");
        btn_add_ignore.set_valign(gtk::Align::Center);
        allow_group.set_header_suffix(Some(&btn_add_ignore));
        let allow_list = gtk::ListBox::new();
        allow_list.add_css_class("boxed-list");
        allow_list.set_selection_mode(gtk::SelectionMode::None);
        allow_group.add(&allow_list);

        // 5. Kernel Sensors (Layer 1 auditd + Layer 2 Tetragon eBPF)
        let advanced = adw::ExpanderRow::builder()
            .title("Configuración avanzada")
            .subtitle("Sensores del sistema y detalles técnicos")
            .expanded(false)
            .build();

        let auditd_row = adw::ExpanderRow::builder().use_markup(false).build();
        auditd_row.set_title("Registro de actividad");
        auditd_row.set_subtitle("Comprobando la configuración…");
        let auditd_badge_box = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        auditd_badge_box.set_valign(gtk::Align::Center);
        let btn_auditd = gtk::Button::with_label("Instalar reglas");
        btn_auditd.add_css_class("suggested-action");
        btn_auditd.set_valign(gtk::Align::Center);
        let btn_auditd_rm = gtk::Button::with_label("Quitar");
        btn_auditd_rm.add_css_class("destructive-action");
        btn_auditd_rm.set_valign(gtk::Align::Center);
        auditd_row.add_suffix(&auditd_badge_box);
        let audit_actions = adw::ActionRow::builder()
            .title("Reglas de auditoría")
            .build();
        audit_actions.add_suffix(&btn_auditd_rm);
        audit_actions.add_suffix(&btn_auditd);
        auditd_row.add_row(&audit_actions);

        let tetra_row = adw::ExpanderRow::builder().use_markup(false).build();
        tetra_row.set_title("Vigilancia de procesos");
        tetra_row.set_subtitle("Comprobando el sensor…");
        let tetra_badge_box = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        tetra_badge_box.set_valign(gtk::Align::Center);
        let btn_tetra_deploy = gtk::Button::with_label("Aplicar configuración");
        btn_tetra_deploy.add_css_class("suggested-action");
        btn_tetra_deploy.set_valign(gtk::Align::Center);
        let btn_tetra_svc = gtk::Button::with_label("Iniciar sensor");
        btn_tetra_svc.set_valign(gtk::Align::Center);
        tetra_row.add_suffix(&tetra_badge_box);
        let service = adw::ActionRow::builder()
            .title("Servicio de vigilancia")
            .build();
        service.add_suffix(&btn_tetra_svc);
        tetra_row.add_row(&service);
        let policy = adw::ActionRow::builder()
            .title("Cambios en la detección")
            .build();
        policy.add_suffix(&btn_tetra_deploy);

        let sw_tetra_sigkill = adw::SwitchRow::builder().use_markup(false).build();
        sw_tetra_sigkill.set_title("Bloquear accesos al llavero, SSH y AWS");
        sw_tetra_sigkill.set_subtitle(
            "Puede cerrar aplicaciones sin guardar los cambios. Pulsa «Aplicar configuración» para confirmar.",
        );

        advanced.add_row(&auditd_row);
        advanced.add_row(&tetra_row);
        tetra_row.add_row(&sw_tetra_sigkill);
        tetra_row.add_row(&policy);
        advanced.add_row(&kernel_group);
        let settings = adw::PreferencesGroup::new();
        settings.add(&advanced);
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

            let lsm = lsm.clone();
            let allow_list = allow_list.clone();
            let sw_r1 = sw_r1.clone();
            let sw_r2 = sw_r2.clone();
            let sw_r3 = sw_r3.clone();
            let sw_r4 = sw_r4.clone();
            let sw_r5 = sw_r5.clone();
            let sw_r6 = sw_r6.clone();
            let sw_r7 = sw_r7.clone();
            let sw_tetra_sigkill = sw_tetra_sigkill.clone();
            let auditd_badge_box = auditd_badge_box.clone();
            let btn_auditd = btn_auditd.clone();
            let btn_auditd_rm = btn_auditd_rm.clone();
            let tetra_badge_box = tetra_badge_box.clone();
            let btn_tetra_svc = btn_tetra_svc.clone();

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
                    "Monitor detenido"
                } else if count == 0 {
                    "Detección desactivada"
                } else if healthy {
                    "Protección activa"
                } else {
                    "Protección con avisos"
                });
                let mode = if st.tetragon_active
                    && st.tetragon_policy_installed
                    && st.tetragon_enforce_sigkill
                {
                    "Bloqueo automático configurado"
                } else {
                    "Modo de aviso"
                };
                browser_status.update(st.browser_shield.as_ref(), st.tetragon_active);
                posture_row.set_subtitle(&format!("Reglas generales · {mode}"));
                attention.set_visible(!healthy);
                clear_listbox(&problems);
                for issue in issues {
                    let row = adw::ActionRow::builder()
                        .use_markup(false)
                        .title(&issue.title)
                        .subtitle(&issue.detail)
                        .build();
                    let button = gtk::Button::new();
                    button.set_valign(gtk::Align::Center);
                    let target = match issue.action {
                        SensorAction::StartMonitor => None,
                        SensorAction::Processes => Some((&tetra_row, "Revisar sensor")),
                        SensorAction::Rules => None,
                        SensorAction::Audit => Some((&auditd_row, "Ver reglas")),
                        SensorAction::Restart => Some((&kernel_group, "Ver opciones")),
                    };
                    if let Some((target, label)) = target {
                        button.set_label(label);
                        let parent = advanced.clone();
                        let target = target.clone();
                        button.connect_clicked(move |_| {
                            parent.set_expanded(true);
                            target.set_expanded(true);
                            let row = target.clone();
                            gtk::glib::idle_add_local_once(move || {
                                row.grab_focus();
                            });
                        });
                    } else if issue.action == SensorAction::Rules {
                        button.set_label("Elegir detecciones");
                        let tab = show_rules.clone();
                        let first = sw_r1.clone();
                        button.connect_clicked(move |_| {
                            tab.set_active(true);
                            first.grab_focus();
                        });
                    } else {
                        button.set_label("Iniciar monitor");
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
                auditd_row.set_subtitle(if !st.auditd_active {
                    "El servicio de auditoría está detenido."
                } else if !st.auditd_rules_verifiable {
                    "Verificar las reglas requiere permisos de administrador"
                } else if st.auditd_rules_installed {
                    "Archivo de reglas de Aegis instalado"
                } else {
                    "Falta el archivo de reglas de Aegis"
                });
                let log_warning =
                    st.tetragon_active && st.tetragon_log != edr::EventLogStatus::Readable;
                tetra_row.set_subtitle(if !st.tetragon_active { if st.tetragon_policy_installed { "Inicia el sensor para recibir eventos." } else { "Aplica la configuración para instalar el sensor." } } else if log_warning && st.tetragon_log == edr::EventLogStatus::Missing {
                    "Servicio activo. Aún no hay un archivo de eventos."
                } else if log_warning {
                    "No se pueden leer los eventos. Pulsa «Aplicar configuración» para recuperar el acceso."
                } else if !st.tetragon_policy_installed {
                    "Falta configurar la detección"
                } else if st.tetragon_enforce_sigkill {
                    "Bloqueo automático configurado"
                } else {
                    "Solo detección y avisos"
                });

                lsm.update(st);

                // Rule switches
                sw_r1.set_active(st.config.rule_cross_vault);
                sw_r2.set_active(st.config.rule_wallet_access);
                sw_r3.set_active(st.config.rule_fileless_exec);
                sw_r4.set_active(st.config.rule_shell_hijack);
                sw_r5.set_active(st.config.rule_persistence);
                sw_r6.set_active(st.config.rule_credentials);
                sw_r7.set_active(st.config.rule_dns_exfil);
                sw_tetra_sigkill.set_active(st.config.tetragon_enforce_sigkill);

                // Allowlist
                clear_listbox(&allow_list);
                if st.config.ignored_processes.is_empty() {
                    let row = adw::ActionRow::builder().use_markup(false).build();
                    row.set_title("Sin procesos ignorados");
                    row.set_subtitle(
                        "Añade un nombre de proceso solo si necesitas silenciar un falso positivo",
                    );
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

                // Kernel sensor badges
                while let Some(ch) = auditd_badge_box.first_child() {
                    auditd_badge_box.remove(&ch);
                }
                auditd_badge_box.append(&if st.auditd_active {
                    status_pill("Activo", "aegis-pill-ok")
                } else {
                    status_pill("Detenido", "aegis-pill-warn")
                });
                if !st.auditd_rules_verifiable {
                    btn_auditd.set_label("Instalar o actualizar");
                    btn_auditd_rm.set_visible(false);
                } else if st.auditd_rules_installed {
                    btn_auditd.set_label("Actualizar reglas");
                    btn_auditd_rm.set_visible(true);
                } else {
                    btn_auditd.set_label("Instalar reglas");
                    btn_auditd_rm.set_visible(false);
                }

                while let Some(ch) = tetra_badge_box.first_child() {
                    tetra_badge_box.remove(&ch);
                }
                if st.tetragon_active {
                    let badge = if log_warning || !st.tetragon_policy_installed {
                        status_pill("Revisar", "aegis-pill-warn")
                    } else {
                        status_pill("Activo", "aegis-pill-ok")
                    };
                    tetra_badge_box.append(&badge);
                    btn_tetra_svc.set_label("Detener sensor");
                    btn_tetra_svc.set_visible(true);
                } else if st.tetragon_policy_installed {
                    tetra_badge_box.append(&status_pill("Detenido", "aegis-pill-warn"));
                    btn_tetra_svc.set_label("Iniciar sensor");
                    btn_tetra_svc.set_visible(true);
                } else {
                    tetra_badge_box.append(&status_pill("Sin instalar", "aegis-pill-muted"));
                    btn_tetra_svc.set_visible(false);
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
        wire_cfg_switch(&sw_tetra_sigkill, |c, v| c.tetragon_enforce_sigkill = v);

        lsm.connect(&ctx, &refresh_fn);
        actions::Buttons {
            test: btn_selftest,
            ignore: btn_add_ignore,
            install: btn_auditd,
            remove: btn_auditd_rm,
            deploy: btn_tetra_deploy,
            service: btn_tetra_svc,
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
