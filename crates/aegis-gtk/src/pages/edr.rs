use crate::ui_helpers::{AppCtx, clear_listbox, prompt_single_input, status_pill};
use adw::prelude::*;
use aegis_core::edr::{self, EdrConfig, EdrStatus};
mod lsm;
pub(crate) mod read_state;
use aegis_core::services::{self, ServiceAction, ServiceScope};
use gtk4 as gtk;
use libadwaita as adw;
use lsm::LsmControls;
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::Arc;

pub struct EdrPage {
    pub widget: adw::PreferencesPage,
    refresh_fn: Rc<dyn Fn()>,
}

impl EdrPage {
    pub fn build(ctx: AppCtx) -> Self {
        let page = adw::PreferencesPage::new();
        page.set_title("Sensores y EDR");
        page.set_icon_name(Some("security-high-symbolic"));

        // Contextual EDR Alerts Banner (shown only when alerts exist; triage lives in Actividad y alertas)
        let alert_banner_group = adw::PreferencesGroup::new();
        alert_banner_group.set_title("Alertas activas");
        alert_banner_group.set_visible(false);
        let alert_banner_row = adw::ActionRow::builder()
            .use_markup(false)
            .title("Alertas del detector de amenazas")
            .activatable(true)
            .build();
        let alert_banner_icon = gtk::Image::from_icon_name("dialog-error-symbolic");
        alert_banner_icon.add_css_class("error");
        alert_banner_row.add_prefix(&alert_banner_icon);
        let btn_open_alerts = gtk::Button::with_label("Revisar en Actividad");
        btn_open_alerts.add_css_class("suggested-action");
        btn_open_alerts.set_valign(gtk::Align::Center);
        {
            let c = ctx.clone();
            btn_open_alerts.connect_clicked(move |_| c.navigate_to("activity"));
        }
        {
            let c = ctx.clone();
            alert_banner_row.connect_activated(move |_| c.navigate_to("activity"));
        }
        alert_banner_row.add_suffix(&btn_open_alerts);
        alert_banner_group.add(&alert_banner_row);
        page.add(&alert_banner_group);

        let live_state: Rc<RefCell<Option<EdrStatus>>> = Rc::new(RefCell::new(None));
        let syncing = Rc::new(Cell::new(false));
        let refresh_holder: crate::ui_helpers::RefreshSlot = Rc::new(RefCell::new(None));

        // 1. Posture & Kernel LSMs
        let posture_group = adw::PreferencesGroup::new();
        posture_group.set_title("Protección en tiempo real");

        let posture_row = adw::ActionRow::builder().use_markup(false).build();
        posture_row.set_title("Estado EDR");
        posture_row.set_subtitle("Comprobando sensores...");
        let posture_badges = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        posture_badges.set_valign(gtk::Align::Center);
        let btn_selftest = gtk::Button::with_label("Autoprueba");
        btn_selftest.set_tooltip_text(Some("Ejecutar las siete pruebas de detección"));
        btn_selftest.set_valign(gtk::Align::Center);
        posture_row.add_suffix(&posture_badges);
        posture_row.add_suffix(&btn_selftest);

        posture_group.add(&posture_row);
        let kernel_group = adw::PreferencesGroup::new();
        kernel_group.set_title("Seguridad del kernel");
        let lsm = LsmControls::new(&kernel_group);
        page.add(&posture_group);

        // 2. Configurable Detection Rules (7 toggles — instant, no root)
        let rules_group = adw::PreferencesGroup::new();
        rules_group.set_title("Configuración de detección");
        let rules = adw::ExpanderRow::builder()
            .title("Reglas de detección")
            .subtitle("Elige qué actividad vigila el monitor de Aegis")
            .build();

        let sw_r1 = adw::SwitchRow::builder().use_markup(false).build();
        sw_r1.set_title("AEGIS-EDR-001 · Acceso cruzado a bóvedas");
        sw_r1
            .set_subtitle("Detecta si un proceso abre archivos de otra aplicación en ~/.var/app/.");

        let sw_r2 = adw::SwitchRow::builder().use_markup(false).build();
        sw_r2.set_title("AEGIS-EDR-002 · Protección de cartera maestra oo7");
        sw_r2
            .set_subtitle("Detecta procesos no autorizados leyendo ~/.local/share/aegis/keyrings/");

        let sw_r3 = adw::SwitchRow::builder().use_markup(false).build();
        sw_r3.set_title("AEGIS-EDR-003 · Ejecución fileless / /dev/shm / dropper borrado");
        sw_r3
            .set_subtitle("Detecta binarios ejecutándose desde memfd:, /dev/shm/ o /tmp (deleted)");

        let sw_r4 = adw::SwitchRow::builder().use_markup(false).build();
        sw_r4.set_title("AEGIS-EDR-004 · Secuestro de shell y sudo hijack");
        sw_r4.set_subtitle("Detecta alias sudo=, LD_PRELOAD, curl|sh o /dev/tcp en ~/.bashrc, ~/.zshrc y ~/.profile");

        let sw_r5 = adw::SwitchRow::builder().use_markup(false).build();
        sw_r5.set_title("AEGIS-EDR-005 · Persistencia en autostart y systemd/user");
        sw_r5.set_subtitle("Detecta comandos sospechosos en ~/.config/autostart y ~/.config/systemd/user (más FIM)");

        let sw_r6 = adw::SwitchRow::builder().use_markup(false).build();
        sw_r6.set_title("AEGIS-EDR-006 · Robo de credenciales de desarrollo y nube");
        sw_r6.set_subtitle("Detecta procesos no autorizados (build.rs, python3, node, php) abriendo ~/.ssh, ~/.aws, ~/.kube, ~/.cargo, ~/.pypirc, ~/.npmrc");

        let sw_r7 = adw::SwitchRow::builder().use_markup(false).build();
        sw_r7.set_title("AEGIS-EDR-007 · Exfiltración / tunneling por DNS (Blocky)");
        sw_r7.set_subtitle(
            "Analiza subdominios largos de alta entropía en los registros recientes de Blocky",
        );

        for sw in [&sw_r1, &sw_r2, &sw_r3, &sw_r4, &sw_r5, &sw_r6, &sw_r7] {
            rules.add_row(sw);
        }

        // 4. Allowlist
        let allow_group = adw::PreferencesGroup::new();
        allow_group.set_title("Excepciones de procesos");
        let btn_add_ignore = gtk::Button::with_label("Añadir proceso");
        btn_add_ignore.set_valign(gtk::Align::Center);
        allow_group.set_header_suffix(Some(&btn_add_ignore));
        let allow_list = gtk::ListBox::new();
        allow_list.add_css_class("boxed-list");
        allow_list.set_selection_mode(gtk::SelectionMode::None);
        allow_group.add(&allow_list);

        // 5. Kernel Sensors (Layer 1 auditd + Layer 2 Tetragon eBPF)
        let sensors_group = adw::PreferencesGroup::new();
        sensors_group.set_title("Sensores del sistema");

        let auditd_row = adw::ExpanderRow::builder().use_markup(false).build();
        auditd_row.set_title("Capa 1 · Auditoría (auditd)");
        auditd_row.set_subtitle("El archivo puede requerir permisos de administrador. Comprueba las reglas activas con auditctl.");
        let auditd_badge_box = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        auditd_badge_box.set_valign(gtk::Align::Center);
        let btn_auditd = gtk::Button::with_label("Instalar reglas (Polkit)");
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
        tetra_row.set_title("Capa 2 · Tetragon (eBPF)");
        tetra_row.set_subtitle("Comprobando el sensor…");
        let tetra_badge_box = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        tetra_badge_box.set_valign(gtk::Align::Center);
        let btn_tetra_deploy = gtk::Button::with_label("Desplegar política");
        btn_tetra_deploy.add_css_class("suggested-action");
        btn_tetra_deploy.set_valign(gtk::Align::Center);
        let btn_tetra_svc = gtk::Button::with_label("Iniciar sensor");
        btn_tetra_svc.set_valign(gtk::Align::Center);
        tetra_row.add_suffix(&tetra_badge_box);
        let service = adw::ActionRow::builder()
            .title("Servicio de Tetragon")
            .build();
        service.add_suffix(&btn_tetra_svc);
        tetra_row.add_row(&service);
        let policy = adw::ActionRow::builder()
            .title("Política de detección")
            .build();
        policy.add_suffix(&btn_tetra_deploy);

        let sw_tetra_sigkill = adw::SwitchRow::builder().use_markup(false).build();
        sw_tetra_sigkill.set_title("Bloquear procesos automáticamente");
        sw_tetra_sigkill.set_subtitle(
            "Si lo activas, el kernel puede finalizar procesos con SIGKILL. Despliega la política para aplicar el cambio.",
        );

        sensors_group.add(&auditd_row);
        sensors_group.add(&tetra_row);
        tetra_row.add_row(&sw_tetra_sigkill);
        tetra_row.add_row(&policy);
        page.add(&sensors_group);
        rules_group.add(&rules);
        page.add(&rules_group);
        page.add(&allow_group);
        page.add(&kernel_group);

        let render_state = {
            let ctx = ctx.clone();
            let syncing = Rc::clone(&syncing);
            let rh = Rc::clone(&refresh_holder);
            let posture_row = posture_row.clone();
            let posture_badges = posture_badges.clone();
            let lsm = lsm.clone();
            let alert_banner_group = alert_banner_group.clone();
            let alert_banner_row = alert_banner_row.clone();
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

            Rc::new(move |st: &EdrStatus| {
                syncing.set(true);

                while let Some(ch) = posture_badges.first_child() {
                    posture_badges.remove(&ch);
                }
                if st.recent_alerts.is_empty() {
                    posture_badges.append(&status_pill("Sin alertas", "aegis-pill-ok"));
                } else {
                    posture_badges.append(&status_pill(
                        &format!("Alertas · {}", st.recent_alerts.len()),
                        "aegis-pill-err",
                    ));
                }
                posture_row.set_title(if st.watchd_active {
                    "Monitor activo"
                } else {
                    "Monitor detenido"
                });
                posture_row.set_subtitle(&format!(
                    "{} de 7 reglas activas · Excepciones: {}",
                    st.config.enabled_rule_count(),
                    st.config.ignored_processes.len()
                ));
                auditd_row.set_subtitle(if !st.auditd_rules_verifiable {
                    "Verificar las reglas requiere permisos de administrador"
                } else if st.auditd_rules_installed {
                    "Archivo de reglas de Aegis instalado"
                } else {
                    "Falta el archivo de reglas de Aegis"
                });
                let log_warning =
                    st.tetragon_active && st.tetragon_log != edr::EventLogStatus::Readable;
                tetra_row.set_subtitle(if log_warning && st.tetragon_log==edr::EventLogStatus::Missing {
                    "Servicio activo. Aún no hay un archivo de eventos."
                } else if log_warning {
                    "Servicio activo. Aegis no puede leer los eventos. Revisa los permisos del registro."
                } else if !st.tetragon_policy_installed {
                    "Falta la política de Aegis"
                } else if st.tetragon_enforce_sigkill {
                    "Política configurada para bloquear procesos"
                } else {
                    "Política configurada para detectar y avisar"
                });

                lsm.update(st);
                if st.recent_alerts.is_empty() {
                    alert_banner_group.set_visible(false);
                } else {
                    alert_banner_group.set_visible(true);
                    alert_banner_row.set_title(&format!(
                        "{} alerta(s) EDR reciente(s)",
                        st.recent_alerts.len()
                    ));
                    alert_banner_row.set_subtitle(
                        "Abre Actividad y alertas para inspeccionar detalles, finalizar procesos o añadir excepciones",
                    );
                }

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
                    btn_auditd.set_label("Instalar reglas (Polkit)");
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
                loader.load(
                    &ctx,
                    move || eng.edr_status(),
                    move |st| {
                        rs2(&st);
                        *ls2.borrow_mut() = Some(st);
                    },
                );
            })
        };
        *refresh_holder.borrow_mut() = Some(Rc::clone(&refresh_fn));

        // Helper to save config on any switch toggle
        let wire_cfg_switch = |sw: &adw::SwitchRow, updater: fn(&mut EdrConfig, bool)| {
            let ctx = ctx.clone();
            let ls = Rc::clone(&live_state);
            let syncing = Rc::clone(&syncing);
            let rf = Rc::clone(&refresh_fn);
            sw.connect_active_notify(move |s| {
                if syncing.get() {
                    return;
                }
                let Some(mut cfg) = ls.borrow().as_ref().map(|st| st.config.clone()) else {
                    return;
                };
                updater(&mut cfg, s.is_active());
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

        // Self-test button
        {
            let ctx = ctx.clone();
            let rf = Rc::clone(&refresh_fn);
            btn_selftest.connect_clicked(move |btn| {
                btn.set_sensitive(false);
                let c2 = ctx.clone();
                let rf2 = Rc::clone(&rf);
                let b2 = btn.clone();
                ctx.toast("Ejecutando autoprueba Purple Team (7 tests)...");
                ctx.spawn_action(edr::run_edr_purple_self_test, move |out| {
                    b2.set_sensitive(true);
                    c2.toast(&out.message);
                    rf2();
                });
            });
        }

        // Add ignored process dialog
        {
            let ctx = ctx.clone();
            let rf = Rc::clone(&refresh_fn);
            btn_add_ignore.connect_clicked(move |_| {
                let c2 = ctx.clone();
                let rf2 = Rc::clone(&rf);
                prompt_single_input(
                    &ctx.window,
                    "Añadir proceso a la lista blanca EDR",
                    "Introduce el nombre de proceso (`comm`) que deseas ignorar en las heurísticas EDR.",
                    "Ej. backup-tool",
                    "Añadir",
                    false,
                    move |name| {
                        let c3 = c2.clone();
                        let rf3 = Rc::clone(&rf2);
                        c2.spawn_action(
                            move || edr::add_ignored_process(&name),
                            move |out| {
                                c3.toast(&out.message);
                                rf3();
                            },
                        );
                    },
                );
            });
        }

        lsm.connect(&ctx, &refresh_fn);
        // Install / Remove auditd
        {
            let ctx = ctx.clone();
            let rf = Rc::clone(&refresh_fn);
            btn_auditd.connect_clicked(move |btn| {
                btn.set_sensitive(false);
                let c2 = ctx.clone();
                let rf2 = Rc::clone(&rf);
                let b2 = btn.clone();
                ctx.toast("Instalando reglas auditd vía Polkit...");
                ctx.spawn_action(
                    move || edr::install_auditd_rules(true),
                    move |out| {
                        b2.set_sensitive(true);
                        c2.toast(&out.message);
                        rf2();
                    },
                );
            });
        }
        {
            let ctx = ctx.clone();
            let rf = Rc::clone(&refresh_fn);
            btn_auditd_rm.connect_clicked(move |btn| {
                btn.set_sensitive(false);
                let c2 = ctx.clone();
                let rf2 = Rc::clone(&rf);
                let b2 = btn.clone();
                ctx.toast("Eliminando reglas auditd vía Polkit...");
                ctx.spawn_action(
                    move || edr::uninstall_auditd_rules(true),
                    move |out| {
                        b2.set_sensitive(true);
                        c2.toast(&out.message);
                        rf2();
                    },
                );
            });
        }

        // Deploy / Start-Stop Tetragon
        {
            let ctx = ctx.clone();
            let ls = Rc::clone(&live_state);
            let rf = Rc::clone(&refresh_fn);
            btn_tetra_deploy.connect_clicked(move |btn| {
                btn.set_sensitive(false);
                let state = ls.borrow();
                let Some(state) = state.as_ref() else { return };
                let enforce = state.config.tetragon_enforce_sigkill;
                let c2 = ctx.clone();
                let rf2 = Rc::clone(&rf);
                let b2 = btn.clone();
                ctx.toast("Desplegando política y Quadlet de Tetragon vía Polkit...");
                ctx.spawn_action(
                    move || edr::stage_tetragon_policy(enforce, true),
                    move |out| {
                        b2.set_sensitive(true);
                        c2.toast(&out.message);
                        rf2();
                    },
                );
            });
        }
        {
            let ctx = ctx.clone();
            let ls = Rc::clone(&live_state);
            let rf = Rc::clone(&refresh_fn);
            btn_tetra_svc.connect_clicked(move |btn| {
                btn.set_sensitive(false);
                let state = ls.borrow();
                let Some(state) = state.as_ref() else { return };
                let verb = if state.tetragon_active {
                    ServiceAction::Stop
                } else {
                    ServiceAction::Start
                };
                let c2 = ctx.clone();
                let rf2 = Rc::clone(&rf);
                let b2 = btn.clone();
                ctx.toast(&format!("{} aegis-tetragon.service...", verb.label()));
                ctx.spawn_action(
                    move || {
                        services::control_service(
                            "aegis-tetragon.service",
                            ServiceScope::System,
                            verb,
                            true,
                        )
                    },
                    move |out| {
                        b2.set_sensitive(true);
                        c2.toast(&out.message);
                        rf2();
                    },
                );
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
