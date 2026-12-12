use crate::ui_helpers::{AppCtx, clear_listbox, prompt_single_input, status_pill};
use adw::prelude::*;
use aegis_core::edr::{self, EdrConfig, EdrStatus};
use aegis_core::kernel_lsm::{self, LsmBootState};
use aegis_core::services::{self, ServiceAction, ServiceScope};
use gtk4 as gtk;
use libadwaita as adw;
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
        page.set_title("EDR y Amenazas");
        page.set_icon_name(Some("security-low-symbolic"));

        let live_state: Rc<RefCell<Option<EdrStatus>>> = Rc::new(RefCell::new(None));
        let syncing = Rc::new(Cell::new(false));
        let refresh_holder: crate::ui_helpers::RefreshSlot = Rc::new(RefCell::new(None));

        // 1. Posture & Kernel LSMs
        let posture_group = adw::PreferencesGroup::new();
        posture_group.set_title("Monitor EDR por capas y protección del kernel");

        let posture_row = adw::ActionRow::builder().use_markup(false).build();
        posture_row.set_title("Estado EDR");
        posture_row.set_subtitle("Comprobando sensores...");
        let posture_badges = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        posture_badges.set_valign(gtk::Align::Center);
        let btn_selftest = gtk::Button::with_label("Ejecutar autoprueba (7 tests)");
        btn_selftest.add_css_class("suggested-action");
        btn_selftest.set_valign(gtk::Align::Center);
        posture_row.add_suffix(&posture_badges);
        posture_row.add_suffix(&btn_selftest);

        let lsm_row = adw::ActionRow::builder().use_markup(false).build();
        lsm_row.set_title("Módulos de seguridad del kernel (LSM)");
        lsm_row.set_subtitle("SELinux, Yama, BPF LSM y Landlock");
        let lsm_badges = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        lsm_badges.set_valign(gtk::Align::Center);
        lsm_row.add_suffix(&lsm_badges);

        // BPF LSM + Landlock are chosen at boot via `lsm=`: show running vs next-boot state.
        let lsm_boot_row = adw::ActionRow::builder().use_markup(false).build();
        lsm_boot_row.set_title("BPF LSM y Landlock");
        lsm_boot_row.set_subtitle("Comprobando configuración de arranque...");
        let lsm_boot_badges = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        lsm_boot_badges.set_valign(gtk::Align::Center);
        let btn_lsm_enable = gtk::Button::with_label("Activar (requiere reiniciar)");
        btn_lsm_enable.add_css_class("suggested-action");
        btn_lsm_enable.set_valign(gtk::Align::Center);
        btn_lsm_enable.set_visible(false);
        let btn_reboot = gtk::Button::with_label("Reiniciar ahora");
        btn_reboot.add_css_class("destructive-action");
        btn_reboot.set_valign(gtk::Align::Center);
        btn_reboot.set_visible(false);
        lsm_boot_row.add_suffix(&lsm_boot_badges);
        lsm_boot_row.add_suffix(&btn_lsm_enable);
        lsm_boot_row.add_suffix(&btn_reboot);

        posture_group.add(&posture_row);
        posture_group.add(&lsm_row);
        posture_group.add(&lsm_boot_row);
        page.add(&posture_group);

        // 2. Active Threat Alerts
        let alerts_group = adw::PreferencesGroup::new();
        alerts_group.set_title("Alertas activas en tiempo real");
        let alerts_list = gtk::ListBox::new();
        alerts_list.add_css_class("boxed-list");
        alerts_list.set_selection_mode(gtk::SelectionMode::None);
        alerts_group.add(&alerts_list);
        page.add(&alerts_group);

        // 3. Configurable Detection Rules (7 toggles — instant, no root)
        let rules_group = adw::PreferencesGroup::new();
        rules_group.set_title("Reglas de detección activas (Capa 0 — sin root)");
        rules_group.set_description(Some(
            "Guardadas en ~/.config/aegis/edr.toml; aegis-watchd las aplica en tiempo real",
        ));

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
            rules_group.add(sw);
        }
        page.add(&rules_group);

        // 4. Allowlist
        let allow_group = adw::PreferencesGroup::new();
        allow_group.set_title("Procesos permitidos (supresión de falsos positivos)");
        let btn_add_ignore = gtk::Button::with_label("+ Añadir proceso");
        btn_add_ignore.set_valign(gtk::Align::Center);
        allow_group.set_header_suffix(Some(&btn_add_ignore));
        let allow_list = gtk::ListBox::new();
        allow_list.add_css_class("boxed-list");
        allow_list.set_selection_mode(gtk::SelectionMode::None);
        allow_group.add(&allow_list);
        page.add(&allow_group);

        // 5. Kernel Sensors (Layer 1 auditd + Layer 2 Tetragon eBPF)
        let sensors_group = adw::PreferencesGroup::new();
        sensors_group.set_title("Sensores de kernel (Capa 1 auditd y Capa 2 Tetragon eBPF)");

        let auditd_row = adw::ActionRow::builder().use_markup(false).build();
        auditd_row.set_title("Capa 1 · Reglas de kernel auditd");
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
        auditd_row.add_suffix(&btn_auditd_rm);
        auditd_row.add_suffix(&btn_auditd);

        let tetra_row = adw::ActionRow::builder().use_markup(false).build();
        tetra_row.set_title("Capa 2 · Cilium Tetragon eBPF (Quadlet Podman)");
        tetra_row
            .set_subtitle("Sensor eBPF en kernel para wallet oo7, ~/.ssh, ~/.aws y sys_ptrace");
        let tetra_badge_box = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        tetra_badge_box.set_valign(gtk::Align::Center);
        let btn_tetra_deploy = gtk::Button::with_label("Desplegar política");
        btn_tetra_deploy.add_css_class("suggested-action");
        btn_tetra_deploy.set_valign(gtk::Align::Center);
        let btn_tetra_svc = gtk::Button::with_label("Iniciar sensor");
        btn_tetra_svc.set_valign(gtk::Align::Center);
        tetra_row.add_suffix(&tetra_badge_box);
        tetra_row.add_suffix(&btn_tetra_svc);
        tetra_row.add_suffix(&btn_tetra_deploy);

        let sw_tetra_sigkill = adw::SwitchRow::builder().use_markup(false).build();
        sw_tetra_sigkill.set_title("Modo bloqueo activo SIGKILL en Tetragon");
        sw_tetra_sigkill.set_subtitle(
            "Desactivado = Solo detección (recomendado al inicio). Activado = el kernel mata el proceso con SIGKILL",
        );

        sensors_group.add(&auditd_row);
        sensors_group.add(&tetra_row);
        sensors_group.add(&sw_tetra_sigkill);
        page.add(&sensors_group);

        let render_state = {
            let ctx = ctx.clone();
            let syncing = Rc::clone(&syncing);
            let rh = Rc::clone(&refresh_holder);
            let posture_row = posture_row.clone();
            let posture_badges = posture_badges.clone();
            let lsm_badges = lsm_badges.clone();
            let lsm_boot_row = lsm_boot_row.clone();
            let lsm_boot_badges = lsm_boot_badges.clone();
            let btn_lsm_enable = btn_lsm_enable.clone();
            let btn_reboot = btn_reboot.clone();
            let alerts_list = alerts_list.clone();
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
                    posture_badges.append(&status_pill("0 AMENAZAS", "aegis-pill-ok"));
                } else {
                    posture_badges.append(&status_pill(
                        &format!("{} ALERTA(S)", st.recent_alerts.len()),
                        "aegis-pill-err",
                    ));
                }
                posture_row.set_title(if st.watchd_active {
                    "Monitor EDR activo en segundo plano (aegis-watchd)"
                } else {
                    "aegis-watchd detenido"
                });
                posture_row.set_subtitle(&format!(
                    "{}/7 reglas activas · {} procesos permitidos · auditd={} · Tetragon={}",
                    st.config.enabled_rule_count(),
                    st.config.ignored_processes.len(),
                    if st.auditd_active {
                        "activo"
                    } else {
                        "inactivo"
                    },
                    if st.tetragon_active {
                        "activo"
                    } else {
                        "inactivo"
                    }
                ));

                while let Some(ch) = lsm_badges.first_child() {
                    lsm_badges.remove(&ch);
                }
                lsm_badges.append(&status_pill(
                    if st.selinux_enforcing {
                        "SELinux Enforcing"
                    } else {
                        "SELinux Off"
                    },
                    if st.selinux_enforcing {
                        "aegis-pill-ok"
                    } else {
                        "aegis-pill-warn"
                    },
                ));
                lsm_badges.append(&status_pill(
                    &format!(
                        "Yama={}",
                        st.yama_ptrace_scope
                            .map(|v| v.to_string())
                            .unwrap_or_else(|| "?".into())
                    ),
                    if st.yama_ptrace_scope.unwrap_or(0) >= 1 {
                        "aegis-pill-ok"
                    } else {
                        "aegis-pill-warn"
                    },
                ));
                for (name, on, next) in [
                    ("BPF LSM", st.bpf_lsm_available, st.lsm_boot.bpf_next_boot),
                    (
                        "Landlock",
                        st.landlock_available,
                        st.lsm_boot.landlock_next_boot,
                    ),
                ] {
                    let (text, class) = match (on, next) {
                        (true, _) => (name.to_string(), "aegis-pill-accent"),
                        (false, true) => (format!("{name} tras reiniciar"), "aegis-pill-warn"),
                        (false, false) => (format!("{name} off"), "aegis-pill-muted"),
                    };
                    lsm_badges.append(&status_pill(&text, class));
                }

                let lb = &st.lsm_boot;
                while let Some(ch) = lsm_boot_badges.first_child() {
                    lsm_boot_badges.remove(&ch);
                }
                let missing: Vec<&str> =
                    [("BPF LSM", lb.bpf_active), ("Landlock", lb.landlock_active)]
                        .into_iter()
                        .filter(|(_, on)| !on)
                        .map(|(n, _)| n)
                        .collect();
                let method = lb.method.map(|m| m.label()).unwrap_or("gestor de arranque");
                match lb.state {
                    LsmBootState::Active => {
                        lsm_boot_badges.append(&status_pill("ACTIVOS", "aegis-pill-ok"));
                        lsm_boot_row
                            .set_subtitle("Ambos módulos están cargados en el kernel en ejecución");
                        btn_lsm_enable.set_visible(false);
                        btn_reboot.set_visible(false);
                    }
                    LsmBootState::PendingReboot => {
                        lsm_boot_badges
                            .append(&status_pill("REINICIO PENDIENTE", "aegis-pill-warn"));
                        lsm_boot_row.set_subtitle(&format!(
                            "Configurado lsm={} para el próximo arranque. {} se activará(n) al reiniciar.",
                            lb.next_boot_lsm_arg.as_deref().unwrap_or("(por defecto del kernel)"),
                            missing.join(" y ")
                        ));
                        btn_lsm_enable.set_visible(false);
                        btn_reboot.set_visible(true);
                    }
                    LsmBootState::NotConfigured => {
                        lsm_boot_badges.append(&status_pill("INACTIVO", "aegis-pill-warn"));
                        lsm_boot_row.set_subtitle(&format!(
                            "Falta {} en el kernel. Aegis añadirá lsm= con {method} (conserva SELinux/AppArmor) y hará falta reiniciar.",
                            missing.join(" y ")
                        ));
                        btn_lsm_enable.set_visible(lb.method.is_some());
                        btn_reboot.set_visible(false);
                    }
                    LsmBootState::Unknown => {
                        lsm_boot_badges.append(&status_pill("SIN VERIFICAR", "aegis-pill-muted"));
                        lsm_boot_row.set_subtitle(
                            "No se pudo leer /sys/kernel/security/lsm (¿securityfs no montado?)",
                        );
                        btn_lsm_enable.set_visible(false);
                        btn_reboot.set_visible(false);
                    }
                }

                // Alerts list
                clear_listbox(&alerts_list);
                if st.recent_alerts.is_empty() {
                    let ok_row = adw::ActionRow::builder().use_markup(false).build();
                    ok_row.set_title("Sin actividad sospechosa detectada");
                    ok_row.set_subtitle(
                        "Todas las reglas activas se evalúan continuamente en segundo plano",
                    );
                    ok_row.add_suffix(&status_pill("LIMPIO", "aegis-pill-ok"));
                    alerts_list.append(&ok_row);
                } else {
                    for alert in &st.recent_alerts {
                        let row = adw::ActionRow::builder().use_markup(false).build();
                        row.set_title(&format!("[{}] {}", alert.rule_id, alert.summary));
                        row.set_subtitle(&format!(
                            "{} · {} — {}",
                            alert.timestamp, alert.detail, alert.recommended_action
                        ));
                        row.add_suffix(&status_pill(&alert.rule_id, "aegis-pill-err"));

                        if let Some(pid) = alert.pid {
                            let kill_btn = gtk::Button::with_label(&format!("Matar PID {pid}"));
                            kill_btn.add_css_class("destructive-action");
                            kill_btn.set_valign(gtk::Align::Center);
                            let c2 = ctx.clone();
                            let rh2 = Rc::clone(&rh);
                            kill_btn.connect_clicked(move |b| {
                                b.set_sensitive(false);
                                let c3 = c2.clone();
                                let rh3 = Rc::clone(&rh2);
                                c2.spawn_action(
                                    move || edr::kill_suspicious_pid(pid),
                                    move |out| {
                                        c3.toast(&out.message);
                                        if let Some(ref f) = *rh3.borrow() {
                                            f();
                                        }
                                    },
                                );
                            });
                            row.add_suffix(&kill_btn);
                        }

                        let ign_btn = gtk::Button::with_label("Permitir");
                        ign_btn.set_valign(gtk::Align::Center);
                        let pname = alert.process_name.clone();
                        let c2 = ctx.clone();
                        let rh2 = Rc::clone(&rh);
                        ign_btn.connect_clicked(move |_| {
                            let p = pname.clone();
                            let c3 = c2.clone();
                            let rh3 = Rc::clone(&rh2);
                            c2.spawn_action(
                                move || edr::add_ignored_process(&p),
                                move |out| {
                                    c3.toast(&out.message);
                                    if let Some(ref f) = *rh3.borrow() {
                                        f();
                                    }
                                },
                            );
                        });
                        row.add_suffix(&ign_btn);
                        alerts_list.append(&row);
                    }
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
                if !st.auditd_rules_verifiable {
                    auditd_badge_box.append(&status_pill("Sin verificar", "aegis-pill-muted"));
                    btn_auditd.set_label("Instalar o actualizar");
                    btn_auditd_rm.set_visible(false);
                } else if st.auditd_rules_installed {
                    auditd_badge_box.append(&status_pill("Archivo presente", "aegis-pill-ok"));
                    btn_auditd.set_label("Actualizar reglas");
                    btn_auditd_rm.set_visible(true);
                } else {
                    auditd_badge_box.append(&status_pill("SIN REGLAS", "aegis-pill-warn"));
                    btn_auditd.set_label("Instalar reglas (Polkit)");
                    btn_auditd_rm.set_visible(false);
                }

                while let Some(ch) = tetra_badge_box.first_child() {
                    tetra_badge_box.remove(&ch);
                }
                if st.tetragon_active {
                    tetra_badge_box.append(&status_pill("ACTIVO", "aegis-pill-ok"));
                    btn_tetra_svc.set_label("Detener sensor");
                    btn_tetra_svc.set_visible(true);
                } else if st.tetragon_policy_installed {
                    tetra_badge_box.append(&status_pill("PREPARADO", "aegis-pill-accent"));
                    btn_tetra_svc.set_label("Iniciar sensor");
                    btn_tetra_svc.set_visible(true);
                } else {
                    tetra_badge_box.append(&status_pill("NO DESPLEGADO", "aegis-pill-muted"));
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

        // Enable BPF LSM + Landlock (stages lsm= for the next boot)
        {
            let ctx = ctx.clone();
            let rf = Rc::clone(&refresh_fn);
            btn_lsm_enable.connect_clicked(move |btn| {
                btn.set_sensitive(false);
                let c2 = ctx.clone();
                let rf2 = Rc::clone(&rf);
                let b2 = btn.clone();
                ctx.toast("Configurando lsm= para el próximo arranque vía Polkit...");
                ctx.spawn_action(
                    move || kernel_lsm::enable_bpf_landlock_lsm(true),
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
            btn_reboot.connect_clicked(move |_| {
                let dialog = adw::AlertDialog::new(
                    Some("¿Reiniciar ahora?"),
                    Some("BPF LSM y Landlock se cargarán al arrancar. Guarda tu trabajo antes de continuar."),
                );
                dialog.add_response("cancel", "Cancelar");
                dialog.add_response("reboot", "Reiniciar");
                dialog.set_response_appearance("reboot", adw::ResponseAppearance::Destructive);
                dialog.set_default_response(Some("cancel"));
                dialog.set_close_response("cancel");
                let c2 = ctx.clone();
                dialog.connect_response(None, move |_, response| {
                    if response != "reboot" {
                        return;
                    }
                    let c3 = c2.clone();
                    c2.spawn_action(kernel_lsm::request_reboot, move |out| {
                        if !out.success {
                            c3.toast(&out.message);
                        }
                    });
                });
                dialog.present(Some(&ctx.window));
            });
        }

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
