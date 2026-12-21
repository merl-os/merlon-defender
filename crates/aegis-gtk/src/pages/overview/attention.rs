use crate::diagnostics::{
    check_detail_es, check_title_es, page_label, quick_action_for_check, severity_pill,
};
use crate::posture::{PostureReport, SensorIssue, ShieldIssue, UnreadAlertItem};
use crate::ui_helpers::{AppCtx, clear_listbox, status_pill};
use adw::prelude::*;
use aegis_core::edr::{EdrStatus, EventLogStatus};
use aegis_core::kernel_lsm::LsmBootState;
use aegis_core::model::Severity;
use gtk4 as gtk;
use libadwaita as adw;
use std::rc::Rc;
use std::sync::Arc;

const MAX_UNREAD_ALERT_ROWS: usize = 3;

fn severity_tag(sev: Severity) -> (&'static str, &'static str, &'static str) {
    match sev {
        Severity::Critical => ("CRIT", "aegis-log-sev-crit", "aegis-log-dot-crit"),
        Severity::Warn => ("WARN", "aegis-log-sev-warn", "aegis-log-dot-warn"),
        Severity::Ok => ("OK", "aegis-log-sev-ok", "aegis-log-dot-empty"),
        _ => ("INFO", "aegis-log-sev-info", "aegis-log-dot-accent"),
    }
}

fn page_tag(page: &str) -> &'static str {
    match page {
        "edr" => "EDR",
        "dns" => "DNS",
        "vpn" => "VPN",
        "opensnitch" => "FW",
        "vaults" => "BÓV",
        _ => "SIS",
    }
}

/// Connects a single row-activated handler on the attention ListBox so keyboard activation
/// works and clicking inline quick-action buttons never triggers row navigation.
pub fn wire_attention_activation(list: &gtk::ListBox, ctx: &AppCtx) {
    let nav = ctx.clone();
    list.connect_row_activated(move |_, row| {
        let target = row.widget_name();
        if let Some(ts) = target.strip_prefix("notice:") {
            if let Ok(time) = ts.parse::<i64>() {
                nav.open_notice(time);
            }
        } else if let Some(route) = target.strip_prefix("nav:") {
            nav.navigate_to(route);
        }
    });
}

/// Renders the flat, clear "Requiere tu atención" list separating sensor issues,
/// failing shield checks, and concrete unread alerts (with explicit click destinations).
pub fn populate_attention_list(
    ctx: &AppCtx,
    group: &adw::PreferencesGroup,
    list: &gtk::ListBox,
    posture: &PostureReport,
    refresh_holder: &crate::ui_helpers::RefreshSlot,
) {
    clear_listbox(list);

    if !posture.has_attention_items() {
        group.set_visible(false);
        return;
    }
    group.set_visible(true);

    // 1. Real sensor health issues -> Protección en tiempo real
    for issue in &posture.sensor_issues {
        list.append(&build_sensor_row(issue));
    }

    // 2. Failing shield checks -> target section (+ quick action if available)
    for item in &posture.shield_issues {
        list.append(&build_shield_row(ctx, item, refresh_holder));
    }

    // 3. Concrete unread alerts (top 3) -> Actividad y alertas (exact entry or EDR filter)
    for alert in posture.unread_alerts.iter().take(MAX_UNREAD_ALERT_ROWS) {
        list.append(&build_alert_row(alert));
    }

    if posture.unread_alerts.len() > MAX_UNREAD_ALERT_ROWS {
        let extra = posture.unread_alerts.len() - MAX_UNREAD_ALERT_ROWS;
        let line = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        line.add_css_class("aegis-log-row");
        line.set_valign(gtk::Align::Center);

        let lbl = gtk::Label::new(Some(&format!(
            "Ver {extra} alerta(s) sin leer más en Actividad y alertas"
        )));
        lbl.add_css_class("aegis-log-sub");
        lbl.set_halign(gtk::Align::Start);
        lbl.set_hexpand(true);
        line.append(&lbl);
        line.append(&gtk::Image::from_icon_name("go-next-symbolic"));

        let row = gtk::ListBoxRow::builder()
            .activatable(true)
            .selectable(false)
            .child(&line)
            .build();
        row.set_widget_name(&format!("nav:{}", posture.alerts_route));
        list.append(&row);
    }
}

fn build_flat_row_frame(
    sev: Severity,
    src_tag: &str,
    title: &str,
    detail: &str,
    dest_label: &str,
    highlight_dot: bool,
) -> (gtk::Box, gtk::Box) {
    let line = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    line.add_css_class("aegis-log-row");
    line.set_valign(gtk::Align::Center);

    let (sev_txt, sev_css, dot_css) = severity_tag(sev);

    let dot = gtk::Box::new(gtk::Orientation::Horizontal, 0);
    dot.add_css_class("aegis-log-dot");
    dot.add_css_class(if highlight_dot {
        dot_css
    } else {
        "aegis-log-dot-empty"
    });
    dot.set_valign(gtk::Align::Center);
    line.append(&dot);

    let sev_lbl = gtk::Label::new(Some(sev_txt));
    sev_lbl.add_css_class("aegis-log-sev");
    sev_lbl.add_css_class(sev_css);
    sev_lbl.set_width_chars(4);
    sev_lbl.set_valign(gtk::Align::Center);
    line.append(&sev_lbl);

    let src_lbl = gtk::Label::new(Some(src_tag));
    src_lbl.add_css_class("aegis-log-src");
    src_lbl.set_width_chars(3);
    src_lbl.set_xalign(0.0);
    line.append(&src_lbl);

    let msg_box = gtk::Box::new(gtk::Orientation::Horizontal, 6);
    msg_box.set_hexpand(true);

    let title_lbl = gtk::Label::builder()
        .label(title)
        .xalign(0.0)
        .ellipsize(gtk::pango::EllipsizeMode::End)
        .single_line_mode(true)
        .build();
    title_lbl.add_css_class("aegis-log-msg");
    title_lbl.add_css_class("aegis-log-msg-unread");
    msg_box.append(&title_lbl);

    if !detail.is_empty() {
        let sub_lbl = gtk::Label::builder()
            .label(&format!("· {detail}"))
            .xalign(0.0)
            .ellipsize(gtk::pango::EllipsizeMode::End)
            .single_line_mode(true)
            .hexpand(true)
            .build();
        sub_lbl.add_css_class("aegis-log-sub");
        msg_box.append(&sub_lbl);
    }
    line.append(&msg_box);

    let right_box = gtk::Box::new(gtk::Orientation::Horizontal, 6);
    right_box.set_valign(gtk::Align::Center);
    let dest = gtk::Label::new(Some(dest_label));
    dest.add_css_class("caption");
    dest.add_css_class("dim-label");
    right_box.append(&dest);
    right_box.append(&gtk::Image::from_icon_name("go-next-symbolic"));
    line.append(&right_box);

    (line, right_box)
}

fn build_sensor_row(issue: &SensorIssue) -> gtk::ListBoxRow {
    let (line, _) = build_flat_row_frame(
        issue.severity,
        "EDR",
        &issue.title,
        &issue.detail,
        "Protección en tiempo real",
        true,
    );
    let row = gtk::ListBoxRow::builder()
        .activatable(true)
        .selectable(false)
        .child(&line)
        .build();
    row.set_widget_name("nav:edr");
    row
}

fn build_shield_row(
    ctx: &AppCtx,
    item: &ShieldIssue,
    refresh_holder: &crate::ui_helpers::RefreshSlot,
) -> gtk::ListBoxRow {
    let title = check_title_es(&item.check.id, &item.check.title);
    let detail = check_detail_es(&item.check);
    let dest_name = page_label(item.target_page);
    let (line, right_box) = build_flat_row_frame(
        item.check.status,
        page_tag(item.target_page),
        title,
        &detail,
        dest_name,
        true,
    );

    if let Some((btn_lbl, act_id)) = quick_action_for_check(&item.check.id) {
        let btn = gtk::Button::with_label(btn_lbl);
        btn.set_valign(gtk::Align::Center);
        btn.add_css_class("suggested-action");
        btn.add_css_class("aegis-chip");
        let c2 = ctx.clone();
        let rh = Rc::clone(refresh_holder);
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
        right_box.prepend(&btn);
    }

    let row = gtk::ListBoxRow::builder()
        .activatable(true)
        .selectable(false)
        .child(&line)
        .build();
    row.set_widget_name(&format!("nav:{}", item.target_page));
    row
}

fn build_alert_row(alert: &UnreadAlertItem) -> gtk::ListBoxRow {
    let dest_label = if alert.is_edr {
        "Actividad (EDR)"
    } else {
        "Actividad"
    };
    let detail = if alert.detail.is_empty() {
        alert.time_label.clone()
    } else {
        format!("{} · {}", alert.time_label, alert.detail)
    };
    let (line, _) = build_flat_row_frame(
        alert.severity,
        alert.source_tag,
        &alert.title,
        &detail,
        dest_label,
        true,
    );
    let row = gtk::ListBoxRow::builder()
        .activatable(true)
        .selectable(false)
        .child(&line)
        .build();
    if let Some(t) = alert.notice_time {
        row.set_widget_name(&format!("notice:{t}"));
    } else {
        row.set_widget_name(&format!("nav:{}", alert.target_route));
    }
    row
}

/// Builds the "Protección en tiempo real" ExpanderRow inside "Protección por área" so Overview covers
/// 100% of Aegis protection domains cleanly.
pub fn build_sensors_area_row(
    ctx: &AppCtx,
    edr: &EdrStatus,
    sensor_issues: &[SensorIssue],
) -> (Severity, adw::ExpanderRow) {
    let exp = adw::ExpanderRow::builder().use_markup(false).build();
    exp.set_title("Protección en tiempo real");
    exp.add_prefix(&gtk::Image::from_icon_name("security-high-symbolic"));

    let link = adw::ActionRow::builder()
        .title("Abrir Protección en tiempo real")
        .activatable(true)
        .build();
    link.add_suffix(&gtk::Image::from_icon_name("go-next-symbolic"));
    let nav = ctx.clone();
    link.connect_activated(move |_| nav.navigate_to("edr"));
    exp.add_row(&link);

    let area_sev = if sensor_issues.is_empty() {
        Severity::Ok
    } else if sensor_issues
        .iter()
        .any(|i| i.severity == Severity::Critical)
    {
        Severity::Critical
    } else {
        Severity::Warn
    };
    let pill_label = if sensor_issues.is_empty() {
        "OK".to_string()
    } else {
        format!("{} por revisar", sensor_issues.len())
    };
    let (_, pill_css) = severity_pill(area_sev);
    exp.add_suffix(&status_pill(&pill_label, pill_css));

    let checks: Vec<(&str, String, Severity)> = vec![
        (
            "Monitor en segundo plano (aegis-watchd)",
            if edr.watchd_active {
                "Activo vigilando escudos, bóvedas y heurísticas en tiempo real".into()
            } else {
                "Servicio aegis-watchd.service detenido".into()
            },
            if edr.watchd_active {
                Severity::Ok
            } else {
                Severity::Warn
            },
        ),
        (
            "Sensor Tetragon (eBPF)",
            if edr.tetragon_active {
                match (edr.tetragon_log, edr.tetragon_policy_installed) {
                    (EventLogStatus::Readable, true) => {
                        if edr.tetragon_enforce_sigkill {
                            "Activo · política en modo bloqueo (SIGKILL) · registro legible".into()
                        } else {
                            "Activo · política en modo detección · registro legible".into()
                        }
                    }
                    (_, false) => "Activo pero falta la política TracingPolicy de Aegis".into(),
                    (EventLogStatus::Missing, true) => {
                        "Activo · esperando el primer archivo de eventos".into()
                    }
                    _ => "Activo pero Aegis no puede leer el registro de eventos".into(),
                }
            } else if edr.tetragon_policy_installed {
                "Política desplegada · servicio detenido".into()
            } else {
                "No instalado (opcional)".into()
            },
            if edr.tetragon_active
                && (edr.tetragon_log != EventLogStatus::Readable || !edr.tetragon_policy_installed)
            {
                Severity::Warn
            } else if edr.tetragon_active {
                Severity::Ok
            } else {
                Severity::NotApplicable
            },
        ),
        (
            "Auditoría del kernel (auditd)",
            if edr.auditd_active {
                if edr.auditd_rules_installed {
                    "Activo con las reglas de auditoría de Aegis".into()
                } else if !edr.auditd_rules_verifiable {
                    "Activo (verificar reglas requiere permisos de administrador)".into()
                } else {
                    "Activo sin archivo de reglas personalizado de Aegis".into()
                }
            } else {
                "No activo (opcional)".into()
            },
            if edr.auditd_active {
                Severity::Ok
            } else {
                Severity::NotApplicable
            },
        ),
        (
            "Seguridad del kernel (SELinux · Yama · BPF LSM · Landlock)",
            format!(
                "SELinux {} · Yama {} · BPF LSM {} · Landlock {}",
                if edr.selinux_enforcing {
                    "Enforcing"
                } else {
                    "Permissive/Off"
                },
                edr.yama_ptrace_scope
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "?".into()),
                if edr.bpf_lsm_available { "sí" } else { "no" },
                if edr.landlock_available { "sí" } else { "no" },
            ),
            if edr.lsm_boot.state == LsmBootState::PendingReboot {
                Severity::Warn
            } else {
                Severity::Ok
            },
        ),
    ];

    for (title, detail, sev) in checks {
        let crow = adw::ActionRow::builder()
            .use_markup(false)
            .title(title)
            .subtitle(&detail)
            .build();
        let (lbl, css) = severity_pill(sev);
        crow.add_suffix(&status_pill(lbl, css));
        exp.add_row(&crow);
    }

    (area_sev, exp)
}
