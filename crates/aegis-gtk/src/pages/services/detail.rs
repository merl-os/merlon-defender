use crate::ui_helpers::AppCtx;
use adw::prelude::*;
use aegis_core::services::{self, ServiceAction, ServiceInfo, ServiceScope};
use aegis_core::{l10n::tr, trf};
use gtk4 as gtk;
use libadwaita as adw;
use std::cell::{Cell, RefCell};
use std::rc::Rc;

pub struct ServiceDetailPanel {
    pub widget: gtk::Box,
    meta: gtk::Box,
    actions: gtk::Box,
    body: gtk::Label,
    status_gen: Rc<Cell<u64>>,
    on_close: Rc<RefCell<Option<Box<dyn Fn()>>>>,
    ctx: AppCtx,
    refresh_holder: crate::ui_helpers::RefreshSlot,
}

impl ServiceDetailPanel {
    pub fn build(ctx: AppCtx, refresh_holder: crate::ui_helpers::RefreshSlot) -> Self {
        let root = gtk::Box::new(gtk::Orientation::Vertical, 0);
        root.add_css_class("aegis-log-detail");
        root.set_visible(false);

        let header = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        header.add_css_class("aegis-log-detail-header");
        header.set_valign(gtk::Align::Center);

        let meta = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        meta.set_hexpand(true);
        meta.set_valign(gtk::Align::Center);

        let actions = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        actions.set_valign(gtk::Align::Center);

        let on_close: Rc<RefCell<Option<Box<dyn Fn()>>>> = Rc::new(RefCell::new(None));
        let close_btn = gtk::Button::from_icon_name("window-close-symbolic");
        close_btn.add_css_class("flat");
        close_btn.set_tooltip_text(Some(tr("Close the detail panel")));
        {
            let root_cl = root.clone();
            let cb = Rc::clone(&on_close);
            close_btn.connect_clicked(move |_| {
                root_cl.set_visible(false);
                if let Some(ref f) = *cb.borrow() {
                    f();
                }
            });
        }

        header.append(&meta);
        header.append(&actions);
        header.append(&close_btn);

        let body = gtk::Label::builder()
            .selectable(true)
            .wrap(true)
            .wrap_mode(gtk::pango::WrapMode::WordChar)
            .xalign(0.0)
            .yalign(0.0)
            .build();
        body.add_css_class("aegis-raw-log");
        body.add_css_class("aegis-log-detail-body");

        let scroll = gtk::ScrolledWindow::builder()
            .hscrollbar_policy(gtk::PolicyType::Automatic)
            .vscrollbar_policy(gtk::PolicyType::Automatic)
            .min_content_height(130)
            .vexpand(true)
            .child(&body)
            .build();

        root.append(&header);
        root.append(&scroll);

        Self {
            widget: root,
            meta,
            actions,
            body,
            status_gen: Rc::new(Cell::new(0)),
            on_close,
            ctx,
            refresh_holder,
        }
    }

    pub fn set_on_close(&self, cb: impl Fn() + 'static) {
        *self.on_close.borrow_mut() = Some(Box::new(cb));
    }

    pub fn hide(&self) {
        self.widget.set_visible(false);
    }

    pub fn show(&self, svc: &ServiceInfo) {
        clear_box(&self.meta);
        clear_box(&self.actions);

        let (st_lbl, st_css) = state_badge(&svc.active_state);
        let sev = gtk::Label::new(Some(st_lbl));
        sev.add_css_class("aegis-log-sev");
        sev.add_css_class(st_css);
        self.meta.append(&sev);

        let sc = gtk::Label::new(Some(scope_label(svc.scope)));
        sc.add_css_class("aegis-log-src");
        self.meta.append(&sc);

        let unit_lbl = gtk::Label::builder()
            .label(&svc.unit)
            .ellipsize(gtk::pango::EllipsizeMode::End)
            .single_line_mode(true)
            .build();
        unit_lbl.add_css_class("aegis-log-msg");
        unit_lbl.add_css_class("aegis-log-msg-unread");
        self.meta.append(&unit_lbl);

        if svc.starts_on_boot {
            let boot = gtk::Label::new(Some("BOOT"));
            boot.add_css_class("aegis-log-sev");
            boot.add_css_class("aegis-log-sev-info");
            self.meta.append(&boot);
        }

        let toggle_act = if svc.active_state == "active" {
            ServiceAction::Stop
        } else {
            ServiceAction::Start
        };
        let btn_toggle = gtk::Button::with_label(if svc.active_state == "active" {
            tr("Stop")
        } else {
            tr("Start")
        });
        if svc.active_state == "active" {
            btn_toggle.add_css_class("destructive-action");
        } else {
            btn_toggle.add_css_class("suggested-action");
        }
        wire_action(
            &btn_toggle,
            &self.ctx,
            &self.refresh_holder,
            &svc.unit,
            svc.scope,
            toggle_act,
        );
        self.actions.append(&btn_toggle);

        let btn_restart = gtk::Button::with_label(tr("Restart"));
        btn_restart.add_css_class("flat");
        wire_action(
            &btn_restart,
            &self.ctx,
            &self.refresh_holder,
            &svc.unit,
            svc.scope,
            ServiceAction::Restart,
        );
        self.actions.append(&btn_restart);

        if matches!(
            svc.unit_file_state.as_str(),
            "enabled" | "enabled-runtime" | "disabled"
        ) {
            let is_enabled = svc.unit_file_state.starts_with("enabled");
            let boot_act = if is_enabled {
                ServiceAction::Disable
            } else {
                ServiceAction::Enable
            };
            let btn_boot = gtk::Button::with_label(if is_enabled {
                tr("Remove from startup")
            } else {
                tr("Turn on at startup")
            });
            btn_boot.add_css_class("flat");
            wire_action(
                &btn_boot,
                &self.ctx,
                &self.refresh_holder,
                &svc.unit,
                svc.scope,
                boot_act,
            );
            self.actions.append(&btn_boot);
        }

        let btn_copy = gtk::Button::with_label(tr("Copy"));
        btn_copy.add_css_class("flat");
        {
            let u = svc.unit.clone();
            let c2 = self.ctx.clone();
            btn_copy.connect_clicked(move |_| {
                if let Some(display) = gtk::gdk::Display::default() {
                    display.clipboard().set_text(&u);
                    c2.toast(&trf!("Copied: {name}", name = u));
                }
            });
        }
        self.actions.append(&btn_copy);

        let desc = if svc.description.is_empty() {
            tr("No description")
        } else {
            svc.description.as_str()
        };
        let summary = trf!(
            "Unit: {unit} ({scope})\nStatus: {state} ({substate}) · Startup: {startup}\n{about}\n\nReading systemctl status…",
            unit = svc.unit,
            scope = scope_label(svc.scope),
            state = svc.active_state,
            substate = svc.sub_state,
            startup = svc.unit_file_state,
            about = desc
        );
        self.body.set_label(&summary);
        self.widget.set_visible(true);

        let req = self.status_gen.get() + 1;
        self.status_gen.set(req);
        let sg = Rc::clone(&self.status_gen);
        let body_lbl = self.body.clone();
        let u = svc.unit.clone();
        let scope = svc.scope;
        self.ctx.spawn_bg(
            move || services::service_status_detail(&u, scope),
            move |live_status| {
                if sg.get() == req && !live_status.is_empty() {
                    body_lbl.set_label(&live_status);
                }
            },
        );
    }
}

pub fn build_service_row(svc: &ServiceInfo) -> gtk::ListBoxRow {
    let line = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    line.add_css_class("aegis-log-row");
    line.set_valign(gtk::Align::Center);

    let dot = gtk::Box::new(gtk::Orientation::Horizontal, 0);
    dot.add_css_class("aegis-log-dot");
    dot.add_css_class(if svc.active_state == "failed" {
        "aegis-log-dot-crit"
    } else if svc.is_security_service && svc.active_state == "active" {
        "aegis-log-dot-accent"
    } else {
        "aegis-log-dot-empty"
    });
    dot.set_valign(gtk::Align::Center);
    line.append(&dot);

    let (st_lbl, st_css) = state_badge(&svc.active_state);
    let sev = gtk::Label::new(Some(st_lbl));
    sev.add_css_class("aegis-log-sev");
    sev.add_css_class(st_css);
    sev.set_width_chars(4);
    sev.set_valign(gtk::Align::Center);
    line.append(&sev);

    let sc = gtk::Label::new(Some(scope_short(svc.scope)));
    sc.add_css_class("aegis-log-src");
    sc.set_width_chars(3);
    sc.set_xalign(0.0);
    line.append(&sc);

    let msg_box = gtk::Box::new(gtk::Orientation::Horizontal, 6);
    msg_box.set_hexpand(true);

    let unit_lbl = gtk::Label::builder()
        .label(&svc.unit)
        .xalign(0.0)
        .ellipsize(gtk::pango::EllipsizeMode::End)
        .single_line_mode(true)
        .build();
    unit_lbl.add_css_class("aegis-log-msg");
    if svc.active_state == "failed" || svc.is_security_service {
        unit_lbl.add_css_class("aegis-log-msg-unread");
    }
    msg_box.append(&unit_lbl);

    if !svc.description.is_empty() {
        let desc = gtk::Label::builder()
            .label(&format!("· {}", svc.description))
            .xalign(0.0)
            .ellipsize(gtk::pango::EllipsizeMode::End)
            .single_line_mode(true)
            .hexpand(true)
            .build();
        desc.add_css_class("aegis-log-sub");
        msg_box.append(&desc);
    }
    line.append(&msg_box);

    if svc.starts_on_boot {
        let boot = gtk::Label::new(Some("BOOT"));
        boot.add_css_class("aegis-log-sev");
        boot.add_css_class("aegis-log-sev-info");
        boot.set_valign(gtk::Align::Center);
        line.append(&boot);
    }

    let uf = gtk::Label::new(Some(&svc.unit_file_state));
    uf.add_css_class("aegis-log-time");
    uf.set_width_chars(9);
    uf.set_xalign(1.0);
    line.append(&uf);

    gtk::ListBoxRow::builder().child(&line).build()
}

fn scope_short(scope: ServiceScope) -> &'static str {
    match scope {
        ServiceScope::System => tr("SYS"),
        ServiceScope::User => "USR",
    }
}

fn scope_label(scope: ServiceScope) -> &'static str {
    match scope {
        ServiceScope::System => tr("System"),
        ServiceScope::User => tr("User"),
    }
}

fn state_badge(active_state: &str) -> (&'static str, &'static str) {
    match active_state {
        "active" => ("OK", "aegis-log-sev-ok"),
        "failed" => ("FAIL", "aegis-log-sev-crit"),
        "activating" | "deactivating" => ("WAIT", "aegis-log-sev-warn"),
        _ => ("OFF", "aegis-log-sev-info"),
    }
}

fn wire_action(
    btn: &gtk::Button,
    ctx: &AppCtx,
    rh: &crate::ui_helpers::RefreshSlot,
    unit: &str,
    scope: ServiceScope,
    action: ServiceAction,
) {
    let u = unit.to_string();
    let c2 = ctx.clone();
    let rh2 = Rc::clone(rh);
    btn.connect_clicked(move |b| {
        b.set_sensitive(false);
        let u2 = u.clone();
        let c3 = c2.clone();
        let rh3 = Rc::clone(&rh2);
        c2.toast(&format!("{} {}…", action.label(), u2));
        c2.spawn_action(
            move || services::control_service(&u2, scope, action, true),
            move |out| {
                c3.toast(&out.message);
                if let Some(ref f) = *rh3.borrow() {
                    f();
                }
            },
        );
    });
}

fn clear_box(container: &gtk::Box) {
    while let Some(child) = container.first_child() {
        container.remove(&child);
    }
}
