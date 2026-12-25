use super::model::{LogEntry, format_resolved};
use crate::diagnostics::page_label;
use crate::ui_helpers::AppCtx;
use adw::prelude::*;
use aegis_core::edr;
use aegis_core::{l10n::tr, trf};
use gtk4 as gtk;
use libadwaita as adw;
use std::cell::RefCell;
use std::rc::Rc;

/// DevTools-style bottom detail inspector for the selected log line.
/// Shows factual metadata, selectable raw technical data (+ Copy), and direct actions only.
pub struct DetailPanel {
    pub widget: gtk::Box,
    header_meta: gtk::Box,
    header_actions: gtk::Box,
    body_label: gtk::Label,
    on_close: Rc<RefCell<Option<Box<dyn Fn()>>>>,
    on_mutated: Rc<RefCell<Option<Box<dyn Fn()>>>>,
    ctx: AppCtx,
}

impl DetailPanel {
    pub fn build(ctx: AppCtx) -> Self {
        let root = gtk::Box::new(gtk::Orientation::Vertical, 0);
        root.add_css_class("aegis-log-detail");
        root.set_visible(false);

        let header = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        header.add_css_class("aegis-log-detail-header");
        header.set_valign(gtk::Align::Center);

        let header_meta = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        header_meta.set_hexpand(true);
        header_meta.set_valign(gtk::Align::Center);

        let header_actions = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        header_actions.set_valign(gtk::Align::Center);

        let on_close: Rc<RefCell<Option<Box<dyn Fn()>>>> = Rc::new(RefCell::new(None));
        let on_mutated: Rc<RefCell<Option<Box<dyn Fn()>>>> = Rc::new(RefCell::new(None));

        let close_btn = gtk::Button::from_icon_name("window-close-symbolic");
        close_btn.add_css_class("flat");
        close_btn.set_tooltip_text(Some(tr("Close the detail panel")));
        {
            let root_cl = root.clone();
            let cb_slot = Rc::clone(&on_close);
            close_btn.connect_clicked(move |_| {
                root_cl.set_visible(false);
                if let Some(ref f) = *cb_slot.borrow() {
                    f();
                }
            });
        }

        header.append(&header_meta);
        header.append(&header_actions);
        header.append(&close_btn);

        let body_label = gtk::Label::builder()
            .selectable(true)
            .wrap(true)
            .wrap_mode(gtk::pango::WrapMode::WordChar)
            .xalign(0.0)
            .yalign(0.0)
            .build();
        body_label.add_css_class("aegis-raw-log");
        body_label.add_css_class("aegis-log-detail-body");

        let scroll = gtk::ScrolledWindow::builder()
            .hscrollbar_policy(gtk::PolicyType::Automatic)
            .vscrollbar_policy(gtk::PolicyType::Automatic)
            .min_content_height(110)
            .vexpand(true)
            .child(&body_label)
            .build();

        root.append(&header);
        root.append(&scroll);

        Self {
            widget: root,
            header_meta,
            header_actions,
            body_label,
            on_close,
            on_mutated,
            ctx,
        }
    }

    pub fn set_on_close(&self, cb: impl Fn() + 'static) {
        *self.on_close.borrow_mut() = Some(Box::new(cb));
    }

    pub fn set_on_mutated(&self, cb: impl Fn() + 'static) {
        *self.on_mutated.borrow_mut() = Some(Box::new(cb));
    }

    pub fn hide(&self) {
        self.widget.set_visible(false);
    }

    pub fn show(&self, entry: &LogEntry) {
        clear_box(&self.header_meta);
        clear_box(&self.header_actions);

        let sev = gtk::Label::new(Some(entry.severity.short_label()));
        sev.add_css_class("aegis-log-sev");
        sev.add_css_class(entry.severity.css_class());
        self.header_meta.append(&sev);

        let src = gtk::Label::new(Some(entry.source.label()));
        src.add_css_class("aegis-log-src");
        self.header_meta.append(&src);

        let stamp = gtk::Label::new(Some(&entry.full_time_label));
        stamp.add_css_class("aegis-log-time");
        self.header_meta.append(&stamp);

        if let Some(ref code) = entry.code {
            let code_lbl = gtk::Label::new(Some(code));
            code_lbl.add_css_class("aegis-log-sev");
            code_lbl.add_css_class("aegis-log-sev-info");
            self.header_meta.append(&code_lbl);
        }

        if let Some(res) = entry.resolved_at {
            let res_lbl = gtk::Label::new(Some(&format_resolved(res)));
            res_lbl.add_css_class("aegis-log-sev");
            res_lbl.add_css_class("aegis-log-sev-ok");
            self.header_meta.append(&res_lbl);
        }

        // Direct actions for live EDR heuristics (Kill PID / Allow process)
        if let Some(ref live) = entry.edr_live
            && live.is_heuristic
        {
            if let Some(pid) = live.pid {
                let kill_btn = gtk::Button::with_label(&trf!("End PID {pid}", pid));
                kill_btn.add_css_class("destructive-action");
                let c2 = self.ctx.clone();
                let mutated = Rc::clone(&self.on_mutated);
                kill_btn.connect_clicked(move |b| {
                    b.set_sensitive(false);
                    let c3 = c2.clone();
                    let m2 = Rc::clone(&mutated);
                    c2.spawn_action(
                        move || edr::kill_suspicious_pid(pid),
                        move |out| {
                            c3.toast(&out.message);
                            c3.refresh_badges();
                            if let Some(ref f) = *m2.borrow() {
                                f();
                            }
                        },
                    );
                });
                self.header_actions.append(&kill_btn);
            }

            if !live.process_name.is_empty() {
                let allow_btn = gtk::Button::with_label(tr("Allow process"));
                let pname = live.process_name.clone();
                let c2 = self.ctx.clone();
                let mutated = Rc::clone(&self.on_mutated);
                allow_btn.connect_clicked(move |b| {
                    b.set_sensitive(false);
                    let p = pname.clone();
                    let c3 = c2.clone();
                    let m2 = Rc::clone(&mutated);
                    c2.spawn_action(
                        move || edr::add_ignored_process(&p),
                        move |out| {
                            c3.toast(&out.message);
                            c3.refresh_badges();
                            if let Some(ref f) = *m2.borrow() {
                                f();
                            }
                        },
                    );
                });
                self.header_actions.append(&allow_btn);
            }
        }

        // Direct jump to related section
        if let Some(ref target) = entry.target_page {
            let jump_btn =
                gtk::Button::with_label(&trf!("Go to {page}", page = page_label(target)));
            jump_btn.add_css_class("flat");
            let c2 = self.ctx.clone();
            let dest = target.clone();
            jump_btn.connect_clicked(move |_| {
                c2.invalidate_audit();
                c2.navigate_to(&dest);
            });
            self.header_actions.append(&jump_btn);
        }

        // Copy raw technical payload
        let copy_payload = build_detail_text(entry);
        let copy_btn = gtk::Button::with_label(tr("Copy"));
        copy_btn.add_css_class("flat");
        {
            let text = copy_payload.clone();
            let c2 = self.ctx.clone();
            copy_btn.connect_clicked(move |_| {
                if let Some(display) = gtk::gdk::Display::default() {
                    display.clipboard().set_text(&text);
                    c2.toast(tr("Details copied to the clipboard"));
                }
            });
        }
        self.header_actions.append(&copy_btn);

        self.body_label.set_label(&copy_payload);
        self.widget.set_visible(true);
    }
}

fn build_detail_text(entry: &LogEntry) -> String {
    let mut text = String::new();
    if !entry.title.is_empty() && !entry.raw_details.starts_with(&entry.title) {
        text.push_str(&entry.title);
        if !entry.raw_details.is_empty() {
            text.push('\n');
        }
    }
    text.push_str(&entry.raw_details);
    if let Some(ref live) = entry.edr_live
        && !live.exe_path.is_empty()
        && !text.contains(&live.exe_path)
    {
        text.push_str(&trf!(
            "\nProcess: {process} ({path})",
            process = live.process_name,
            path = live.exe_path
        ));
    }
    text
}

fn clear_box(container: &gtk::Box) {
    while let Some(child) = container.first_child() {
        container.remove(&child);
    }
}
