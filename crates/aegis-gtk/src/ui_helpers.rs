use crate::audit_cache::{AuditCache, Request, View};
use aegis_core::model::SystemSnapshot;
use std::time::Instant;
use aegis_core::AegisEngine;
use adw::prelude::*;
use gtk4 as gtk;
use libadwaita as adw;
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;

/// Shared UI context passed to every GTK4 / Libadwaita page.
#[derive(Clone)]
pub struct AppCtx {
    pub engine: Arc<AegisEngine>,
    pub window: adw::ApplicationWindow,
    pub toast_overlay: adw::ToastOverlay,
    audit: Rc<RefCell<AuditCache<SystemSnapshot>>>,
    navigate_cb: Rc<RefCell<Option<Box<dyn Fn(&str)>>>>,
}

impl AppCtx {
    pub fn new(
        engine: Arc<AegisEngine>,
        window: adw::ApplicationWindow,
        toast_overlay: adw::ToastOverlay,
    ) -> Self {
        Self {
            engine,
            window,
            toast_overlay,
            audit: Rc::new(RefCell::new(AuditCache::new())),
            navigate_cb: Rc::new(RefCell::new(None)),
        }
    }

    pub fn set_navigator(&self, cb: impl Fn(&str) + 'static) {
        *self.navigate_cb.borrow_mut() = Some(Box::new(cb));
    }

    pub fn navigate_to(&self, page_id: &str) {
        if let Some(ref cb) = *self.navigate_cb.borrow() {
            cb(page_id);
        }
    }

    pub fn toast(&self, message: &str) {
        let toast = adw::Toast::new(message);
        toast.set_timeout(4);
        self.toast_overlay.add_toast(toast);
    }

    pub fn invalidate_audit(&self) {
        self.audit.borrow_mut().invalidate();
    }

    pub fn inspect(&self, view: View, render: impl FnOnce(SystemSnapshot) + 'static) {
        let request = self.audit.borrow_mut().request(view, Instant::now(), Box::new(render));
        match request {
            Request::Hit(snapshot, render) => render(snapshot),
            Request::Waiting => {}
            Request::Start => {
                let ctx = self.clone();
                gtk::glib::spawn_future_local(async move {
                    loop {
                        let engine = Arc::clone(&ctx.engine);
                        let Ok(snapshot) = gtk::gio::spawn_blocking(move || engine.inspect()).await else {
                            *ctx.audit.borrow_mut() = AuditCache::new();
                            ctx.toast("No se pudo completar la auditoría. Vuelve a actualizar.");
                            return;
                        };
                        let callbacks = ctx.audit.borrow_mut().finish(Instant::now(), &snapshot);
                        if let Some(callbacks) = callbacks {
                            for render in callbacks {
                                render(snapshot.clone());
                            }
                            return;
                        }
                    }
                });
            }
        }
    }

    /// Even a failed action can have applied part of a change.
    pub fn spawn_action<F, C>(&self, work: F, on_done: C)
    where
        F: FnOnce() -> aegis_core::model::ActionOutcome + Send + 'static,
        C: FnOnce(aegis_core::model::ActionOutcome) + 'static,
    {
        self.invalidate_audit();
        let ctx = self.clone();
        gtk::glib::spawn_future_local(async move {
            let result = gtk::gio::spawn_blocking(move || {
                let outcome = work();
                aegis_core::history::record_outcome(aegis_core::history::Origin::Gtk, &outcome);
                outcome
            }).await;
            ctx.invalidate_audit();
            if let Ok(value) = result {
                on_done(value);
            }
        });
    }

    /// Runs a blocking operation on `gio`'s thread pool and delivers the result back to the GTK main thread.
    pub fn spawn_bg<T, F, C>(&self, work: F, on_done: C)
    where
        T: Send + 'static,
        F: FnOnce() -> T + Send + 'static,
        C: FnOnce(T) + 'static,
    {
        gtk::glib::spawn_future_local(async move {
            if let Ok(res) = gtk::gio::spawn_blocking(work).await {
                on_done(res);
            }
        });
    }
}

/// Keep controls inactive until the first result and ignore out-of-order replies.
pub struct PageLoader {
    page: gtk::glib::WeakRef<adw::PreferencesPage>,
    current: RefCell<Rc<()>>,
}

impl PageLoader {
    pub fn new(page: &adw::PreferencesPage) -> Self {
        page.set_sensitive(false);
        Self {
            page: page.downgrade(),
            current: RefCell::new(Rc::new(())),
        }
    }

    pub fn load<T, F, C>(&self, ctx: &AppCtx, work: F, render: C)
    where
        T: Send + 'static,
        F: FnOnce() -> T + Send + 'static,
        C: FnOnce(T) + 'static,
    {
        let token = Rc::new(());
        self.current.replace(Rc::clone(&token));
        let current = Rc::downgrade(&token);
        let page = self.page.clone();
        let ctx = ctx.clone();
        gtk::glib::spawn_future_local(async move {
            let result = gtk::gio::spawn_blocking(work).await;
            if current.upgrade().is_none() {
                return;
            }
            if let Some(page) = page.upgrade() {
                match result {
                    Ok(value) => {
                        render(value);
                        page.set_sensitive(true);
                    }
                    Err(_) => ctx.toast("No se pudo cargar la sección. Vuelve a actualizar."),
                }
            }
        });
    }
}

/// Small Libadwaita status pill label (`success`, `warning`, `error`, `accent`, `dim`).
pub fn status_pill(text: &str, style_class: &str) -> gtk::Label {
    let lbl = gtk::Label::new(Some(text));
    lbl.add_css_class("aegis-pill");
    lbl.add_css_class(style_class);
    lbl.set_valign(gtk::Align::Center);
    lbl
}

/// Removes all child widgets from a `gtk::Box`.
#[allow(dead_code)]
pub fn clear_box(container: &gtk::Box) {
    while let Some(child) = container.first_child() {
        container.remove(&child);
    }
}

/// Removes all child rows from a `gtk::ListBox`.
pub fn clear_listbox(list: &gtk::ListBox) {
    while let Some(child) = list.first_child() {
        list.remove(&child);
    }
}

/// Native Adwaita modal input dialog (supports normal text or password entry).
pub fn prompt_single_input(
    parent: &adw::ApplicationWindow,
    heading: &str,
    body: &str,
    placeholder: &str,
    confirm_label: &str,
    is_password: bool,
    on_confirm: impl Fn(String) + 'static,
) {
    let dialog = adw::AlertDialog::new(Some(heading), Some(body));
    dialog.add_response("cancel", "Cancelar");
    dialog.add_response("ok", confirm_label);
    dialog.set_response_appearance("ok", adw::ResponseAppearance::Suggested);
    dialog.set_default_response(Some("ok"));
    dialog.set_close_response("cancel");

    let getter: Rc<dyn Fn() -> String> = if is_password {
        let entry = gtk::PasswordEntry::new();
        entry.set_show_peek_icon(true);
        entry.set_placeholder_text(Some(placeholder));
        dialog.set_extra_child(Some(&entry));
        let e = entry.clone();
        Rc::new(move || e.text().to_string())
    } else {
        let entry = gtk::Entry::new();
        entry.set_placeholder_text(Some(placeholder));
        dialog.set_extra_child(Some(&entry));
        let e = entry.clone();
        Rc::new(move || e.text().to_string())
    };

    dialog.connect_response(None, move |_dlg, response| {
        if response == "ok" {
            let value = getter().trim().to_string();
            if !value.is_empty() {
                on_confirm(value);
            }
        }
    });

    dialog.present(Some(parent));
}

/// Native Adwaita modal dialog with two input fields (e.g. IP/CIDR + optional label, or Password + Confirm).
pub fn prompt_two_inputs(
    parent: &adw::ApplicationWindow,
    heading: &str,
    body: &str,
    placeholder1: &str,
    placeholder2: &str,
    confirm_label: &str,
    is_password: bool,
    on_confirm: impl Fn(String, String) + 'static,
) {
    let dialog = adw::AlertDialog::new(Some(heading), Some(body));
    dialog.add_response("cancel", "Cancelar");
    dialog.add_response("ok", confirm_label);
    dialog.set_response_appearance("ok", adw::ResponseAppearance::Suggested);
    dialog.set_default_response(Some("ok"));
    dialog.set_close_response("cancel");

    let vbox = gtk::Box::new(gtk::Orientation::Vertical, 8);
    vbox.set_margin_top(6);

    let getter: Rc<dyn Fn() -> (String, String)> = if is_password {
        let e1 = gtk::PasswordEntry::new();
        e1.set_show_peek_icon(true);
        e1.set_placeholder_text(Some(placeholder1));
        let e2 = gtk::PasswordEntry::new();
        e2.set_show_peek_icon(true);
        e2.set_placeholder_text(Some(placeholder2));
        vbox.append(&e1);
        vbox.append(&e2);
        Rc::new(move || (e1.text().to_string(), e2.text().to_string()))
    } else {
        let e1 = gtk::Entry::new();
        e1.set_placeholder_text(Some(placeholder1));
        let e2 = gtk::Entry::new();
        e2.set_placeholder_text(Some(placeholder2));
        vbox.append(&e1);
        vbox.append(&e2);
        Rc::new(move || (e1.text().to_string(), e2.text().to_string()))
    };

    dialog.set_extra_child(Some(&vbox));

    dialog.connect_response(None, move |_dlg, response| {
        if response == "ok" {
            let (v1, v2) = getter();
            let v1 = v1.trim().to_string();
            let v2 = v2.trim().to_string();
            if !v1.is_empty() {
                on_confirm(v1, v2);
            }
        }
    });

    dialog.present(Some(parent));
}

/// Custom subtle CSS layered on top of Libadwaita (adapts cleanly to both Light & Dark themes!).
pub const AEGIS_GTK_CSS: &str = r#"
.aegis-pill {
    font-size: 11px;
    font-weight: 700;
    padding: 3px 10px;
    border-radius: 999px;
}
.aegis-pill-ok {
    background-color: alpha(@success_color, 0.18);
    color: @success_color;
}
.aegis-pill-warn {
    background-color: alpha(@warning_color, 0.20);
    color: @warning_color;
}
.aegis-pill-err {
    background-color: alpha(@error_color, 0.20);
    color: @error_color;
}
.aegis-pill-accent {
    background-color: alpha(@accent_bg_color, 0.22);
    color: @accent_color;
}
.aegis-pill-muted {
    background-color: alpha(@window_fg_color, 0.10);
    color: alpha(@window_fg_color, 0.72);
}
.aegis-score {
    font-size: 30px;
    font-weight: 800;
}
.aegis-metric {
    padding: 12px 4px;
    margin-top: 12px;
}
.sidebar-section-label {
    font-size: 11px;
    font-weight: 700;
    letter-spacing: 0.02em;
    opacity: 0.62;
    margin-top: 12px;
    margin-bottom: 4px;

}
"#;
