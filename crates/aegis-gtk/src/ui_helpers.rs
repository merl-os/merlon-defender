use crate::audit_cache::{AuditCache, Request, View};
use adw::prelude::*;
use aegis_core::AegisEngine;
use aegis_core::model::SystemSnapshot;
use gtk4 as gtk;
use libadwaita as adw;
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Instant;

pub type RefreshSlot = Rc<RefCell<Option<Rc<dyn Fn()>>>>;
type Navigator = Box<dyn Fn(&str)>;
type NoticeOpener = Box<dyn Fn(i64)>;
type BadgeRefresher = Box<dyn Fn()>;

/// Shared UI context passed to every GTK4 / Libadwaita page.
#[derive(Clone)]
pub struct AppCtx {
    pub engine: Arc<AegisEngine>,
    pub window: adw::ApplicationWindow,
    pub toast_overlay: adw::ToastOverlay,
    audit: Rc<RefCell<AuditCache<SystemSnapshot>>>,
    navigate_cb: Rc<RefCell<Option<Navigator>>>,
    notice_opener_cb: Rc<RefCell<Option<NoticeOpener>>>,
    badge_refresh_cb: Rc<RefCell<Option<BadgeRefresher>>>,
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
            notice_opener_cb: Rc::new(RefCell::new(None)),
            badge_refresh_cb: Rc::new(RefCell::new(None)),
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

    pub fn set_notice_opener(&self, cb: impl Fn(i64) + 'static) {
        *self.notice_opener_cb.borrow_mut() = Some(Box::new(cb));
    }

    pub fn open_notice(&self, time: i64) {
        if let Some(ref cb) = *self.notice_opener_cb.borrow() {
            cb(time);
        }
    }

    pub fn set_badge_refresher(&self, cb: impl Fn() + 'static) {
        *self.badge_refresh_cb.borrow_mut() = Some(Box::new(cb));
    }

    pub fn refresh_badges(&self) {
        if let Some(ref cb) = *self.badge_refresh_cb.borrow() {
            cb();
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
        let request = self
            .audit
            .borrow_mut()
            .request(view, Instant::now(), Box::new(render));
        match request {
            Request::Hit(snapshot, render) => render(snapshot),
            Request::Waiting => {}
            Request::Start => {
                let ctx = self.clone();
                gtk::glib::spawn_future_local(async move {
                    loop {
                        let engine = Arc::clone(&ctx.engine);
                        let Ok(snapshot) = gtk::gio::spawn_blocking(move || engine.inspect()).await
                        else {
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
            })
            .await;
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

/// Adds or removes a CSS class.
pub fn set_css_class(widget: &impl IsA<gtk::Widget>, class: &str, enabled: bool) {
    if enabled {
        widget.add_css_class(class);
    } else {
        widget.remove_css_class(class);
    }
}

/// Removes all child widgets from a `gtk::Box`.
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
    let field = if is_password {
        Field::Password(placeholder)
    } else {
        Field::Text(placeholder)
    };
    prompt_fields(parent, heading, body, [field], confirm_label, move |[v]| {
        on_confirm(v)
    });
}

pub enum Field<'a> {
    Text(&'a str),
    Password(&'a str),
    NewPassword(&'a str),
}

fn input_value(value: &str, password: bool) -> String {
    if password { value } else { value.trim() }.to_owned()
}

fn password_pair(entry: &gtk::PasswordEntry, container: &gtk::Box, dialog: &adw::AlertDialog) {
    let repeat = gtk::PasswordEntry::new();
    repeat.set_show_peek_icon(true);
    repeat.set_placeholder_text(Some("Repite la contraseña"));
    container.append(&repeat);
    let error = gtk::Label::new(Some("Las contraseñas no coinciden"));
    error.add_css_class("error");
    error.add_css_class("caption");
    error.set_visible(false);
    container.append(&error);
    dialog.set_response_enabled("ok", false);
    for input in [entry, &repeat] {
        let first = entry.downgrade();
        let second = repeat.downgrade();
        let dialog = dialog.downgrade();
        let error = error.clone();
        input.connect_changed(move |_| {
            let (Some(a), Some(b), Some(d)) = (first.upgrade(), second.upgrade(), dialog.upgrade())
            else {
                return;
            };
            let matches = !a.text().is_empty() && a.text() == b.text();
            error.set_visible(!b.text().is_empty() && !matches);
            d.set_response_enabled("ok", matches);
        });
    }
}

pub fn prompt_fields<const N: usize>(
    parent: &adw::ApplicationWindow,
    heading: &str,
    body: &str,
    fields: [Field<'_>; N],
    confirm_label: &str,
    on_confirm: impl Fn([String; N]) + 'static,
) {
    let dialog = adw::AlertDialog::new(Some(heading), Some(body));
    dialog.add_response("cancel", "Cancelar");
    dialog.add_response("ok", confirm_label);
    dialog.set_response_appearance("ok", adw::ResponseAppearance::Suggested);
    dialog.set_default_response(Some("ok"));
    dialog.set_close_response("cancel");
    let vbox = gtk::Box::new(gtk::Orientation::Vertical, 8);
    vbox.set_margin_top(6);
    let getters = fields.map(|field| -> Box<dyn Fn() -> String> {
        match field {
            Field::Text(label) => {
                let entry = gtk::Entry::new();
                entry.set_placeholder_text(Some(label));
                vbox.append(&entry);
                Box::new(move || input_value(&entry.text(), false))
            }
            Field::Password(label) | Field::NewPassword(label) => {
                let entry = gtk::PasswordEntry::new();
                entry.set_show_peek_icon(true);
                entry.set_placeholder_text(Some(label));
                vbox.append(&entry);
                if matches!(field, Field::NewPassword(_)) {
                    password_pair(&entry, &vbox, &dialog);
                }
                Box::new(move || input_value(&entry.text(), true))
            }
        }
    });
    dialog.set_extra_child(Some(&vbox));
    dialog.connect_response(None, move |_, response| {
        if response == "ok" {
            let values = std::array::from_fn(|i| getters[i]());
            if !values[0].is_empty() {
                on_confirm(values);
            }
        }
    });
    dialog.present(Some(parent));
}

pub fn prompt_two_inputs(
    parent: &adw::ApplicationWindow,
    heading: &str,
    body: &str,
    fields: [Field<'_>; 2],
    confirm_label: &str,
    on_confirm: impl Fn(String, String) + 'static,
) {
    prompt_fields(
        parent,
        heading,
        body,
        fields,
        confirm_label,
        move |[a, b]| on_confirm(a, b),
    );
}

#[test]
fn passwords_are_not_normalized_like_names() {
    assert_eq!(input_value("  clave  ", true), "  clave  ");
    assert_eq!(input_value("  nombre  ", false), "nombre");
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
.aegis-vaults .aegis-pill {
    font-size: 0.7em;
}
.aegis-protection-card {
    padding: 16px 6px;
    border-radius: 14px;
    background: alpha(@window_fg_color, 0.055);
}
.aegis-protection-card:hover {
    background: alpha(@accent_color, 0.09);
}
.aegis-protection-card:checked {
    background: alpha(@accent_color, 0.14);
    color: @accent_color;
    box-shadow: inset 0 0 0 2px alpha(@accent_color, 0.65);
}
.aegis-metric {
    padding: 12px 4px;
    margin-top: 12px;
}
.aegis-metric-btn {
    padding: 0;
    border-radius: 12px;
}
.aegis-sidebar-badge {
    font-size: 10px;
    padding: 2px 7px;
    min-width: 18px;
}
.aegis-filter-bar {
    margin-bottom: 12px;
}
.aegis-raw-log {
    font-family: monospace;
    font-size: 12px;
    opacity: 0.88;
}
.aegis-log-toolbar {
    padding: 10px 14px 8px 14px;
    border-bottom: 1px solid alpha(@window_fg_color, 0.08);
}
.aegis-chip {
    font-size: 12px;
    padding: 3px 10px;
    min-height: 26px;
    border-radius: 6px;
}
.aegis-log-list {
    background-color: transparent;
}
.aegis-log-list > row {
    padding: 0;
    border-bottom: 1px solid alpha(@window_fg_color, 0.06);
}
.aegis-log-row {
    padding: 6px 14px;
}
.aegis-log-dot {
    min-width: 6px;
    min-height: 6px;
    border-radius: 999px;
}
.aegis-log-dot-crit {
    background-color: @error_color;
}
.aegis-log-dot-warn {
    background-color: @warning_color;
}
.aegis-log-dot-accent {
    background-color: @accent_bg_color;
}
.aegis-log-dot-empty {
    background-color: transparent;
}
.aegis-log-time {
    font-family: monospace;
    font-size: 12px;
    opacity: 0.65;
}
.aegis-log-sev {
    font-family: monospace;
    font-size: 11px;
    font-weight: 700;
    padding: 1px 6px;
    border-radius: 4px;
}
.aegis-log-sev-crit {
    background-color: alpha(@error_color, 0.18);
    color: @error_color;
}
.aegis-log-sev-warn {
    background-color: alpha(@warning_color, 0.18);
    color: @warning_color;
}
.aegis-log-sev-ok {
    background-color: alpha(@success_color, 0.16);
    color: @success_color;
}
.aegis-log-sev-info {
    background-color: alpha(@window_fg_color, 0.09);
    color: alpha(@window_fg_color, 0.72);
}
.aegis-log-src {
    font-family: monospace;
    font-size: 11px;
    font-weight: 600;
    opacity: 0.70;
}
.aegis-log-msg {
    font-size: 13px;
}
.aegis-log-msg-unread {
    font-weight: 700;
}
.aegis-log-sub {
    font-size: 12px;
    opacity: 0.62;
}
.aegis-log-detail {
    border-top: 1px solid alpha(@window_fg_color, 0.14);
    background-color: alpha(@window_fg_color, 0.03);
}
.aegis-log-detail-header {
    padding: 8px 14px;
    border-bottom: 1px solid alpha(@window_fg_color, 0.08);
}
.aegis-log-detail-body {
    padding: 10px 14px;
}
.aegis-flat-summary {
    background-color: transparent;
    border-top: 1px solid alpha(@window_fg_color, 0.08);
}
.aegis-flat-summary > row {
    padding: 0;
    border-bottom: 1px solid alpha(@window_fg_color, 0.06);
}
/* Adwaita also turns the arrow of collapsed rows inside an expanded one. */
row.expander:checked row.expander:not(:checked) image.expander-row-arrow {
    -gtk-icon-transform: rotate(0.5turn);
    color: inherit;
    opacity: 0.55;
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
