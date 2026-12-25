//! Header bar button that unlocks administrator settings once and locks them again.
//! Polkit grants the authorization to this process only and withdraws it after a few minutes.
use crate::ui_helpers::AppCtx;
use adw::prelude::*;
use aegis_core::{l10n::tr, trf};
use gtk::glib::{self, Variant, VariantTy};
use gtk::{gio, gio::DBusConnection};
use gtk4 as gtk;
use libadwaita as adw;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;

const SERVICE: &str = "org.freedesktop.PolicyKit1";
const OBJECT: &str = "/org/freedesktop/PolicyKit1/Authority";
const INTERFACE: &str = "org.freedesktop.PolicyKit1.Authority";

#[derive(Clone)]
pub struct AdminLock(Rc<Inner>);

struct Inner {
    ctx: AppCtx,
    action: String,
    /// The page decides when this is visible, and the lock decides it for the button inside.
    widget: gtk::Box,
    button: gtk::Button,
    icon: gtk::Image,
    label: gtk::Label,
    bus: RefCell<Option<DBusConnection>>,
    /// Whether the system can apply changes at all.
    available: Cell<bool>,
    /// The authentication dialog is open.
    asking: Cell<bool>,
    unlocked: Cell<bool>,
    /// Identifies the temporary authorization, so locking does not affect other programs.
    grant: RefCell<Option<String>>,
    on_change: Box<dyn Fn(bool)>,
}

struct Answer {
    authorized: bool,
    can_ask: bool,
    details: HashMap<String, String>,
}

impl AdminLock {
    /// `on_change` receives whether the settings can be edited. They start locked.
    pub fn new(ctx: &AppCtx, operation: &str, on_change: impl Fn(bool) + 'static) -> Self {
        let icon = gtk::Image::new();
        let label = gtk::Label::new(None);
        let content = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        content.append(&icon);
        content.append(&label);
        let button = gtk::Button::builder()
            .child(&content)
            .visible(false)
            .build();
        let widget = gtk::Box::new(gtk::Orientation::Horizontal, 0);
        widget.append(&button);
        let lock = Self(Rc::new(Inner {
            ctx: ctx.clone(),
            action: aegis_core::system::action_id(operation),
            widget,
            button,
            icon,
            label,
            bus: RefCell::default(),
            available: Cell::new(false),
            asking: Cell::new(false),
            unlocked: Cell::new(false),
            grant: RefCell::default(),
            on_change: Box::new(on_change),
        }));
        let weak = Rc::downgrade(&lock.0);
        lock.0.button.connect_clicked(move |_| {
            if let Some(inner) = weak.upgrade() {
                Self(inner).toggle();
            }
        });
        lock
    }

    pub fn widget(&self) -> &gtk::Box {
        &self.0.widget
    }

    /// Can be hidden where there is little room: the icon and the tooltip remain.
    pub fn label(&self) -> &gtk::Label {
        &self.0.label
    }

    /// Reads the current authorization without asking for anything.
    pub fn refresh(&self, available: bool) {
        self.0.available.set(available);
        if !available {
            self.show(&Answer {
                authorized: false,
                can_ask: false,
                details: HashMap::new(),
            });
            return;
        }
        let lock = self.clone();
        glib::spawn_future_local(async move {
            let answer = lock.check(false).await;
            if !lock.0.asking.get()
                && lock.0.available.get()
                && let Ok(answer) = answer
            {
                lock.show(&answer);
            }
        });
    }

    fn toggle(&self) {
        let lock = self.clone();
        self.0.button.set_sensitive(false);
        glib::spawn_future_local(async move {
            if lock.0.unlocked.get() {
                if let Err(e) = lock.revoke().await {
                    lock.0
                        .ctx
                        .toast(&trf!("Could not lock. {error}", error = reason(e)));
                }
                lock.refresh(true);
                return;
            }
            lock.0.asking.set(true);
            let answer = lock.check(true).await;
            lock.0.asking.set(false);
            match answer {
                Ok(answer) if answer.authorized => lock.show(&answer),
                Ok(answer) => {
                    // Closing the dialog is a decision and needs no message.
                    if !answer.details.contains_key("polkit.dismissed") {
                        lock.0.ctx.toast(tr("The password could not be checked."));
                    }
                    lock.refresh(true);
                }
                Err(e) => {
                    lock.0
                        .ctx
                        .toast(&trf!("Could not unlock. {error}", error = reason(e)));
                    lock.0.button.set_sensitive(true);
                }
            }
        });
    }

    fn show(&self, answer: &Answer) {
        let inner = &self.0;
        let grant = answer.details.get("polkit.temporary_authorization_id");
        let (icon, label, tooltip) = if answer.authorized {
            (
                "changes-allow-symbolic",
                tr("Lock"),
                tr("The settings lock themselves after a few minutes"),
            )
        } else if answer.can_ask {
            (
                "changes-prevent-symbolic",
                tr("Unlock"),
                tr("Authenticate to change these settings"),
            )
        } else {
            (
                "changes-prevent-symbolic",
                tr("Locked"),
                tr("This session cannot change these settings"),
            )
        };
        inner.icon.set_icon_name(Some(icon));
        inner.label.set_label(label);
        inner.button.set_tooltip_text(Some(tooltip));
        inner
            .button
            .set_sensitive(answer.authorized || answer.can_ask);
        // A system rule can allow the change permanently: then there is nothing to lock.
        inner
            .button
            .set_visible(inner.available.get() && (!answer.authorized || grant.is_some()));
        inner.grant.replace(grant.cloned());
        if inner.unlocked.replace(answer.authorized) != answer.authorized {
            (inner.on_change)(answer.authorized);
        }
    }

    /// Connects to the system bus the first time and follows the changes that Polkit announces.
    async fn bus(&self) -> Result<DBusConnection, glib::Error> {
        if let Some(bus) = self.0.bus.borrow().clone() {
            return Ok(bus);
        }
        let bus = gio::bus_get_future(gio::BusType::System).await?;
        if self.0.bus.replace(Some(bus.clone())).is_none() {
            let weak = Rc::downgrade(&self.0);
            // The subscription lasts as long as the application.
            let _ = bus.signal_subscribe(
                Some(SERVICE),
                Some(INTERFACE),
                Some("Changed"),
                Some(OBJECT),
                None,
                gio::DBusSignalFlags::NONE,
                move |_, _, _, _, _, _| {
                    if let Some(inner) = weak.upgrade() {
                        let available = inner.available.get();
                        Self(inner).refresh(available);
                    }
                },
            );
        }
        Ok(bus)
    }

    async fn check(&self, ask: bool) -> Result<Answer, glib::Error> {
        let args = (
            this_process(),
            self.0.action.as_str(),
            HashMap::<String, String>::new(),
            u32::from(ask),
            "",
        )
            .to_variant();
        // The user may take as long as needed to type the password.
        let reply = self
            .call("CheckAuthorization", &args, Some("((bba{ss}))"), i32::MAX)
            .await?;
        let (authorized, can_ask, details) =
            reply.child_value(0).get().expect("checked reply type");
        Ok(Answer {
            authorized,
            can_ask,
            details,
        })
    }

    async fn revoke(&self) -> Result<(), glib::Error> {
        let grant = self.0.grant.borrow().clone();
        if let Some(grant) = grant {
            self.call(
                "RevokeTemporaryAuthorizationById",
                &(grant,).to_variant(),
                None,
                5_000,
            )
            .await?;
        }
        Ok(())
    }

    async fn call(
        &self,
        method: &str,
        args: &Variant,
        reply: Option<&str>,
        timeout: i32,
    ) -> Result<Variant, glib::Error> {
        self.bus()
            .await?
            .call_future(
                Some(SERVICE),
                OBJECT,
                INTERFACE,
                method,
                Some(args),
                reply.map(|ty| VariantTy::new(ty).expect("valid type")),
                gio::DBusCallFlags::ALLOW_INTERACTIVE_AUTHORIZATION,
                timeout,
            )
            .await
    }
}

/// Leaves out the technical name that D-Bus puts before the message.
fn reason(mut error: glib::Error) -> String {
    gio::DBusError::strip_remote_error(&mut error);
    error.message().to_string()
}

/// `pkexec` checks the process that starts it, so the authorization has to belong to this one.
fn this_process() -> (String, HashMap<String, Variant>) {
    let stat = std::fs::read_to_string("/proc/self/stat").unwrap_or_default();
    let details = HashMap::from([
        ("pid".into(), std::process::id().to_variant()),
        ("start-time".into(), start_time(&stat).to_variant()),
    ]);
    ("unix-process".into(), details)
}

/// The program name can contain spaces and parentheses, so count from its end.
fn start_time(stat: &str) -> u64 {
    stat.rsplit_once(')')
        .and_then(|(_, rest)| rest.split_whitespace().nth(19)?.parse().ok())
        .unwrap_or(0)
}

/// Blocks the settings of a page. The scroll area stays active so they can still be read.
pub fn set_editable(page: &adw::PreferencesPage, editable: bool) {
    let mut pending = vec![page.clone().upcast::<gtk::Widget>()];
    while let Some(widget) = pending.pop() {
        if let Some(scroll) = widget.downcast_ref::<gtk::ScrolledWindow>() {
            let content = scroll.child().and_then(|view| view.first_child());
            if let Some(content) = content {
                content.set_sensitive(editable);
                return;
            }
        }
        let mut child = widget.first_child();
        while let Some(next) = child {
            child = next.next_sibling();
            pending.push(next);
        }
    }
    page.set_sensitive(editable);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn start_time_ignores_what_the_program_name_contains() {
        let fields: Vec<String> = (4..=52).map(|n| (n * 10).to_string()).collect();
        let stat = format!("7 (a b) c) S {}", fields.join(" "));
        assert_eq!(start_time(&stat), 220);
        assert_eq!(start_time("unexpected"), 0);
    }

    #[test]
    fn the_request_has_the_types_that_polkit_expects() {
        let args = (
            this_process(),
            "io.github.catunlock.aegis.dns",
            HashMap::<String, String>::new(),
            1u32,
            "",
        )
            .to_variant();
        assert_eq!(args.type_().as_str(), "((sa{sv})sa{ss}us)");
        assert!(start_time(&std::fs::read_to_string("/proc/self/stat").unwrap()) > 0);
    }
}
