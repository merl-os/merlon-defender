//! Applies each DNS setting as soon as it changes, without an «Aplicar» button.
use crate::ui_helpers::{AppCtx, RefreshSlot};
use aegis_core::config::AegisConfig;
use aegis_core::model::ActionOutcome;
use gtk4::glib;
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

/// Changes made within this time share one authorization and one Blocky restart.
const SETTLE: Duration = Duration::from_millis(700);

#[derive(Clone)]
pub(super) struct Instant {
    ctx: AppCtx,
    refresh: RefreshSlot,
    /// Shared by both tabs because every request rewrites the same system files.
    busy: Rc<Cell<bool>>,
    timer: Rc<RefCell<Option<glib::SourceId>>>,
}

impl Instant {
    pub(super) fn new(ctx: AppCtx, refresh: RefreshSlot, busy: Rc<Cell<bool>>) -> Self {
        Self {
            ctx,
            refresh,
            busy,
            timer: Rc::default(),
        }
    }

    /// Waits for the controls to settle and applies what `pending` returns at that moment.
    /// `done` receives the requested settings and whether the system accepted them.
    pub(super) fn schedule<T: Clone + Send + 'static>(
        &self,
        pending: impl Fn() -> Option<T> + 'static,
        apply: fn(&T, &AegisConfig, bool) -> ActionOutcome,
        done: impl Fn(T, bool) + 'static,
    ) {
        if let Some(previous) = self.timer.take() {
            previous.remove();
        }
        let this = self.clone();
        let done = Rc::new(done);
        let source = glib::timeout_add_local(SETTLE, move || {
            if this.busy.get() {
                return glib::ControlFlow::Continue;
            }
            this.timer.take();
            if let Some(settings) = pending() {
                this.run(settings, apply, Rc::clone(&done));
            }
            glib::ControlFlow::Break
        });
        self.timer.replace(Some(source));
    }

    fn run<T: Clone + Send + 'static>(
        &self,
        settings: T,
        apply: fn(&T, &AegisConfig, bool) -> ActionOutcome,
        done: Rc<impl Fn(T, bool) + 'static>,
    ) {
        self.busy.set(true);
        let engine = Arc::clone(&self.ctx.engine);
        let requested = settings.clone();
        let this = self.clone();
        self.ctx.spawn_action(
            move || apply(&settings, &engine.config, true),
            move |out| {
                this.busy.set(false);
                this.ctx.toast(&out.message);
                done(requested, out.success);
                this.ctx.refresh_badges();
                if let Some(ref refresh) = *this.refresh.borrow() {
                    refresh();
                }
            },
        );
    }
}
