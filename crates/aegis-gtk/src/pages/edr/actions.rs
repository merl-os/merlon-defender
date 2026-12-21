use crate::ui_helpers::{AppCtx, prompt_single_input};
use aegis_core::{
    edr::{self, EdrStatus},
    model::ActionOutcome,
    services::{self, ServiceAction, ServiceScope},
};
use gtk4::{Button, prelude::*};
use std::{cell::RefCell, rc::Rc};

pub(super) struct Buttons {
    pub test: Button,
    pub ignore: Button,
    pub install: Button,
    pub remove: Button,
    pub deploy: Button,
    pub service: Button,
}

fn run(
    ctx: &AppCtx,
    button: &Button,
    refresh: &Rc<dyn Fn()>,
    message: &str,
    task: impl FnOnce() -> ActionOutcome + Send + 'static,
) {
    button.set_sensitive(false);
    ctx.toast(message);
    let button = button.clone();
    let done = ctx.clone();
    let refresh = refresh.clone();
    ctx.spawn_action(task, move |out| {
        button.set_sensitive(true);
        done.toast(&out.message);
        refresh();
    });
}

impl Buttons {
    pub fn connect(
        self,
        ctx: &AppCtx,
        state: Rc<RefCell<Option<EdrStatus>>>,
        refresh: &Rc<dyn Fn()>,
    ) {
        let wire = |button: Button, message: &'static str, task: fn() -> ActionOutcome| {
            let ctx = ctx.clone();
            let refresh = refresh.clone();
            button.connect_clicked(move |btn| run(&ctx, btn, &refresh, message, task));
        };
        wire(
            self.test,
            "Probando las siete detecciones…",
            edr::run_edr_purple_self_test,
        );
        wire(self.install, "Instalando reglas de auditoría…", || {
            edr::install_auditd_rules(true)
        });
        wire(self.remove, "Quitando reglas de auditoría…", || {
            edr::uninstall_auditd_rules(true)
        });
        {
            let ctx = ctx.clone();
            let refresh = refresh.clone();
            self.ignore.connect_clicked(move |_| {
                let done = ctx.clone();
                let refresh = refresh.clone();
                prompt_single_input(
                    &ctx.window,
                    "Añadir excepción",
                    "Indica el nombre del proceso que quieres excluir de las detecciones.",
                    "Ej. backup-tool",
                    "Añadir",
                    false,
                    move |name| {
                        let c = done.clone();
                        let refresh = refresh.clone();
                        done.spawn_action(
                            move || edr::add_ignored_process(&name),
                            move |out| {
                                c.toast(&out.message);
                                refresh();
                            },
                        );
                    },
                );
            });
        }
        {
            let ctx = ctx.clone();
            let refresh = refresh.clone();
            let state = state.clone();
            self.deploy.connect_clicked(move |btn| {
                let Some(enforce) = state
                    .borrow()
                    .as_ref()
                    .map(|s| s.config.tetragon_enforce_sigkill)
                else {
                    return;
                };
                run(
                    &ctx,
                    btn,
                    &refresh,
                    "Aplicando la configuración del sensor…",
                    move || edr::stage_tetragon_policy(enforce, true),
                );
            });
        }
        let ctx = ctx.clone();
        let refresh = refresh.clone();
        self.service.connect_clicked(move |btn| {
            let Some(active) = state.borrow().as_ref().map(|s| s.tetragon_active) else {
                return;
            };
            let verb = if active {
                ServiceAction::Stop
            } else {
                ServiceAction::Start
            };
            run(
                &ctx,
                btn,
                &refresh,
                &format!("{} aegis-tetragon.service…", verb.label()),
                move || {
                    services::control_service(
                        "aegis-tetragon.service",
                        ServiceScope::System,
                        verb,
                        true,
                    )
                },
            );
        });
    }
}
