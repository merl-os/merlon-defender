use crate::ui_helpers::{AppCtx, RefreshSlot};
use aegis_core::edr::browser::{BROWSERS, Mode, Shield};
use gtk4 as gtk;
use libadwaita::{self as adw, prelude::*};
use std::{cell::RefCell, rc::Rc};

const MODES: [Mode; 3] = [Mode::Monitor, Mode::Protect, Mode::Strict];

fn description(mode: Mode) -> &'static str {
    match mode {
        Mode::Monitor => {
            "Registra aperturas sin cerrar procesos. Retira el bloqueo de este escudo."
        }
        Mode::Protect => {
            "Cierra lectores no autorizados en los navegadores seleccionados. Los procesos con UID efectivo 0 quedan exentos."
        }
        Mode::Strict => {
            "Cierra lectores no autorizados incluso si se ejecutan como root. Las rutas autorizadas se permiten también para root."
        }
    }
}

type Fields = Vec<(
    &'static aegis_core::edr::browser::Browser,
    gtk::CheckButton,
    adw::EntryRow,
)>;

pub(super) struct Controls {
    status: adw::ExpanderRow,
    mode: adw::ComboRow,
    fields: Rc<Fields>,
    saved: Rc<RefCell<Option<Shield>>>,
}

fn should_reload(previous: Option<&Shield>, incoming: Option<&Shield>) -> bool {
    incoming.is_some() && previous != incoming
}

impl Controls {
    pub fn update(&self, config: Option<&Shield>, sensor_active: bool) {
        let Some(cfg) = config else {
            self.status
                .set_subtitle("Política sin verificar. Revisa el archivo del escudo.");
            self.status.set_sensitive(false);
            self.saved.replace(None);
            return;
        };
        let suffix = if sensor_active {
            ""
        } else {
            " · Sensor detenido"
        };
        self.status.set_subtitle(&format!(
            "Configuración guardada · {}{suffix}",
            cfg.mode.label()
        ));
        self.status.set_sensitive(true);
        // Keep drafts across polling. An external change must refresh paths and mode together.
        if !should_reload(self.saved.borrow().as_ref(), config) {
            return;
        }
        self.saved.replace(Some(cfg.clone()));
        self.mode
            .set_selected(MODES.iter().position(|m| *m == cfg.mode).unwrap_or(0) as u32);
        for (browser, toggle, row) in self.fields.iter() {
            let paths = cfg.readers.get(browser.id);
            toggle.set_active(paths.is_some());
            row.set_text(
                &paths
                    .map(|p| p.join(", "))
                    .unwrap_or_else(|| browser.example.to_owned()),
            );
        }
    }
}

pub(super) fn group(ctx: &AppCtx, refresh: RefreshSlot) -> (adw::PreferencesGroup, Controls) {
    let group = adw::PreferencesGroup::builder()
        .title("Escudo de credenciales del navegador")
        .build();
    let status = adw::ExpanderRow::builder()
        .title("Cookies, contraseñas y sesiones")
        .subtitle("Consultando la política…")
        .build();
    group.add(&status);
    status.set_sensitive(false);
    let saved = Rc::new(RefCell::new(None::<Shield>));
    let mode = adw::ComboRow::builder().title("Modo").build();
    mode.set_model(Some(&gtk::StringList::new(&MODES.map(Mode::label))));

    status.add_row(&mode);
    let help=adw::ActionRow::builder().title("Aplicaciones autorizadas")
        .subtitle("Selecciona navegadores y escribe las rutas exactas vistas en Actividad, separadas por comas. Las rutas de ejemplo pueden variar. Los demás navegadores solo se monitorizan.")
        .build();
    status.add_row(&help);
    let mut fields = Vec::new();
    for browser in BROWSERS {
        let row = adw::EntryRow::builder().title(browser.label).build();
        let toggle = gtk::CheckButton::builder()
            .tooltip_text(format!("Aplicar bloqueo a {}", browser.label))
            .build();
        toggle.update_property(&[gtk::accessible::Property::Label(browser.label)]);
        row.add_prefix(&toggle);
        toggle
            .bind_property("active", &row, "editable")
            .sync_create()
            .build();
        status.add_row(&row);
        fields.push((browser, toggle, row));
    }
    let footer = adw::ActionRow::builder()
        .title("Política de Tetragon")
        .subtitle("El cambio se conserva tras reiniciar. Aplicarlo reinicia el sensor.")
        .build();
    let apply = gtk::Button::builder()
        .label("Revisar cambios")
        .valign(gtk::Align::Center)
        .build();
    apply.add_css_class("suggested-action");
    footer.add_suffix(&apply);
    status.add_row(&footer);
    let controls = fields
        .iter()
        .map(|(_, _, row)| row.clone())
        .collect::<Vec<_>>();
    let update = move |mode: &adw::ComboRow| {
        let current = MODES[mode.selected() as usize];
        mode.set_subtitle(description(current));
        help.set_visible(current != Mode::Monitor);
        for row in &controls {
            row.set_visible(current != Mode::Monitor);
        }
    };
    update(&mode);
    mode.connect_selected_notify(update);
    let ctx = ctx.clone();
    let fields = Rc::new(fields);
    let controls = Controls {
        status: status.clone(),
        mode: mode.clone(),
        fields: fields.clone(),
        saved: saved.clone(),
    };
    let button = apply.downgrade();
    apply.connect_clicked(move |_| {
        let Some(expected) = saved.borrow().clone() else {
            return;
        };
        let mut cfg = Shield {
            mode: MODES[mode.selected() as usize],
            ..Default::default()
        };
        if cfg.mode != Mode::Monitor {
            for (browser, enabled, row) in fields.iter() {
                if enabled.is_active() {
                    let paths = row.text().split(',').map(|s| s.trim().to_owned()).collect();
                    cfg.readers.insert(browser.id.into(), paths);
                }
            }
        }
        if let Err(message) = cfg.validate() {
            ctx.toast(&message);
            return;
        }
        let dialog = confirmation(&cfg);
        let c = ctx.clone();
        let button = button.clone();
        let refresh = refresh.clone();
        dialog.connect_response(Some("apply"), move |_, _| {
            let Some(widget) = button.upgrade() else {
                return;
            };
            if Shield::installed().as_ref().ok() != Some(&expected) {
                c.toast("La configuración cambió. Revisa las excepciones de nuevo.");
                if let Some(refresh) = refresh.borrow().as_ref() {
                    refresh();
                }
                return;
            }
            widget.set_sensitive(false);
            let task = cfg.clone();
            let c2 = c.clone();
            let refresh = refresh.clone();
            c.spawn_action(
                move || task.apply(true),
                move |out| {
                    widget.set_sensitive(true);
                    c2.toast(&out.message);
                    if let Some(refresh) = refresh.borrow().as_ref() {
                        refresh();
                    }
                },
            );
        });
        dialog.present(Some(&ctx.window));
    });
    (group, controls)
}

fn confirmation(cfg: &Shield) -> adw::AlertDialog {
    let mut text = description(cfg.mode).to_owned();
    if cfg.mode != Mode::Monitor {
        for browser in BROWSERS {
            if let Some(paths) = cfg.readers.get(browser.id) {
                text.push_str(&format!("\n\n{}\n{}", browser.label, paths.join("\n")));
            }
        }
        text.push_str("\n\nComprueba las rutas antes de aplicar. Una ruta incorrecta puede cerrar el navegador y perder trabajo. La excepción identifica una ruta, no verifica la firma del ejecutable.");
    }
    let dialog = adw::AlertDialog::new(
        Some(&format!("¿Aplicar «{}»?", cfg.mode.label())),
        Some(&text),
    );
    dialog.add_response("cancel", "Cancelar");
    dialog.add_response("apply", "Aplicar");
    dialog.set_default_response(Some("cancel"));
    dialog.set_close_response("cancel");
    if cfg.mode != Mode::Monitor {
        dialog.set_response_appearance("apply", adw::ResponseAppearance::Destructive);
    }
    dialog
}

#[test]
fn refresh_preserves_drafts_until_saved_policy_changes() {
    let initial = Shield::default();
    let mut external = Shield {
        mode: Mode::Strict,
        ..Default::default()
    };
    assert!(should_reload(None, Some(&initial)));
    assert!(!should_reload(Some(&initial), Some(&initial)));
    assert!(should_reload(Some(&initial), Some(&external)));
    let old = external.clone();
    external.readers.insert(
        "firefox".into(),
        vec!["/app/lib/firefox/firefox-bin".into()],
    );
    assert!(should_reload(Some(&old), Some(&external)));
}
