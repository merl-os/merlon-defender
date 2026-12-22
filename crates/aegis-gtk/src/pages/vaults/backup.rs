use crate::ui_helpers::{AppCtx, Field, RefreshSlot, prompt_fields};
use adw::prelude::*;
use aegis_core::{
    env::RealEnv,
    wallet::{self, recovery},
};
use gtk4 as gtk;
use libadwaita as adw;
use std::path::PathBuf;

#[derive(Clone, Copy, PartialEq)]
enum Operation {
    Export,
    Verify,
    Restore,
}

pub(super) fn attach(
    ctx: &AppCtx,
    page: &adw::PreferencesPage,
    refresh: &RefreshSlot,
) -> gtk::Button {
    let group = adw::PreferencesGroup::builder()
        .title("Recuperación de la cartera")
        .description("La copia protege las claves. Guarda los archivos de las bóvedas por separado y renueva la copia cuando añadas o cambies claves.")
        .build();
    page.add(&group);
    let add = |title: &str, body: &str, icon: &str, label: &str, op: Operation| {
        let row = adw::ActionRow::builder()
            .title(title)
            .subtitle(body)
            .build();
        row.add_prefix(&super::icon(None, icon));
        let button = gtk::Button::with_label(label);
        button.set_valign(gtk::Align::Center);
        row.add_suffix(&button);
        row.set_activatable_widget(Some(&button));
        group.add(&row);
        let ctx = ctx.clone();
        let refresh = refresh.clone();
        button.connect_clicked(move |_| {
            let ctx = ctx.clone();
            let refresh = refresh.clone();
            gtk::glib::spawn_future_local(async move {
                let chooser = gtk::FileDialog::builder()
                    .title(title_for(op))
                    .modal(true)
                    .build();
                let file = if op == Operation::Export {
                    chooser.set_initial_name(Some("cartera-aegis.keyring"));
                    chooser.save_future(Some(&ctx.window)).await
                } else {
                    chooser.open_future(Some(&ctx.window)).await
                };
                match file {
                    Ok(file) => match file.path() {
                        Some(path) => ask(&ctx, refresh, op, path),
                        None => ctx.toast("Elige un archivo local o un dispositivo montado."),
                    },
                    Err(e) if e.matches(gtk::DialogError::Dismissed) => (),
                    Err(e) => ctx.toast(&format!("No se pudo seleccionar el archivo. {e}")),
                }
            });
        });
        button
    };
    let export = add(
        "Copia cifrada",
        "Guárdala en otro dispositivo con una contraseña distinta.",
        "document-save-as-symbolic",
        "Crear copia…",
        Operation::Export,
    );
    export.set_sensitive(false);
    add(
        "Comprobar una copia",
        "Comprueba la contraseña y las claves sin modificar la cartera.",
        "emblem-ok-symbolic",
        "Comprobar…",
        Operation::Verify,
    );
    add(
        "Recuperar las claves",
        "Usa la copia para volver a acceder con una clave maestra nueva.",
        "document-revert-symbolic",
        "Restaurar…",
        Operation::Restore,
    );
    export
}

fn title_for(op: Operation) -> &'static str {
    match op {
        Operation::Export => "Crear una copia cifrada",
        Operation::Verify => "Comprobar la copia",
        Operation::Restore => "Restaurar la cartera",
    }
}

fn ask(ctx: &AppCtx, refresh: RefreshSlot, op: Operation, path: PathBuf) {
    let replace = op == Operation::Restore && wallet::wallet_exists();
    let context = ctx.clone();
    let run = move |current: String, new: String| {
        let path = path.clone();
        let done = context.clone();
        let refresh = refresh.clone();
        context.toast("Comprobando las claves…");
        context.spawn_bg(
            move || match op {
                Operation::Export => recovery::export(&RealEnv,&path,&current,&new)
                    .map(|n|format!("Claves guardadas y verificadas · {n}. Conserva la contraseña de recuperación separada de la copia.")),
                Operation::Verify => recovery::verify(&path,&current)
                    .map(|n|format!("Claves verificadas · {n}. La cartera actual sigue intacta.")),
                Operation::Restore => recovery::restore(&RealEnv,&path,&current,&new,replace)
                    .map(|result|{
                        let mut info = format!("Claves restauradas · {}. Si usabas el llavero del escritorio, vuelve a vincularlo.",result.count);
                        if let Some(old) = result.previous {
                            info.push_str(&format!("\n\nLa cartera anterior se conserva en {}",old.display()));
                        }
                        info
                    }),
            },
            move |result| {
                let (title, body) = match result {
                    Ok(info) => (match op {
                        Operation::Export => "Copia guardada",
                        Operation::Verify => "Copia válida",
                        Operation::Restore => "Cartera restaurada",
                    },info),
                    Err(e) => ("No se pudo completar la operación",format!("{e:#}")),
                };
                let dialog = adw::AlertDialog::new(Some(title),Some(&body));
                dialog.add_response("ok","Cerrar");
                dialog.present(Some(&done.window));
                if let Some(refresh) = refresh.borrow().as_ref() {refresh();}
            },
        );
    };
    let title = title_for(op);
    match op {
        Operation::Export => prompt_fields(
            &ctx.window,
            title,
            "Elige una contraseña de recuperación distinta de la clave maestra. Necesitarás esa contraseña para restaurar las claves.",
            [
                Field::Password("Clave maestra actual"),
                Field::NewPassword("Contraseña de recuperación"),
            ],
            "Crear copia",
            move |[a, b]| run(a, b),
        ),
        Operation::Verify => prompt_fields(
            &ctx.window,
            title,
            "Introduce la contraseña de recuperación para comprobar todas las claves de la copia.",
            [Field::Password("Contraseña de recuperación")],
            "Comprobar",
            move |[a]| run(a, String::new()),
        ),
        Operation::Restore => prompt_fields(
            &ctx.window,
            title,
            if replace {
                "Se sustituirá la cartera actual y se guardará su archivo cifrado anterior. Los datos de las bóvedas se conservarán. Elige una clave maestra distinta de la contraseña de recuperación."
            } else {
                "Introduce la contraseña de la copia y elige una clave maestra distinta. Los archivos cifrados de las bóvedas deben conservarse por separado."
            },
            [
                Field::Password("Contraseña de recuperación"),
                Field::NewPassword("Nueva clave maestra"),
            ],
            if replace {
                "Sustituir cartera"
            } else {
                "Restaurar"
            },
            move |[a, b]| run(a, b),
        ),
    }
}
