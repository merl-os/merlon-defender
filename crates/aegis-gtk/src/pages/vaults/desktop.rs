use crate::ui_helpers::{AppCtx, prompt_single_input};
use adw::prelude::*;
use aegis_core::wallet::desktop;
use gtk4 as gtk;
use libadwaita as adw;

pub(super) fn controls(ctx: &AppCtx) -> adw::ActionRow {
    let row = adw::ActionRow::builder()
        .title("Desbloqueo con el escritorio")
        .subtitle("Usa el llavero de la sesión para abrir cada bóveda cuando la necesites.")
        .visible(false)
        .build();
    let button = gtk::Button::with_label("Vincular");
    button.set_valign(gtk::Align::Center);
    row.add_suffix(&button);
    let ctx = ctx.clone();
    let weak = row.downgrade();
    let linked = std::rc::Rc::new(std::cell::Cell::new(false));
    let state = linked.clone();
    button.connect_clicked(move |btn| {
        let Some(row) = weak.upgrade() else { return };
        let context = ctx.clone();
        let button = btn.clone();
        let linked = state.clone();
        let refresh = move |password: Option<String>| {
            button.set_sensitive(false);
            let button = button.clone();
            let row = row.clone();
            let ctx = context.clone();
            let linked = linked.clone();
            gtk::glib::spawn_future_local(async move {
                let link = password.is_some();
                let result = gtk::gio::spawn_blocking(move || match password {
                    Some(pw) => desktop::link(&pw),
                    None => desktop::unlink(),
                }).await;
                button.set_sensitive(true);
                if matches!(result, Ok(Ok(()))) {
                    linked.set(link);
                    update(&row, &button, link);
                    ctx.toast(if link { "Cartera vinculada al escritorio" } else { "Clave retirada del llavero" });
                } else {
                    ctx.toast("Comprueba la clave maestra y desbloquea el llavero del escritorio.");
                }
            });
        };
        if state.get() {
            refresh(None);
        } else {
            prompt_single_input(
                &ctx.window, "Vincular la cartera al escritorio",
                "La clave maestra se guardará en el llavero del escritorio. Otras aplicaciones con acceso a ese llavero podrían leerla. Aegis solo la usará para abrir bóvedas con la sesión desbloqueada.",
                "Clave maestra de Aegis", "Vincular", true, move |pw| refresh(Some(pw)),
            );
        }
    });
    let b = button.clone();
    row.connect_map(move |row| {
        let row = row.clone();
        b.set_sensitive(false);
        let b = b.clone();
        let state = linked.clone();
        gtk::glib::spawn_future_local(async move {
            match gtk::gio::spawn_blocking(desktop::linked).await {
                Ok(Ok(linked)) => {
                    state.set(linked);
                    update(&row, &b, linked);
                    b.set_sensitive(true);
                }
                _ => row.set_subtitle(
                    "Llavero no disponible. Puedes abrir las bóvedas con tu clave maestra.",
                ),
            }
        });
    });
    row
}

fn update(row: &adw::ActionRow, btn: &gtk::Button, linked: bool) {
    if linked {
        btn.set_label("Desvincular");
        row.set_subtitle(
            "Vinculado. Si cambias la clave maestra, desvincula y vuelve a vincular la cartera.",
        );
    } else {
        btn.set_label("Vincular");
        row.set_subtitle("Abre las bóvedas bajo demanda sin repetir la clave maestra con la sesión desbloqueada.");
    }
}
