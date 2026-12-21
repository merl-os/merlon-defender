use aegis_core::boot_trust::Inventory;
use gtk4::{self as gtk, gio, glib};
use libadwaita::{self as adw, prelude::*};

pub(super) fn group() -> adw::PreferencesGroup {
    let group=adw::PreferencesGroup::builder().title("Integridad del arranque").description("Consulta el sistema actual o compara sus claves, módulos y servicios con una referencia local.").build();
    let row = adw::ActionRow::builder()
        .title("Secure Boot y kernel")
        .use_markup(false)
        .build();
    let report = gtk::TextView::builder()
        .editable(false)
        .monospace(true)
        .wrap_mode(gtk::WrapMode::WordChar)
        .build();
    let scroll = gtk::ScrolledWindow::builder()
        .child(&report)
        .height_request(280)
        .visible(false)
        .build();
    let buttons = gtk::Box::new(gtk::Orientation::Horizontal, 6);
    buttons.set_valign(gtk::Align::Center);
    for (mode, label) in ["Consultar", "Guardar referencia", "Comparar"]
        .into_iter()
        .enumerate()
    {
        let button = gtk::Button::with_label(label);
        let controls = buttons.clone();
        let view = report.clone();
        let panel = scroll.clone();
        button.connect_clicked(move |_| {
            controls.set_sensitive(false);
            panel.set_visible(true);
            view.buffer().set_text("Consultando el sistema…");
            let controls = controls.clone();
            let view = view.clone();
            let path = glib::user_data_dir().join("aegis/boot-reference.json");
            glib::spawn_future_local(async move {
                let result = gio::spawn_blocking(move || -> std::io::Result<String> {
                    let current = Inventory::collect();
                    match mode {
                        1 => {
                            std::fs::create_dir_all(path.parent().unwrap())?;
                            current.save(&path).map_err(|e| {
                                std::io::Error::new(e.kind(), format!("{} · {e}", path.display()))
                            })?;
                            Ok(format!("Referencia guardada en {}", path.display()))
                        }
                        2 => {
                            let changes = current.changes(&Inventory::load(&path)?);
                            Ok(if changes.is_empty() {
                                "Sin cambios en los datos disponibles".into()
                            } else {
                                changes.join("\n")
                            })
                        }
                        _ => Ok(current
                            .fields
                            .iter()
                            .map(|(key, value)| format!("{key} · {value}"))
                            .chain(
                                current
                                    .modules
                                    .iter()
                                    .map(|(name, signer)| format!("Módulo {name} · {signer}")),
                            )
                            .collect::<Vec<_>>()
                            .join("\n")),
                    }
                })
                .await;
                let text = match result {
                    Ok(Ok(text)) => text,
                    Ok(Err(e)) => e.to_string(),
                    Err(_) => "Error al consultar el sistema".into(),
                };
                view.buffer().set_text(&text);
                controls.set_sensitive(true);
            });
        });
        buttons.append(&button);
    }
    row.add_suffix(&buttons);
    group.add(&row);
    group.add(&scroll);
    group
}
