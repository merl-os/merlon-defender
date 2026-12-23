use crate::diagnostics::row_status;
use crate::ui_helpers::{AppCtx, RefreshSlot};
use crate::ui_helpers::{Field, prompt_fields, prompt_single_input};
use adw::prelude::*;
use aegis_core::model::Severity;
use aegis_core::vault_manager::{self, FlatpakAppVaultInfo, FlatpakVaultMode, format_bytes};
use gtk4 as gtk;
use libadwaita as adw;
use std::cell::RefCell;
use std::rc::Rc;

// Sort issues and suggestions before the rest of the catalogue.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Status {
    Review,
    Recommended,
    Encrypted,
    Plain,
}

impl Status {
    fn for_app(app: &FlatpakAppVaultInfo) -> Self {
        match app.mode {
            FlatpakVaultMode::DirectVault if app.mount_occupied => Self::Review,
            FlatpakVaultMode::DirectVault => Self::Encrypted,
            FlatpakVaultMode::Unprotected
                if app.recommended_to_encrypt && !app.suggestion_dismissed =>
            {
                Self::Recommended
            }
            FlatpakVaultMode::Unprotected => Self::Plain,
        }
    }

    fn encrypted(self) -> bool {
        matches!(self, Self::Encrypted | Self::Review)
    }

    fn matches(self, selected: u32) -> bool {
        match selected {
            1 => self.encrypted(),
            2 => !self.encrypted(),
            3 => self == Self::Recommended,
            _ => true,
        }
    }

    /// A recommendation is optional: its place in the list and its button already highlight it.
    fn label(self, app: &FlatpakAppVaultInfo) -> (&'static str, Severity) {
        match self {
            Self::Review => ("Por revisar", Severity::Warn),
            Self::Recommended => ("Cifrado recomendado", Severity::NotApplicable),
            Self::Plain => ("Sin cifrar", Severity::NotApplicable),
            Self::Encrypted if app.vault_open => ("Cifrada · Abierta", Severity::Ok),
            Self::Encrypted if app.running => ("Cifrada · App activa", Severity::Warn),
            Self::Encrypted => ("Cifrada", Severity::Ok),
        }
    }
}

struct Row {
    widget: adw::ExpanderRow,
    search_text: String,
    status: Status,
}

pub(super) struct Catalog {
    group: adw::PreferencesGroup,
    search: gtk::SearchEntry,
    filter: gtk::DropDown,
    list: gtk::ListBox,
    empty: adw::ActionRow,
    rows: RefCell<Vec<Row>>,
    expanded: super::Expanded,
    pub reset: gtk::Button,
}

impl Catalog {
    pub fn new(page: &adw::PreferencesPage) -> Rc<Self> {
        let group = adw::PreferencesGroup::builder()
            .title("Aplicaciones Flatpak")
            .build();
        let reset = gtk::Button::with_label("Restaurar recomendaciones");
        reset.add_css_class("flat");
        reset.set_visible(false);
        group.set_header_suffix(Some(&reset));
        let body = gtk::Box::new(gtk::Orientation::Vertical, 12);
        let controls = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        let search = gtk::SearchEntry::builder()
            .placeholder_text("Buscar por nombre o identificador")
            .hexpand(true)
            .build();
        controls.append(&search);
        let filter =
            gtk::DropDown::from_strings(&["Todas", "Cifradas", "Sin cifrar", "Recomendadas"]);
        filter.set_tooltip_text(Some("Filtrar aplicaciones por estado de cifrado"));
        controls.append(&filter);
        body.append(&controls);
        let list = gtk::ListBox::new();
        list.add_css_class("boxed-list");
        list.set_selection_mode(gtk::SelectionMode::None);
        let empty = adw::ActionRow::builder()
            .title("Buscando aplicaciones…")
            .build();
        list.set_placeholder(Some(&empty));
        body.append(&list);
        group.add(&body);
        page.add(&group);

        let catalog = Rc::new(Self {
            group,
            search,
            filter,
            list,
            empty,
            reset,
            rows: RefCell::new(Vec::new()),
            expanded: Default::default(),
        });
        let weak = Rc::downgrade(&catalog);
        catalog.search.connect_search_changed(move |_| {
            if let Some(view) = weak.upgrade() {
                view.apply_filter();
            }
        });
        let weak = Rc::downgrade(&catalog);
        catalog.filter.connect_selected_notify(move |_| {
            if let Some(view) = weak.upgrade() {
                view.apply_filter();
            }
        });
        catalog
    }

    fn apply_filter(&self) {
        let query = self.search.text().trim().to_lowercase();
        let filter = self.filter.selected();
        let rows = self.rows.borrow();
        for row in rows.iter() {
            row.widget
                .set_visible(row.status.matches(filter) && row.search_text.contains(&query));
        }
        let (title, subtitle) = if rows.is_empty() {
            (
                "No se encontraron aplicaciones Flatpak",
                "Comprueba que Flatpak está disponible y actualiza la página.",
            )
        } else if query.is_empty() && filter == 3 {
            (
                "Sin recomendaciones pendientes",
                "Puedes consultar el resto de aplicaciones en «Todas».",
            )
        } else {
            (
                "Sin resultados",
                "Prueba con otro nombre o cambia el filtro.",
            )
        };
        self.empty.set_title(title);
        self.empty.set_subtitle(subtitle);
    }

    pub fn render(
        &self,
        ctx: &AppCtx,
        refresh: &RefreshSlot,
        mut apps: Vec<FlatpakAppVaultInfo>,
        wallet_ready: bool,
    ) {
        let encrypted = apps
            .iter()
            .filter(|a| Status::for_app(a).encrypted())
            .count();
        let pending = apps
            .iter()
            .filter(|a| Status::for_app(a) == Status::Recommended)
            .count();
        self.group.set_title(&format!(
            "Aplicaciones Flatpak · {encrypted} de {} cifradas",
            apps.len()
        ));
        self.group.set_description(Some(
            "Solo se cifran los datos de la aplicación guardados en la bóveda.",
        ));
        self.reset
            .set_visible(apps.iter().any(|a| a.suggestion_dismissed));
        let recommended = format!("Recomendadas ({pending})");
        if let Some(model) = self.filter.model().and_downcast::<gtk::StringList>()
            && model.string(3).as_deref() != Some(&recommended)
        {
            let selected = self.filter.selected();
            model.splice(3, 1, &[&recommended]);
            self.filter.set_selected(selected);
        }
        apps.sort_by_key(Status::for_app);
        let mut rows = self.rows.borrow_mut();
        for row in rows.drain(..) {
            self.list.remove(&row.widget);
        }
        for app in apps {
            let status = Status::for_app(&app);
            let widget = app_row(ctx, refresh, &app, status, wallet_ready);
            self.expanded.track(&app.app_id, &widget);
            self.list.append(&widget);
            let search_text = format!("{} {}", app.name, app.app_id).to_lowercase();
            rows.push(Row {
                widget,
                status,
                search_text,
            });
        }
        drop(rows);
        self.apply_filter();
    }
}

fn app_row(
    ctx: &AppCtx,
    rh: &RefreshSlot,
    app: &FlatpakAppVaultInfo,
    status: Status,
    wallet_ready: bool,
) -> adw::ExpanderRow {
    let row = adw::ExpanderRow::builder()
        .use_markup(false)
        .title(&app.name)
        .build();
    row.add_prefix(&super::icon(
        Some(&app.app_id),
        "application-x-executable-symbolic",
    ));
    let (label, severity) = status.label(app);
    let status_box = gtk::Box::new(gtk::Orientation::Horizontal, 0);
    row_status(&status_box, label, severity);
    row.set_subtitle(&format!(
        "{} · {} aprox.",
        app.app_id,
        format_bytes(app.data_size_bytes)
    ));
    let info = adw::ActionRow::builder()
        .title("Datos de la aplicación")
        .subtitle(&app.mount_point)
        .use_markup(false)
        .build();
    row.add_row(&info);
    if status == Status::Review {
        row.set_subtitle(if app.running {
            "Cierra la aplicación para revisar los archivos fuera de la bóveda."
        } else {
            "Hay archivos fuera de la bóveda."
        });
        row.add_suffix(&review_button(ctx, rh, app));
        row.add_suffix(&status_box);
        return row;
    }
    if status == Status::Recommended {
        let recommendation = adw::ActionRow::builder()
            .title("Recomendación de cifrado")
            .subtitle("Puedes ocultar este aviso y restaurarlo más adelante.")
            .build();
        let dis_btn = gtk::Button::with_label("Descartar");
        dis_btn.add_css_class("flat");
        dis_btn.set_valign(gtk::Align::Center);
        let id2 = app.app_id.clone();
        let c3 = ctx.clone();
        let rh3 = Rc::clone(rh);
        dis_btn.connect_clicked(move |_| {
            let id = id2.clone();
            let c4 = c3.clone();
            let rh4 = Rc::clone(&rh3);
            c3.spawn_action(
                move || vault_manager::dismiss_flatpak_suggestion(&id),
                move |out| {
                    c4.toast(&out.message);
                    if let Some(ref f) = *rh4.borrow() {
                        f();
                    }
                },
            );
        });
        recommendation.add_suffix(&dis_btn);
        row.add_row(&recommendation);
    }
    if status.encrypted() && app.managed_by_wallet {
        let launch = gtk::Button::with_label("Abrir en privado");
        launch.set_valign(gtk::Align::Center);
        let reason = vault_manager::private::incompatible_reason(&app.app_id);
        launch.set_sensitive(reason.is_none() && !app.running && !app.vault_open);
        let note = if let Some(reason) = reason {
            reason
        } else if app.running || app.vault_open {
            "Cierra la aplicación y la bóveda del escritorio para iniciar una sesión privada."
        } else if app.app_id == "com.valvesoftware.Steam" {
            "Steam usa un portal privado. Algunas funciones de KDE pueden no estar disponibles."
        } else {
            "Los procesos iniciados por el portal pueden guardar datos fuera de la bóveda."
        };
        let session = adw::ActionRow::builder()
            .title("Sesión privada experimental")
            .subtitle(note)
            .build();
        session.add_suffix(&launch);
        row.add_row(&session);
        let id = app.app_id.clone();
        let context = ctx.clone();
        launch.connect_clicked(move |button| {
            button.set_sensitive(false);
            let weak = button.downgrade();
            let id = id.clone();
            let done = context.clone();
            let (tx, rx) = std::sync::mpsc::channel();
            // Run on a dedicated thread instead of `gio::spawn_blocking` so long-lived
            // private Flatpak sessions never starve GLib's small blocking thread pool.
            std::thread::spawn(move || {
                let ctl = resolve_aegisctl_bin();
                let ok = std::process::Command::new(ctl)
                    .args(["vault", "run-private", &id])
                    .status()
                    .is_ok_and(|s| s.success());
                let _ = tx.send(ok);
            });
            gtk::glib::timeout_add_local(
                std::time::Duration::from_millis(250),
                move || match rx.try_recv() {
                    Ok(ok) => {
                        if let Some(button) = weak.upgrade() {
                            button.set_sensitive(true);
                        }
                        if !ok {
                            done.toast("La ejecución privada falló o se canceló. No se ha intentado un montaje en el escritorio.");
                        }
                        gtk::glib::ControlFlow::Break
                    }
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                        if let Some(button) = weak.upgrade() {
                            button.set_sensitive(true);
                        }
                        gtk::glib::ControlFlow::Break
                    }
                    Err(std::sync::mpsc::TryRecvError::Empty) => {
                        gtk::glib::ControlFlow::Continue
                    }
                },
            );
        });
    }
    let is_enc = status.encrypted();
    let btn = if is_enc {
        let remove = gtk::Button::with_label("Quitar cifrado…");
        let protection = adw::ActionRow::builder()
            .title("Cifrado de datos")
            .subtitle("Al quitarlo, los datos se guardarán sin cifrar.")
            .build();
        protection.add_suffix(&remove);
        row.add_row(&protection);
        remove
    } else {
        let encrypt = gtk::Button::with_label("Cifrar");
        if status == Status::Recommended {
            encrypt.add_css_class("suggested-action");
        }
        row.add_suffix(&encrypt);
        encrypt
    };
    row.add_suffix(&status_box);
    btn.set_valign(gtk::Align::Center);
    let id = app.app_id.clone();
    let dname = app.name.clone();

    let c2 = ctx.clone();
    let rh2 = Rc::clone(rh);
    btn.connect_clicked(move |_| {
        if is_enc {
            prompt_decrypt_app(
                c2.clone(),
                id.clone(),
                dname.clone(),
                wallet_ready,
                Rc::clone(&rh2),
            );
        } else {
            prompt_encrypt_app(
                c2.clone(),
                id.clone(),
                dname.clone(),
                wallet_ready,
                Rc::clone(&rh2),
            );
        }
    });
    row
}

pub(super) fn review_button(
    ctx: &AppCtx,
    rh: &RefreshSlot,
    app: &FlatpakAppVaultInfo,
) -> gtk::Button {
    let launch = gtk::Button::with_label("Revisar…");
    launch.set_valign(gtk::Align::Center);
    launch.set_tooltip_text(Some(
        "Limpia los restos de integración y te permite revisar los archivos antes de moverlos.",
    ));
    launch.set_sensitive(!app.running);
    let context = ctx.clone();
    let refresh = Rc::clone(rh);
    let id = app.app_id.clone();
    launch.connect_clicked(move |button| {
        button.set_sensitive(false);
        let done = context.clone();
        let refresh = Rc::clone(&refresh);
        let id = id.clone();
        context.spawn_bg(
            move || vault_manager::recovery::review(&id),
            move |result| {
                if let Err(message) = result {
                    done.toast(&message);
                }
                if let Some(ref f) = *refresh.borrow() {
                    f();
                }
            },
        );
    });
    launch
}

fn prompt_encrypt_app(
    ctx: AppCtx,
    app_id: String,
    display_name: String,
    wallet_ready: bool,
    refresh_holder: RefreshSlot,
) {
    let body = if wallet_ready {
        format!(
            "Introduce tu clave maestra de Aegis para cifrar los datos de {display_name} ({app_id}) con una clave individual. Cierra la aplicación antes de continuar."
        )
    } else {
        format!(
            "Crea una clave maestra para tu cartera y cifra los datos de {display_name} ({app_id}). Cierra la aplicación antes de continuar."
        )
    };
    let c2 = ctx.clone();
    prompt_fields(
        &ctx.window,
        &format!("Cifrar {display_name}"),
        &body,
        [if wallet_ready {
            Field::Password("Clave maestra")
        } else {
            Field::NewPassword("Nueva clave maestra")
        }],
        "Cifrar aplicación",
        move |[pw]| {
            let id = app_id.clone();
            let c3 = c2.clone();
            let rh = Rc::clone(&refresh_holder);
            c2.toast(&format!("Cifrando {display_name}..."));
            c2.spawn_action(
                move || vault_manager::encrypt_flatpak_app(&id, Some(pw)),
                move |out| {
                    c3.toast(&out.message);
                    super::refresh_after_change(&rh, out.success);
                },
            );
        },
    );
}

fn prompt_decrypt_app(
    ctx: AppCtx,
    app_id: String,
    display_name: String,
    wallet_ready: bool,
    refresh_holder: RefreshSlot,
) {
    let body = format!(
        "Introduce tu {} para descifrar y restaurar los datos de {display_name} ({app_id}) a texto plano. Cierra la aplicación antes de continuar.",
        if wallet_ready {
            "Clave maestra"
        } else {
            "contraseña de la bóveda"
        }
    );
    let c2 = ctx.clone();
    prompt_single_input(
        &ctx.window,
        &format!("Descifrar {display_name}"),
        &body,
        if wallet_ready {
            "Clave maestra"
        } else {
            "Contraseña de la bóveda"
        },
        "Descifrar aplicación",
        true,
        move |pw| {
            let id = app_id.clone();
            let c3 = c2.clone();
            let rh = Rc::clone(&refresh_holder);
            c2.toast(&format!("Descifrando {display_name}..."));
            c2.spawn_action(
                move || vault_manager::decrypt_flatpak_app(&id, Some(pw)),
                move |out| {
                    c3.toast(&out.message);
                    super::refresh_after_change(&rh, out.success);
                },
            );
        },
    );
}

fn resolve_aegisctl_bin() -> std::path::PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        let sib = exe.with_file_name("aegisctl");
        if sib.is_file() {
            return sib;
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let local = std::path::PathBuf::from(home).join(".local/bin/aegisctl");
        if local.is_file() {
            return local;
        }
    }
    std::path::PathBuf::from("aegisctl")
}

#[cfg(test)]
mod tests {
    use super::super::example_app;
    use super::*;

    #[test]
    fn review_is_prioritized_and_counted_as_encrypted() {
        let mut app = example_app();
        app.recommended_to_encrypt = true;
        assert_eq!(Status::for_app(&app), Status::Encrypted);
        app.mount_occupied = true;
        let status = Status::for_app(&app);
        assert_eq!(status, Status::Review);
        assert!(status < Status::Recommended);
        assert!(status.matches(0) && status.matches(1));
        assert!(!status.matches(2) && !status.matches(3));
    }

    #[test]
    fn dismissing_a_recommendation_keeps_the_app_in_the_unencrypted_list() {
        let mut app = example_app();
        app.mode = FlatpakVaultMode::Unprotected;
        app.recommended_to_encrypt = true;
        let status = Status::for_app(&app);
        assert_eq!(status, Status::Recommended);
        assert!(status.matches(2) && status.matches(3));
        app.suggestion_dismissed = true;
        let status = Status::for_app(&app);
        assert_eq!(status, Status::Plain);
        assert!(status.matches(0) && status.matches(2));
        assert!(!status.matches(1) && !status.matches(3));
    }
}
