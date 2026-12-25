mod access;
mod backup;
mod desktop;
mod flatpak;
mod monitor;
mod status;
use crate::diagnostics::status_text;
use crate::ui_helpers::Field;
use crate::ui_helpers::{AppCtx, clear_box, prompt_two_inputs, set_css_class};
use adw::prelude::*;
use aegis_core::model::Severity;
use aegis_core::shields::vaults::{VaultMonitorState, load_vault_state};
use aegis_core::vault_manager::{self, FlatpakAppVaultInfo};
use aegis_core::vault_monitor;
use aegis_core::wallet::{self, WalletStatus};
use aegis_core::{l10n::tr, trf, trn};
use gtk4 as gtk;
use libadwaita as adw;
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;

pub struct VaultsPage {
    pub widget: gtk::Box,
    refresh_fn: Rc<dyn Fn()>,
}

impl VaultsPage {
    pub fn build(ctx: AppCtx) -> Self {
        let root = gtk::Box::new(gtk::Orientation::Vertical, 0);
        let stack = adw::ViewStack::builder().vexpand(true).build();
        let section = |name: &str, title: &str, icon: &str| {
            let item = adw::PreferencesPage::new();
            stack
                .add_titled(&item, Some(name), title)
                .set_icon_name(Some(icon));
            item
        };
        let page = section("vaults", tr("My vaults"), "changes-prevent-symbolic");
        let applications = section("apps", tr("Applications"), "view-grid-symbolic");
        let settings = section(
            "wallet",
            tr("Wallet and access"),
            "preferences-system-symbolic",
        );
        let switcher = adw::ViewSwitcher::builder()
            .stack(&stack)
            .policy(adw::ViewSwitcherPolicy::Wide)
            .halign(gtk::Align::Center)
            .margin_top(8)
            .margin_bottom(6)
            .build();
        root.append(&switcher);
        root.append(&gtk::Separator::new(gtk::Orientation::Horizontal));
        root.append(&stack);
        for section in [&applications, &settings] {
            page.bind_property("sensitive", section, "sensitive")
                .sync_create()
                .build();
        }

        let wallet_state: Rc<RefCell<Option<WalletStatus>>> = Rc::new(RefCell::new(None));
        let health = crate::diagnostics::HealthBanner::attach(
            &page,
            ctx.clone(),
            "vaults",
            crate::audit_cache::View::Vaults,
        );

        let refresh_holder: crate::ui_helpers::RefreshSlot = Rc::new(RefCell::new(None));
        let monitor = monitor::Panel::new(&page);
        let btn_new_vault = monitor.new_vault.clone();
        let btn_close_all = monitor.close_all.clone();
        let btn_toggle_autolock = monitor.toggle.clone();
        let catalog = flatpak::Catalog::new(&applications);
        let btn_reset_sugs = catalog.reset.clone();

        let wallet_group = adw::PreferencesGroup::builder()
            .title(tr("Master key"))
            .build();
        let wallet_row = adw::ActionRow::builder()
            .title(tr("Security wallet"))
            .subtitle(tr("Checking…"))
            .build();
        wallet_row.add_prefix(&icon(None, "changes-prevent-symbolic"));
        let wallet_status = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        let btn_wallet_action = gtk::Button::with_label(tr("Set up the wallet"));
        btn_wallet_action.set_valign(gtk::Align::Center);
        wallet_row.add_suffix(&wallet_status);
        wallet_row.add_suffix(&btn_wallet_action);
        wallet_group.add(&wallet_row);
        settings.add(&wallet_group);
        let export_button = backup::attach(&ctx, &settings, &refresh_holder);
        let desktop_controls =
            desktop::Controls::new(&ctx, &wallet_group, &settings, &refresh_holder);

        let render_all = {
            let ctx = ctx.clone();
            let wallet_state = Rc::clone(&wallet_state);
            let wallet_row = wallet_row.clone();
            let wallet_status = wallet_status.clone();
            let btn_wallet_action = btn_wallet_action.clone();
            let rh = Rc::clone(&refresh_holder);

            Rc::new(
                move |ws: WalletStatus,
                      linked: Option<bool>,
                      vst: Option<VaultMonitorState>,
                      apps: Vec<FlatpakAppVaultInfo>,
                      config: vault_monitor::VaultAutolockConfig| {
                    clear_box(&wallet_status);
                    export_button.set_sensitive(ws.initialized);
                    desktop_controls.render(&ctx, &ws, linked, &apps, &config);
                    if ws.initialized {
                        wallet_status.append(&status_text(tr("Set up"), Severity::Ok));
                        wallet_row.set_title(tr("Security wallet"));
                        wallet_row.set_subtitle(&match ws.managed_vaults.len() {
                            0 => tr("There are no linked vaults yet.").into(),
                            n => trn!(
                                n,
                                "It keeps the key of 1 vault.",
                                "It keeps the keys of {n} vaults."
                            ),
                        });
                        btn_wallet_action.set_label(tr("Change key"));
                    } else {
                        wallet_row.set_title(tr("Master wallet not set up"));
                        wallet_row.set_subtitle(tr("Protect your vaults with a single key."));
                        btn_wallet_action.set_label(tr("Set up the wallet"));
                    }
                    set_css_class(&btn_wallet_action, "suggested-action", !ws.initialized);
                    *wallet_state.borrow_mut() = Some(ws.clone());

                    monitor.render(&ctx, &rh, &apps, vst.as_ref(), &config);
                    catalog.render(&ctx, &rh, apps, ws.initialized);
                },
            )
        };

        let refresh_fn: Rc<dyn Fn()> = {
            let loader = crate::ui_helpers::PageLoader::new(&page);
            let ctx = ctx.clone();
            let render_all = Rc::clone(&render_all);
            let health = health.clone();
            let rh = Rc::clone(&refresh_holder);
            Rc::new(move || {
                health.refresh(&ctx, rh.borrow().clone());
                let eng = Arc::clone(&ctx.engine);
                let ra = Rc::clone(&render_all);
                loader.load(
                    &ctx,
                    move || {
                        let ws = eng.wallet_status();
                        let vs = load_vault_state(&eng.config);
                        let fp = eng.flatpak_vault_apps();
                        let linked = if ws.initialized {
                            wallet::desktop::linked().ok()
                        } else {
                            None
                        };
                        (ws, vs, fp, linked, vault_monitor::load_autolock_config())
                    },
                    move |(ws, vs, fp, linked, config)| ra(ws, linked, vs, fp, config),
                );
            })
        };
        *refresh_holder.borrow_mut() = Some(Rc::clone(&refresh_fn));
        desktop::refresh_on_unlock(&ctx, &root, &refresh_fn);

        // Wallet Init / Change Master Password button (native AdwAlertDialog!)
        {
            let ctx = ctx.clone();
            let wallet_state = Rc::clone(&wallet_state);
            let rf = Rc::clone(&refresh_fn);
            btn_wallet_action.connect_clicked(move |_| {
                let state = wallet_state.borrow();
                let Some(state) = state.as_ref() else { return };
                let initialized = state.initialized;
                if initialized {
                    let c2 = ctx.clone();
                    let rf2 = Rc::clone(&rf);
                    prompt_two_inputs(
                        &ctx.window,
                        tr("Change the master key"),
                        tr("Enter the current key and choose a new one. The individual keys of your vaults are preserved."),
                        [Field::Password(tr("Current master key")), Field::NewPassword(tr("New master key"))],
                        tr("Change key"),
                        move |old_pw, new_pw| {
                            if new_pw.is_empty() {
                                c2.toast(tr("The new master key cannot be empty"));
                                return;
                            }
                            let c3 = c2.clone();
                            let rf3 = Rc::clone(&rf2);
                            c2.toast(tr("Updating the master key…"));
                            c2.spawn_action(
                                move || {
                                    wallet::change_master_password_interactive(
                                        Some(old_pw),
                                        Some(new_pw),
                                    )
                                },
                                move |out| {
                                    c3.toast(&out.message);
                                    rf3();
                                },
                            );
                        },
                    );
                } else {
                    let c2 = ctx.clone();
                    let rf2 = Rc::clone(&rf);
                    crate::ui_helpers::prompt_fields(
                        &ctx.window,
                        tr("Set up your wallet"),
                        tr("Choose a master key to protect the individual keys of your vaults."),
                        [Field::NewPassword(tr("New master key"))],
                        tr("Set up the wallet"),
                        move |[pw1]| {
                            let c3 = c2.clone();
                            let rf3 = Rc::clone(&rf2);
                            c2.toast(tr("Setting up the wallet…"));
                            c2.spawn_action(
                                move || wallet::init_wallet_interactive(Some(pw1)),
                                move |out| {
                                    c3.toast(&out.message);
                                    rf3();
                                },
                            );
                        },
                    );
                }
            });
        }

        // New custom vault button
        {
            let ctx = ctx.clone();
            let rf = Rc::clone(&refresh_holder);
            let wallet_state = wallet_state.clone();
            btn_new_vault.connect_clicked(move |_| {
                let field = if wallet_state.borrow().as_ref().is_some_and(|s| s.initialized) {
                    Field::Password(tr("Master key"))
                } else {
                    Field::NewPassword(tr("New master key"))
                };
                let c2 = ctx.clone();
                let rf2 = Rc::clone(&rf);
                prompt_two_inputs(
                    &ctx.window,
                    tr("Create a new encrypted vault"),
                    tr("The folder will be created in ~/Vaults. If you have no wallet yet, choose a master key to set it up."),
                    [Field::Text(tr("Name of the vault")), field],
                    tr("Create vault"),
                    move |name, pw| {
                        let c3 = c2.clone();
                        let rf3 = Rc::clone(&rf2);
                        if pw.is_empty() {c2.toast(tr("Enter the master key.")); return;}
                        c2.toast(&trf!("Creating the vault {name}…", name));
                        c2.spawn_action(
                            move || vault_manager::create_vault(&name, Some(pw)),
                            move |out| {
                                c3.toast(&out.message);
                                refresh_after_change(&rf3, out.success);
                            },
                        );
                    },
                );
            });
        }

        // Toggle integrated auto-lock & Close All Vaults buttons
        {
            let ctx = ctx.clone();
            let rf = Rc::clone(&refresh_holder);
            btn_toggle_autolock.connect_clicked(move |_| {
                let c2 = ctx.clone();
                let rf2 = Rc::clone(&rf);
                ctx.spawn_action(vault_monitor::toggle_autolock, move |out| {
                    c2.toast(&out.message);
                    refresh_after_change(&rf2, out.success);
                });
            });
        }
        {
            let ctx = ctx.clone();
            let rf = Rc::clone(&refresh_holder);
            btn_close_all.connect_clicked(move |_| {
                let c2 = ctx.clone();
                let rf2 = Rc::clone(&rf);
                ctx.toast(tr("Closing all open vaults…"));
                ctx.spawn_action(vault_monitor::close_all_open_vaults, move |out| {
                    c2.toast(&out.message);
                    refresh_after_change(&rf2, out.success);
                });
            });
        }

        // Reset dismissed suggestions
        {
            let ctx = ctx.clone();
            let rf = Rc::clone(&refresh_fn);
            btn_reset_sugs.connect_clicked(move |_| {
                let c2 = ctx.clone();
                let rf2 = Rc::clone(&rf);
                ctx.spawn_action(
                    move || vault_manager::reset_flatpak_suggestion(None),
                    move |out| {
                        c2.toast(&out.message);
                        rf2();
                    },
                );
            });
        }

        Self {
            widget: root,
            refresh_fn,
        }
    }

    pub fn refresh(&self) {
        (self.refresh_fn)();
    }
}

// The monitor publishes mount and auto-lock changes on its next polling cycle.
fn refresh_after_change(slot: &crate::ui_helpers::RefreshSlot, success: bool) {
    if let Some(refresh) = slot.borrow().as_ref() {
        refresh();
        if success {
            let weak = Rc::downgrade(refresh);
            gtk::glib::timeout_add_local_once(std::time::Duration::from_secs(6), move || {
                if let Some(refresh) = weak.upgrade() {
                    refresh();
                }
            });
        }
    }
}

fn icon(app_id: Option<&str>, fallback: &str) -> gtk::Image {
    let image = gtk::Image::new();
    let theme = gtk::IconTheme::for_display(&image.display());
    let name = app_id.filter(|id| theme.has_icon(id)).unwrap_or(fallback);
    image.set_icon_name(Some(name));
    image.set_pixel_size(36);
    image
}

/// Keep details open across reloads, even when the list is reordered.
#[derive(Default)]
struct Expanded(Rc<RefCell<std::collections::HashSet<String>>>);

impl Expanded {
    fn track(&self, id: &str, row: &adw::ExpanderRow) {
        row.set_expanded(self.0.borrow().contains(id));
        let ids = self.0.clone();
        let id = id.to_owned();
        row.connect_expanded_notify(move |row| {
            if row.is_expanded() {
                ids.borrow_mut().insert(id.clone());
            } else {
                ids.borrow_mut().remove(&id);
            }
        });
    }
}

#[cfg(test)]
fn example_app() -> FlatpakAppVaultInfo {
    FlatpakAppVaultInfo {
        app_id: "org.example.desktop".into(),
        name: "Ejemplo".into(),
        version: String::new(),
        installation: "user".into(),
        mode: vault_manager::FlatpakVaultMode::DirectVault,
        vault_device: Some("example.enc".into()),
        vault_name: Some("Flatpak: Ejemplo".into()),
        mount_point: "/example".into(),
        vault_open: false,
        mount_occupied: false,
        launcher_wrapped: true,
        data_size_bytes: 0,
        running: false,
        recommended_to_encrypt: false,
        suggestion_dismissed: false,
        managed_by_wallet: true,
        migration: Default::default(),
    }
}
