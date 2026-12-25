use crate::diagnostics::status_text;
use crate::ui_helpers::Field;
use crate::ui_helpers::{
    AppCtx, clear_box, clear_listbox, prompt_single_input, prompt_two_inputs, set_css_class,
};
use adw::prelude::*;
use aegis_core::model::Severity;
use aegis_core::vpn_config::{self, VpnLiveState, VpnMode};
use aegis_core::{l10n::tr, trf, trn};
use gtk4 as gtk;
use libadwaita as adw;
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::Arc;

pub struct VpnPage {
    pub widget: adw::PreferencesPage,
    refresh_fn: Rc<dyn Fn()>,
}

impl VpnPage {
    pub fn build(ctx: AppCtx) -> Self {
        let page = adw::PreferencesPage::new();
        page.set_title(tr("VPN and exceptions"));
        page.set_icon_name(Some("network-vpn-symbolic"));

        let live_state: Rc<RefCell<Option<VpnLiveState>>> = Rc::new(RefCell::new(None));
        let syncing = Rc::new(Cell::new(false));
        let health = crate::diagnostics::HealthBanner::attach(
            &page,
            ctx.clone(),
            "vpn",
            crate::audit_cache::View::Vpn,
        );

        // 1. Live VPN Tunnel Status & Global Policy
        let status_group = adw::PreferencesGroup::new();
        status_group.set_title(tr("Global VPN tunnel (Cloudflare WARP / WireGuard)"));

        let status_row = adw::ActionRow::builder().use_markup(false).build();
        status_row.set_title(tr("WireGuard tunnel"));
        status_row.set_subtitle(tr("Checking the status…"));

        let status = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        let btn_toggle_vpn = gtk::Button::with_label(tr("Disconnect"));
        btn_toggle_vpn.set_valign(gtk::Align::Center);
        status_row.add_suffix(&status);
        status_row.add_suffix(&btn_toggle_vpn);

        let mode_labels: Vec<&str> = VpnMode::ALL.iter().map(|m| m.label()).collect();
        let mode_row = adw::ComboRow::builder().use_markup(false).build();
        mode_row.set_title(tr("Global startup policy"));
        mode_row.set_subtitle(tr(
            "Choose whether the VPN turns on always at login, manually on demand, or never",
        ));
        mode_row.set_model(Some(&gtk::StringList::new(&mode_labels)));

        let live_bypass_row = adw::ActionRow::builder().use_markup(false).build();
        live_bypass_row.set_title(tr("Outside the VPN right now"));

        status_group.add(&status_row);
        status_group.add(&mode_row);
        status_group.add(&live_bypass_row);
        page.add(&status_group);

        // 2. Flatpak App Exceptions (1-click, no root!)
        let fp_group = adw::PreferencesGroup::new();
        fp_group.set_title(tr("Exceptions for Flatpak applications"));
        fp_group.set_description(Some(
            tr("Turn the switch on for an app to go out directly through your physical network (vpnbypass.slice, without the root password). Restart the app if it was already open."),
        ));
        let fp_list = gtk::ListBox::new();
        fp_list.add_css_class("boxed-list");
        fp_list.set_selection_mode(gtk::SelectionMode::None);
        fp_group.add(&fp_list);
        page.add(&fp_group);

        // 3. IP / CIDR Exceptions (nftables fwmark 0xca6c)
        let cidr_group = adw::PreferencesGroup::new();
        cidr_group.set_title(tr("Exceptions by IP or CIDR subnet"));
        cidr_group.set_description(Some(
            tr("IPv4/CIDR destinations that skip the tunnel through nftables (fwmark 0xca6c, kept after a restart). Local networks are already excluded automatically."),
        ));
        let btn_add_cidr = gtk::Button::with_label(tr("+ Add IP / CIDR"));
        btn_add_cidr.set_valign(gtk::Align::Center);
        cidr_group.set_header_suffix(Some(&btn_add_cidr));

        let cidr_list = gtk::ListBox::new();
        cidr_list.add_css_class("boxed-list");
        cidr_list.set_selection_mode(gtk::SelectionMode::None);
        cidr_group.add(&cidr_list);
        page.add(&cidr_group);

        // 4. Native .desktop Launcher Exceptions (sin-warp)
        let desk_group = adw::PreferencesGroup::new();
        desk_group.set_title(tr("Native launchers (.desktop with sin-warp)"));
        desk_group.set_description(Some(
            tr("Use sin-warp to run native applications outside the tunnel, without administrator permissions."),
        ));
        let btn_add_desk = gtk::Button::with_label(tr("+ Add .desktop"));
        btn_add_desk.set_valign(gtk::Align::Center);
        desk_group.set_header_suffix(Some(&btn_add_desk));

        let desk_list = gtk::ListBox::new();
        desk_list.add_css_class("boxed-list");
        desk_list.set_selection_mode(gtk::SelectionMode::None);
        desk_group.add(&desk_list);
        page.add(&desk_group);

        let refresh_holder: crate::ui_helpers::RefreshSlot = Rc::new(RefCell::new(None));

        let render_state = {
            let ctx = ctx.clone();
            let status_row = status_row.clone();
            let status = status.clone();
            let btn_toggle_vpn = btn_toggle_vpn.clone();
            let mode_row = mode_row.clone();
            let live_bypass_row = live_bypass_row.clone();
            let fp_list = fp_list.clone();
            let cidr_list = cidr_list.clone();
            let desk_list = desk_list.clone();
            let syncing = Rc::clone(&syncing);
            let rh = Rc::clone(&refresh_holder);

            Rc::new(move |st: &VpnLiveState| {
                syncing.set(true);

                clear_box(&status);
                status.append(&if st.active && st.interface_up {
                    status_text(tr("Connected"), Severity::Ok)
                } else if st.active {
                    status_text(tr("Starting"), Severity::Warn)
                } else {
                    status_text(tr("Disconnected"), Severity::Warn)
                });
                status_row.set_subtitle(&trf!(
                    "{unit} · interface {interface}\n{status}",
                    unit = st.service_unit,
                    interface = st.interface,
                    status = exceptions_summary(st)
                ));
                btn_toggle_vpn.set_label(if st.active {
                    tr("Disconnect VPN")
                } else {
                    tr("Connect VPN")
                });
                set_css_class(&btn_toggle_vpn, "suggested-action", !st.active);

                let m_idx = VpnMode::ALL.iter().position(|m| *m == st.mode).unwrap_or(0) as u32;
                mode_row.set_selected(m_idx);

                live_bypass_row.set_subtitle(&if st.running_bypass_units.is_empty() {
                    tr("No application").into()
                } else {
                    running_names(&st.running_bypass_units)
                });

                // Flatpak SwitchRows
                clear_listbox(&fp_list);
                if st.flatpak_apps.is_empty() {
                    let row = adw::ActionRow::builder().use_markup(false).build();
                    row.set_title(tr("No Flatpak applications were found"));
                    fp_list.append(&row);
                } else {
                    for app in &st.flatpak_apps {
                        let sw = adw::SwitchRow::builder().use_markup(false).build();
                        sw.set_title(&app.name);
                        // The switch already tells which apps skip the VPN.
                        if app.running_in_bypass {
                            sw.set_subtitle(&trf!("{id} · Open outside the VPN", id = app.app_id));
                        } else {
                            sw.set_subtitle(&app.app_id);
                        }
                        sw.set_active(app.bypassed);

                        let app_id = app.app_id.clone();
                        let c2 = ctx.clone();
                        let rh2 = Rc::clone(&rh);
                        sw.connect_active_notify(move |s| {
                            let bypass = s.is_active();
                            let id = app_id.clone();
                            let eng = Arc::clone(&c2.engine);
                            let c3 = c2.clone();
                            let rh3 = Rc::clone(&rh2);
                            c2.spawn_action(
                                move || {
                                    vpn_config::set_flatpak_vpn_bypass(&id, bypass, &eng.config)
                                },
                                move |out| {
                                    c3.toast(&out.message);
                                    if let Some(ref f) = *rh3.borrow() {
                                        f();
                                    }
                                },
                            );
                        });
                        fp_list.append(&sw);
                    }
                }

                // CIDR list
                clear_listbox(&cidr_list);
                if st.cidr_exceptions.is_empty() {
                    let row = adw::ActionRow::builder().use_markup(false).build();
                    row.set_title(tr("No custom IP / CIDR rules"));
                    row.set_subtitle(tr(
                        "Press “+ Add IP / CIDR” to exclude a bank, a game server or a gateway",
                    ));
                    cidr_list.append(&row);
                } else {
                    for entry in &st.cidr_exceptions {
                        let row = adw::ActionRow::builder().use_markup(false).build();
                        row.set_title(&entry.cidr);
                        row.set_subtitle(if entry.label.is_empty() {
                            tr("Direct exit (fwmark 0xca6c)")
                        } else {
                            &entry.label
                        });
                        let rm_btn = gtk::Button::from_icon_name("user-trash-symbolic");
                        rm_btn.add_css_class("flat");
                        rm_btn.set_valign(gtk::Align::Center);
                        rm_btn.set_tooltip_text(Some(tr("Delete exception")));
                        let cidr = entry.cidr.clone();
                        let c2 = ctx.clone();
                        let rh2 = Rc::clone(&rh);
                        rm_btn.connect_clicked(move |b| {
                            b.set_sensitive(false);
                            let target = cidr.clone();
                            let eng = Arc::clone(&c2.engine);
                            let c3 = c2.clone();
                            let rh3 = Rc::clone(&rh2);
                            c2.toast(&trf!(
                                "Deleting the exception {target} through Polkit…",
                                target
                            ));
                            c2.spawn_action(
                                move || {
                                    vpn_config::remove_cidr_vpn_bypass(&target, &eng.config, true)
                                },
                                move |out| {
                                    c3.toast(&out.message);
                                    if let Some(ref f) = *rh3.borrow() {
                                        f();
                                    }
                                },
                            );
                        });
                        row.add_suffix(&rm_btn);
                        cidr_list.append(&row);
                    }
                }

                // Native .desktop list
                clear_listbox(&desk_list);
                if st.desktop_apps.is_empty() {
                    let row = adw::ActionRow::builder().use_markup(false).build();
                    row.set_title(tr(
                        "There are no custom native launchers in ~/.local/share/applications",
                    ));
                    row.set_subtitle(
                        tr("Use “+ Add .desktop” to create an exception for any application of the system"),
                    );
                    desk_list.append(&row);
                } else {
                    for d in &st.desktop_apps {
                        let sw = adw::SwitchRow::builder().use_markup(false).build();
                        sw.set_title(&d.name);
                        sw.set_subtitle(&d.desktop_file);
                        sw.set_active(d.bypassed);

                        let fname = d.desktop_file.clone();
                        let c2 = ctx.clone();
                        let rh2 = Rc::clone(&rh);
                        sw.connect_active_notify(move |s| {
                            let bypass = s.is_active();
                            let f = fname.clone();
                            let eng = Arc::clone(&c2.engine);
                            let c3 = c2.clone();
                            let rh3 = Rc::clone(&rh2);
                            c2.spawn_action(
                                move || vpn_config::set_desktop_vpn_bypass(&f, bypass, &eng.config),
                                move |out| {
                                    c3.toast(&out.message);
                                    if let Some(ref f) = *rh3.borrow() {
                                        f();
                                    }
                                },
                            );
                        });
                        desk_list.append(&sw);
                    }
                }

                syncing.set(false);
            })
        };

        let refresh_fn: Rc<dyn Fn()> = {
            let loader = crate::ui_helpers::PageLoader::new(&page);
            let ctx = ctx.clone();
            let live_state = Rc::clone(&live_state);
            let render_state = Rc::clone(&render_state);
            let health = health.clone();
            let rh = Rc::clone(&refresh_holder);
            Rc::new(move || {
                health.refresh(&ctx, rh.borrow().clone());
                let eng = Arc::clone(&ctx.engine);
                let ls = Rc::clone(&live_state);
                let rs = Rc::clone(&render_state);
                loader.load(
                    &ctx,
                    move || eng.vpn_state(),
                    move |st| {
                        rs(&st);
                        *ls.borrow_mut() = Some(st);
                    },
                );
            })
        };
        *refresh_holder.borrow_mut() = Some(Rc::clone(&refresh_fn));

        // Connect / Disconnect VPN button
        {
            let ctx = ctx.clone();
            let live_state = Rc::clone(&live_state);
            let rf = Rc::clone(&refresh_fn);
            btn_toggle_vpn.connect_clicked(move |btn| {
                let Some(target_active) = live_state.borrow().as_ref().map(|s| !s.active) else {
                    return;
                };
                btn.set_sensitive(false);
                let eng = Arc::clone(&ctx.engine);
                let c2 = ctx.clone();
                let rf2 = Rc::clone(&rf);
                let b2 = btn.clone();
                ctx.toast(if target_active {
                    tr("Connecting the global VPN through Polkit…")
                } else {
                    tr("Disconnecting the global VPN through Polkit…")
                });
                ctx.spawn_action(
                    move || vpn_config::set_vpn_active(target_active, &eng.config, true),
                    move |out| {
                        b2.set_sensitive(true);
                        c2.toast(&out.message);
                        rf2();
                    },
                );
            });
        }

        // Mode dropdown handler
        {
            let ctx = ctx.clone();
            let live_state = Rc::clone(&live_state);
            let syncing = Rc::clone(&syncing);
            let rf = Rc::clone(&refresh_fn);
            mode_row.connect_selected_notify(move |cb| {
                if syncing.get() {
                    return;
                }
                let mode = VpnMode::ALL
                    .get(cb.selected() as usize)
                    .copied()
                    .unwrap_or(VpnMode::GlobalAlwaysOn);
                if live_state
                    .borrow()
                    .as_ref()
                    .is_none_or(|st| st.mode == mode)
                {
                    return;
                }
                let eng = Arc::clone(&ctx.engine);
                let c2 = ctx.clone();
                let rf2 = Rc::clone(&rf);
                ctx.toast(&trf!(
                    "Changing the VPN policy to {mode}…",
                    mode = mode.label()
                ));
                ctx.spawn_action(
                    move || vpn_config::apply_vpn_mode(mode, &eng.config, true),
                    move |out| {
                        c2.toast(&out.message);
                        rf2();
                    },
                );
            });
        }

        // Add IP/CIDR native Adwaita dialog
        {
            let ctx = ctx.clone();
            let rf = Rc::clone(&refresh_fn);
            btn_add_cidr.connect_clicked(move |_| {
                let c2 = ctx.clone();
                let rf2 = Rc::clone(&rf);
                prompt_two_inputs(
                    &ctx.window,
                    tr("Add an IP / CIDR exception"),
                    tr("Enter an IPv4 address or a CIDR subnet that must go out of the global VPN."),
                    [Field::Text(tr("E.g. 198.51.100.0/24 or 1.2.3.4")), Field::Text(tr("Optional label (e.g. Bank, Work, Game)"))],
                    tr("Add an exception"),
                    move |cidr, label| {
                        let eng = Arc::clone(&c2.engine);
                        let c3 = c2.clone();
                        let rf3 = Rc::clone(&rf2);
                        c2.toast(&trf!("Applying the nftables rule for {target}…", target = cidr));
                        c2.spawn_action(
                            move || {
                                vpn_config::add_cidr_vpn_bypass(&cidr, &label, &eng.config, true)
                            },
                            move |out| {
                                c3.toast(&out.message);
                                rf3();
                            },
                        );
                    },
                );
            });
        }

        // Add native .desktop native Adwaita dialog
        {
            let ctx = ctx.clone();
            let rf = Rc::clone(&refresh_fn);
            btn_add_desk.connect_clicked(move |_| {
                let c2 = ctx.clone();
                let rf2 = Rc::clone(&rf);
                prompt_single_input(
                    &ctx.window,
                    tr("Add a native launcher (.desktop)"),
                    tr("Name of the .desktop file in ~/.local/share/applications or /usr/share/applications."),
                    tr("E.g. rquickshare.desktop"),
                    tr("Add an exception"),
                    false,
                    move |fname| {
                        let eng = Arc::clone(&c2.engine);
                        let c3 = c2.clone();
                        let rf3 = Rc::clone(&rf2);
                        c2.spawn_action(
                            move || vpn_config::set_desktop_vpn_bypass(&fname, true, &eng.config),
                            move |out| {
                                c3.toast(&out.message);
                                rf3();
                            },
                        );
                    },
                );
            });
        }

        Self {
            widget: page,
            refresh_fn,
        }
    }

    pub fn refresh(&self) {
        (self.refresh_fn)();
    }
}

fn exceptions_summary(st: &VpnLiveState) -> String {
    let mut parts = Vec::new();
    if let n @ 1.. = st.bypassed_flatpak_count() {
        parts.push(trn!(n, "1 Flatpak application", "{n} Flatpak applications"));
    }
    if let n @ 1.. = st.bypassed_desktop_count() {
        parts.push(trn!(n, "1 launcher", "{n} launchers"));
    }
    if let n @ 1.. = st.cidr_exceptions.len() {
        parts.push(trn!(n, "1 IP or subnet", "{n} IPs or subnets"));
    }
    if parts.is_empty() {
        tr("No exceptions").into()
    } else {
        trf!("Exceptions · {items}", items = parts.join(" · "))
    }
}

/// Readable names of the systemd units that run outside the VPN, without repeating an app.
fn running_names(units: &[String]) -> String {
    let mut names: Vec<_> = units
        .iter()
        .map(|unit| {
            unit.strip_prefix("app-flatpak-")
                .and_then(|name| name.rsplit_once('-').map(|(id, _)| id))
                .unwrap_or(unit)
        })
        .collect();
    names.sort_unstable();
    names.dedup();
    names.join(", ")
}

#[cfg(test)]
mod tests {
    use super::running_names;

    #[test]
    fn running_apps_are_listed_once_by_name() {
        let units = [
            "app-flatpak-org.example.Game-201.scope",
            "qbittorrent.service",
            "app-flatpak-org.example.Game-105.scope",
        ]
        .map(String::from);
        assert_eq!(
            running_names(&units),
            "org.example.Game, qbittorrent.service"
        );
    }
}
