mod filtering;
mod lists;
mod recent;
mod resolution;
mod status;

use crate::ui_helpers::{AppCtx, PageLoader, RefreshSlot};
use adw::prelude::*;
use aegis_core::dns_config::DnsLiveState;
use gtk4 as gtk;
use libadwaita as adw;
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;

pub struct DnsPage {
    pub widget: gtk::Box,
    refresh_fn: Rc<dyn Fn()>,
}

impl DnsPage {
    pub fn build(ctx: AppCtx) -> Self {
        let root = gtk::Box::new(gtk::Orientation::Vertical, 0);

        let stack = adw::ViewStack::builder().vexpand(true).build();
        let make_tab = |name: &str, title: &str, icon: &str| {
            let page = adw::PreferencesPage::new();
            stack
                .add_titled(&page, Some(name), title)
                .set_icon_name(Some(icon));
            page
        };

        let status_page = make_tab("status", "Estado", "network-server-symbolic");
        let resolution_page =
            make_tab("resolution", "Resolución DNS", "network-workgroup-symbolic");
        let filtering_page = make_tab("filtering", "Filtrado", "security-high-symbolic");

        let switcher = adw::ViewSwitcher::builder()
            .stack(&stack)
            .policy(adw::ViewSwitcherPolicy::Wide)
            .halign(gtk::Align::Center)
            .margin_top(8)
            .margin_bottom(6)
            .build();

        let unsaved_banner = adw::Banner::builder()
            .title("Tienes cambios sin aplicar en otra sub-pestaña")
            .button_label("Volver a revisar")
            .revealed(false)
            .build();

        root.append(&switcher);
        root.append(&gtk::Separator::new(gtk::Orientation::Horizontal));
        root.append(&unsaved_banner);
        root.append(&stack);

        for sub in [&resolution_page, &filtering_page] {
            status_page
                .bind_property("sensitive", sub, "sensitive")
                .sync_create()
                .build();
        }

        let live_state: Rc<RefCell<Option<DnsLiveState>>> = Rc::new(RefCell::new(None));
        let refresh_holder: RefreshSlot = Rc::new(RefCell::new(None));
        let pending_target: Rc<RefCell<&'static str>> = Rc::new(RefCell::new("resolution"));

        let health = crate::diagnostics::HealthBanner::attach(
            &status_page,
            ctx.clone(),
            "dns",
            crate::audit_cache::View::Dns,
        );

        let switch_tab: Rc<dyn Fn(&str)> = {
            let stack = stack.clone();
            Rc::new(move |name: &str| {
                stack.set_visible_child_name(name);
            })
        };

        let on_dirty_slot: Rc<RefCell<Option<Rc<dyn Fn()>>>> = Rc::new(RefCell::new(None));
        let notify_dirty: Rc<dyn Fn()> = {
            let slot = Rc::clone(&on_dirty_slot);
            Rc::new(move || {
                if let Some(ref f) = *slot.borrow() {
                    f();
                }
            })
        };

        let status_panel = status::Panel::build(
            &status_page,
            ctx.clone(),
            Rc::clone(&live_state),
            Rc::clone(&refresh_holder),
            Rc::clone(&switch_tab),
        );
        let resolution_panel = resolution::Panel::build(
            &resolution_page,
            ctx.clone(),
            Rc::clone(&refresh_holder),
            Rc::clone(&notify_dirty),
        );
        let filtering_panel = filtering::Panel::build(
            &filtering_page,
            ctx.clone(),
            Rc::clone(&refresh_holder),
            Rc::clone(&notify_dirty),
        );

        let update_unsaved_banner: Rc<dyn Fn()> = {
            let stack = stack.clone();
            let banner = unsaved_banner.clone();
            let res_panel = resolution_panel.clone();
            let flt_panel = filtering_panel.clone();
            let target = Rc::clone(&pending_target);
            Rc::new(move || {
                let current = stack
                    .visible_child_name()
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| "status".to_string());
                let res_dirty = res_panel.is_dirty();
                let flt_dirty = flt_panel.is_dirty();

                if current != "resolution" && res_dirty && current != "filtering" && flt_dirty {
                    banner.set_title(
                        "Tienes cambios sin aplicar en «Resolución DNS» y en «Filtrado»",
                    );
                    *target.borrow_mut() = "resolution";
                    banner.set_revealed(true);
                } else if current != "resolution" && res_dirty {
                    banner.set_title("Tienes cambios sin aplicar en «Resolución DNS»");
                    *target.borrow_mut() = "resolution";
                    banner.set_revealed(true);
                } else if current != "filtering" && flt_dirty {
                    banner.set_title("Tienes cambios sin aplicar en «Filtrado»");
                    *target.borrow_mut() = "filtering";
                    banner.set_revealed(true);
                } else {
                    banner.set_revealed(false);
                }
            })
        };
        *on_dirty_slot.borrow_mut() = Some(Rc::clone(&update_unsaved_banner));

        {
            let update_banner = Rc::clone(&update_unsaved_banner);
            stack.connect_visible_child_name_notify(move |_| {
                update_banner();
            });
        }
        {
            let stack = stack.clone();
            let target = Rc::clone(&pending_target);
            unsaved_banner.connect_button_clicked(move |_| {
                stack.set_visible_child_name(*target.borrow());
            });
        }

        let refresh_fn: Rc<dyn Fn()> = {
            let loader = PageLoader::new(&status_page);
            let ctx = ctx.clone();
            let live_state = Rc::clone(&live_state);
            let status_panel = status_panel.clone();
            let resolution_panel = resolution_panel.clone();
            let filtering_panel = filtering_panel.clone();
            let health = health.clone();
            let rh = Rc::clone(&refresh_holder);
            let update_banner = Rc::clone(&update_unsaved_banner);
            Rc::new(move || {
                health.refresh(&ctx, rh.borrow().clone());
                let eng = Arc::clone(&ctx.engine);
                let ls = Rc::clone(&live_state);
                let sp = status_panel.clone();
                let rp = resolution_panel.clone();
                let fp = filtering_panel.clone();
                let ub = Rc::clone(&update_banner);
                loader.load(
                    &ctx,
                    move || eng.dns_state(),
                    move |st| {
                        sp.render(&st);
                        rp.sync_from_live(&st.settings.resolution);
                        fp.sync_from_live(&st.settings.filtering, st.settings.resolution.mode);
                        *ls.borrow_mut() = Some(st);
                        ub();
                    },
                );
            })
        };
        *refresh_holder.borrow_mut() = Some(Rc::clone(&refresh_fn));

        Self {
            widget: root,
            refresh_fn,
        }
    }

    pub fn refresh(&self) {
        (self.refresh_fn)();
    }
}
