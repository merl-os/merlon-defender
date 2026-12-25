mod filtering;
mod instant;
mod lists;
mod recent;
mod resolution;
mod status;

use crate::admin_lock::{self, AdminLock};
use crate::ui_helpers::{AppCtx, PageLoader, RefreshSlot};
use adw::prelude::*;
use aegis_core::dns_config::DnsLiveState;
use aegis_core::{l10n::tr, trf};
use gtk4 as gtk;
use instant::Instant;
use libadwaita as adw;
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::Arc;

pub struct DnsPage {
    pub widget: gtk::Box,
    /// Goes in the header bar while this page is visible.
    pub lock: AdminLock,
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

        let status_page = make_tab("status", tr("Status"), "network-server-symbolic");
        let resolution_page = make_tab(
            "resolution",
            tr("DNS resolution"),
            "network-workgroup-symbolic",
        );
        let filtering_page = make_tab("filtering", tr("Filtering"), "security-high-symbolic");

        let switcher = adw::ViewSwitcher::builder()
            .stack(&stack)
            .policy(adw::ViewSwitcherPolicy::Wide)
            .halign(gtk::Align::Center)
            .margin_top(8)
            .margin_bottom(6)
            .build();

        // Without the administration package every change would be rejected.
        let read_only = adw::Banner::new("");

        root.append(&switcher);
        root.append(&gtk::Separator::new(gtk::Orientation::Horizontal));
        root.append(&read_only);
        root.append(&stack);

        let live_state: Rc<RefCell<Option<DnsLiveState>>> = Rc::new(RefCell::new(None));
        let refresh_holder: RefreshSlot = Rc::new(RefCell::new(None));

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

        let status_panel = status::Panel::build(
            &status_page,
            ctx.clone(),
            Rc::clone(&live_state),
            Rc::clone(&refresh_holder),
            Rc::clone(&switch_tab),
        );
        let busy = Rc::new(Cell::new(false));
        let resolution_panel = resolution::Panel::build(
            &resolution_page,
            Instant::new(ctx.clone(), Rc::clone(&refresh_holder), Rc::clone(&busy)),
        );
        let filtering_panel = filtering::Panel::build(
            &filtering_page,
            ctx.clone(),
            Rc::clone(&refresh_holder),
            Instant::new(ctx.clone(), Rc::clone(&refresh_holder), busy),
        );

        let pages = [resolution_page, filtering_page];
        for page in &pages {
            admin_lock::set_editable(page, false);
        }
        let lock = AdminLock::new(&ctx, "dns", move |unlocked| {
            for page in &pages {
                admin_lock::set_editable(page, unlocked);
            }
        });

        let refresh_fn: Rc<dyn Fn()> = {
            let loader = PageLoader::new(&status_page);
            let ctx = ctx.clone();
            let live_state = Rc::clone(&live_state);
            let status_panel = status_panel.clone();
            let resolution_panel = resolution_panel.clone();
            let filtering_panel = filtering_panel.clone();
            let lock = lock.clone();
            let health = health.clone();
            let rh = Rc::clone(&refresh_holder);
            Rc::new(move || {
                health.refresh(&ctx, rh.borrow().clone());
                let eng = Arc::clone(&ctx.engine);
                let ls = Rc::clone(&live_state);
                let sp = status_panel.clone();
                let rp = resolution_panel.clone();
                let fp = filtering_panel.clone();
                let banner = read_only.clone();
                let lock = lock.clone();
                loader.load(
                    &ctx,
                    move || (eng.dns_state(), aegis_core::system::unavailable_reason()),
                    move |(st, reason)| {
                        sp.render(&st);
                        rp.sync_from_live(&st.settings.resolution);
                        fp.sync_from_live(&st.settings.filtering, st.settings.resolution.mode);
                        *ls.borrow_mut() = Some(st);
                        banner.set_revealed(reason.is_some());
                        lock.refresh(reason.is_none());
                        if let Some(reason) = reason {
                            banner.set_title(&trf!("Read-only settings. {reason}.", reason));
                        }
                    },
                );
            })
        };
        *refresh_holder.borrow_mut() = Some(Rc::clone(&refresh_fn));

        Self {
            widget: root,
            lock,
            refresh_fn,
        }
    }

    pub fn refresh(&self) {
        (self.refresh_fn)();
    }
}
