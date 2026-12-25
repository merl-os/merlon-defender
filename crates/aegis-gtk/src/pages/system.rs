use super::firmware::{FirmwarePage, PlanPage};
use super::services::ServicesPage;
use crate::ui_helpers::AppCtx;
use adw::prelude::*;
use aegis_core::l10n::tr;
use gtk4 as gtk;
use libadwaita as adw;
use std::rc::Rc;

pub struct SystemPage {
    pub widget: gtk::Box,
    stack: adw::ViewStack,
    services: Rc<ServicesPage>,
    firmware: Rc<FirmwarePage>,
    plan: Rc<PlanPage>,
}

impl SystemPage {
    pub fn build(ctx: AppCtx) -> Self {
        let root = gtk::Box::new(gtk::Orientation::Vertical, 0);
        let stack = adw::ViewStack::new();
        stack.set_vexpand(true);

        let services = Rc::new(ServicesPage::build(ctx.clone()));
        let firmware = Rc::new(FirmwarePage::build(ctx.clone()));
        let plan = Rc::new(PlanPage::build(ctx));

        let p_svc = stack.add_titled(&services.widget, Some("services"), tr("Services"));
        p_svc.set_icon_name(Some("system-run-symbolic"));
        let p_fw = stack.add_titled(&firmware.widget, Some("firmware"), tr("Firmware and BIOS"));
        p_fw.set_icon_name(Some("computer-symbolic"));
        let p_plan = stack.add_titled(&plan.widget, Some("plan"), tr("Hardening plan"));
        p_plan.set_icon_name(Some("security-high-symbolic"));

        let switcher = adw::ViewSwitcher::builder()
            .stack(&stack)
            .policy(adw::ViewSwitcherPolicy::Wide)
            .halign(gtk::Align::Center)
            .margin_top(10)
            .margin_bottom(4)
            .build();

        let bar = gtk::Box::new(gtk::Orientation::Vertical, 0);
        bar.append(&switcher);
        bar.append(&gtk::Separator::new(gtk::Orientation::Horizontal));

        root.append(&bar);
        root.append(&stack);

        {
            let svc = Rc::clone(&services);
            let fw = Rc::clone(&firmware);
            let pl = Rc::clone(&plan);
            stack.connect_visible_child_name_notify(move |st| {
                match st.visible_child_name().as_deref() {
                    Some("services") => svc.refresh(),
                    Some("firmware") => fw.refresh(),
                    Some("plan") => pl.refresh(),
                    _ => {}
                }
            });
        }

        Self {
            widget: root,
            stack,
            services,
            firmware,
            plan,
        }
    }

    pub fn select_tab(&self, tab: &str) {
        if matches!(tab, "services" | "firmware" | "plan") {
            self.stack.set_visible_child_name(tab);
        }
    }

    pub fn refresh(&self) {
        match self.stack.visible_child_name().as_deref() {
            Some("firmware") => self.firmware.refresh(),
            Some("plan") => self.plan.refresh(),
            _ => self.services.refresh(),
        }
    }
}
