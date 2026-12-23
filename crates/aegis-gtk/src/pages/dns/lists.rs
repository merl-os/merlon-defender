use crate::ui_helpers::{AppCtx, clear_listbox, prompt_single_input, status_pill};
use adw::prelude::*;
use gtk4 as gtk;
use libadwaita as adw;

/// Creates a titled `PreferencesGroup` with a header add button and an empty `boxed-list`.
pub(super) fn build_list_group(
    page: &adw::PreferencesPage,
    title: &str,
    description: &str,
    button_label: &str,
) -> (adw::PreferencesGroup, gtk::Button, gtk::ListBox) {
    let group = adw::PreferencesGroup::new();
    group.set_title(title);
    group.set_description(Some(description));
    let btn = gtk::Button::with_label(button_label);
    btn.set_valign(gtk::Align::Center);
    group.set_header_suffix(Some(&btn));
    let list = gtk::ListBox::new();
    list.add_css_class("boxed-list");
    list.set_selection_mode(gtk::SelectionMode::None);
    group.add(&list);
    page.add(&group);
    (group, btn, list)
}

/// Populates a boxed `ListBox` with removable items (custom URLs, allowlist, or denylist).
#[allow(clippy::too_many_arguments)]
pub(super) fn render_removable_list(
    list: &gtk::ListBox,
    items: &[String],
    empty_title: &str,
    empty_subtitle: &str,
    item_subtitle: Option<&str>,
    badge: Option<(&str, &str)>,
    remove_tooltip: &str,
    on_remove: impl Fn(usize) + Clone + 'static,
) {
    clear_listbox(list);
    if items.is_empty() {
        let row = adw::ActionRow::builder()
            .use_markup(false)
            .title(empty_title)
            .subtitle(empty_subtitle)
            .build();
        list.append(&row);
        return;
    }

    for (idx, item) in items.iter().enumerate() {
        let mut builder = adw::ActionRow::builder().use_markup(false).title(item);
        if let Some(sub) = item_subtitle {
            builder = builder.subtitle(sub);
        }
        let row = builder.build();
        if let Some((lbl, css)) = badge {
            row.add_suffix(&status_pill(lbl, css));
        }
        let del = gtk::Button::from_icon_name("user-trash-symbolic");
        del.add_css_class("flat");
        del.set_valign(gtk::Align::Center);
        del.set_tooltip_text(Some(remove_tooltip));
        let cb = on_remove.clone();
        del.connect_clicked(move |_| cb(idx));
        row.add_suffix(&del);
        list.append(&row);
    }
}

pub(super) struct PromptListSpec<'a> {
    pub limit: usize,
    pub limit_msg: &'a str,
    pub heading: &'a str,
    pub body: &'a str,
    pub placeholder: &'a str,
    pub confirm_label: &'a str,
    pub dup_msg: &'a str,
}

/// Opens a validated single-input dialog and appends a unique normalized item to a list.
pub(super) fn prompt_add_item(
    ctx: &AppCtx,
    current_len: usize,
    spec: PromptListSpec<'static>,
    validator: fn(&str) -> Result<String, String>,
    on_add: impl Fn(String) -> bool + 'static,
) {
    if current_len >= spec.limit {
        ctx.toast(spec.limit_msg);
        return;
    }
    let c = ctx.clone();
    prompt_single_input(
        &ctx.window,
        spec.heading,
        spec.body,
        spec.placeholder,
        spec.confirm_label,
        false,
        move |raw| match validator(&raw) {
            Ok(val) => {
                if !on_add(val) {
                    c.toast(spec.dup_msg);
                }
            }
            Err(msg) => c.toast(&msg),
        },
    );
}
