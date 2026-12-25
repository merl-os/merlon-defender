use crate::diagnostics::{status_text, value_text};
use crate::ui_helpers::{AppCtx, PageLoader, clear_listbox};
use adw::prelude::*;
use aegis_core::app_network::{self, AppActivity, AppKind, Domain, Report, Route};
use aegis_core::model::Severity;
use aegis_core::{l10n::tr, trf, trn};
use chrono::{Local, TimeZone};
use gtk4 as gtk;
use libadwaita as adw;
use std::cell::{Cell, RefCell};
use std::collections::HashSet;
use std::rc::Rc;
use std::sync::Arc;

pub struct ConnectionsPage {
    pub widget: adw::PreferencesPage,
    refresh_fn: Rc<dyn Fn()>,
}

struct View {
    ctx: AppCtx,
    search: gtk::SearchEntry,
    notes: gtk::ListBox,
    notes_group: adw::PreferencesGroup,
    apps: gtk::ListBox,
    apps_group: adw::PreferencesGroup,
    others: gtk::ListBox,
    others_group: adw::PreferencesGroup,
    report: RefCell<Option<Report>>,
    /// Rows that the user opened, to keep them open after a refresh.
    open: RefCell<HashSet<String>>,
}

fn clock(secs: i64) -> String {
    let Some(time) = Local.timestamp_opt(secs, 0).earliest() else {
        return "—".into();
    };
    let today = time.date_naive() == Local::now().date_naive();
    time.format(if today { "%H:%M" } else { tr("%b %-d, %H:%M") })
        .to_string()
}

fn kind_label(kind: AppKind) -> &'static str {
    match kind {
        AppKind::Flatpak => "Flatpak",
        AppKind::Desktop => tr("Application"),
        AppKind::UserService => tr("User service"),
        AppKind::SystemService => tr("System service"),
        AppKind::Program => tr("From the terminal"),
    }
}

fn app_title(app: &AppActivity) -> &str {
    if app.name.is_empty() {
        tr("Unidentified program")
    } else {
        &app.name
    }
}

fn app_subtitle(app: &AppActivity) -> String {
    let mut parts = vec![kind_label(app.key.kind).to_string()];
    if !app.domains.is_empty() {
        parts.push(trn!(app.domains.len(), "1 domain", "{n} domains"));
    }
    if app.domains.is_empty() && app.unnamed > 0 {
        parts.push(trn!(
            app.unnamed,
            "1 address without a name",
            "{n} addresses without a name"
        ));
    }
    if let Some(last) = app.domains.iter().map(|d| d.last).max() {
        parts.push(trf!("last lookup {last}", last = clock(last)));
    }
    parts.join(" · ")
}

fn domain_subtitle(domain: &Domain) -> String {
    let mut text = trf!(
        "{lookups} · last {last}",
        lookups = trn!(domain.lookups, "1 lookup", "{n} lookups"),
        last = clock(domain.last)
    );
    if domain.review {
        text.push_str(tr(" · The name seems to carry encoded data"));
    } else if domain.probable {
        text.push_str(tr(" · Probable, shares its address with another domain"));
    }
    text
}

fn app_status(app: &AppActivity) -> Option<gtk::Widget> {
    match app.route {
        Route::Outside => Some(status_text(tr("Outside the VPN"), Severity::Warn).upcast()),
        _ if app.needs_review() => Some(status_text(tr("To review"), Severity::Warn).upcast()),
        Route::Vpn => Some(value_text(tr("Through the VPN")).upcast()),
        Route::Excluded => Some(value_text(tr("Excluded from the VPN")).upcast()),
        Route::NoVpn => None,
    }
}

fn app_icon(app: &AppActivity) -> gtk::Image {
    let fallback = match app.key.kind {
        AppKind::Flatpak | AppKind::Desktop => "application-x-executable-symbolic",
        AppKind::UserService | AppKind::SystemService => "system-run-symbolic",
        AppKind::Program => "utilities-terminal-symbolic",
    };
    let image = match &app.icon {
        Some(path) if path.starts_with('/') => gtk::Image::from_file(path),
        Some(name)
            if gtk::gdk::Display::default()
                .is_some_and(|d| gtk::IconTheme::for_display(&d).has_icon(name)) =>
        {
            gtk::Image::from_icon_name(name)
        }
        _ => gtk::Image::from_icon_name(fallback),
    };
    image.set_pixel_size(32);
    image
}

fn domain_row(domain: &Domain) -> adw::ActionRow {
    let row = adw::ActionRow::builder()
        .use_markup(false)
        .title(&domain.name)
        .subtitle(domain_subtitle(domain))
        .build();
    if domain.review {
        row.add_suffix(&status_text(tr("To review"), Severity::Warn));
    } else if domain.blocked {
        row.add_suffix(&value_text(tr("Locked")));
    }
    row
}

/// The part of the report that matches the search. An empty query keeps everything.
fn matching<'a>(domains: &'a [Domain], query: &str) -> Vec<&'a Domain> {
    domains
        .iter()
        .filter(|d| query.is_empty() || d.name.contains(query))
        .collect()
}

impl View {
    /// Creates the rows inside only when they are first shown. A browser can have hundreds.
    fn expander(
        self: &Rc<Self>,
        id: String,
        title: &str,
        subtitle: &str,
        found_inside: bool,
        fill: impl Fn(&adw::ExpanderRow) + 'static,
    ) -> adw::ExpanderRow {
        let row = adw::ExpanderRow::builder()
            .use_markup(false)
            .title(title)
            .subtitle(subtitle)
            .build();
        let filled = Cell::new(false);
        let view = Rc::downgrade(self);
        let open = found_inside || self.open.borrow().contains(&id);
        row.connect_expanded_notify(move |row| {
            if row.is_expanded() && !filled.replace(true) {
                fill(row);
            }
            // A search opens rows on its own, and that is not a choice of the user.
            if let Some(view) = view.upgrade()
                && !found_inside
            {
                let mut open = view.open.borrow_mut();
                if row.is_expanded() {
                    open.insert(id.clone());
                } else {
                    open.remove(&id);
                }
            }
        });
        row.set_expanded(open);
        row
    }

    fn note(&self, title: &str, text: &str, action: &str, page: &'static str) {
        let row = adw::ActionRow::builder()
            .use_markup(false)
            .title(title)
            .subtitle(text)
            .build();
        row.add_suffix(&self.link(action, page));
        self.notes.append(&row);
    }

    fn link(&self, label: &str, page: &'static str) -> gtk::Button {
        let button = gtk::Button::with_label(label);
        button.set_valign(gtk::Align::Center);
        let ctx = self.ctx.clone();
        button.connect_clicked(move |_| ctx.navigate_to(page));
        button
    }

    fn render_notes(&self, report: &Report) {
        clear_listbox(&self.notes);
        if !report.watching {
            self.note(
                tr("The connection log is stopped"),
                tr("Only those open right now are shown. The Security monitor also records the ones that close."),
                tr("See the monitor"),
                "edr",
            );
        }
        if report.names_hidden {
            self.note(
                tr("Blocky hides the names of the domains"),
                tr("Log privacy is on in the DNS settings."),
                tr("See DNS"),
                "dns",
            );
        } else if !report.has_queries {
            self.note(
                tr("There are no recorded DNS lookups"),
                tr("The names come from the Blocky log. Without it only the addresses are known."),
                tr("See DNS"),
                "dns",
            );
        }
        self.notes_group
            .set_visible(self.notes.first_child().is_some());
    }

    fn render_apps(self: &Rc<Self>, report: &Report, query: &str) {
        clear_listbox(&self.apps);
        for app in &report.apps {
            let by_name = app_title(app).to_lowercase().contains(query);
            let domains: Vec<Domain> = matching(&app.domains, if by_name { "" } else { query })
                .into_iter()
                .cloned()
                .collect();
            if !by_name && domains.is_empty() {
                continue;
            }
            let outside = app.outside;
            let unnamed = app.unnamed;
            let view = Rc::downgrade(self);
            let row = self.expander(
                format!("{:?}:{}", app.key.kind, app.key.id),
                app_title(app),
                &app_subtitle(app),
                !by_name,
                move |row| {
                    if let (Some(last), Some(view)) = (outside, view.upgrade()) {
                        let help = adw::ActionRow::builder()
                            .use_markup(false)
                            .title(tr("There were connections outside the VPN"))
                            .subtitle(trf!(
                                "The last one: {last}. It is not among your exceptions. Check its network settings, or add it if you prefer it so.",
                                last = clock(last)
                            ))
                            .build();
                        help.add_suffix(&view.link(tr("See exceptions"), "vpn"));
                        row.add_row(&help);
                    }
                    for domain in &domains {
                        row.add_row(&domain_row(domain));
                    }
                    if unnamed > 0 {
                        let rest = adw::ActionRow::builder()
                            .use_markup(false)
                            .title(trn!(unnamed, "1 address without a name", "{n} addresses without a name"))
                            .subtitle(tr("It connected without asking for a domain, as P2P programs do."))
                            .build();
                        row.add_row(&rest);
                    }
                },
            );
            row.add_prefix(&app_icon(app));
            if let Some(status) = app_status(app) {
                row.add_suffix(&status);
            }
            self.apps.append(&row);
        }
        if self.apps.first_child().is_none() {
            let text = if query.is_empty() {
                tr("No application has connected to the internet")
            } else {
                tr("No application matches the search")
            };
            self.apps
                .append(&adw::ActionRow::builder().title(text).build());
        }
    }

    fn render_others(self: &Rc<Self>, report: &Report, query: &str) {
        clear_listbox(&self.others);
        let groups = [
            (
                tr("Blocked"),
                tr("The filter did not give its address, so nobody managed to connect."),
            ),
            (
                tr("No address"),
                tr("Names that do not exist or have no address to connect to."),
            ),
            (
                tr("No matching connection"),
                tr("Lookups older than the log, or connections too short to be seen."),
            ),
        ];
        let group_of = |d: &Domain| match (d.blocked, d.unresolved) {
            (true, _) => 0,
            (_, true) => 1,
            _ => 2,
        };
        let mut order = [0, 1, 2];
        order.sort_by_key(|index| {
            !report
                .unmatched
                .iter()
                .any(|d| d.review && group_of(d) == *index)
        });
        for index in order {
            let (title, text) = groups[index];
            let domains: Vec<Domain> = matching(&report.unmatched, query)
                .into_iter()
                .filter(|d| group_of(d) == index)
                .cloned()
                .collect();
            if domains.is_empty() {
                continue;
            }
            let total = trn!(domains.len(), "1 domain", "{n} domains");
            let review = domains.iter().any(|d| d.review);
            let row = self.expander(title.into(), title, text, !query.is_empty(), move |row| {
                for domain in &domains {
                    row.add_row(&domain_row(domain));
                }
            });
            if review {
                row.add_suffix(&status_text(tr("To review"), Severity::Warn));
            } else {
                row.add_suffix(&value_text(&total));
            }
            self.others.append(&row);
        }
        self.others_group
            .set_visible(self.others.first_child().is_some());
    }

    fn render(self: &Rc<Self>) {
        let report = self.report.borrow();
        let Some(report) = report.as_ref() else {
            return;
        };
        let query = self.search.text().trim().to_lowercase();
        self.render_notes(report);
        self.render_apps(report, &query);
        self.render_others(report, &query);
        let description = if report.watching {
            trf!(
                "Log started: {since}. It is deleted when the computer is turned off.",
                since = clock(report.since)
            )
        } else {
            tr("Connections open when the page was refreshed.").into()
        };
        self.apps_group.set_description(Some(&description));
    }
}

fn list_group(page: &adw::PreferencesPage, title: &str) -> (adw::PreferencesGroup, gtk::ListBox) {
    let group = adw::PreferencesGroup::builder().title(title).build();
    let list = gtk::ListBox::new();
    list.add_css_class("boxed-list");
    list.set_selection_mode(gtk::SelectionMode::None);
    group.add(&list);
    page.add(&group);
    (group, list)
}

impl ConnectionsPage {
    pub fn build(ctx: AppCtx) -> Self {
        let page = adw::PreferencesPage::new();
        page.set_title(tr("Connections"));
        page.set_icon_name(Some("network-transmit-receive-symbolic"));

        let (notes_group, notes) = list_group(&page, "");
        notes_group.set_visible(false);
        let search = gtk::SearchEntry::builder()
            .placeholder_text(tr("Find an application or a domain"))
            .hexpand(true)
            .build();
        let search_group = adw::PreferencesGroup::new();
        search_group.add(&search);
        page.add(&search_group);
        let (apps_group, apps) = list_group(&page, tr("Applications"));
        let (others_group, others) = list_group(&page, tr("Lookups without an application"));
        others_group.set_visible(false);

        let view = Rc::new(View {
            ctx: ctx.clone(),
            search: search.clone(),
            notes,
            notes_group,
            apps,
            apps_group,
            others,
            others_group,
            report: RefCell::new(None),
            open: RefCell::new(HashSet::new()),
        });
        let on_search = Rc::downgrade(&view);
        search.connect_search_changed(move |_| {
            if let Some(view) = on_search.upgrade() {
                view.render();
            }
        });

        let loader = PageLoader::new(&page);
        let refresh_fn: Rc<dyn Fn()> = Rc::new(move || {
            let engine = Arc::clone(&ctx.engine);
            let view = Rc::clone(&view);
            loader.load(
                &ctx,
                move || app_network::inspect(&engine.config),
                move |report| {
                    view.report.replace(Some(report));
                    view.render();
                },
            );
        });
        Self {
            widget: page,
            refresh_fn,
        }
    }

    pub fn refresh(&self) {
        (self.refresh_fn)();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_core::app_network::AppKey;

    fn domain(name: &str) -> Domain {
        Domain {
            name: name.into(),
            lookups: 1,
            last: Local::now().timestamp(),
            blocked: false,
            unresolved: false,
            probable: false,
            review: false,
        }
    }

    fn app(domains: Vec<Domain>, unnamed: usize) -> AppActivity {
        AppActivity {
            key: AppKey {
                kind: AppKind::Program,
                id: "claude".into(),
            },
            name: "claude".into(),
            icon: None,
            route: Route::Vpn,
            domains,
            unnamed,
            last: 0,
            outside: None,
        }
    }

    #[test]
    fn subtitles_only_mention_what_exists() {
        assert_eq!(
            app_subtitle(&app(vec![], 1)),
            "From the terminal · 1 address without a name"
        );
        let text = app_subtitle(&app(vec![domain("a.test"), domain("b.test")], 0));
        assert!(text.starts_with("From the terminal · 2 domains · last lookup "));
    }

    #[test]
    fn a_name_to_review_explains_why_instead_of_the_certainty() {
        let mut d = domain("a.test");
        d.probable = true;
        assert!(domain_subtitle(&d).contains("Probable"));
        d.review = true;
        let text = domain_subtitle(&d);
        assert!(text.contains("encoded") && !text.contains("Probable"));
    }

    #[test]
    fn search_looks_inside_the_names() {
        let domains = [domain("seed.radicle.test"), domain("mail.test")];
        assert_eq!(matching(&domains, "radicle").len(), 1);
        assert_eq!(matching(&domains, "").len(), 2);
    }
}
