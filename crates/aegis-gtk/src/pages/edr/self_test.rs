use crate::ui_helpers::{AppCtx, clear_box, status_pill};
use aegis_core::edr::self_test::{self, CHECKS, Progress};
use aegis_core::history::{self, Origin};
use gtk4::{self as gtk, gio, glib};
use libadwaita::{self as adw, prelude::*};
use std::rc::Rc;
use std::time::{Duration, Instant};

struct Row {
    widget: adw::ActionRow,
    badge: gtk::Box,
}

impl Row {
    fn new(index: usize) -> Self {
        let widget = adw::ActionRow::builder()
            .use_markup(false)
            .title(CHECKS[index].title)
            .subtitle(CHECKS[index].description)
            .build();
        let badge = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        badge.set_valign(gtk::Align::Center);
        widget.add_suffix(&badge);
        Self { widget, badge }
    }

    fn set(&self, index: usize, progress: Option<Progress>) {
        clear_box(&self.badge);
        let (label, style, text) = match progress {
            None => ("Pendiente", "aegis-pill-muted", CHECKS[index].description),
            Some(Progress::Running) => {
                self.badge
                    .append(&gtk::Spinner::builder().spinning(true).build());
                ("En curso", "aegis-pill-accent", CHECKS[index].description)
            }
            Some(Progress::Passed(reason)) => ("Superada", "aegis-pill-ok", reason),
            Some(Progress::Skipped(reason)) => ("Omitida", "aegis-pill-warn", reason),
            Some(Progress::Failed(reason)) => ("Fallida", "aegis-pill-err", reason),
        };
        if matches!(progress, Some(Progress::Failed(_) | Progress::Skipped(_))) {
            self.widget
                .set_subtitle(&format!("{}\n{text}", CHECKS[index].description));
        } else {
            self.widget.set_subtitle(text);
        }
        self.badge.append(&status_pill(label, style));
    }
}

struct View {
    rows: Vec<Row>,
    progress: gtk::ProgressBar,
    summary: gtk::Label,
    start: gtk::Button,
    scroll: gtk::ScrolledWindow,
}

impl View {
    async fn run(&self, ctx: &AppCtx) {
        self.start.set_label("En curso…");
        self.scroll.vadjustment().set_value(0.);
        self.progress.set_fraction(0.);
        self.progress.set_visible(true);
        for (i, row) in self.rows.iter().enumerate() {
            row.set(i, None);
        }

        let (sender, receiver) = async_channel::unbounded();
        let task = gio::spawn_blocking(move || {
            let outcome = self_test::run(|i, status| {
                let _ = sender.send_blocking((i, status));
            });
            history::record_outcome(Origin::Gtk, &outcome);
            outcome
        });
        let mut started = None;
        let mut completed = 0;
        while let Ok((i, status)) = receiver.recv().await {
            if status == Progress::Running {
                started = Some(Instant::now());
                self.summary.set_text(&format!(
                    "{} de {} · {}",
                    i + 1,
                    CHECKS.len(),
                    CHECKS[i].title
                ));
            } else {
                // Very fast scans finish in a single frame. Pace only the display of results.
                if let Some(time) = started.take()
                    && let Some(wait) = Duration::from_millis(350).checked_sub(time.elapsed())
                {
                    glib::timeout_future(wait).await;
                }
                completed += 1;
                self.progress
                    .set_fraction(completed as f64 / CHECKS.len() as f64);
            }
            self.rows[i].set(i, Some(status));
        }
        match task.await {
            Ok(outcome) => self.summary.set_text(&outcome.message),
            Err(_) => {
                self.summary
                    .set_text("La comprobación se interrumpió. Vuelve a intentarlo.");
                for (i, row) in self.rows.iter().enumerate().skip(completed) {
                    row.set(i, Some(Progress::Skipped("La prueba se interrumpió.")));
                }
            }
        }
        self.start.set_label("Repetir pruebas");
        self.start.set_sensitive(true);
        ctx.invalidate_audit();
        ctx.refresh_badges();
    }
}

pub(super) fn connect(button: &gtk::Button, ctx: &AppCtx, refresh: Rc<dyn Fn()>) {
    let dialog = adw::Dialog::builder()
        .title("Probar detección")
        .content_width(748)
        .content_height(740)
        .build();
    let toolbar = adw::ToolbarView::new();
    toolbar.add_top_bar(&adw::HeaderBar::new());
    let content = gtk::Box::new(gtk::Orientation::Vertical, 16);
    content.set_margin_start(20);
    content.set_margin_end(20);
    content.set_margin_top(8);
    content.set_margin_bottom(16);
    let intro = gtk::Label::builder()
        .label("Aegis pone a prueba cinco detecciones con tus reglas actuales y datos ficticios. Después comprueba los avisos y limpia el perfil temporal.")
        .wrap(true).xalign(0.).build();
    intro.add_css_class("caption");
    content.append(&intro);
    let list = gtk::ListBox::new();
    list.add_css_class("boxed-list");
    list.add_css_class("aegis-self-test");
    list.set_selection_mode(gtk::SelectionMode::None);
    let rows = (0..CHECKS.len())
        .map(|i| {
            let row = Row::new(i);
            row.set(i, None);
            list.append(&row.widget);
            row
        })
        .collect();
    content.append(&list);
    let scroll = gtk::ScrolledWindow::builder()
        .child(&content)
        .hscrollbar_policy(gtk::PolicyType::Never)
        .vexpand(true)
        .build();
    toolbar.set_content(Some(&scroll));

    let footer = gtk::Box::new(gtk::Orientation::Vertical, 10);
    let progress = gtk::ProgressBar::builder().visible(false).build();
    footer.set_margin_top(8);
    footer.append(&progress);
    let controls = gtk::Box::new(gtk::Orientation::Horizontal, 12);
    controls.set_margin_start(20);
    controls.set_margin_end(20);
    controls.set_margin_bottom(16);
    let summary = gtk::Label::builder()
        .label("7 pruebas · Sin usar tus claves reales")
        .xalign(0.)
        .hexpand(true)
        .wrap(true)
        .build();
    summary.add_css_class("caption");
    controls.append(&summary);
    let start = gtk::Button::with_label("Iniciar pruebas");
    start.add_css_class("suggested-action");
    start.set_valign(gtk::Align::Center);
    controls.append(&start);
    footer.append(&controls);
    toolbar.add_bottom_bar(&footer);
    dialog.set_child(Some(&toolbar));

    // Closing and reopening the dialog preserves a running test and its results.
    let view = Rc::new(View {
        rows,
        progress,
        summary,
        start: start.clone(),
        scroll,
    });
    let parent = ctx.window.clone();
    let ctx = ctx.clone();
    let weak_view = Rc::downgrade(&view);
    start.connect_clicked(move |_| {
        let Some(view) = weak_view.upgrade() else {
            return;
        };
        view.start.set_sensitive(false);
        let ctx = ctx.clone();
        let refresh = refresh.clone();
        glib::spawn_future_local(async move {
            view.run(&ctx).await;
            refresh();
        });
    });
    button.connect_clicked(move |_| {
        dialog.present(Some(&parent));
        view.start.grab_focus();
    });
}
