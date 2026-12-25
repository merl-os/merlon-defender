use crate::diagnostics::{severity_icon, status_text, summary_color, value_text};
use crate::ui_helpers::{AppCtx, clear_box};
use aegis_core::edr::self_test::{self, CHECKS, Progress};
use aegis_core::history::{self, Origin};
use aegis_core::model::Severity;
use aegis_core::{
    l10n::{tr, trc},
    trf,
};
use gtk4::{self as gtk, gio, glib};
use libadwaita::{self as adw, prelude::*};
use std::rc::Rc;
use std::time::{Duration, Instant};

struct Row {
    widget: adw::ActionRow,
    status: gtk::Box,
}

impl Row {
    fn new(index: usize) -> Self {
        let widget = adw::ActionRow::builder()
            .use_markup(false)
            .title(tr(CHECKS[index].title))
            .subtitle(tr(CHECKS[index].description))
            .build();
        let status = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        status.set_valign(gtk::Align::Center);
        widget.add_suffix(&status);
        Self { widget, status }
    }

    fn set(&self, index: usize, progress: Option<Progress>) {
        clear_box(&self.status);
        let text = match progress {
            None => tr(CHECKS[index].description),
            Some(Progress::Running) => {
                self.status
                    .append(&gtk::Spinner::builder().spinning(true).build());
                self.status.append(&value_text(tr("Running")));
                tr(CHECKS[index].description)
            }
            Some(Progress::Passed(reason)) => {
                self.status.append(&severity_icon(Severity::Ok));
                self.status.append(&value_text(tr("Passed")));
                reason
            }
            Some(Progress::Skipped(reason)) => {
                self.status.append(&value_text(tr("Skipped")));
                reason
            }
            Some(Progress::Failed(reason)) => {
                self.status
                    .append(&status_text(trc("test", "Failed"), Severity::Critical));
                reason
            }
        };
        if matches!(progress, Some(Progress::Failed(_) | Progress::Skipped(_))) {
            self.widget
                .set_subtitle(&format!("{}\n{text}", tr(CHECKS[index].description)));
        } else {
            self.widget.set_subtitle(text);
        }
    }
}

struct View {
    rows: Vec<Row>,
    progress: gtk::ProgressBar,
    result: gtk::Box,
    summary: gtk::Label,
    start: gtk::Button,
    scroll: gtk::ScrolledWindow,
}

impl View {
    /// The result of all the tests, next to its summary.
    fn show_result(&self, severity: Severity) {
        let icon = severity_icon(severity);
        icon.set_css_classes(&[summary_color(severity).unwrap_or("dim-label")]);
        self.result.append(&icon);
    }

    async fn run(&self, ctx: &AppCtx) {
        self.start.set_label(tr("Running…"));
        self.scroll.vadjustment().set_value(0.);
        self.progress.set_fraction(0.);
        self.progress.set_visible(true);
        clear_box(&self.result);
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
                self.summary.set_text(&trf!(
                    "{i} of {total} · {title}",
                    i = i + 1,
                    total = CHECKS.len(),
                    title = tr(CHECKS[i].title)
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
            Ok(outcome) => {
                self.summary.set_text(&outcome.message);
                self.show_result(if outcome.success {
                    Severity::Ok
                } else {
                    Severity::Warn
                });
            }
            Err(_) => {
                self.show_result(Severity::Error);
                self.summary
                    .set_text(tr("The check was interrupted. Try again."));
                for (i, row) in self.rows.iter().enumerate().skip(completed) {
                    row.set(i, Some(Progress::Skipped(tr("The test was interrupted."))));
                }
            }
        }
        self.start.set_label(tr("Repeat the tests"));
        self.start.set_sensitive(true);
        ctx.invalidate_audit();
        ctx.refresh_badges();
    }
}

pub(super) fn connect(button: &gtk::Button, ctx: &AppCtx, refresh: Rc<dyn Fn()>) {
    let dialog = adw::Dialog::builder()
        .title(tr("Test the detection"))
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
        .label(tr("Security tests five detections with your current rules and made-up data. Then it checks the alerts and cleans the temporary profile."))
        .wrap(true).xalign(0.).build();
    intro.add_css_class("caption");
    content.append(&intro);
    let list = gtk::ListBox::new();
    list.add_css_class("boxed-list");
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
        .label(tr("7 tests · Your real keys are not used"))
        .xalign(0.)
        .hexpand(true)
        .wrap(true)
        .build();
    summary.add_css_class("caption");
    let result = gtk::Box::new(gtk::Orientation::Horizontal, 0);
    controls.append(&result);
    controls.append(&summary);
    let start = gtk::Button::with_label(tr("Start the tests"));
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
        result,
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
