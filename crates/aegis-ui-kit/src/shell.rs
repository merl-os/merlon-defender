use crate::theme::*;
use gpui::*;
use std::process::Command;

/// Trait implemented by every modular, embeddable Aegis GPUI view so it can be:
///   1. Embedded directly inside a larger Control Panel shell, OR
///   2. Mounted inside `StandaloneToolShell<V>` as its own independent desktop app.
pub trait ToolView: Render + 'static {
    fn tool_title(&self) -> String;
    fn tool_subtitle(&self) -> String;
    fn last_refresh_label(&self) -> String;
    fn is_refreshing(&self) -> bool;
    fn trigger_refresh(&mut self, cx: &mut Context<Self>);
}

pub struct StandaloneToolShell<V: ToolView> {
    view: Entity<V>,
}

impl<V: ToolView> StandaloneToolShell<V> {
    pub fn new(view: Entity<V>) -> Self {
        Self { view }
    }
}

impl<V: ToolView> Render for StandaloneToolShell<V> {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let (title, subtitle, last_refresh, refreshing) = {
            let v = self.view.read(cx);
            (
                v.tool_title(),
                v.tool_subtitle(),
                v.last_refresh_label(),
                v.is_refreshing(),
            )
        };
        let view_for_refresh = self.view.clone();

        div()
            .flex()
            .flex_col()
            .size_full()
            .bg(rgb(BG_APP))
            .text_color(rgb(TEXT_PRIMARY))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .px_6()
                    .py_4()
                    .border_b_1()
                    .border_color(rgb(BORDER_SUBTLE))
                    .bg(rgb(BG_SIDEBAR))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .child(
                                div()
                                    .text_lg()
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(rgb(TEXT_PRIMARY))
                                    .child(title),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(TEXT_MUTED))
                                    .child(subtitle),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_3()
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(TEXT_MUTED))
                                    .child(format!("Updated · {last_refresh}")),
                            )
                            .child(
                                div()
                                    .id("btn-standalone-refresh")
                                    .px_4()
                                    .py(px(7.0))
                                    .rounded_full()
                                    .bg(rgb(ACCENT_BLUE))
                                    .cursor_pointer()
                                    .hover(|s| s.bg(rgb(ACCENT_HOVER)))
                                    .text_xs()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgb(TEXT_ON_ACCENT))
                                    .on_click(move |_, _window, cx| {
                                        view_for_refresh.update(cx, |v, cx| {
                                            v.trigger_refresh(cx);
                                        });
                                    })
                                    .child(if refreshing { "Refreshing..." } else { "Refresh" }),
                            ),
                    ),
            )
            .child(
                div()
                    .id("standalone-scroll-area")
                    .flex_1()
                    .overflow_y_scroll()
                    .p_6()
                    .child(self.view.clone()),
            )
    }
}

/// Launches a standalone GPUI window hosting any modular `ToolView`.
pub fn run_standalone_tool<V, F>(window_title: &'static str, width: f32, height: f32, build_view: F)
where
    V: ToolView,
    F: FnOnce(&mut Context<V>) -> V + 'static,
{
    Application::new().run(move |cx: &mut App| {
        let bounds = Bounds::centered(None, size(px(width), px(height)), cx);
        let mut builder = Some(build_view);
        cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                titlebar: Some(TitlebarOptions {
                    title: Some(window_title.into()),
                    ..Default::default()
                }),
                ..Default::default()
            },
            move |_window, cx| {
                let build = builder.take().expect("window builder invoked once");
                let inner = cx.new(build);
                cx.new(|_| StandaloneToolShell::new(inner))
            },
        )
        .expect("failed to open Aegis tool window");
    });
}

/// Spawns a companion Aegis GUI binary (`aegis-services`, `aegis-vaults`, `aegis-firmware`, `aegis-ui`),
/// checking sibling binary directory first, then `~/.local/bin`, then `PATH`.
pub fn spawn_companion_tool(bin_name: &str) -> Result<(), String> {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join(bin_name);
            if sibling.is_file() {
                return Command::new(sibling)
                    .spawn()
                    .map(|_| ())
                    .map_err(|e| format!("Failed launching {bin_name}: {e}"));
            }
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let local = std::path::PathBuf::from(home).join(".local/bin").join(bin_name);
        if local.is_file() {
            return Command::new(local)
                .spawn()
                .map(|_| ())
                .map_err(|e| format!("Failed launching {bin_name}: {e}"));
        }
    }
    Command::new(bin_name)
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("Failed launching {bin_name}: {e}"))
}
