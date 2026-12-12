use aegis_core::model::Severity;
use gpui::*;

// Official GNOME Libadwaita Dark HIG palette shared across all Aegis GUI tools & Control Panel
pub const BG_APP: u32 = 0x222226;       // @window_bg_color
pub const BG_SIDEBAR: u32 = 0x2e2e32;   // @sidebar_bg_color / @headerbar_bg_color
pub const BG_CARD: u32 = 0x303034;      // @card_bg_color
pub const BG_ELEVATED: u32 = 0x3d3d42;  // @view_selected / button surface
pub const BG_HOVER: u32 = 0x47474d;     // subtle Adwaita hover fill
pub const BORDER_SUBTLE: u32 = 0x414147; // hairline @borders

pub const TEXT_PRIMARY: u32 = 0xffffff; // @window_fg_color
pub const TEXT_MUTED: u32 = 0x9a9996;   // @dim_label (GNOME Dark 1)
pub const TEXT_ON_ACCENT: u32 = 0xffffff; // @accent_fg_color

pub const ACCENT_BLUE: u32 = 0x3584e4;  // @blue_3 (@accent_bg_color)
pub const ACCENT_HOVER: u32 = 0x62a0ea; // @blue_2 (suggested-action hover)

pub const COL_OK: u32 = 0x33d17a;       // @green_3 (@success_color)
pub const COL_OK_BG: u32 = 0x1e3529;
pub const COL_WARN: u32 = 0xf5c211;     // @yellow_4 (@warning_color)
pub const COL_WARN_BG: u32 = 0x38311b;
pub const COL_CRIT: u32 = 0xf66151;     // @red_2 (@destructive_color)
pub const COL_CRIT_BG: u32 = 0x3d2423;
pub const COL_NA: u32 = 0x9a9996;
pub const COL_NA_BG: u32 = 0x38383d;

pub fn severity_colors(sev: Severity) -> (u32, u32) {
    match sev {
        Severity::Ok => (COL_OK, COL_OK_BG),
        Severity::Warn => (COL_WARN, COL_WARN_BG),
        Severity::Critical => (COL_CRIT, COL_CRIT_BG),
        Severity::NotApplicable | Severity::Unknown | Severity::Error => (COL_NA, COL_NA_BG),
    }
}

/// Adwaita pill badge (`rounded_full`).
pub fn render_badge(label: &str, fg: u32, bg: u32) -> impl IntoElement {
    div()
        .px_2()
        .py(px(2.0))
        .rounded_full()
        .bg(rgb(bg))
        .border_1()
        .border_color(rgb(fg))
        .text_xs()
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(rgb(fg))
        .child(label.to_string())
}

/// Adwaita boxed card stat tile (`rounded(12px)`).
pub fn render_stat_tile(
    title: &str,
    value: String,
    value_color: u32,
    border_color: u32,
) -> impl IntoElement {
    div()
        .flex_1()
        .p_4()
        .rounded(px(12.0))
        .bg(rgb(BG_CARD))
        .border_1()
        .border_color(rgb(border_color))
        .flex()
        .flex_col()
        .gap_1()
        .child(
            div()
                .text_xs()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(rgb(TEXT_MUTED))
                .child(title.to_string()),
        )
        .child(
            div()
                .text_xl()
                .font_weight(FontWeight::BOLD)
                .text_color(rgb(value_color))
                .child(value),
        )
}

/// Adwaita toast / inline notification banner.
pub fn render_inline_banner(
    ok: bool,
    msg: String,
    dismiss_id: impl Into<ElementId>,
    on_dismiss: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    let (fg, bg) = if ok {
        (COL_OK, COL_OK_BG)
    } else {
        (COL_CRIT, COL_CRIT_BG)
    };
    div()
        .px_4()
        .py(px(10.0))
        .rounded(px(10.0))
        .bg(rgb(bg))
        .border_1()
        .border_color(rgb(fg))
        .flex()
        .items_center()
        .justify_between()
        .child(div().text_xs().text_color(rgb(fg)).child(msg))
        .child(
            div()
                .id(dismiss_id)
                .cursor_pointer()
                .px_2()
                .py(px(2.0))
                .rounded(px(6.0))
                .hover(|s| s.bg(rgb(BG_ELEVATED)))
                .text_xs()
                .text_color(rgb(TEXT_PRIMARY))
                .on_click(on_dismiss)
                .child("Dismiss"),
        )
}
